"""A single conservative replay against the unmodified occurrence-version APK.

Device output is private: it is written only to the caller's local directory.
Reports contain hashes rather than exception messages or UI/breadcrumb text.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile
import time
import traceback
import xml.etree.ElementTree as ET
from .config import BUNDLE_ID
from .model_budget import ResponsesBudget
from .prompts import REPRODUCTION_INSTRUCTIONS
from .source import model_event

PACKAGE = BUNDLE_ID
MAX_ACTIONS = 24
MAX_PLAN_MS = 120_000
MAX_CAPTURE = 8 * 1024 * 1024
MAX_SECONDS = 300
MAX_STACK_FRAMES = 1000
POST_ACTION_OBSERVE_SECONDS = 60
# Keep the former /4 token allowances separate from per-message wire bounds.
MAX_INPUT_TOKENS = 175_000
MAX_OUTPUT_TOKENS = 25_000
MAX_REQUEST_BYTES = 700_000
MAX_RESPONSE_BYTES = 100_000
PREFIX_READY = "CRASHFIX_READY "
PREFIX_EXCEPTION = "CRASHFIX_EXCEPTION "
PREFIX_ERROR = "CRASHFIX_OBSERVER_ERROR"


class ReproductionError(ValueError):
    pass


def event_fingerprint(event):
    return hashlib.sha256(json.dumps(event, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def _text(value, limit=256):
    return isinstance(value, str) and 0 < len(value) <= limit and not any(ord(c) < 32 for c in value)


def _event_bound(alert, event):
    if not isinstance(event, dict):
        return False
    version = event.get("version", {})
    identifier = event.get("eventId")
    issue, name = event.get("issue"), event.get("name")
    parts = name.split("/") if isinstance(name, str) else []
    return (isinstance(version, dict) and _text(identifier, 256)
            and isinstance(issue, dict) and issue.get("id") == alert.issue_id
            and len(parts) == 6 and parts[0] == "projects" and bool(parts[1])
            and parts[2] == "apps" and parts[3] == alert.app_id
            and parts[4] == "events" and bool(parts[5])
            and version.get("displayVersion") == alert.app_version
            and _text(version.get("displayVersion"), 128)
            and isinstance(version.get("buildVersion"), str)
            and re.fullmatch(r"[0-9]{1,12}", version["buildVersion"]) is not None)


def _kind(alert, event):
    value = str(event.get("type", "")).lower().replace("_", "")
    explicit = {"fatal": "fatal", "nonfatal": "nonfatal", "anr": "anr"}.get(value)
    return explicit or (alert.kind if alert.kind in {"fatal", "nonfatal", "anr"} else None)


# Deliberately no text entry, deep links, coordinates, component names or shell.
_ACTIONS = ("launch", "tap", "wait", "swipe", "back", "background", "foreground")
_SELECTOR = {"type": ["object", "null"], "additionalProperties": False,
             "required": ["attribute", "value"], "properties": {
                 "attribute": {"type": "string", "enum": ["resource-id", "text", "content-desc"]},
                 "value": {"type": "string"}}}
_REF = {"type": "object", "additionalProperties": False,
        "required": ["checkout", "path", "start", "end"], "properties": {
            "checkout": {"type": "string", "enum": ["production", "release"]},
            "path": {"type": "string"}, "start": {"type": "integer"}, "end": {"type": "integer"}}}
PLAN_SCHEMA = {"type": "object", "additionalProperties": False,
               "required": ["actions", "limitations", "requires_private_state"], "properties": {
                   "actions": {"type": "array", "items": {"type": "object", "additionalProperties": False,
                       "required": ["action", "selector", "direction", "duration_ms", "breadcrumb_indices", "source_refs", "basis"],
                       "properties": {"action": {"type": "string", "enum": list(_ACTIONS)},
                           "selector": _SELECTOR, "direction": {"type": ["string", "null"], "enum": ["up", "down", "left", "right", None]},
                           "duration_ms": {"type": "integer"},
                           "breadcrumb_indices": {"type": "array", "items": {"type": "integer"}},
                           "source_refs": {"type": "array", "items": _REF},
                           "basis": {"type": "string", "enum": ["observed", "inferred"]}}}},
                   "limitations": {"type": "array", "items": {"type": "string"}},
                   "requires_private_state": {"type": "boolean"}}}

# Only clearly read/navigation controls are eligible; unknown controls are not
# guessed safe from a resource ID or from a model's safety assertion.
_SAFE_LABEL = re.compile(r"^(?:home|back|up|search|menu|notice(?:s)?|bus(?: timetable)?|timetable|cafeteria|meal(?:s)?|settings|information|details|calendar|refresh|close|next page|previous page|schedules|홈|뒤로|뒤로가기|이전|닫기|검색|메뉴|공지(?:사항)?|버스|버스 시간표|시간표|식단|학식|식당|설정|정보|상세(?:보기)?|더보기|달력|새로고침|캠퍼스|학교|동아리|상점|가게|생활|커뮤니티|복덕방|분실물|전화번호|운행정보|셔틀버스|대성버스|시내버스)(?:\s*(?:탭|화면|보기|메뉴|button|tab))?$", re.I)
_UNSAFE = re.compile(r"send|submit|order|purchase|payment|pay\b|delete|remove|sign.?up|register|log.?in|sign.?in|log.?out|confirm|accept|agree|upload|post\b|write|report|reserve|book\b|cancel|unsubscribe|withdraw|전송|보내|주문|구매|결제|삭제|탈퇴|가입|로그인|로그아웃|확인|동의|등록|작성|신고|예약|취소|인증|비밀번호|이메일|전화걸기", re.I)


def _safe_path(value):
    if not _text(value, 300) or "\\" in value or ":" in value:
        return False
    p = PurePosixPath(value)
    return (bool(p.parts) and not p.is_absolute() and str(p) == value
            and all(x not in {".", ".."} and (not x.startswith(".") or x in {".maestro", ".github", ".gitignore", ".editorconfig"}) for x in p.parts))


def _validate_plan(plan, event, inspected=None):
    if not isinstance(plan, dict) or set(plan) != {"actions", "limitations", "requires_private_state"}:
        raise ReproductionError("Invalid replay plan")
    actions = plan["actions"]
    if (not isinstance(actions, list) or len(actions) > MAX_ACTIONS
            or type(plan["requires_private_state"]) is not bool
            or not isinstance(plan["limitations"], list) or len(plan["limitations"]) > 16
            or any(not _text(x, 300) for x in plan["limitations"])):
        raise ReproductionError("Invalid replay bounds")
    crumbs = event.get("breadcrumbs", [])
    if not isinstance(crumbs, list):
        crumbs = []
    total = 0
    launches = 0
    for action in actions:
        if not isinstance(action, dict) or set(action) != {"action", "selector", "direction", "duration_ms", "breadcrumb_indices", "source_refs", "basis"}:
            raise ReproductionError("Invalid replay action")
        name, duration = action["action"], action["duration_ms"]
        if name not in _ACTIONS or type(duration) is not int or not 0 <= duration <= 10_000:
            raise ReproductionError("Invalid action duration")
        total += duration
        refs, indices = action["source_refs"], action["breadcrumb_indices"]
        if (not isinstance(indices, list) or len(indices) > 16
                or any(type(i) is not int or not 0 <= i < len(crumbs) for i in indices)
                or len(set(indices)) != len(indices)
                or action["basis"] not in {"observed", "inferred"}
                or action["basis"] == "observed" and not indices
                or not isinstance(refs, list) or len(refs) > 8):
            raise ReproductionError("Invalid action provenance")
        for ref in refs:
            if (not isinstance(ref, dict) or set(ref) != {"checkout", "path", "start", "end"}
                    or ref["checkout"] not in {"production", "release"} or not _safe_path(ref["path"])
                    or type(ref["start"]) is not int or type(ref["end"]) is not int
                    or not 1 <= ref["start"] <= ref["end"] <= ref["start"] + 239):
                raise ReproductionError("Invalid source reference")
            if inspected is not None and not any(c == ref["checkout"] and p == ref["path"] and s <= ref["start"] <= ref["end"] <= e for c, p, s, e in inspected):
                raise ReproductionError("Uninspected source reference")
        if name not in {"launch", "wait"} and not (refs or indices):
            raise ReproductionError("Unfounded replay action")
        selector = action["selector"]
        if name == "tap":
            if (not isinstance(selector, dict) or set(selector) != {"attribute", "value"}
                    or selector["attribute"] not in {"resource-id", "text", "content-desc"}
                    or not _text(selector["value"], 160) or _UNSAFE.search(selector["value"])):
                raise ReproductionError("Unsafe selector")
            if selector["attribute"] != "resource-id" and not _SAFE_LABEL.fullmatch(selector["value"].strip()):
                raise ReproductionError("Non-navigation selector")
        elif selector is not None:
            raise ReproductionError("Unexpected selector")
        if name == "swipe":
            if action["direction"] not in {"up", "down", "left", "right"} or not 100 <= duration <= 1000:
                raise ReproductionError("Invalid swipe")
        elif action["direction"] is not None:
            raise ReproductionError("Unexpected direction")
        if name == "launch":
            launches += 1
    if total > MAX_PLAN_MS or launches > 1:
        raise ReproductionError("Replay exceeds bounds")
    return plan




def create_plan(session, api_key, model, alert, event, sources):
    """Bounded official Responses loop, exposing only safe source inspection."""
    if not _event_bound(alert, event):
        raise ReproductionError("Occurrence is not bound to alert")
    properties = {
        "read_file": {"checkout": {"type": "string", "enum": ["production", "release"]}, "path": {"type": "string"}, "start": {"type": "integer"}, "end": {"type": "integer"}},
        "search_code": {"checkout": {"type": "string", "enum": ["production", "release"]}, "query": {"type": "string"}},
        "list_files": {"checkout": {"type": "string", "enum": ["production", "release"]}},
    }
    tools = [{"type": "function", "name": name, "description": "Read-only bounded repository evidence", "strict": True,
              "parameters": {"type": "object", "additionalProperties": False, "properties": fields, "required": list(fields)}} for name, fields in properties.items()]
    constraints = {
        "allowed_actions": list(_ACTIONS), "max_actions": MAX_ACTIONS, "max_total_duration_ms": MAX_PLAN_MS,
        "duration_ms_range": [0, 10000], "swipe_duration_ms_range": [100, 1000], "max_launches": 1,
        "selector_attributes": ["resource-id", "text", "content-desc"], "selector_max_chars": 160,
        "safe_navigation_label_pattern": _SAFE_LABEL.pattern, "blocked_control_pattern": _UNSAFE.pattern,
        "patterns_case_insensitive": True, "max_breadcrumb_refs_per_action": 16, "max_source_refs_per_action": 8,
    }
    trace = sources.trace(event)
    inputs = [{"role": "user", "content": json.dumps({
        "alert": json.loads(alert.to_json()), "event": model_event(event, trace), "trace": trace,
        "constraints": constraints,
    }, ensure_ascii=False)}]
    started = time.monotonic()
    calls_used = 0
    budget = ResponsesBudget(MAX_INPUT_TOKENS, MAX_OUTPUT_TOKENS, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES)
    inspected = []
    for _ in range(8):
        if time.monotonic() - started > 240:
            raise ReproductionError("Replay planning time budget exhausted")
        try:
            allowance = budget.output_allowance(6000)
        except ValueError as error:
            raise ReproductionError(str(error)) from None
        body = {"model": model, "instructions": REPRODUCTION_INSTRUCTIONS, "input": list(inputs), "tools": tools,
                "store": False, "include": ["reasoning.encrypted_content"], "max_output_tokens": allowance,
                "text": {"format": {"type": "json_schema", "name": "reproduction_plan", "strict": True, "schema": PLAN_SCHEMA}}}
        try:
            budget.check_request(body)
        except ValueError as error:
            raise ReproductionError(str(error)) from None
        try:
            response = session.post("https://api.openai.com/v1/responses", headers={"Authorization": "Bearer " + api_key, "Content-Type": "application/json"},
                                    json=body, timeout=max(1, min(60, 240 - (time.monotonic() - started))))
            response.raise_for_status()
            data = response.json()
        except Exception:
            raise ReproductionError("Replay planning request failed") from None
        try:
            budget.record(data)
        except ValueError as error:
            raise ReproductionError(str(error)) from None
        if data.get("status") not in (None, "completed"):
            raise ReproductionError("Replay planning output incomplete")
        output = data.get("output", [])
        if not isinstance(output, list) or any(not isinstance(x, dict) for x in output):
            raise ReproductionError("Malformed replay response")
        calls = [x for x in output if x.get("type") == "function_call"]
        if not calls:
            text = "".join(c.get("text", "") for x in output if x.get("type") == "message" for c in x.get("content", []) if c.get("type") == "output_text")
            try:
                plan = _validate_plan(json.loads(text), event, inspected)
            except (ValueError, TypeError, KeyError):
                raise ReproductionError("Invalid declarative replay plan") from None
            if plan["actions"] and not inspected:
                raise ReproductionError("Replay has no inspected source")
            return plan
        inputs.extend(output)
        for call in calls:
            calls_used += 1
            if calls_used > 24:
                raise ReproductionError("Replay planning tool budget exhausted")
            try:
                name = call["name"]
                args = json.loads(call["arguments"])
                if name not in properties or not isinstance(args, dict) or set(args) != set(properties[name]) or args.get("checkout") not in {"production", "release"}:
                    raise ValueError()
                if name == "read_file":
                    start, end = args["start"], args["end"]
                    if not _safe_path(args["path"]) or type(start) is not int or type(end) is not int or not 1 <= start <= end <= start + 239:
                        raise ValueError()
                    result = sources.read(args["checkout"], args["path"], start, end)
                elif name == "search_code":
                    if not _text(args["query"], 160):
                        raise ValueError()
                    result = sources.search(args["checkout"], args["query"])
                else:
                    result = sources.list_files(args["checkout"])
                encoded = json.dumps(result, ensure_ascii=False)
                if len(encoded) > 40_000:
                    raise ValueError()
                if name == "read_file":
                    inspected.append((args["checkout"], args["path"], start, end))
            except Exception:
                encoded = json.dumps({"error": "Invalid or unavailable bounded read-only source request"})
            inputs.append({"type": "function_call_output", "call_id": call.get("call_id", ""), "output": encoded})
    raise ReproductionError("Replay planning round budget exhausted")


_ART_ALLOCATION_FAILURE = re.compile(
    r"Failed to allocate a \d+ byte allocation with \d+ free bytes and "
    r"\d+(?:\.\d+)?(?:[KMGT]?B| bytes) until OOM, target footprint \d+, growth limit \d+"
    r"(?P<gc>; giving up on allocation because <1% of heap free after GC\.)?"
)


def _message_hash(message, exception_type):
    normalized = " ".join(message.split())
    allocation = (_ART_ALLOCATION_FAILURE.fullmatch(normalized)
                  if exception_type == "java.lang.OutOfMemoryError" else None)
    if allocation is not None:
        # ART's byte counts are volatile heap telemetry, not exception identity.
        # Type and the complete ordered stack are still checked independently.
        normalized = "ART allocation failure" + ("; GC <1% heap free" if allocation["gc"] else "")
        return hashlib.sha256(b"art-allocation-v1\0" + normalized.encode()).hexdigest()
    return hashlib.sha256(normalized.encode()).hexdigest()


def _symbol(value):
    if not isinstance(value, str):
        return ""
    value = value.strip().removeprefix("at ").split("(", 1)[0]
    return value if re.fullmatch(r"[\w.$<>-]{1,300}", value, re.ASCII) else ""


def _frames(value):
    if not isinstance(value, list) or len(value) > MAX_STACK_FRAMES:
        return []
    result = []
    for frame in value:
        if not isinstance(frame, dict):
            return []
        symbol = _symbol(frame.get("symbol"))
        if not symbol:
            continue
        file = frame.get("file")
        if file is not None and (not _text(file, 200) or "/" in file or "\\" in file):
            file = None
        line = frame.get("line")
        if isinstance(line, str) and line.isdecimal():
            line = int(line)
        if type(line) is not int or not 0 < line < 10_000_000:
            line = None
        result.append({"symbol": symbol, "file": file, "line": line})
    return result


def _ordered_anchors(expected, actual):
    # Preserve the complete bounded ordered stack, not just generic leading
    # library frames shared by unrelated application call sites.
    if not isinstance(expected, list) or len(expected) > MAX_STACK_FRAMES:
        return False
    anchors = _frames(expected)
    if len(anchors) != len(expected) or len(anchors) < 2 or len({x["symbol"] for x in anchors}) < 2:
        return False
    observed = _frames(actual)
    cursor = 0
    for anchor in anchors:
        for i in range(cursor, len(observed)):
            frame = observed[i]
            if (frame["symbol"] == anchor["symbol"]
                    and (anchor["file"] is None or frame["file"] == anchor["file"]
                         or (anchor["line"] is None and frame["file"] is None))
                    and (anchor["line"] is None or frame["line"] == anchor["line"])):
                cursor = i + 1
                break
        else:
            return False
    return True


def _allocation_anchors(expected, actual):
    """Allow one internal wrapper and one adjacent library line for ART OOM.

    The fault prefix, tail and every application frame remain exact. All other
    original frames must appear in order; this is not a common-prefix match.
    """
    if not isinstance(expected, list):
        return False
    anchors, observed = _frames(expected), _frames(actual)
    if (len(anchors) != len(expected) or len(anchors) < 16
            or len({frame["symbol"] for frame in anchors}) < 2):
        return False
    states = {(False, False): 0}
    for position, anchor in enumerate(anchors):
        internal = (5 <= position < len(anchors) - 3
                    and not anchor["symbol"].startswith(PACKAGE + ".")
                    and anchor["symbol"].startswith(("java.", "javax.", "android.", "androidx.", "kotlin.", "kotlinx.", "com.android.")))
        following = {}
        for (skipped, shifted), cursor in states.items():
            if internal and not skipped:
                state = (True, shifted)
                following[state] = min(following.get(state, len(observed) + 1), cursor)
            for index in range(cursor, len(observed)):
                frame = observed[index]
                if (frame["symbol"] != anchor["symbol"]
                        or not (anchor["file"] is None or frame["file"] == anchor["file"]
                                or (anchor["line"] is None and frame["file"] is None))):
                    continue
                state = None
                if anchor["line"] is None or frame["line"] == anchor["line"]:
                    state = (skipped, shifted)
                elif (internal and not shifted and anchor["file"] is not None
                      and frame["file"] == anchor["file"] and type(frame["line"]) is int
                      and abs(frame["line"] - anchor["line"]) == 1):
                    state = (skipped, True)
                if state is not None:
                    following[state] = min(following.get(state, len(observed) + 1), index + 1)
        states = following
        if not states:
            return False
    return bool(states)


def _exceptions_match(event, observation):
    expected = event.get("exceptions", [])
    actual = observation.get("exceptions", [])
    if not isinstance(expected, list) or not 1 <= len(expected) <= 8 or not isinstance(actual, list) or len(expected) != len(actual):
        return False
    for want, got in zip(expected, actual):
        if not isinstance(want, dict) or not isinstance(got, dict) or not _text(want.get("type"), 300) or got.get("type") != want["type"]:
            return False
        if (set(got) != {"type", "message_sha256", "frames"}
                or not isinstance(got.get("message_sha256"), str)
                or re.fullmatch(r"[0-9a-f]{64}", got["message_sha256"]) is None
                or not isinstance(got.get("frames"), list) or not 2 <= len(got["frames"]) <= MAX_STACK_FRAMES
                or any(not isinstance(f, dict) or set(f) != {"symbol", "file", "line"} for f in got["frames"])
                or _frames(got["frames"]) != got["frames"]):
            return False
        messages = [want[x] for x in ("exceptionMessage", "subtitle", "reason", "message")
                    if isinstance(want.get(x), str) and want[x].strip()]
        if messages and any(got.get("message_sha256") != _message_hash(message, want["type"]) for message in messages):
            return False
        allocation = (want["type"] == "java.lang.OutOfMemoryError" and messages
                      and all(_ART_ALLOCATION_FAILURE.fullmatch(" ".join(message.split())) for message in messages))
        if (not _ordered_anchors(want.get("frames"), got.get("frames"))
                and not (allocation and _allocation_anchors(want.get("frames"), got.get("frames")))):
            return False
    return True


def verify_report(alert, event, report):
    """Recompute identity, observer provenance and same-error matching.

    The caller must authenticate transport of this report. This validates
    captured evidence semantics, not the identity of an arbitrary JSON author.
    """
    try:
        if not _event_bound(alert, event) or not isinstance(report, dict) or report.get("status") != "reproduced":
            return False
        if (report.get("alert_identity") != alert.identity or report.get("event_id") != event["eventId"]
                or report.get("event_fingerprint") != event_fingerprint(event)
                or report.get("package") != PACKAGE or report.get("version") != event["version"]
                or type(report.get("actions_executed")) is not int or not 0 <= report["actions_executed"] <= MAX_ACTIONS):
            return False
        obs = report.get("observation")
        if not isinstance(obs, dict) or obs.get("package") != PACKAGE or obs.get("process") != PACKAGE:
            return False
        pid = obs.get("pid")
        ready = obs.get("observer")
        if (type(pid) is not int or not 0 < pid < 4_194_304 or not isinstance(ready, dict)
                or type(ready.get("schema")) is not int or type(ready.get("pid")) is not int
                or ready != {"schema": 1, "package": PACKAGE, "process": PACKAGE, "pid": pid, "hook": "FirebaseCrashlytics.recordException(Throwable)"}):
            return False
        kind = _kind(alert, event)
        if obs.get("kind") != kind:
            return False
        if kind == "nonfatal":
            return obs.get("capture") == "frida_record_exception" and obs.get("complete") is True and _exceptions_match(event, obs)
        if kind == "fatal":
            return (obs.get("capture") == "android_runtime" and obs.get("fatal_header") is True
                    and obs.get("runtime_process") == {"package": PACKAGE, "pid": pid}
                    and _exceptions_match(event, obs))
        if kind == "anr":
            os_record, trace = obs.get("os_record"), obs.get("trace")
            if (obs.get("capture") != "android_os_anr" or not isinstance(os_record, dict)
                    or os_record.get("tag") != "ActivityManager" or os_record.get("package") != PACKAGE
                    or os_record.get("pid") != pid or not isinstance(trace, dict)
                    or os_record.get("source_process") != "system_server"
                    or type(os_record.get("source_pid")) is not int or os_record["source_pid"] == pid
                    or not 0 < os_record["source_pid"] < 4_194_304
                    or os_record["source_pid"] != report.get("system_server_pid")
                    or trace.get("package") != PACKAGE or trace.get("pid") != pid or trace.get("thread") != "main"):
                return False
            observed_frames = trace.get("frames")
            if (not isinstance(observed_frames, list) or not 2 <= len(observed_frames) <= MAX_STACK_FRAMES
                    or any(not isinstance(f, dict) or set(f) != {"symbol", "file", "line"} for f in observed_frames)
                    or _frames(observed_frames) != observed_frames):
                return False
            window = report.get("attempt_window", {})
            recorded = trace.get("recorded_at")
            if (not isinstance(window, dict) or type(recorded) is not int
                    or type(window.get("started_at")) is not int or type(window.get("ended_at")) is not int
                    or not window["started_at"] <= recorded <= window["ended_at"]
                    or not 0 <= window["ended_at"] - window["started_at"] <= 600):
                return False
            threads = event.get("threads", [])
            if not isinstance(threads, list):
                return False
            mains = [x for x in threads if isinstance(x, dict) and x.get("name") == "main"]
            return len(mains) == 1 and _ordered_anchors(mains[0].get("frames"), trace.get("frames"))
        return False
    except (AttributeError, TypeError, ValueError, KeyError, OverflowError):
        return False


def _isolate_crash_uploads(adb, directory):
    # A fresh, owned AVD only: opt out before Firebase initializes, preventing
    # reproduced errors from generating production alerts and recursive runs.
    base = "/data/user/0/" + PACKAGE
    owner = _run(adb + ["shell", "stat", "-c", "%u", base]).strip()
    if not owner.isdecimal() or not 10_000 <= int(owner) <= 199_999:
        raise ReproductionError("production_upload_isolation_unavailable")
    preferences = directory / "crashlytics-replay.xml"
    preferences.write_text('<?xml version="1.0" encoding="utf-8"?>\n<map>'
                           '<boolean name="firebase_crashlytics_collection_enabled" value="false" /></map>')
    target = base + "/shared_prefs/com.google.firebase.crashlytics.xml"
    _run(adb + ["shell", "mkdir", "-p", base + "/shared_prefs"])
    _run(adb + ["push", str(preferences), target])
    _run(adb + ["shell", "chown", owner + ":" + owner, base + "/shared_prefs", target])
    _run(adb + ["shell", "chmod", "700", base + "/shared_prefs"])
    _run(adb + ["shell", "chmod", "600", target])
    _run(adb + ["shell", "restorecon", "-RF", base + "/shared_prefs"])


def _device_env():
    allowed = {"PATH", "HOME", "TMPDIR", "TEMP", "LANG", "LC_ALL", "ANDROID_HOME",
               "ANDROID_SDK_ROOT", "JAVA_HOME", "ADB_VENDOR_KEYS", "LD_LIBRARY_PATH", "PYTHONUTF8"}
    return {**{key: value for key, value in os.environ.items() if key in allowed}, "NO_COLOR": "1"}


def _run(argv, *, timeout=15, limit=MAX_CAPTURE):
    """No shell, no inherited terminal, bounded local output, no device printing."""
    with tempfile.TemporaryFile() as stdout:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=subprocess.STDOUT,
                                timeout=timeout, check=False, env=_device_env())
        stdout.seek(0)
        output = stdout.read(limit + 1)
    if result.returncode or len(output) > limit:
        raise ReproductionError("Device command failed or exceeded output bound")
    return output.decode("utf-8", errors="replace")


def _start(argv, output):
    return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                            start_new_session=True, env=_device_env())


def _stop(process):
    try:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
    except (OSError, subprocess.SubprocessError):
        # Cleanup must not make this independent experiment a pipeline gate.
        pass


def _read_local(path):
    if path.stat().st_size > MAX_CAPTURE:
        raise ReproductionError("Capture output bound reached")
    return path.read_text(errors="replace")


def _observer_records(text):
    ready = None
    records = []
    failed = PREFIX_ERROR in text
    for line in text.splitlines():
        for prefix in (PREFIX_READY, PREFIX_EXCEPTION):
            if not line.startswith(prefix):
                continue
            try:
                value = json.loads(line[len(prefix):])
            except (ValueError, TypeError):
                failed = True
                continue
            if prefix == PREFIX_READY:
                if not isinstance(value, dict) or ready is not None:
                    failed = True
                else:
                    ready = value
            else:
                records.append(value)
    return ready, records, failed


def _base_observation(ready, kind, capture):
    return {"package": ready["package"], "process": ready["process"], "pid": ready["pid"],
            "observer": ready, "kind": kind, "capture": capture}


def _nonfatal_observations(ready, records):
    for record in records:
        if (not isinstance(record, dict) or type(record.get("schema")) is not int or record.get("schema") != 1
                or type(record.get("pid")) is not int or record.get("pid") != ready.get("pid") or record.get("package") != PACKAGE
                or record.get("process") != PACKAGE or record.get("complete") is not True):
            continue
        exceptions = record.get("exceptions")
        if not isinstance(exceptions, list) or not 1 <= len(exceptions) <= 8:
            continue
        safe = []
        for error in exceptions:
            if (not isinstance(error, dict) or not _text(error.get("type"), 300)
                    or not isinstance(error.get("message"), str) or len(error["message"]) > 8192):
                break
            safe.append({"type": error["type"], "message_sha256": _message_hash(error["message"], error["type"]), "frames": _frames(error.get("frames"))})
        else:
            yield {**_base_observation(ready, "nonfatal", "frida_record_exception"), "complete": True, "exceptions": safe}


_LOG_LINE = re.compile(r"^\d\d-\d\d\s+\d\d:\d\d:\d\d\.\d+\s+(\d+)\s+\d+\s+[VDIWEF]\s+([^:]+):\s?(.*)$")
_STACK = re.compile(r"^\s*at\s+([\w.$<>-]+)\(([^():]*)(?::(\d+))?\)\s*$")
_EXCEPTION = re.compile(r"^(?:Caused by:\s*)?([\w.$]+(?:Exception|Error|Throwable))(?::\s?(.*))?$")


def _stack_line(text):
    match = _STACK.fullmatch(text)
    if not match:
        return None
    line = int(match[3]) if match[3] else None
    return {"symbol": match[1], "file": match[2] if match[2] not in {"Unknown Source", "Native Method", ""} else None,
            "line": line if line is not None and line > 0 else None}


def _log_lines(text):
    for line in text.splitlines():
        match = _LOG_LINE.match(line)
        if match:
            yield int(match[1]), match[2].strip(), match[3]


def _fatal_observations(ready, text):
    blocks = []
    current = None
    for pid, tag, message in _log_lines(text):
        if pid != ready["pid"] or tag != "AndroidRuntime":
            continue
        if message.startswith("FATAL EXCEPTION:"):
            current = []
            blocks.append(current)
        if current is not None:
            current.append(message)
    for block in blocks:
        identity = f"Process: {PACKAGE}, PID: {ready['pid']}"
        if identity not in block:
            continue
        errors = []
        for message in block:
            match = _EXCEPTION.fullmatch(message.strip())
            if match:
                if errors and not message.strip().startswith("Caused by:"):
                    # Two independent top-level errors are not a cause chain.
                    break
                errors.append({"type": match[1], "message_sha256": _message_hash(match[2] or "", match[1]), "frames": []})
            elif errors:
                frame = _stack_line(message)
                if frame:
                    errors[-1]["frames"].append(frame)
                elif message.strip().startswith(("Suppressed:", "...")):
                    # Elided frames/cause ambiguity is inconclusive, not guessed.
                    errors = []
                    break
        if errors:
            yield {**_base_observation(ready, "fatal", "android_runtime"), "fatal_header": True,
                   "runtime_process": {"package": PACKAGE, "pid": ready["pid"]}, "exceptions": errors}


def _anr_observations(ready, text, traces, system_pid):
    found = False
    active = False
    for source_pid, tag, message in _log_lines(text):
        if tag != "ActivityManager" or source_pid != system_pid or source_pid == ready["pid"]:
            continue
        if message.startswith("ANR in "):
            active = re.fullmatch(r"ANR in " + re.escape(PACKAGE)
                                  + r"(?: \(" + re.escape(PACKAGE) + r"(?:/[A-Za-z0-9_.$]+)?\))?", message) is not None
        elif active and message.strip() == f"PID: {ready['pid']}":
            found = True
    if not found:
        return
    for trace_text, recorded_at in traces:
        header = re.search(r"^----- pid (\d+) at [^\n]+ -----$", trace_text, re.M)
        if not header or int(header[1]) != ready["pid"] or not re.search(r"^Cmd line: " + re.escape(PACKAGE) + r"$", trace_text, re.M):
            continue
        lines = trace_text.splitlines()
        in_main = False
        frames = []
        for line in lines:
            if line.startswith('"main" '):
                in_main = True
            elif in_main and line.startswith('"'):
                break
            elif in_main:
                frame = _stack_line(line)
                if frame:
                    frames.append(frame)
        if frames:
            yield {**_base_observation(ready, "anr", "android_os_anr"),
                   "os_record": {"tag": "ActivityManager", "package": PACKAGE, "pid": ready["pid"],
                                 "source_process": "system_server", "source_pid": system_pid},
                   "trace": {"package": PACKAGE, "pid": ready["pid"], "thread": "main", "frames": frames,
                             "recorded_at": recorded_at}}


def _tap_target(xml, selector):
    if len(xml) > 2_000_000 or "<!" in xml:
        raise ReproductionError("Unsafe or oversized UI hierarchy")
    root = ET.fromstring(xml)
    parents = {child: node for node in root.iter() for child in node}
    matches = [node for node in root.iter("node") if node.get(selector["attribute"]) == selector["value"]
               and node.get("enabled") == "true" and node.get("visible-to-user", "true") == "true"
               and node.get("package") == PACKAGE]
    if len(matches) != 1:
        return None
    node = matches[0]
    while node.get("clickable") != "true":
        node = parents.get(node)
        if node is None or node.tag != "node" or node.get("package") != PACKAGE:
            return None
    labels = [value.strip() for child in node.iter("node") for key in ("text", "content-desc") if (value := child.get(key, "")).strip()]
    if (not labels or any(_UNSAFE.search(label) for label in labels)
            or not all(_SAFE_LABEL.fullmatch(label) for label in labels)):
        raise ReproductionError("Control is not demonstrably safe navigation")
    match = re.fullmatch(r"\[(\d{1,5}),(\d{1,5})\]\[(\d{1,5}),(\d{1,5})\]", node.get("bounds", ""))
    if not match:
        return None
    x1, y1, x2, y2 = map(int, match.groups())
    if not 0 <= x1 < x2 <= 8192 or not 0 <= y1 < y2 <= 8192:
        return None
    return (x1 + x2) // 2, (y1 + y2) // 2


def _swipe_target(xml, direction, width, height):
    if len(xml) > 2_000_000 or "<!" in xml:
        raise ReproductionError("Unsafe UI hierarchy")
    root = ET.fromstring(xml)
    if any(_UNSAFE.search(node.get("text", "") + " " + node.get("content-desc", ""))
           for node in root.iter("node")):
        raise ReproductionError("Potentially destructive gesture screen")
    horizontal = direction in {"left", "right"}
    containers = [node for node in root.iter("node")
                  if node.get("scrollable") == "true" and node.get("enabled") == "true"
                  and node.get("visible-to-user", "true") == "true" and node.get("package") == PACKAGE
                  and (not horizontal or node.get("class") in {
                      "android.widget.HorizontalScrollView", "androidx.viewpager.widget.ViewPager",
                      "androidx.viewpager2.widget.ViewPager2"})]
    if len(containers) != 1:
        raise ReproductionError("No unambiguous scrolling container")
    match = re.fullmatch(r"\[(\d{1,5}),(\d{1,5})\]\[(\d{1,5}),(\d{1,5})\]", containers[0].get("bounds", ""))
    if not match:
        raise ReproductionError("Invalid scrolling bounds")
    x1, y1, x2, y2 = map(int, match.groups())
    if not 0 <= x1 < x2 <= width or not 0 <= y1 < y2 <= height:
        raise ReproductionError("Invalid scrolling bounds")
    cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
    left, right = x1 + (x2 - x1) // 4, x2 - (x2 - x1) // 4
    top, bottom = y1 + (y2 - y1) // 4, y2 - (y2 - y1) // 4
    return {"up": (cx, bottom, cx, top), "down": (cx, top, cx, bottom),
            "left": (right, cy, left, cy), "right": (left, cy, right, cy)}[direction]


def _foreground(adb):
    state = _run(adb + ["shell", "dumpsys", "activity", "activities"], limit=2_000_000)
    return any(PACKAGE + "/" in line for line in state.splitlines() if "mResumedActivity" in line or "topResumedActivity" in line)


def _launch(adb):
    # A cold Google APIs AVD can leave Pixel Launcher's ANR dialog above the app.
    # Stop only that emulator launcher; preserve the target process on resume.
    _run(adb + ["shell", "am", "force-stop", "com.google.android.apps.nexuslauncher"])
    # Resolve only the standard launcher, never a model-supplied component.
    result = _run(adb + ["shell", "cmd", "package", "resolve-activity", "--brief", "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER", PACKAGE])
    candidates = [x.strip() for x in result.splitlines() if re.fullmatch(re.escape(PACKAGE) + r"/[A-Za-z0-9_.$]+", x.strip())]
    if len(candidates) != 1:
        raise ReproductionError("No unique production launcher")
    _run(adb + ["shell", "am", "start", "-W", "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER", "-n", candidates[0]])


def reproduce(alert, event, plan, apk, output_directory, *, serial="emulator-5554"):
    """Install the exact original APK and perform at most one bounded UI replay."""
    report = {"status": "inconclusive", "alert_identity": alert.identity, "event_id": None,
              "event_fingerprint": "", "package": PACKAGE, "version": None,
              "observation": {}, "limitations": [], "actions_executed": 0}
    log_process = observer_process = None
    log_stream = observer_stream = None
    observer_ready = False
    try:
        if isinstance(event, dict):
            report.update(event_id=event.get("eventId"), version=event.get("version"),
                          event_fingerprint=event_fingerprint(event))
        if not _event_bound(alert, event) or _kind(alert, event) is None:
            raise ReproductionError("occurrence_identity_or_kind_unavailable")
        _validate_plan(plan, event)
        if not re.fullmatch(r"emulator-[0-9]{4,6}", serial):
            raise ReproductionError("invalid_emulator_serial")
        directory = Path(output_directory)
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if directory.is_symlink():
            raise ReproductionError("unsafe_output_directory")
        os.chmod(directory, 0o700)
        apk_path = Path(apk).absolute()
        if not apk_path.is_file() or apk_path.is_symlink():
            raise ReproductionError("production_apk_unavailable")
        if plan["requires_private_state"]:
            raise ReproductionError("private_state_required")
        if not plan["actions"]:
            raise ReproductionError("no_safe_replay_path")
        adb = ["adb", "-s", serial]
        _run(adb + ["get-state"])
        # This is a dedicated AVD: reinstall cleanly, never import user state.
        installed = _run(adb + ["shell", "pm", "list", "packages", PACKAGE])
        if "package:" + PACKAGE in installed.splitlines():
            _run(adb + ["uninstall", PACKAGE], timeout=30)
        _run(adb + ["install", "--no-streaming", str(apk_path)], timeout=60)
        package_state = _run(adb + ["shell", "dumpsys", "package", PACKAGE], limit=2_000_000)
        version = event["version"]
        if (not re.search(r"Package \[" + re.escape(PACKAGE) + r"\]", package_state)
                or not re.search(r"\bversionCode=" + re.escape(version["buildVersion"]) + r"(?:\s|$)", package_state)
                or not re.search(r"^\s*versionName=" + re.escape(version["displayVersion"]) + r"\s*$", package_state, re.M)):
            raise ReproductionError("installed_package_version_mismatch")
        sdk = _run(adb + ["shell", "getprop", "ro.build.version.sdk"]).strip()
        device_os = _run(adb + ["shell", "getprop", "ro.build.version.release"]).strip()
        report["device"] = {"api_level": int(sdk) if sdk.isdecimal() else None,
                            "os_version": device_os if _text(device_os, 40) else None}
        occurrence_os = event.get("operatingSystem", {})
        if not isinstance(occurrence_os, dict) or occurrence_os.get("displayVersion") != device_os:
            report["limitations"].append("emulator_os_not_confirmed_as_occurrence_os")
        device_started = _run(adb + ["shell", "date", "+%s"]).strip()
        if not device_started.isdecimal():
            raise ReproductionError("device_clock_unavailable")
        report["attempt_window"] = {"started_at": int(device_started), "ended_at": int(device_started)}
        if _kind(alert, event) == "anr":
            system_pid = _run(adb + ["shell", "pidof", "system_server"]).strip()
            if not system_pid.isdecimal() or not 0 < int(system_pid) < 4_194_304:
                raise ReproductionError("system_server_identity_unavailable")
            report["system_server_pid"] = int(system_pid)
        _run(adb + ["shell", "am", "force-stop", PACKAGE])
        _isolate_crash_uploads(adb, directory)
        report["limitations"].append("emulator_crash_uploads_disabled")
        _run(adb + ["logcat", "-c"])
        log_path, observer_path = directory / "device.log", directory / "observer.log"
        # Exclusive creation prevents accidentally following preexisting links.
        log_stream = log_path.open("xb")
        observer_stream = observer_path.open("xb")
        os.chmod(log_path, 0o600)
        os.chmod(observer_path, 0o600)
        log_process = _start(adb + ["logcat", "-b", "main", "-b", "system", "-b", "crash", "-v", "threadtime",
                                   "AndroidRuntime:E", "ActivityManager:E", "*:S"], log_stream)
        observer_process = _start(["frida", "-D", serial, "-f", PACKAGE, "-l", str(Path(__file__).with_name("observe_crash.js")), "-q", "--timeout", str(MAX_SECONDS), "--exit-on-error"], observer_stream)
        started = time.monotonic()
        # Bounded readiness polling is observation setup, not a second replay.
        ready = None
        for _ in range(40):
            ready, _, failed = _observer_records(_read_local(observer_path))
            if failed:
                raise ReproductionError("observer_failed")
            if ready is not None:
                break
            if observer_process.poll() is not None:
                raise ReproductionError("observer_unavailable")
            time.sleep(0.25)
        if (not isinstance(ready, dict) or ready.get("schema") != 1 or ready.get("package") != PACKAGE
                or ready.get("process") != PACKAGE or type(ready.get("pid")) is not int
                or ready.get("hook") != "FirebaseCrashlytics.recordException(Throwable)"):
            raise ReproductionError("observer_unavailable")
        observer_ready = True
        pid_output = _run(adb + ["shell", "pidof", PACKAGE])
        if str(ready["pid"]) not in pid_output.split():
            raise ReproductionError("observer_process_identity_mismatch")
        size = _run(adb + ["shell", "wm", "size"])
        dimensions = re.findall(r"(?:Physical|Override) size: (\d+)x(\d+)", size)
        if not dimensions:
            raise ReproductionError("display_size_unavailable")
        width, height = map(int, dimensions[-1])
        if not 100 <= width <= 8192 or not 100 <= height <= 8192:
            raise ReproductionError("invalid_display_size")
        replay_complete = True
        for index, action in enumerate(plan["actions"]):
            if time.monotonic() - started > MAX_SECONDS - 90:
                raise ReproductionError("attempt_time_bound")
            if log_path.stat().st_size > MAX_CAPTURE or observer_path.stat().st_size > MAX_CAPTURE:
                raise ReproductionError("capture_output_bound")
            if action["basis"] == "inferred" and "unobserved_navigation" not in report["limitations"]:
                report["limitations"].append("unobserved_navigation")
            name = action["action"]
            if name in {"tap", "swipe", "back"} and not _foreground(adb):
                replay_complete = False
                report["limitations"].append("app_not_foreground")
                break
            if name == "tap":
                target = None
                # At most six current-hierarchy observations, never a retry of
                # an input action. Missing/private/login UI ends this attempt.
                for poll in range(6):
                    try:
                        _run(adb + ["shell", "uiautomator", "dump", "/sdcard/crashfix-window.xml"], timeout=8)
                        xml = _run(adb + ["exec-out", "cat", "/sdcard/crashfix-window.xml"], limit=2_000_000)
                        xml_path = directory / f"ui-{index}-{poll}.xml"
                        with xml_path.open("x", encoding="utf-8") as stream:
                            stream.write(xml)
                        os.chmod(xml_path, 0o600)
                        target = _tap_target(xml, action["selector"])
                    except (OSError, ReproductionError, subprocess.SubprocessError, ET.ParseError):
                        failure = directory / f"ui-{index}-{poll}.failure.txt"
                        failure.write_text(traceback.format_exc()[:32768], encoding="utf-8")
                        os.chmod(failure, 0o600)
                    if target is not None:
                        break
                    time.sleep(0.25)
                if target is None or target[0] >= width or target[1] >= height:
                    replay_complete = False
                    report["limitations"].append("selector_unavailable_or_private_state")
                    break
                _run(adb + ["shell", "input", "tap", str(target[0]), str(target[1])])
            elif name == "swipe":
                _run(adb + ["shell", "uiautomator", "dump", "/sdcard/crashfix-window.xml"], timeout=8)
                xml = _run(adb + ["exec-out", "cat", "/sdcard/crashfix-window.xml"], limit=2_000_000)
                with (directory / f"swipe-{index}.xml").open("x", encoding="utf-8") as stream:
                    stream.write(xml)
                os.chmod(directory / f"swipe-{index}.xml", 0o600)
                coords = _swipe_target(xml, action["direction"], width, height)
                _run(adb + ["shell", "input", "swipe", *map(str, coords), str(action["duration_ms"])])
            elif name == "back":
                _run(adb + ["shell", "input", "keyevent", "KEYCODE_BACK"])
            elif name == "background":
                _run(adb + ["shell", "input", "keyevent", "KEYCODE_HOME"])
            elif name in {"launch", "foreground"}:
                # Frida already spawned the package. Bringing its launcher to
                # front is not a force-stop/restart or second reproduction.
                _launch(adb)
            if name != "swipe" and action["duration_ms"]:
                time.sleep(action["duration_ms"] / 1000)
            report["actions_executed"] += 1
        observation_started = time.monotonic()
        observation_deadline = min(started + MAX_SECONDS - 30, observation_started + POST_ACTION_OBSERVE_SECONDS)
        observation_end = "deadline"
        kind = _kind(alert, event)
        while time.monotonic() < observation_deadline:
            captured_ready, captured_records, failed = _observer_records(_read_local(observer_path))
            if failed or captured_ready != ready:
                raise ReproductionError("observer_failed")
            observed = (list(_nonfatal_observations(ready, captured_records)) if kind == "nonfatal" else
                        list(_fatal_observations(ready, _read_local(log_path))) if kind == "fatal" else [])
            if any(verify_report(alert, event, {**report, "status": "reproduced", "observation": item})
                   for item in observed):
                observation_end = "matching_evidence"
                break
            if observer_process.poll() is not None or log_process.poll() is not None:
                observation_end = "capture_ended"
                break
            time.sleep(min(0.5, max(0, observation_deadline - time.monotonic())))
        report["post_action_observation"] = {
            "seconds": round(time.monotonic() - observation_started, 3), "ended_by": observation_end,
        }
        observer_exit = observer_process.poll()
        if observer_exit is not None:
            replay_complete = False
            report["limitations"].append("observer_process_ended")
        if observer_exit not in (None, 0):
            raise ReproductionError("observer_failed")
        if log_process.poll() is not None:
            raise ReproductionError("logcat_capture_unavailable")
        _stop(observer_process)
        _stop(log_process)
        observer_stream.flush()
        log_stream.flush()
        ready_again, records, failed = _observer_records(_read_local(observer_path))
        if failed or ready_again != ready:
            raise ReproductionError("observer_failed")
        logs = _read_local(log_path)
        traces = []
        kind = _kind(alert, event)
        device_ended = _run(adb + ["shell", "date", "+%s"]).strip()
        if not device_ended.isdecimal():
            raise ReproductionError("device_clock_unavailable")
        report["attempt_window"]["ended_at"] = int(device_ended)
        if kind == "anr":
            try:
                listing = _run(adb + ["shell", "su", "0", "ls", "-t", "/data/anr"], limit=8192)
                for filename in listing.splitlines()[:3]:
                    if not re.fullmatch(r"anr_[A-Za-z0-9_.-]{1,100}", filename):
                        continue
                    modified = _run(adb + ["exec-out", "su", "0", "stat", "-c", "%Y", "/data/anr/" + filename], limit=128).strip()
                    if not modified.isdecimal() or not int(device_started) <= int(modified) <= int(device_ended):
                        continue
                    trace = _run(adb + ["exec-out", "su", "0", "cat", "/data/anr/" + filename], limit=MAX_CAPTURE)
                    path = directory / filename
                    with path.open("x", encoding="utf-8") as stream:
                        stream.write(trace)
                    os.chmod(path, 0o600)
                    traces.append((trace, int(modified)))
            except (OSError, ReproductionError, subprocess.SubprocessError):
                report["limitations"].append("os_anr_trace_unavailable")
        observations = (list(_nonfatal_observations(ready, records)) if kind == "nonfatal" else
                        list(_fatal_observations(ready, logs)) if kind == "fatal" else
                        list(_anr_observations(ready, logs, traces, report["system_server_pid"])))
        for observation in observations:
            candidate = {**report, "status": "reproduced", "observation": observation}
            if verify_report(alert, event, candidate):
                report["observation"] = observation
                report["status"] = "reproduced"
                return report
        if observations:
            report["observation"] = observations[0]
            report["limitations"].append("observed_error_did_not_match_occurrence")
        if kind == "anr" and not observations:
            report["limitations"].append("no_matching_os_anr_and_main_trace")
        report["status"] = "not_reproduced" if replay_complete and kind != "anr" else "inconclusive"
        return report
    except (OSError, ReproductionError, subprocess.SubprocessError, ET.ParseError, ValueError, TypeError, KeyError) as error:
        # Exception strings from subprocess/device/model output must never leak.
        code = str(error) if isinstance(error, ReproductionError) and re.fullmatch(r"[a-z_]+", str(error)) else "device_or_plan_unavailable"
        report["limitations"].append(code)
        if log_stream is not None:
            failure = directory / "failure.txt"
            failure.write_text(traceback.format_exc()[:32768], encoding="utf-8")
            os.chmod(failure, 0o600)
        # A genuine startup fatal/nonfatal can precede selector resolution or
        # PID lookup. Device/UI failure does not erase already captured proof.
        if observer_ready and code not in {"observer_failed", "observer_unavailable"}:
            try:
                observer_exit = observer_process.poll()
                _stop(observer_process)
                _stop(log_process)
                observer_stream.flush()
                log_stream.flush()
                captured_ready, records, failed = _observer_records(_read_local(observer_path))
                if not failed and captured_ready == ready and observer_exit in (None, 0):
                    kind = _kind(alert, event)
                    observations = (list(_nonfatal_observations(ready, records)) if kind == "nonfatal" else
                                    list(_fatal_observations(ready, _read_local(log_path))) if kind == "fatal" else [])
                    for observation in observations:
                        candidate = {**report, "status": "reproduced", "observation": observation}
                        if verify_report(alert, event, candidate):
                            return candidate
            except (OSError, ReproductionError, ValueError, TypeError, KeyError):
                pass
        return report
    finally:
        _stop(observer_process)
        _stop(log_process)
        if observer_stream is not None:
            observer_stream.close()
        if log_stream is not None:
            log_stream.close()
