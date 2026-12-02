import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

import pytest

from crashfix.models import Alert
from crashfix import reproduction as replay


@pytest.fixture
def alert():
    return Alert("issue-1", "1:123:android:abc", "3.1.0", "delivery-1",
                 "2026-12-02T10:00:00Z", "Crash", "", "nonfatal")


def frames():
    return [
        {"symbol": "in.koreatech.koin.Client.receive", "file": "Client.kt", "line": 12},
        {"symbol": "in.koreatech.koin.Screen.load", "file": "Screen.kt", "line": 34},
    ]


def occurrence(alert, kind="nonfatal", message="HTTP 401"):
    return {
        "name": f"projects/123/apps/{alert.app_id}/events/event-1", "eventId": "event-1",
        "issue": {"id": alert.issue_id}, "version": {"displayVersion": alert.app_version, "buildVersion": "45"},
        "type": {"nonfatal": "NON_FATAL", "fatal": "FATAL", "anr": "ANR"}[kind],
        "operatingSystem": {"displayVersion": "13"},
        "breadcrumbs": [{"name": "home_screen", "params": {"password": "do-not-replay-this-secret"}}],
        "exceptions": [{"type": "java.lang.IllegalStateException", "reason": message, "frames": frames()}],
        "threads": [{"name": "main", "frames": frames()}],
    }


def ready(pid=123, package=replay.PACKAGE):
    return {"schema": 1, "package": package, "process": package, "pid": pid,
            "hook": "FirebaseCrashlytics.recordException(Throwable)"}


def action(name="tap", **updates):
    value = {"action": name, "selector": {"attribute": "text", "value": "홈"} if name == "tap" else None,
             "direction": "up" if name == "swipe" else None, "duration_ms": 300 if name == "swipe" else 0,
             "breadcrumb_indices": [0], "source_refs": [], "basis": "observed"}
    value.update(updates)
    return value


def plan(*actions):
    return {"actions": list(actions or (action(),)), "limitations": [], "requires_private_state": False}


def captured(message="HTTP 401", errors=None, **updates):
    value = {"schema": 1, "package": replay.PACKAGE, "process": replay.PACKAGE, "pid": 123,
             "complete": True, "exceptions": errors or [{"type": "java.lang.IllegalStateException", "message": message, "frames": frames()}]}
    value.update(updates)
    return value


def report_for(alert, event, observation):
    return {"status": "reproduced", "alert_identity": alert.identity, "event_id": event["eventId"],
            "event_fingerprint": replay.event_fingerprint(event), "package": replay.PACKAGE,
            "version": event["version"], "observation": observation, "limitations": [], "actions_executed": 1,
            "attempt_window": {"started_at": 1000, "ended_at": 1002}}


def nonfatal_report(alert, event, record=None):
    observation = next(replay._nonfatal_observations(ready(), [record or captured()]))
    return report_for(alert, event, observation)


def runtime_log(message="HTTP 401", *, pid=123, package=replay.PACKAGE, method="Client.receive", tag="AndroidRuntime"):
    messages = ["FATAL EXCEPTION: main", f"Process: {package}, PID: {pid}",
                f"java.lang.IllegalStateException: {message}",
                f"\tat in.koreatech.koin.{method}(Client.kt:12)",
                "\tat in.koreatech.koin.Screen.load(Screen.kt:34)"]
    return "".join(f"12-02 10:00:00.123 {pid:5} {pid:5} E {tag}: {line}\n" for line in messages)


def anr_log(pid=123, package=replay.PACKAGE):
    return (f"12-02 10:00:00.123  1000  1000 E ActivityManager: ANR in {package}\n"
            f"12-02 10:00:00.124  1000  1000 E ActivityManager: PID: {pid}\n")


def anr_trace(pid=123, package=replay.PACKAGE, method="Client.receive"):
    return (f"----- pid {pid} at 2026-12-02 10:00:00 -----\nCmd line: {package}\n"
            '"main" prio=5 tid=1 Native\n'
            f"  at in.koreatech.koin.{method}(Client.kt:12)\n"
            "  at in.koreatech.koin.Screen.load(Screen.kt:34)\n"
            '"worker" prio=5 tid=2 Waiting\n  at java.lang.Object.wait(Native Method)\n')


XML = ('<hierarchy><node package="in.koreatech.koin" class="android.widget.ScrollView" '
       'scrollable="true" enabled="true" visible-to-user="true" bounds="[0,0][1080,1920]">'
       '<node package="in.koreatech.koin" resource-id="in.koreatech.koin:id/home" text="홈" '
       'content-desc="" enabled="true" visible-to-user="true" clickable="true" '
       'bounds="[10,20][110,120]" /></node></hierarchy>')


class Process:
    def __init__(self):
        self.code = None

    def poll(self):
        return self.code

    def terminate(self):
        self.code = 0

    def kill(self):
        self.code = -9

    def wait(self, timeout):
        self.code = 0 if self.code is None else self.code
        return self.code


class Device:
    """Fake transport, not a fake matcher: actual replay/parser/verifier execute."""
    def __init__(self, monkeypatch, *, kind="nonfatal", record=None, logs=None, trace=None,
                 xml=XML, observer_error=False, no_observer=False, version="45", trace_time="1001"):
        self.commands = []
        self.starts = []
        self.streams = {}
        self.kind = kind
        self.record = captured() if record is None else record
        self.logs = logs if logs is not None else (runtime_log() if kind == "fatal" else anr_log() if kind == "anr" else "")
        self.trace = trace or anr_trace()
        self.xml = xml
        self.observer_error = observer_error
        self.no_observer = no_observer
        self.version = version
        self.trace_time = trace_time
        self.dates = 0
        self.emitted = False
        monkeypatch.setattr(replay, "_run", self.run)
        monkeypatch.setattr(replay, "_start", self.start)
        monkeypatch.setattr(replay.time, "sleep", lambda seconds: None)

    def start(self, argv, output):
        self.starts.append(argv)
        name = "observer" if argv[0] == "frida" else "logs"
        self.streams[name] = output
        process = Process()
        if name == "observer":
            if self.no_observer:
                process.code = 1
            else:
                output.write((replay.PREFIX_READY + json.dumps(ready()) + "\n").encode())
                output.flush()
        return process

    def emit(self):
        if self.emitted:
            return
        self.emitted = True
        if self.kind == "nonfatal" and self.record:
            self.streams["observer"].write((replay.PREFIX_EXCEPTION + json.dumps(self.record) + "\n").encode())
        if self.observer_error:
            self.streams["observer"].write((replay.PREFIX_ERROR + "\n").encode())
        self.streams["observer"].flush()
        self.streams["logs"].write(self.logs.encode())
        self.streams["logs"].flush()

    def run(self, argv, *, timeout=15, limit=replay.MAX_CAPTURE):
        assert isinstance(argv, list) and all(isinstance(x, str) for x in argv)
        assert 0 < timeout <= 60
        self.commands.append(argv)
        cmd = argv[3:]
        if cmd == ["shell", "dumpsys", "package", replay.PACKAGE]:
            return f"Package [{replay.PACKAGE}]\n versionCode={self.version} minSdk=23\n versionName=3.1.0\n"
        if cmd == ["shell", "stat", "-c", "%u", "/data/user/0/" + replay.PACKAGE]:
            return "10123\n"
        if cmd == ["shell", "getprop", "ro.build.version.sdk"]:
            return "33\n"
        if cmd == ["shell", "getprop", "ro.build.version.release"]:
            return "13\n"
        if cmd == ["shell", "date", "+%s"]:
            self.dates += 1
            return "1000\n" if self.dates == 1 else "1002\n"
        if cmd == ["shell", "pidof", replay.PACKAGE]:
            return "123\n"
        if cmd == ["shell", "wm", "size"]:
            return "Physical size: 1080x1920\n"
        if cmd == ["shell", "dumpsys", "activity", "activities"]:
            return f"mResumedActivity: ActivityRecord{{123 {replay.PACKAGE}/.MainActivity}}\n"
        if cmd == ["exec-out", "cat", "/sdcard/crashfix-window.xml"]:
            return self.xml
        if cmd[:3] == ["shell", "input", "tap"] or cmd[:3] == ["shell", "input", "swipe"]:
            self.emit()
        if cmd[:4] == ["shell", "cmd", "package", "resolve-activity"]:
            return replay.PACKAGE + "/.MainActivity\n"
        if cmd[:3] == ["shell", "su", "0"]:
            return "anr_latest\n"
        if cmd[:5] == ["exec-out", "su", "0", "stat", "-c"]:
            return self.trace_time
        if cmd[:4] == ["exec-out", "su", "0", "cat"]:
            return self.trace
        if cmd == ["shell", "pidof", "system_server"]:
            return "1000\n"
        return ""


def run_attempt(tmp_path, alert, event, chosen_plan=None):
    apk = tmp_path / "original.apk"
    apk.write_bytes(b"test transport does not parse or execute APK bytes")
    return replay.reproduce(alert, event, chosen_plan or plan(), apk, tmp_path / "private")


def test_nonfatal_replays_visible_ui_and_returns_verified_safe_report(tmp_path, monkeypatch, alert):
    private = "HTTP 401 account@example.com access-token-secret"
    event = occurrence(alert, message=private)
    device = Device(monkeypatch, record=captured(message=private))
    report = run_attempt(tmp_path, alert, event)
    assert report["status"] == "reproduced"
    assert replay.verify_report(alert, event, report)
    assert report["actions_executed"] == 1
    assert ["adb", "-s", "emulator-5554", "shell", "input", "tap", "60", "70"] in device.commands
    installs = [cmd for cmd in device.commands if cmd[3:4] == ["install"]]
    assert installs == [["adb", "-s", "emulator-5554", "install", "--no-streaming", str(tmp_path / "original.apk")]]
    assert len([cmd for cmd in device.starts if cmd[0] == "frida"]) == 1
    assert "-f" in device.starts[1] and replay.PACKAGE in device.starts[1]
    assert private not in json.dumps(report) and "do-not-replay" not in json.dumps(device.commands)
    assert private in (tmp_path / "private" / "observer.log").read_text()
    assert (tmp_path / "private" / "ui-0-0.xml").exists()
    assert (tmp_path / "private").stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize("kind", ["fatal", "anr"])
def test_actual_scoped_fatal_and_os_anr_are_verified(tmp_path, monkeypatch, alert, kind):
    event = occurrence(alert, kind)
    Device(monkeypatch, kind=kind)
    report = run_attempt(tmp_path, alert, event)
    assert report["status"] == "reproduced"
    assert replay.verify_report(alert, event, report)
    assert report["observation"]["capture"] == {"fatal": "android_runtime", "anr": "android_os_anr"}[kind]


@pytest.mark.parametrize("message,method,pid,package,tag", [
    ("HTTP 403", "Client.receive", 123, replay.PACKAGE, "AndroidRuntime"),
    ("HTTP 401", "Client.different", 123, replay.PACKAGE, "AndroidRuntime"),
    ("HTTP 401", "Client.receive", 999, replay.PACKAGE, "AndroidRuntime"),
    ("HTTP 401", "Client.receive", 123, replay.PACKAGE + ":worker", "AndroidRuntime"),
    ("HTTP 401", "Client.receive", 123, replay.PACKAGE, "ApplicationLog"),
])
def test_printed_wrong_error_or_wrong_process_is_not_fatal_reproduction(tmp_path, monkeypatch, alert, message, method, pid, package, tag):
    event = occurrence(alert, "fatal")
    Device(monkeypatch, kind="fatal", logs=runtime_log(message, method=method, pid=pid, package=package, tag=tag))
    report = run_attempt(tmp_path, alert, event)
    assert report["status"] == "not_reproduced"
    assert not replay.verify_report(alert, event, report)


@pytest.mark.parametrize("mutation", ["message", "method", "type", "process", "incomplete", "cause"])
def test_nonfatal_matching_rejects_different_captured_throwable(tmp_path, monkeypatch, alert, mutation):
    event = occurrence(alert)
    record = captured()
    if mutation == "message":
        record["exceptions"][0]["message"] = "HTTP 403"
    elif mutation == "method":
        record["exceptions"][0]["frames"][0]["symbol"] = "in.koreatech.koin.Client.otherMethod"
    elif mutation == "type":
        record["exceptions"][0]["type"] = "java.lang.IllegalArgumentException"
    elif mutation == "process":
        record["process"] += ":remote"
    elif mutation == "incomplete":
        record["complete"] = False
    else:
        record["exceptions"].append({"type": "java.io.IOException", "message": "unexpected cause", "frames": frames()})
    Device(monkeypatch, record=record)
    report = run_attempt(tmp_path, alert, event)
    assert report["status"] != "reproduced"
    assert not replay.verify_report(alert, event, report)


def test_nested_cause_messages_are_independently_matched(alert):
    event = occurrence(alert)
    cause = {"type": "retrofit2.HttpException", "reason": "HTTP 401", "frames": frames()}
    event["exceptions"].append(cause)
    record = captured(errors=[{"type": "java.lang.IllegalStateException", "message": "HTTP 401", "frames": frames()},
                              {"type": "retrofit2.HttpException", "message": "HTTP 401", "frames": frames()}])
    report = nonfatal_report(alert, event, record)
    assert replay.verify_report(alert, event, report)
    report["observation"]["exceptions"][1]["message_sha256"] = hashlib.sha256(b"HTTP 403").hexdigest()
    assert not replay.verify_report(alert, event, report)


def test_shared_library_prefix_does_not_hide_different_application_caller(alert):
    event = occurrence(alert)
    common = [{"symbol": f"java.util.Future.{name}"} for name in ("get", "await", "run")]
    event["exceptions"][0]["frames"] = common + frames()
    record = captured()
    record["exceptions"][0]["frames"] = common + [*frames()[:1], {"symbol": "in.koreatech.koin.Other.load"}]
    report = nonfatal_report(alert, event, record)
    assert not replay.verify_report(alert, event, report)


@pytest.mark.parametrize("logs,trace,mtime", [
    ("", anr_trace(), "1001"),
    (anr_log(), anr_trace(pid=999), "1001"),
    (anr_log(), anr_trace(package=replay.PACKAGE + ":worker"), "1001"),
    (anr_log(), anr_trace(method="Client.other"), "1001"),
    (anr_log(), anr_trace(), "999"),
])
def test_anr_requires_new_os_record_and_matching_main_trace(tmp_path, monkeypatch, alert, logs, trace, mtime):
    event = occurrence(alert, "anr")
    Device(monkeypatch, kind="anr", logs=logs, trace=trace, trace_time=mtime)
    report = run_attempt(tmp_path, alert, event)
    assert report["status"] == "inconclusive"
    assert not replay.verify_report(alert, event, report)


@pytest.mark.parametrize("failure", ["missing", "error", "wrong_version"])
def test_observer_or_identity_failure_is_honest_inconclusive(tmp_path, monkeypatch, alert, failure):
    event = occurrence(alert)
    device = Device(monkeypatch, no_observer=failure == "missing", observer_error=failure == "error",
                    version="46" if failure == "wrong_version" else "45")
    report = run_attempt(tmp_path, alert, event)
    assert report["status"] == "inconclusive"
    assert not replay.verify_report(alert, event, report)
    if failure == "wrong_version":
        assert not device.starts


def test_unavailable_selector_is_not_guessed_or_tapped(tmp_path, monkeypatch, alert):
    event = occurrence(alert)
    device = Device(monkeypatch, xml=XML.replace('text="홈"', 'text="로그인"'))
    report = run_attempt(tmp_path, alert, event)
    assert report["status"] == "inconclusive"
    assert report["actions_executed"] == 0
    assert not any(cmd[3:6] == ["shell", "input", "tap"] for cmd in device.commands)
    assert len([cmd for cmd in device.commands if cmd[3:6] == ["shell", "uiautomator", "dump"]]) == 6


def test_resource_id_cannot_hide_destructive_visible_control(tmp_path, monkeypatch, alert):
    event = occurrence(alert)
    device = Device(monkeypatch, xml=XML.replace('text="홈"', 'text="주문하기"'))
    selected = action(selector={"attribute": "resource-id", "value": replay.PACKAGE + ":id/home"})
    report = run_attempt(tmp_path, alert, event, plan(selected))
    assert report["status"] == "inconclusive"
    assert not any(cmd[3:6] == ["shell", "input", "tap"] for cmd in device.commands)


def test_scroll_is_real_bounded_input_in_current_scrollable_container(tmp_path, monkeypatch, alert):
    event = occurrence(alert)
    device = Device(monkeypatch)
    report = run_attempt(tmp_path, alert, event, plan(action("swipe")))
    assert report["status"] == "reproduced"
    assert ["adb", "-s", "emulator-5554", "shell", "input", "swipe", "540", "1440", "540", "480", "300"] in device.commands


@pytest.mark.parametrize("change", [
    {"selector": {"attribute": "text", "value": "Delete"}},
    {"selector": {"attribute": "text", "value": "주문"}},
    {"selector": {"attribute": "text", "value": "홈; rm -rf /"}},
    {"selector": {"attribute": "text", "value": "x" * 161}},
    {"action": "shell"}, {"duration_ms": 10001}, {"duration_ms": True},
    {"breadcrumb_indices": [1]}, {"breadcrumb_indices": [True]},
    {"basis": "observed", "breadcrumb_indices": []},
    {"direction": "up"}, {"script": "throw Error()"},
    {"source_refs": [{"checkout": "production", "path": "../secret", "start": 1, "end": 2}]},
])
def test_unsafe_or_malformed_plan_never_reaches_adb(tmp_path, monkeypatch, alert, change):
    event = occurrence(alert)
    device = Device(monkeypatch)
    report = run_attempt(tmp_path, alert, event, plan(action(**change)))
    assert report["status"] == "inconclusive"
    assert not device.commands and not device.starts


def test_private_login_state_is_not_recreated_from_breadcrumb_credentials(tmp_path, monkeypatch, alert):
    event = occurrence(alert)
    device = Device(monkeypatch)
    selected = plan()
    selected["requires_private_state"] = True
    report = run_attempt(tmp_path, alert, event, selected)
    assert report["status"] == "inconclusive"
    assert report["limitations"] == ["private_state_required"]
    assert not device.commands


@pytest.mark.parametrize("field,value", [("status", "inconclusive"), ("event_id", "other"),
                                         ("event_fingerprint", "0" * 64), ("alert_identity", "other"),
                                         ("observation", {}), ("actions_executed", True)])
def test_verifier_rejects_claims_without_bound_positive_evidence(alert, field, value):
    event = occurrence(alert)
    report = nonfatal_report(alert, event)
    assert replay.verify_report(alert, event, report)
    report[field] = value
    assert not replay.verify_report(alert, event, report)


@pytest.mark.parametrize("bad", [None, [], {"issue": None}, {"issue": []}, {"name": 3}, {"version": []}])
def test_malformed_telemetry_is_not_a_verifier_success_or_uncaught_replay_error(tmp_path, monkeypatch, alert, bad):
    device = Device(monkeypatch)
    assert not replay.verify_report(alert, bad, {"status": "reproduced"})
    report = run_attempt(tmp_path, alert, bad)
    assert report["status"] == "inconclusive"
    assert not device.commands


def test_verifier_does_not_trust_reproduced_status_or_textual_timeout(alert):
    event = occurrence(alert)
    report = report_for(alert, event, {"capture": "timeout", "message": "same error reproduced"})
    assert not replay.verify_report(alert, event, report)
    assert not replay.verify_report(replace(alert, app_id="other-app"), event, nonfatal_report(alert, event))


class Sources:
    production = Path("unused-production-snapshot")
    release = None

    def __init__(self):
        self.reads = []

    def trace(self, event):
        return {"frames": [], "notes": ["Unconfirmed release source"]}

    def read(self, checkout, path, start, end):
        self.reads.append((checkout, path, start, end))
        return '1: fun openHome() = navigator.showHome()'

    def search(self, checkout, query):
        return [{"path": "app/src/Home.kt", "line": 1, "text": "fun openHome()"}]

    def list_files(self, checkout):
        return ["app/src/Home.kt", "maestro/home.yaml"]


class Session:
    def __init__(self, outputs):
        self.outputs = iter(outputs)
        self.requests = []

    def post(self, url, **kwargs):
        self.requests.append((url, kwargs))
        return SimpleNamespace(raise_for_status=lambda: None, json=lambda: next(self.outputs))


def model_call(name, arguments, call_id="call-1"):
    return {"type": "function_call", "name": name, "arguments": json.dumps(arguments), "call_id": call_id}


def model_output(*items):
    return {"status": "completed", "output": list(items)}


def model_answer(value):
    return model_output({"type": "message", "content": [{"type": "output_text", "text": json.dumps(value)}]})


def read_call():
    return model_call("read_file", {"checkout": "production", "path": "app/src/Home.kt", "start": 1, "end": 20})


def test_source_guided_responses_loop_preserves_provenance_and_uses_official_endpoint(alert):
    event = occurrence(alert)
    sources = Sources()
    selected = plan(action(source_refs=[{"checkout": "production", "path": "app/src/Home.kt", "start": 1, "end": 1}]))
    session = Session([model_output(read_call()), model_answer(selected)])
    result = replay.create_plan(session, "secret-key", "model", alert, event, sources)
    assert result == selected
    assert result["actions"][0]["breadcrumb_indices"] == [0]
    assert sources.reads == [("production", "app/src/Home.kt", 1, 20)]
    assert all(url == "https://api.openai.com/v1/responses" for url, _ in session.requests)
    assert all(request["json"]["store"] is False for _, request in session.requests)
    assert any(item.get("type") == "function_call_output" for item in session.requests[-1][1]["json"]["input"])
    assert "previous_response_id" not in session.requests[-1][1]["json"]
    assert session.requests[0][1]["headers"]["Authorization"] == "Bearer secret-key"


def test_model_cannot_execute_unknown_tools_or_reference_unread_source(alert):
    sources = Sources()
    selected = plan(action(source_refs=[{"checkout": "production", "path": "unread.kt", "start": 1, "end": 1}]))
    session = Session([model_output(model_call("shell", {"checkout": "production", "command": "echo secret"}), read_call()), model_answer(selected)])
    with pytest.raises(replay.ReproductionError):
        replay.create_plan(session, "key", "model", alert, occurrence(alert), sources)
    assert sources.reads == [("production", "app/src/Home.kt", 1, 20)]
    outputs = [item for item in session.requests[-1][1]["json"]["input"] if item.get("type") == "function_call_output"]
    assert "error" in json.loads(outputs[0]["output"])


def test_no_source_inspection_cannot_be_presented_as_source_guided_replay(alert):
    with pytest.raises(replay.ReproductionError):
        replay.create_plan(Session([model_answer(plan())]), "key", "model", alert, occurrence(alert), Sources())


def test_model_budget_prevents_unbounded_tool_loop(alert):
    session = Session([model_output(read_call())] * 8)
    with pytest.raises(replay.ReproductionError):
        replay.create_plan(session, "key", "model", alert, occurrence(alert), Sources())
    assert len(session.requests) == 8


def test_raw_command_runner_uses_argv_no_shell_and_bounded_output(monkeypatch):
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        kwargs["stdout"].write(b"real captured output")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(subprocess, "run", run)
    assert replay._run(["adb", "-s", "emulator-5554", "get-state"], timeout=2) == "real captured output"
    assert "shell" not in calls[0][1]
    assert calls[0][1]["timeout"] == 2 and calls[0][1]["stdin"] == subprocess.DEVNULL
    with pytest.raises(replay.ReproductionError):
        replay._run(["adb", "get-state"], timeout=2, limit=3)


def test_startup_fatal_is_not_lost_when_the_app_dies_before_pid_lookup(tmp_path, monkeypatch, alert):
    event = occurrence(alert, "fatal")
    device = Device(monkeypatch, kind="fatal")
    original_run = device.run

    def run(argv, **kwargs):
        if argv[3:] == ["shell", "pidof", replay.PACKAGE]:
            device.emit()
            raise replay.ReproductionError("device_process_exited")
        return original_run(argv, **kwargs)

    monkeypatch.setattr(replay, "_run", run)
    report = run_attempt(tmp_path, alert, event)
    assert report["status"] == "reproduced"
    assert report["actions_executed"] == 0
    assert replay.verify_report(alert, event, report)


def test_app_printed_activitymanager_anr_is_not_an_os_record(tmp_path, monkeypatch, alert):
    event = occurrence(alert, "anr")
    fake_os_record = anr_log().replace(" 1000  1000 ", "  123   123 ")
    Device(monkeypatch, kind="anr", logs=fake_os_record)
    report = run_attempt(tmp_path, alert, event)
    assert report["status"] == "inconclusive"
    assert not replay.verify_report(alert, event, report)


def test_malformed_actual_frames_do_not_count_as_positive_evidence(alert):
    event = occurrence(alert)
    report = nonfatal_report(alert, event)
    report["observation"]["exceptions"][0]["frames"].append({"symbol": None})
    assert not replay.verify_report(alert, event, report)


def test_verifier_allows_parent_transport_and_environment_metadata(alert):
    event = occurrence(alert)
    report = nonfatal_report(alert, event)
    report.update(binary={"sha256": "a" * 64, "original_apk": True},
                  environment={"api_level": 33, "original_hardware": False}, priority="high")
    assert replay.verify_report(alert, event, report)


def test_ordered_stack_and_full_event_binding_are_recomputed(alert):
    event = occurrence(alert)
    report = nonfatal_report(alert, event)
    reordered = copy.deepcopy(report)
    reordered["observation"]["exceptions"][0]["frames"].reverse()
    assert not replay.verify_report(alert, event, reordered)
    another_occurrence = copy.deepcopy(event)
    another_occurrence["breadcrumbs"].append({"name": "different_state"})
    assert not replay.verify_report(alert, another_occurrence, report)


def test_existing_hidden_maestro_flow_is_read_as_data_only(alert):
    sources = Sources()
    reference = {"checkout": "production", "path": ".maestro/home.yaml", "start": 1, "end": 10}
    selected = plan(action(source_refs=[reference], basis="inferred"))
    session = Session([model_output(model_call("read_file", reference)), model_answer(selected)])
    assert replay.create_plan(session, "key", "model", alert, occurrence(alert), sources) == selected
    assert sources.reads == [("production", ".maestro/home.yaml", 1, 10)]


def test_anr_verifier_rejects_stale_or_malformed_captured_trace(alert):
    event = occurrence(alert, "anr")
    observation = next(replay._anr_observations(ready(), anr_log(), [(anr_trace(), 1001)], 1000))
    report = report_for(alert, event, observation)
    report["system_server_pid"] = 1000
    assert replay.verify_report(alert, event, report)
    report["observation"]["trace"]["recorded_at"] = 999
    assert not replay.verify_report(alert, event, report)
    report["observation"]["trace"]["recorded_at"] = 1001
    report["observation"]["trace"]["frames"].append({"symbol": None})
    assert not replay.verify_report(alert, event, report)


def test_failed_report_upload_isolation_never_launches_the_production_app(tmp_path, monkeypatch, alert):
    event = occurrence(alert)
    device = Device(monkeypatch)
    transport = device.run
    def blocked(argv, **kwargs):
        if argv[3:] == ["shell", "stat", "-c", "%u", "/data/user/0/" + replay.PACKAGE]:
            raise replay.ReproductionError("production_upload_isolation_unavailable")
        return transport(argv, **kwargs)
    monkeypatch.setattr(replay, "_run", blocked)
    result = run_attempt(tmp_path, alert, event)
    assert result["status"] == "inconclusive"
    assert "production_upload_isolation_unavailable" in result["limitations"]
    assert not device.starts


def test_replay_upload_optout_is_valid_sdk_preferences_not_broken_xml(tmp_path, monkeypatch, alert):
    event = occurrence(alert)
    Device(monkeypatch)
    result = run_attempt(tmp_path, alert, event)
    import xml.etree.ElementTree as ET
    preferences = ET.parse(tmp_path / "private" / "crashlytics-replay.xml").getroot()
    option = preferences.find("boolean[@name='firebase_crashlytics_collection_enabled']")
    assert option is not None and option.get("value") == "false"
    assert "emulator_crash_uploads_disabled" in result["limitations"]
