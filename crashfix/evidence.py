"""Read individual Crashlytics occurrences from the official Cloud Logging export.

Schema: https://firebase.google.com/docs/crashlytics/cloud-logging-schema
An alert delivery identifies an issue, not the native occurrence that triggered it.
"""
from __future__ import annotations

import copy
import json
import math
import re
import time
from datetime import datetime, timedelta, timezone

from .models import Alert

ENDPOINT = "https://logging.googleapis.com/v2/entries:list"
MAX_PAGES = 20
PAGE_SIZE = 100
MAX_WAIT_SECONDS = 300
POLL_SECONDS = 10
REQUEST_TIMEOUT = 30
LOOKBACK_HOURS = 72
_TIMESTAMP = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$"
)
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


class EvidenceError(RuntimeError):
    """Evidence could not be obtained; never substitute an empty occurrence."""


class EvidenceAPIError(EvidenceError):
    """A transport, authentication, API, or malformed-response failure."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class EvidenceNotFound(EvidenceError):
    """No matching occurrence arrived during the bounded export wait."""


class EvidenceQueryLimit(EvidenceError):
    """The bounded query could not finish, so its newest match is unknown."""


def _timestamp_ns(value: str) -> int:
    """Preserve protobuf timestamps' nanoseconds, including boundary comparisons."""
    match = _TIMESTAMP.fullmatch(value) if isinstance(value, str) else None
    if not match:
        raise ValueError("Expected an RFC3339 timestamp with a timezone")
    seconds, fraction, offset = match.groups()
    parsed = datetime.fromisoformat(seconds + ("+00:00" if offset == "Z" else offset))
    delta = parsed.astimezone(timezone.utc) - _EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + int(
        (fraction or "").ljust(9, "0")
    )


def _format_ns(value: int) -> str:
    seconds, fraction = divmod(value, 1_000_000_000)
    stamp = (_EPOCH + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{stamp}.{fraction:09d}Z"


def _request(session, body: dict, timeout: float) -> dict:
    try:
        response = session.post(ENDPOINT, json=body, timeout=timeout)
    except Exception as exc:
        # Do not echo URLs/headers or transport exception text containing credentials.
        raise EvidenceAPIError("Cloud Logging request failed before a response") from exc
    status = getattr(response, "status_code", None)
    if not isinstance(status, int) or not 200 <= status < 300:
        raise EvidenceAPIError(f"Cloud Logging entries:list failed (HTTP {status})", status)
    try:
        result = response.json()
    except Exception as exc:
        raise EvidenceAPIError("Cloud Logging returned invalid JSON", status) from exc
    if not isinstance(result, dict) or "error" in result:
        raise EvidenceAPIError("Cloud Logging returned an invalid/error response", status)
    entries = result.get("entries", [])
    token = result.get("nextPageToken", "")
    if not isinstance(entries, list) or not isinstance(token, str):
        raise EvidenceAPIError("Cloud Logging returned invalid entries/pagination", status)
    if any(not isinstance(entry, dict) for entry in entries):
        raise EvidenceAPIError("Cloud Logging returned a non-object log entry", status)
    return result


def _candidate(entry: dict, alert: Alert, log_name: str, lower: int, upper: int):
    if entry.get("logName", log_name) != log_name:
        return None
    event = entry.get("jsonPayload")
    if not isinstance(event, dict):
        return None
    issue, version = event.get("issue"), event.get("version")
    if not isinstance(issue, dict) or not isinstance(version, dict):
        return None
    if issue.get("id") != alert.issue_id or version.get("displayVersion") != alert.app_version:
        return None
    name = event.get("name")
    if not isinstance(name, str):
        return None
    parts = name.split("/")
    if (len(parts) != 6 or parts[0] != "projects" or not parts[1]
            or parts[2] != "apps" or parts[3] != alert.app_id
            or parts[4] != "events" or not parts[5]):
        return None
    # The resource's final component is opaque; Android export includes a session prefix.
    event_id = event.get("eventId")
    if not isinstance(event_id, str) or not event_id:
        return None
    # eventTime is a device clock, and LogEntry.timestamp need not be server receipt.
    try:
        received = _timestamp_ns(event.get("receivedTime"))
    except ValueError:
        return None
    if not lower <= received <= upper:
        return None
    return received, name, event


def _device_logs(session, project_id, alert, event, deadline, clock):
    """Join only device records belonging to the selected native occurrence."""
    log_name = f"projects/{project_id}/logs/firebasecrashlytics.googleapis.com%2Fdevice_logs"
    session_id = event.get("sessionId")
    filters = [
        f"logName = {json.dumps(log_name)}",
        'resource.type = "firebasecrashlytics.googleapis.com/App"',
        f"resource.labels.app_id = {json.dumps(alert.app_id)}",
        f"jsonPayload.eventId = {json.dumps(event['eventId'])}",
    ]
    if session_id:
        filters.append(f"jsonPayload.sessionId = {json.dumps(session_id)}")
    base = {"resourceNames": [f"projects/{project_id}"], "filter": "\n".join(filters),
            "orderBy": "timestamp asc", "pageSize": PAGE_SIZE}
    breadcrumbs, logs = [], []
    fields = (("breadcrumb", "eventTime", breadcrumbs), ("log", "logTime", logs))
    token = ""
    seen_tokens, seen_entries = set(), set()
    for _ in range(MAX_PAGES):
        remaining = deadline - clock()
        if remaining <= 0:
            raise EvidenceQueryLimit("Cloud Logging device evidence query exceeded its time budget")
        body = dict(base)
        if token:
            body["pageToken"] = token
        result = _request(session, body, min(REQUEST_TIMEOUT, remaining))
        for entry in result.get("entries", []):
            payload, resource = entry.get("jsonPayload"), entry.get("resource")
            if not isinstance(payload, dict) or not isinstance(resource, dict):
                continue
            labels = resource.get("labels")
            if (entry.get("logName") != log_name
                    or resource.get("type") != "firebasecrashlytics.googleapis.com/App"
                    or not isinstance(labels, dict) or labels.get("app_id") != alert.app_id
                    or payload.get("eventId") != event["eventId"]
                    or session_id and payload.get("sessionId") != session_id):
                continue
            identifier = entry.get("insertId")
            if isinstance(identifier, str) and identifier:
                if identifier in seen_entries:
                    continue
                seen_entries.add(identifier)
            for field, timestamp, destination in fields:
                value = payload.get(field)
                if not isinstance(value, dict):
                    continue
                try:
                    observed = _timestamp_ns(value.get(timestamp))
                except (TypeError, ValueError) as exc:
                    raise EvidenceAPIError("Cloud Logging returned an invalid device evidence timestamp") from exc
                destination.append((observed, copy.deepcopy(value)))
        token = result.get("nextPageToken", "")
        if not token:
            return ([value for _, value in sorted(breadcrumbs, key=lambda item: item[0])],
                    [value for _, value in sorted(logs, key=lambda item: item[0])])
        if token in seen_tokens:
            raise EvidenceQueryLimit("Cloud Logging repeated a device evidence pagination token")
        seen_tokens.add(token)
    raise EvidenceQueryLimit(f"Cloud Logging device evidence query exceeded {MAX_PAGES} pages")


def fetch_event(session, project_id: str, alert: Alert, *, wait_seconds=300,
                sleep=time.sleep, clock=time.monotonic) -> dict:
    """Return one intact app/issue/version occurrence, or an explicit error.

    Empty successful searches may be polled for at most five minutes. API failures
    are not empty searches and are never retried here. A completed first match is
    returned immediately; export delays/drops mean this cannot identify the alert's
    original occurrence or guarantee a not-yet-exported newer occurrence is absent.
    """
    if not isinstance(project_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,127}", project_id):
        raise ValueError("Invalid Cloud Logging project identifier")
    if (isinstance(wait_seconds, bool) or not isinstance(wait_seconds, (int, float))
            or not math.isfinite(wait_seconds) or not 0 <= wait_seconds <= MAX_WAIT_SECONDS):
        raise ValueError("wait_seconds must be between 0 and 300")
    upper = _timestamp_ns(alert.received_at)
    lower = upper - LOOKBACK_HOURS * 3600 * 1_000_000_000
    log_name = f"projects/{project_id}/logs/firebasecrashlytics.googleapis.com%2Fevents"
    quote = json.dumps
    # Restrict server receivedTime, not device eventTime/LogEntry.timestamp. The
    # receipt interval stays fixed while export arrival is allowed to be late.
    query = "\n".join((
        f"logName = {quote(log_name)}",
        f"jsonPayload.issue.id = {quote(alert.issue_id)}",
        f"jsonPayload.name : {quote('/apps/' + alert.app_id + '/events/')}",
        f"jsonPayload.version.displayVersion = {quote(alert.app_version)}",
        f"cast(jsonPayload.receivedTime, TIMESTAMP) >= {quote(_format_ns(lower))}",
        f"cast(jsonPayload.receivedTime, TIMESTAMP) <= {quote(_format_ns(upper))}",
    ))
    base = {"resourceNames": [f"projects/{project_id}"], "filter": query,
            "orderBy": "timestamp desc", "pageSize": PAGE_SIZE}
    started = clock()
    poll_deadline = started + wait_seconds
    # Even wait_seconds=0 permits one bounded paginated scan, not an unbounded
    # series of HTTP timeouts. This is the total scan/transport budget.
    request_deadline = started + max(REQUEST_TIMEOUT, wait_seconds)
    sleep_budget = float(wait_seconds)
    attempts = 0
    while True:
        if attempts and request_deadline - clock() <= 0:
            raise EvidenceNotFound("No matching occurrence arrived within the bounded Cloud Logging export wait")
        attempts += 1
        matches = {}
        token = ""
        seen_tokens = set()
        for page in range(MAX_PAGES):
            remaining = request_deadline - clock()
            if remaining <= 0:
                raise EvidenceQueryLimit("Cloud Logging evidence query exceeded its time budget")
            body = dict(base)
            if token:
                body["pageToken"] = token
            result = _request(session, body, min(REQUEST_TIMEOUT, remaining))
            for entry in result.get("entries", []):
                match = _candidate(entry, alert, log_name, lower, upper)
                if match is not None:
                    matches.setdefault(match[1], match)
            token = result.get("nextPageToken", "")
            if not token:
                break
            if token in seen_tokens:
                raise EvidenceQueryLimit("Cloud Logging repeated a pagination token")
            seen_tokens.add(token)
        else:
            raise EvidenceQueryLimit(f"Cloud Logging query exceeded {MAX_PAGES} pages")
        if matches:
            received, name, event = max(matches.values(), key=lambda item: (item[0], item[1]))
            selected = copy.deepcopy(event)
            selected["breadcrumbs"], selected["logs"] = _device_logs(
                session, project_id, alert, selected, request_deadline, clock)
            selected["_selection"] = {
                "method": "latest_server_received_at_or_before_alert",
                "matched": {"app_id": alert.app_id, "issue_id": alert.issue_id,
                            "app_version": alert.app_version, "event_id": event["eventId"]},
                "alert_delivery_id": alert.alert_id,
                "original_alert_occurrence_known": False,
                "alert_received_at": alert.received_at,
                "received_time": _format_ns(received),
                "event_name": name,
                "eligible_occurrences_observed": len(matches),
                "lookback_hours": LOOKBACK_HOURS,
                "query_attempts": attempts,
                "notes": [
                    "The alert delivery has no native eventId; this is an issue/app/version match, not proof of its original occurrence.",
                    "All breadcrumbs, logs and stacks belong to this single occurrence; no other occurrence was merged.",
                    "Cloud Logging export may be delayed or dropped; selection is among currently exported matches.",
                ],
            }
            return selected
        remaining = min(poll_deadline - clock(), sleep_budget)
        if remaining <= 0:
            raise EvidenceNotFound(
                "No exported occurrence matched this app, issue, version and server-receipt interval; "
                "export may be delayed, disabled, filtered or dropped"
            )
        delay = min(POLL_SECONDS, remaining)
        sleep(delay)
        sleep_budget -= delay
