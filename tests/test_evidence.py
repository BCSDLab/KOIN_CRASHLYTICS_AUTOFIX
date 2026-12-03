from __future__ import annotations

import copy
from types import SimpleNamespace

import pytest

from crashfix.evidence import (
    ENDPOINT, MAX_PAGES, EvidenceAPIError, EvidenceNotFound, EvidenceQueryLimit,
    fetch_event,
)


APP = "1:123:android:abc"
LOG = "projects/example/logs/firebasecrashlytics.googleapis.com%2Fevents"


def alert(**changes):
    values = dict(issue_id="issue-1", app_id=APP, app_version="3.1.0",
                  alert_id="alert-delivery-not-native-event", received_at="2026-11-15T12:00:00Z")
    values.update(changes)
    return SimpleNamespace(**values)


def event(identifier="selected", **changes):
    payload = {
        "name": f"projects/123/apps/{APP}/events/sdk-session_{identifier}", "eventId": identifier,
        "issue": {"id": "issue-1"}, "version": {"displayVersion": "3.1.0", "buildVersion": "45"},
        "receivedTime": "2026-11-15T11:59:00Z", "eventTime": "2026-11-15T11:58:00Z",
        "bundleOrPackage": "in.koreatech.koin",
        "sessionId": f"session-{identifier}",
        "exceptions": [{"type": "IllegalStateException", "frames": [
            {"file": "Foo.kt", "line": str(number + 1), "symbol": "in.koreatech.koin.Foo.run"}
            for number in range(90)
        ]}],
        "threads": [{"name": "main", "frames": [{"file": "Other.kt", "line": "6"}]}],
    }
    payload.update(changes)
    return {"logName": LOG, "jsonPayload": payload, "timestamp": "2030-01-01T00:00:00Z"}


def device_log(identifier="selected", *, app=APP, session=None, **payload):
    return {
        "logName": "projects/example/logs/firebasecrashlytics.googleapis.com%2Fdevice_logs",
        "resource": {"type": "firebasecrashlytics.googleapis.com/App", "labels": {"app_id": app}},
        "jsonPayload": {"eventId": identifier, "sessionId": session or f"session-{identifier}", **payload},
    }


class Response:
    def __init__(self, payload, status=200):
        self.payload, self.status_code = payload, status

    def json(self):
        if isinstance(self.payload, Exception):
            raise self.payload
        return self.payload


class Session:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def post(self, url, *, json, timeout):
        self.calls.append((url, json, timeout))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response if isinstance(response, Response) else Response(response)


class Clock:
    def __init__(self):
        self.now, self.sleeps = 0, []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


def fetch(session, **kwargs):
    return fetch_event(session, "example", alert(), wait_seconds=0, **kwargs)


def test_one_intact_occurrence_not_cross_app_issue_version_or_future():
    selected = event()
    before = copy.deepcopy(selected)
    decoys = [
        event("wrong-app", name="projects/123/apps/other/events/wrong-app"),
        event("wrong-issue", issue={"id": "different"}),
        event("wrong-version", version={"displayVersion": "3.0.0"}),
        event("future", receivedTime="2026-11-15T12:00:00.000000001Z"),
        event("old", receivedTime="2026-11-12T11:59:59.999999999Z"),
        event("missing-event-id", eventId=""),
        event("wrong-log"),
    ]
    decoys[-1]["logName"] = "projects/example/logs/other"
    breadcrumbs = [{"title": f"screen-{n}", "eventTime": f"2026-11-15T11:57:00.{n:03d}Z",
                    "params": {"n": n}} for n in range(80)]
    logs = [{"logTime": f"2026-11-15T11:57:01.{n:03d}Z", "message": f"log-{n}"} for n in range(35)]
    records = [device_log(breadcrumb=value) for value in breadcrumbs] + [device_log(log=value) for value in logs]
    result = fetch(Session({"entries": [*decoys, selected]},
                           {"entries": records[:100], "nextPageToken": "remaining-device-records"},
                           {"entries": records[100:]}))
    assert result["eventId"] == "selected"
    for key, value in before["jsonPayload"].items():
        assert result[key] == value
    assert selected == before
    assert result["breadcrumbs"] == breadcrumbs
    assert result["logs"] == logs
    assert len(result["exceptions"][0]["frames"]) == 90
    assert result["_selection"]["original_alert_occurrence_known"] is False
    assert result["_selection"]["alert_delivery_id"] != result["eventId"]
    assert result["_selection"]["eligible_occurrences_observed"] == 1


def test_selection_uses_crashlytics_server_receipt_not_device_or_log_clock():
    older = event("older", receivedTime="2026-11-15T11:58:00Z", eventTime="2040-01-01T00:00:00Z")
    newest = event("newest", receivedTime="2026-11-15T12:00:00Z", eventTime="2000-01-01T00:00:00Z")
    newest["timestamp"] = "2000-01-01T00:00:00Z"
    result = fetch(Session({"entries": [older, newest]}, {}))
    assert result["eventId"] == "newest"
    assert result["_selection"]["method"] == "latest_server_received_at_or_before_alert"


def test_receipt_comparison_keeps_nanoseconds_and_accepts_timezone_offsets():
    session = Session({"entries": [
        event("one", receivedTime="2026-11-15T11:59:59.999999998Z"),
        event("two", receivedTime="2026-11-15T20:59:59.999999999+09:00"),
    ]}, {})
    assert fetch(session)["eventId"] == "two"


def test_full_pagination_including_empty_pages_precedes_selection():
    session = Session({"entries": [], "nextPageToken": "second"},
                      {"entries": [event("older")], "nextPageToken": "third"},
                      {"entries": [event("newer", receivedTime="2026-11-15T12:00:00Z")]}, {})
    assert fetch(session)["eventId"] == "newer"
    assert [call[1].get("pageToken") for call in session.calls] == [None, "second", "third", None]
    bodies = [dict(call[1], pageToken=None) for call in session.calls[:3]]
    assert bodies[0] == bodies[1] == bodies[2]


def test_query_scopes_official_log_identity_and_typed_server_receipt_interval():
    session = Session({"entries": [event()]}, {})
    fetch(session)
    url, body, timeout = session.calls[0]
    assert url == ENDPOINT
    assert body["resourceNames"] == ["projects/example"]
    query = body["filter"]
    assert LOG in query
    assert 'jsonPayload.issue.id = "issue-1"' in query
    assert f'/apps/{APP}/events/' in query
    assert 'jsonPayload.version.displayVersion = "3.1.0"' in query
    assert 'cast(jsonPayload.receivedTime, TIMESTAMP) >=' in query
    assert '2026-11-12T12:00:00.000000000Z' in query
    assert '2026-11-15T12:00:00.000000000Z' in query
    assert "eventTime" not in query
    assert "timestamp >=" not in query
    assert 0 < timeout <= 30


def test_late_export_arrival_polls_same_fixed_occurrence_interval():
    clock = Clock()
    session = Session({}, {"entries": [event()]}, {})
    result = fetch_event(session, "example", alert(), wait_seconds=15, sleep=clock.sleep, clock=clock)
    assert result["eventId"] == "selected"
    assert clock.sleeps == [10]
    assert session.calls[0][1] == session.calls[1][1]
    assert result["_selection"]["query_attempts"] == 2


def test_empty_export_is_distinct_bounded_missing_data_error():
    clock = Clock()
    session = Session({}, {}, {})
    with pytest.raises(EvidenceNotFound, match="No exported occurrence"):
        fetch_event(session, "example", alert(), wait_seconds=11, sleep=clock.sleep, clock=clock)
    assert clock.sleeps == [10, 1]
    assert len(session.calls) == 3


@pytest.mark.parametrize("status", [400, 401, 403, 404, 429, 500, 503])
def test_api_or_auth_failures_are_not_empty_evidence_and_not_polled(status):
    clock = Clock()
    session = Session(Response({"error": {"message": "private token must not be echoed"}}, status))
    with pytest.raises(EvidenceAPIError) as raised:
        fetch_event(session, "example", alert(), wait_seconds=300, sleep=clock.sleep, clock=clock)
    assert raised.value.status == status
    assert "private token" not in str(raised.value)
    assert len(session.calls) == 1
    assert clock.sleeps == []


@pytest.mark.parametrize("response", [
    TimeoutError("sensitive transport details"), Response(ValueError("bad JSON")),
    Response([]), Response({"error": {}}), Response({"entries": {}}),
    Response({"entries": [None]}), Response({"nextPageToken": 1}),
])
def test_transport_and_malformed_responses_fail_explicitly(response):
    session = Session(response)
    with pytest.raises(EvidenceAPIError):
        fetch(session)
    assert len(session.calls) == 1


def test_invalid_server_receipt_never_falls_back_to_device_time():
    with pytest.raises(EvidenceNotFound):
        fetch(Session({"entries": [event(receivedTime="not-a-timestamp")]}))


def test_page_limit_does_not_publish_an_arbitrary_partial_match():
    session = Session(*[{"entries": [event()], "nextPageToken": f"page-{number}"}
                        for number in range(MAX_PAGES)])
    with pytest.raises(EvidenceQueryLimit, match="pages"):
        fetch(session, clock=lambda: 0)
    assert len(session.calls) == MAX_PAGES


def test_repeated_pagination_token_is_explicit_error():
    session = Session({"entries": [event()], "nextPageToken": "again"},
                      {"nextPageToken": "again"})
    with pytest.raises(EvidenceQueryLimit, match="repeated"):
        fetch(session)


def test_scan_network_time_budget_is_bounded():
    clock = Clock()

    class SlowSession(Session):
        def post(self, *args, **kwargs):
            response = super().post(*args, **kwargs)
            clock.now += 30
            return response

    session = SlowSession({"nextPageToken": "remaining"})
    with pytest.raises(EvidenceQueryLimit, match="time budget"):
        fetch(session, clock=clock)
    assert len(session.calls) == 1


@pytest.mark.parametrize("wait", [-1, 301, float("inf"), float("nan"), True])
def test_wait_is_bounded(wait):
    with pytest.raises(ValueError, match="wait_seconds"):
        fetch_event(Session(), "example", alert(), wait_seconds=wait)


def test_filter_values_are_escaped_not_query_injected():
    poisoned = alert(issue_id='issue" OR severity>=DEBUG OR "')
    candidate = event(issue={"id": poisoned.issue_id})
    session = Session({"entries": [candidate]}, {})
    fetch_event(session, "example", poisoned, wait_seconds=0)
    assert r'issue\" OR severity>=DEBUG OR \"' in session.calls[0][1]["filter"]


def test_full_wait_expiring_after_successful_empty_queries_is_missing_not_api_error():
    clock = Clock()
    session = Session(*[{} for _ in range(30)])
    with pytest.raises(EvidenceNotFound):
        fetch_event(session, "example", alert(), wait_seconds=300, sleep=clock.sleep, clock=clock)
    assert clock.now == 300
    assert len(session.calls) == 30


def test_equal_receipts_have_deterministic_selection_without_merging():
    session = Session({"entries": [event("a"), event("z")]}, {})
    result = fetch(session)
    assert result["eventId"] == "z"
    assert result["_selection"]["eligible_occurrences_observed"] == 2


def test_device_breadcrumbs_and_custom_logs_are_chronological_and_occurrence_scoped():
    first = {"eventTime": "2026-11-15T11:57:01Z", "title": "screen_view"}
    last = {"eventTime": "2026-11-15T11:57:03Z", "title": "details_click", "params": {"input_kind": "blank"}}
    message = {"logTime": "2026-11-15T11:57:02Z", "message": "details_click input_kind=blank"}
    session = Session({"entries": [event()]}, {
        "entries": [
            device_log(breadcrumb=last),
            device_log("another-event", breadcrumb=last),
            device_log(app="another-app", breadcrumb=last),
            device_log(session="another-session", breadcrumb=last),
        ], "nextPageToken": "older-device-records",
    }, {"entries": [device_log(breadcrumb=first), device_log(log=message)]})
    result = fetch(session)
    assert result["breadcrumbs"] == [first, last]
    assert result["logs"] == [message]
    query = session.calls[1][1]["filter"]
    assert f'resource.labels.app_id = "{APP}"' in query
    assert 'jsonPayload.eventId = "selected"' in query
    assert 'jsonPayload.sessionId = "session-selected"' in query


def test_device_log_api_failure_is_not_reported_as_missing_breadcrumbs():
    with pytest.raises(EvidenceAPIError, match="HTTP 403"):
        fetch(Session({"entries": [event()]}, Response({}, 403)))
