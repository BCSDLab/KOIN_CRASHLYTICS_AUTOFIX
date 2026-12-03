import io
import json
import zipfile
from types import SimpleNamespace

import pytest

from crashfix.github import GitHub, GitHubError
from crashfix.models import Alert


NATIVE_ALERTS = [
    ("crashlyticsNewFatal", "crashlytics.newFatalIssue", "fatal"),
    ("crashlyticsNewNonfatal", "crashlytics.newNonfatalIssue", "nonfatal"),
    ("crashlyticsNewAnr", "crashlytics.newAnrIssue", "anr"),
    ("crashlyticsRegression", "crashlytics.regression", "regression"),
    ("crashlyticsVelocity", "crashlytics.velocity", "velocity"),
]


def native_event(alert_type, app_id):
    from cloudevents.http import CloudEvent

    payload = {"issue": {"id": "issue", "title": "Crash", "subtitle": "", "appVersion": "5.2.5"}}
    if alert_type == "crashlytics.regression":
        payload.update(type="fatal", resolveTime="2026-12-01T00:00:00Z")
    elif alert_type == "crashlytics.velocity":
        payload.update(createTime="2026-12-01T00:00:00Z", crashCount=12,
                       crashPercentage=50, firstVersion="5.2.4")
    return CloudEvent({
        "specversion": "1.0",
        "id": "delivery-1",
        "source": "//firebasealerts.googleapis.com/projects/123",
        "type": "google.firebase.firebasealerts.alerts.v1.published",
        "time": "2026-12-02T00:00:00Z",
        "alerttype": alert_type,
        "appid": app_id,
    }, {"createTime": "2026-12-02T00:00:00Z", "payload": payload})


@pytest.mark.parametrize("handler_name,alert_type,kind", NATIVE_ALERTS)
def test_real_firebase_payload_dispatches_only_its_configured_app(
        monkeypatch, handler_name, alert_type, kind):
    import main
    calls = []
    settings = SimpleNamespace(app_id="1:123:android:abc")
    monkeypatch.setattr(main, "load_settings", lambda: settings)
    monkeypatch.setattr(main, "app_client", lambda *args: SimpleNamespace(
        rest=lambda method, path, body: calls.append((method, path, body))))
    handler = getattr(main, handler_name)
    handler(native_event(alert_type, settings.app_id))
    method, path, body = calls[0]
    assert method == "POST"
    assert path == f"/repos/{main.AUTOMATION_REPOSITORY}/actions/workflows/autofix.yml/dispatches"
    assert body["ref"] == "main"
    alert = Alert.from_input(body["inputs"]["alert"])
    assert alert.issue_id == "issue" and alert.alert_id == "delivery-1"
    assert alert.app_id == settings.app_id and alert.app_version == "5.2.5"
    assert alert.title == "Crash" and alert.subtitle == "" and alert.kind == kind
    assert alert.received_at == "2026-12-02T00:00:00+00:00"
    handler(native_event(alert_type, "1:999:android:other"))
    assert len(calls) == 1


@pytest.mark.parametrize("handler_name,alert_type,_kind", NATIVE_ALERTS)
def test_native_alert_deployment_preserves_secret_and_retry(handler_name, alert_type, _kind):
    import main
    from firebase_functions.params import SecretParam
    from firebase_functions.private.manifest import ManifestStack, manifest_to_spec_dict

    handler = getattr(main, handler_name)
    spec = manifest_to_spec_dict(ManifestStack(
        endpoints={handler_name: handler.__firebase_endpoint__}))
    endpoint = spec["endpoints"][handler_name]
    assert isinstance(main._GITHUB_KEY, SecretParam)
    assert endpoint["secretEnvironmentVariables"] == [
        {"key": "CRASHLYTICS_GITHUB_APP_PRIVATE_KEY"}]
    assert endpoint["eventTrigger"]["retry"] is True
    filters = {"alerttype": alert_type}
    if main._TRIGGER["app_id"] is not None:
        filters["appid"] = main._TRIGGER["app_id"]
    assert endpoint["eventTrigger"]["eventFilters"] == filters


def test_dispatch_failure_is_not_reported_as_delivery(monkeypatch, capsys):
    import main
    monkeypatch.setattr(main, "load_settings", lambda: SimpleNamespace(app_id="app"))
    def fail(*_args):
        raise GitHubError(403, "installation token")
    monkeypatch.setattr(main, "app_client", fail)
    event = native_event("crashlytics.newFatalIssue", "app")
    with pytest.raises(GitHubError):
        main.crashlyticsNewFatal(event)
    assert "Dispatched" not in capsys.readouterr().out


def test_github_client_cannot_merge_or_cross_repository():
    class Session:
        def request(self, *args, **kwargs):
            pytest.fail("Forbidden request reached GitHub")
    client = GitHub("example/app", "private-token", "bot[bot]", Session())
    with pytest.raises(ValueError, match="merge"):
        client.rest("PUT", "/repos/example/app/pulls/1/merge", {"sha": "a" * 40})
    with pytest.raises(ValueError, match="merge"):
        client.rest("POST", "/repos/example/app/pulls", {"auto_merge": True})
    with pytest.raises(ValueError, match="repository"):
        client.rest("GET", "/repos/other/app/issues")


@pytest.mark.parametrize("name", ["root/../escape", "/root/escape", "root/.git/config"])
def test_repository_archive_cannot_escape_plain_snapshot(tmp_path, name):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr(name, "not allowed")
    class Response:
        status_code = 200
        def __enter__(self): return self
        def __exit__(self, *_): return False
        def iter_content(self, _): yield data.getvalue()
    class Session:
        def get(self, *_, **__): return Response()
    with pytest.raises(ValueError, match="archive path"):
        GitHub("example/app", "token", "bot[bot]", Session()).checkout("a" * 40, tmp_path / "snapshot")
    assert not (tmp_path / "escape").exists()
