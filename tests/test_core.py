import io
import json
import zipfile
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from crashfix.github import GitHub, GitHubError
from crashfix.models import Alert


def test_real_firebase_payload_dispatches_only_its_configured_app(monkeypatch):
    import main
    from firebase_functions.alerts.crashlytics_fn import Issue
    calls = []
    settings = SimpleNamespace(app_id="1:123:android:abc")
    monkeypatch.setattr(main, "load_settings", lambda: settings)
    monkeypatch.setattr(main, "app_client", lambda *args: SimpleNamespace(
        rest=lambda method, path, body: calls.append((method, path, body))))
    event = SimpleNamespace(
        app_id=settings.app_id, id="delivery-1", time=datetime(2026, 12, 2, tzinfo=timezone.utc),
        data=SimpleNamespace(payload=SimpleNamespace(issue=Issue("issue", "Crash", "", "5.2.5"))),
    )
    main.dispatch_alert(event, "nonfatal")
    method, path, body = calls[0]
    assert method == "POST" and path.endswith("/actions/workflows/autofix.yml/dispatches")
    alert = Alert.from_input(body["inputs"]["alert"])
    assert alert.issue_id == "issue" and alert.alert_id == "delivery-1"
    assert alert.subtitle == "" and alert.kind == "nonfatal"
    event.app_id = "1:999:android:other"
    main.dispatch_alert(event, "nonfatal")
    assert len(calls) == 1


def test_dispatch_failure_is_not_reported_as_delivery(monkeypatch, capsys):
    import main
    monkeypatch.setattr(main, "load_settings", lambda: SimpleNamespace(app_id="app"))
    def fail(*_args):
        raise GitHubError(403, "installation token")
    monkeypatch.setattr(main, "app_client", fail)
    event = SimpleNamespace(app_id="app", id="delivery", time="2026-12-02T00:00:00Z",
                            data=SimpleNamespace(payload=SimpleNamespace(issue=SimpleNamespace(
                                id="issue", app_version="5.2.5", title="Crash", subtitle=""))))
    with pytest.raises(GitHubError):
        main.dispatch_alert(event, "fatal")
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
