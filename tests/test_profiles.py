"""Trusted targets resolve once, before any consumer imports their constants."""
import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest


ROOT = Path(__file__).resolve().parents[1]
DEFAULTS = ("BCSDLab/KOIN_ANDROID", "BCSDLab/KOIN_CRASHLYTICS_AUTOFIX", "in.koreatech.koin")
STAGE = ("kongwoojin/crashlytics-autofix-stage", "kongwoojin/CRASHLYTICS_AUTOFIX", "in.koreatech.koin.autofixstage")
TARGET_KEYS = ("AUTOFIX_GITHUB_REPOSITORY", "CRASHLYTICS_AUTOMATION_REPOSITORY", "CRASHLYTICS_BUNDLE_ID")
SETTINGS = """CRASHLYTICS_PROJECT_ID=kongjak-autofix-stage-a7c921
CRASHLYTICS_APP_ID=1:121690764257:android:97e8f137f03bd16ee118a0
AUTOMATION_SERVICE_ACCOUNT=automation@kongjak-autofix-stage-a7c921.iam.gserviceaccount.com
CRASHLYTICS_AUTOFIX_BOT_LOGIN=bcsd-b-bot[bot]
CRASHLYTICS_GITHUB_APP_ID=123
CRASHLYTICS_GITHUB_INSTALLATION_ID=456
"""


def isolated(code, directory, targets=None, *, extra=None):
    # Deliberately do not inherit credentials or the invoking deployment profile.
    environment = {"PATH": os.environ.get("PATH", os.defpath), "PYTHONPATH": str(ROOT),
                   "CRASHLYTICS_ENV": SETTINGS, "GITHUB_ENV": str(directory / "github-env")}
    if targets is not None:
        environment["CRASHLYTICS_ENV"] += "".join(f"{key}={value}\n" for key, value in zip(TARGET_KEYS, targets))
    environment.update(extra or {})
    return subprocess.run([sys.executable, "-c", textwrap.dedent(code)], cwd=directory,
                          env=environment, text=True, capture_output=True, timeout=20)


PROFILE = """
import json
from pathlib import Path
from unittest.mock import patch
# Import the package consumer first: it must not depend on a prior settings load.
from crashfix import reproduction
from crashfix.config import APP_REPOSITORY, AUTOMATION_REPOSITORY, BUNDLE_ID
from crashfix.deployment import prepare
from crashfix.github import GitHub

requests = []
class Session:
    def request(self, method, url, **kwargs):
        requests.append(url)
        class Response:
            status_code = 200
            def json(self): return {}
        return Response()
client = GitHub(APP_REPOSITORY, "test-token", "bot[bot]", Session())
client.rest("GET", "/repos/" + client.repository + "/issues/1")
commands = []
def run(command):
    commands.append(command)
    return "10000"
with patch.object(reproduction, "_run", side_effect=run):
    reproduction._isolate_crash_uploads(["adb"], Path.cwd())
prepare()
print(json.dumps({"targets": [APP_REPOSITORY, AUTOMATION_REPOSITORY, BUNDLE_ID],
                  "package": reproduction.PACKAGE, "requests": requests, "commands": commands}))
"""


@pytest.mark.parametrize("targets", [None, STAGE], ids=["production-defaults", "trusted-stage"])
def test_imported_targets_drive_client_device_and_deployment(tmp_path, targets):
    result = isolated(PROFILE, tmp_path, targets)
    assert result.returncode == 0, result.stderr
    actual = json.loads(result.stdout)
    expected = targets or DEFAULTS
    assert actual["targets"] == list(expected)
    assert actual["package"] == expected[2]
    assert actual["requests"] == [f"https://api.github.com/repos/{expected[0]}/issues/1"]
    assert actual["commands"][0] == ["adb", "shell", "stat", "-c", "%u", f"/data/user/0/{expected[2]}"]
    assert actual["commands"][2][-1] == f"/data/user/0/{expected[2]}/shared_prefs/com.google.firebase.crashlytics.xml"
    deployed = dict(line.split("=", 1) for line in (tmp_path / ".env.kongjak-autofix-stage-a7c921").read_text().splitlines())
    assert tuple(deployed[key] for key in TARGET_KEYS) == expected
    # Native Cloud Functions receive individual .env values, not CRASHLYTICS_ENV.
    native = isolated("from crashfix.config import APP_REPOSITORY, AUTOMATION_REPOSITORY, BUNDLE_ID; "
                      "import json; print(json.dumps([APP_REPOSITORY, AUTOMATION_REPOSITORY, BUNDLE_ID]))",
                      tmp_path, extra={**deployed, "CRASHLYTICS_ENV": ""})
    assert native.returncode == 0, native.stderr
    assert json.loads(native.stdout) == list(expected)


@pytest.mark.parametrize(("key", "value"), [
    ("AUTOFIX_GITHUB_REPOSITORY", "owner/repo/extra"),
    ("AUTOFIX_GITHUB_REPOSITORY", "https://github.com/owner/repo"),
    ("AUTOFIX_GITHUB_REPOSITORY", "owner/.."),
    ("CRASHLYTICS_AUTOMATION_REPOSITORY", "owner/repo?dispatch=other"),
    ("CRASHLYTICS_AUTOMATION_REPOSITORY", "owner/repo\nUNTRUSTED=value"),
    ("CRASHLYTICS_BUNDLE_ID", "in.koin/issues/other"),
    ("CRASHLYTICS_BUNDLE_ID", "in.1invalid.koin"),
    ("CRASHLYTICS_BUNDLE_ID", "single"),
    ("CRASHLYTICS_BUNDLE_ID", ""),
])
def test_invalid_direct_targets_fail_before_consumer_import(tmp_path, key, value):
    result = isolated("import crashfix.reproduction", tmp_path, extra={key: value})
    assert result.returncode != 0
    assert "ValueError: Invalid" in result.stderr


def test_trusted_profile_precedes_direct_targets_and_keeps_whitelist(tmp_path):
    result = isolated("""
        import json, os
        from crashfix.config import APP_REPOSITORY, load_environment
        load_environment()
        print(json.dumps([APP_REPOSITORY, os.environ.get("UNTRUSTED_SETTING")]))
        """, tmp_path, STAGE, extra={"AUTOFIX_GITHUB_REPOSITORY": "ignored/direct",
                                    "CRASHLYTICS_ENV": SETTINGS + "AUTOFIX_GITHUB_REPOSITORY=" + STAGE[0]
                                    + "\nUNTRUSTED_SETTING=not-allowed\n"})
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == [STAGE[0], None]


PUBLICATION = """
import json, os
from pathlib import Path
from unittest.mock import patch
from crashfix import runner, avd
from crashfix.config import load_settings
from crashfix.github import GitHub
from crashfix.models import Alert

settings = load_settings()
alert = Alert("native-issue", settings.app_id, "1.0.5", "delivery", "2026-12-02T00:00:00Z", "Crash", "", "nonfatal")
event = {"eventId": "event", "name": "projects/" + settings.project_id + "/apps/" + settings.app_id + "/events/event",
         "issue": {"id": alert.issue_id}, "version": {"displayVersion": alert.app_version, "buildVersion": "5"}}
bundle = {"alert": json.loads(alert.to_json()), "event": event, "production_sha": "a" * 40, "release_sha": None}
os.environ["CRASHLYTICS_OPENAI_API_KEY"] = "test-key"
os.environ["GITHUB_REPOSITORY"] = os.environ.get("CRASHLYTICS_AUTOMATION_REPOSITORY", "BCSDLab/KOIN_CRASHLYTICS_AUTOFIX")
os.environ["GITHUB_RUN_ID"] = "123"
run_url = "https://github.com/" + os.environ["GITHUB_REPOSITORY"] + "/actions/runs/123"
repositories, links = [], {}
def client(settings, repository, permissions):
    repositories.append(repository)
    return GitHub(repository, "test-token", "bot[bot]")
def publication(github, alert, proposal, base_sha, proof, run_url, *, crashlytics_url):
    links["publication"] = crashlytics_url
    return {"repository": github.repository, "base_sha": base_sha}
candidate = {"alert_identity": alert.identity, "base_sha": bundle["production_sha"], "proposal": {}}
with patch.multiple(runner, app_client=client, verified_candidate=lambda *args: {}, publish=publication):
    links["publication_result"] = runner.publish_candidate(alert, settings, candidate, Path("proof.json"), run_url)
def notification(*args):
    links["notification"] = args[-1]
    return {"status": "not_configured"}
with patch.object(avd, "unseal", side_effect=[bundle, {}]), patch.object(avd, "notify", side_effect=notification), patch.object(avd, "_summary"):
    avd.report(Path("unused-evidence"), Path("unused-reproduction"), settings, operation="notify")
links["inconclusive_package"] = avd._inconclusive(alert, event, "unavailable")["package"]
print(json.dumps({"repositories": repositories, "links": links, "project": settings.project_id}))
"""


@pytest.mark.parametrize("targets", [None, STAGE], ids=["production-defaults", "trusted-stage"])
def test_profile_drives_publication_and_standalone_notification_links(tmp_path, targets):
    result = isolated(PUBLICATION, tmp_path, targets)
    assert result.returncode == 0, result.stderr
    actual = json.loads(result.stdout)
    expected = targets or DEFAULTS
    url = f"https://console.firebase.google.com/project/{actual['project']}/crashlytics/app/android:{expected[2]}/issues/native-issue"
    assert actual["repositories"] == [expected[0]]
    assert actual["links"]["publication_result"]["repository"] == expected[0]
    assert actual["links"]["publication"] == url
    assert actual["links"]["notification"] == url
    assert actual["links"]["inconclusive_package"] == expected[2]


@pytest.mark.parametrize("targets", [None, STAGE], ids=["production-defaults", "trusted-stage"])
def test_native_dispatch_uses_configured_automation_repository(tmp_path, targets):
    result = isolated("""
        import contextlib, io, json
        from types import SimpleNamespace
        from unittest.mock import patch
        import main
        from crashfix.config import load_settings
        settings = load_settings()
        calls = []
        event = SimpleNamespace(app_id=settings.app_id, id="delivery", time="2026-12-02T00:00:00Z",
            data=SimpleNamespace(payload=SimpleNamespace(issue=SimpleNamespace(
                id="native-issue", app_version="1.0.5", title="Crash", subtitle=""))))
        def client(settings, repository, permissions):
            return SimpleNamespace(rest=lambda method, path, payload: calls.append([repository, method, path, payload]))
        with patch.object(main, "app_client", side_effect=client), contextlib.redirect_stdout(io.StringIO()):
            main.dispatch_alert(event, "nonfatal")
        print(json.dumps(calls))
        """, tmp_path, targets)
    assert result.returncode == 0, result.stderr
    calls = json.loads(result.stdout)
    assert len(calls) == 1
    repository = (targets or DEFAULTS)[1]
    selected, method, path, payload = calls[0]
    assert (selected, method, path) == (repository, "POST", f"/repos/{repository}/actions/workflows/autofix.yml/dispatches")
    alert = json.loads(payload["inputs"]["alert"])
    assert alert["issue_id"] == "native-issue"
    assert alert["app_id"] == "1:121690764257:android:97e8f137f03bd16ee118a0"
    assert alert["kind"] == "nonfatal" and alert["alert_id"] == "delivery"

