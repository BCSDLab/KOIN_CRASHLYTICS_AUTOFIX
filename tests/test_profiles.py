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
from types import SimpleNamespace
from unittest.mock import patch
from crashfix import runner, avd
from crashfix.config import load_settings
from crashfix.github import GitHub
from crashfix.models import Alert
from crashfix.publish import _issue_context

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
def issue(github, alert, proposal, run_url, *, crashlytics_url):
    links["issue_body"] = _issue_context(alert, run_url, crashlytics_url)
    return {"number": 1, "url": "https://github.com/" + github.repository + "/issues/1"}
def publication(*args, **kwargs):
    links["publication"] = kwargs["crashlytics_url"]
    return kwargs["issue"]
with patch.multiple(runner, app_client=client, resume_publication=lambda *args: None,
                    analyze=lambda *args: {}, validate_proposal=lambda *args: None,
                    publish_issue=issue, publish=publication), patch.object(GitHub, "checkout", side_effect=lambda sha, destination: destination.mkdir(parents=True)):
    links["issue"] = runner.run(alert, settings, evidence=bundle, run_url=run_url)
def notification(*args):
    links["notification"] = args[-1]
    return {"status": "not_configured"}
with patch.object(avd, "unseal", side_effect=[bundle, {}]), patch.object(avd, "notify", side_effect=notification), patch.object(avd, "_summary"):
    avd.report(Path("unused-evidence"), Path("unused-reproduction"), settings, operation="notify")
links["inconclusive_package"] = avd._inconclusive(alert, event, "unavailable")["package"]
print(json.dumps({"repositories": repositories, "links": links, "project": settings.project_id}))
"""


@pytest.mark.parametrize("targets", [None, STAGE], ids=["production-defaults", "trusted-stage"])
def test_profile_drives_constructed_issue_publication_and_notification_links(tmp_path, targets):
    result = isolated(PUBLICATION, tmp_path, targets)
    assert result.returncode == 0, result.stderr
    actual = json.loads(result.stdout)
    expected = targets or DEFAULTS
    url = f"https://console.firebase.google.com/project/{actual['project']}/crashlytics/app/android:{expected[2]}/issues/native-issue"
    assert actual["repositories"] == [expected[0]]
    assert actual["links"]["issue"]["url"] == f"https://github.com/{expected[0]}/issues/1"
    assert f"[Crashlytics 이슈]({url})" in actual["links"]["issue_body"]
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
        from crashfix.github import GitHub
        settings = load_settings()
        calls = []
        class Session:
            def request(self, method, url, **kwargs):
                calls.append({"method": method, "url": url, "body": kwargs["json"]})
                return SimpleNamespace(status_code=204)
        def client(settings, repository, permissions):
            return GitHub(repository, "test-token", "bot[bot]", Session())
        event = SimpleNamespace(app_id=settings.app_id, id="delivery", time="2026-12-02T00:00:00Z",
            data=SimpleNamespace(payload=SimpleNamespace(issue=SimpleNamespace(
                id="native-issue", app_version="1.0.5", title="Crash", subtitle=""))))
        with patch.object(main, "app_client", side_effect=client), contextlib.redirect_stdout(io.StringIO()):
            main.dispatch_alert(event, "nonfatal")
        print(json.dumps(calls))
        """, tmp_path, targets)
    assert result.returncode == 0, result.stderr
    calls = json.loads(result.stdout)
    expected = targets or DEFAULTS
    assert len(calls) == 1
    assert calls[0]["url"] == f"https://api.github.com/repos/{expected[1]}/actions/workflows/autofix.yml/dispatches"
    assert calls[0]["body"]["ref"] == "main"
    assert json.loads(calls[0]["body"]["inputs"]["alert"])["issue_id"] == "native-issue"
