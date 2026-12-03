import json
from types import SimpleNamespace

import pytest

from crashfix import runner
from crashfix.github import GitHubError
from crashfix.models import Alert
from test_publish import GitHub as PublicationGitHub, PARENT, RUN, SOURCE, TEST, proposal
from test_analysis import usage


ALERT = Alert("issue", "1:123:android:abc", "5.2.5", "delivery", "2026-12-02T04:44:11Z", "Crash", "", "nonfatal")
SETTINGS = SimpleNamespace(project_id="kap-chat", app_id=ALERT.app_id, model="model")
ORIGINAL = "class Counter { fun value() = 0 }\n"


class GitHub(PublicationGitHub):
    def rest(self, method, path, body=None):
        if method == "GET" and path.endswith("/git/ref/heads/production"):
            return {"object": {"sha": PARENT}}
        if method == "GET" and "/git/ref/tags/" in path:
            raise GitHubError(404, "tag")
        return super().rest(method, path, body)

    def checkout(self, sha, destination):
        path = destination / SOURCE
        path.parent.mkdir(parents=True)
        path.write_text(ORIGINAL)


class Response:
    status_code = 200
    def __init__(self, value): self.value = value
    def json(self): return self.value
    def raise_for_status(self): pass


class Logging:
    def __init__(self): self.calls = 0
    def post(self, url, **kwargs):
        assert url == "https://logging.googleapis.com/v2/entries:list"
        self.calls += 1
        if "device_logs" in kwargs["json"]["filter"]:
            return Response({"entries": [{
                "logName": "projects/kap-chat/logs/firebasecrashlytics.googleapis.com%2Fdevice_logs",
                "resource": {"type": "firebasecrashlytics.googleapis.com/App", "labels": {"app_id": ALERT.app_id}},
                "jsonPayload": {"eventId": "occurrence", "sessionId": "native-session",
                    "breadcrumb": {"title": f"event-{n}", "eventTime": f"2026-12-01T04:28:{n + 10:02d}Z",
                        "params": {"screen_name": "ShopActivity", "email": "private@example.com",
                                   "access_token": "private-token"}}},
            } for n in range(13)]})
        return Response({"entries": [{"jsonPayload": {
            "name": f"projects/kap-chat/apps/{ALERT.app_id}/events/sdk-session_occurrence", "eventId": "occurrence",
            "receivedTime": "2026-12-02T04:44:10Z", "eventTime": "2026-12-01T04:28:36Z",
            "issue": {"id": "issue"}, "version": {"displayVersion": "5.2.5"},
            "sessionId": "native-session",
            "exceptions": [{"type": "IllegalStateException", "frames": [{"file": "Counter.kt", "line": 1,
                               "symbol": "Counter.value", "owner": "DEVELOPER"}]}],
            "user": {"id": "private-user"},
        }}]})


class Model:
    def __init__(self, value=None):
        self.requests = []
        self.value = proposal() if value is None else value
    def post(self, url, **kwargs):
        assert url == "https://api.openai.com/v1/responses"
        self.requests.append(kwargs["json"])
        return Response({"status": "completed", "usage": usage(), "output": [{"type": "message", "content": [
            {"type": "output_text", "text": json.dumps(self.value)}]}]})


def test_logging_to_source_analysis_and_immediate_paired_pr_without_merge(monkeypatch):
    monkeypatch.setenv("CRASHLYTICS_OPENAI_API_KEY", "test-api-key")
    github, logging, model = GitHub(), Logging(), Model()
    result = runner.run(ALERT, SETTINGS, github=github, logging_session=logging, model_session=model, run_url=RUN)
    assert set(result["pull_requests"]) == {"production", "develop"}
    assert result["issue"]["url"] == f"https://github.com/example/app/issues/{result['issue']['number']}"
    assert len(github.issues) == 1
    assert len(model.requests) == 1
    evidence = json.loads(model.requests[0]["input"][0]["content"])
    assert evidence["event"]["eventId"] == "occurrence"
    assert [crumb["title"] for crumb in evidence["event"]["breadcrumbs"]] == [f"event-{n}" for n in range(13)]
    frame_ref = evidence["event"]["exceptions"][0]["frames"]["$frame_refs"][0]
    assert evidence["trace"]["frames"][frame_ref]["frame"]["line"] == 1
    assert evidence["event"]["_source_revisions"]["release_mapping_confirmed"] is False
    assert "private-user" not in json.dumps(evidence) and "private-token" not in json.dumps(evidence)
    posts = [body for method, path, body in github.calls if method == "POST" and path.endswith("/pulls")]
    assert all(not body["draft"] and TEST in body["body"] and f"#{result['issue']['number']}" in body["body"] for body in posts)
    assert not any("/merge" in path for _, path, _ in github.calls)


@pytest.mark.parametrize("interruption", ["checkpoint", "branch", "production_pr"])
def test_interrupted_publication_resumes_without_logging_or_model_recharge(monkeypatch, interruption):
    monkeypatch.setenv("CRASHLYTICS_OPENAI_API_KEY", "test-api-key")
    github, logging, model = GitHub(), Logging(), Model()
    original = github.rest
    def interrupt(method, path, body=None):
        if method == "POST":
            if interruption == "checkpoint" and path.endswith("/git/refs") and body["ref"].startswith("refs/heads/"):
                raise RuntimeError("publication interruption before branch")
            if interruption == "branch" and path.endswith("/pulls"):
                raise RuntimeError("publication interruption before first PR")
        return original(method, path, body)
    github.rest = interrupt
    github.fail_develop_once = interruption == "production_pr"
    with pytest.raises(RuntimeError, match="interruption"):
        runner.run(ALERT, SETTINGS, github=github, logging_session=logging, model_session=model, run_url=RUN)
    github.rest = original
    before = len(github.calls)
    logging_calls_after_failure = logging.calls
    result = runner.run(ALERT, SETTINGS, github=github, logging_session=logging, model_session=model, run_url=RUN)
    assert set(result["pull_requests"]) == {"production", "develop"}
    assert len(model.requests) == 1
    assert logging.calls == logging_calls_after_failure
    assert len(github.issues) == 1
    assert all(result["issue"]["url"] in issue["html_url"] for issue in github.issues.values())
    assert not any(method in {"PATCH", "PUT", "DELETE"} and "/pulls/" in path for method, path, _ in github.calls[before:])
    assert not any(method == "POST" and path.endswith(("/git/commits", "/git/trees"))
                   for method, path, _ in github.calls[before:])


def test_foreign_app_is_rejected_before_any_external_work():
    with pytest.raises(ValueError, match="Firebase app"):
        runner.run(ALERT, SimpleNamespace(app_id="other"), github=object())


@pytest.mark.parametrize("invalid", ["empty_patch", "unsafe_path", "missing_preservation"])
def test_completed_cause_issue_survives_invalid_fix_draft(tmp_path, monkeypatch, invalid):
    from crashfix.analysis import AnalysisError
    from crashfix.handoff import unseal
    monkeypatch.setenv("CRASHLYTICS_OPENAI_API_KEY", "isolated-api-key")
    monkeypatch.setenv("CRASHLYTICS_GITHUB_APP_PRIVATE_KEY", "isolated-encryption-key")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    value = proposal()
    if invalid == "empty_patch":
        value["files"] = []
    elif invalid == "unsafe_path":
        value["files"][0]["path"] = "../outside.kt"
    else:
        value["preserved_behaviors"] = []
    github, model = GitHub(), Model(value)
    checkpoint = tmp_path / "issue.enc"
    with pytest.raises(AnalysisError):
        runner.run(ALERT, SETTINGS, github=github, logging_session=Logging(), model_session=model,
                   run_url=RUN, issue_out=checkpoint)
    assert len(github.issues) == 1 and not github.prs and github.ref is None
    created = next(iter(github.issues.values()))
    assert value["cause"] in created["body"] and value["solution"] in created["body"]
    recorded = unseal(checkpoint, purpose="issue")
    assert recorded["issue"]["number"] == created["number"]
    assert recorded["alert_identity"] == ALERT.identity
    assert len(model.requests) == 1


def test_missing_cause_does_not_create_a_fake_analysis_issue(monkeypatch):
    from crashfix.analysis import AnalysisError
    monkeypatch.setenv("CRASHLYTICS_OPENAI_API_KEY", "isolated-api-key")
    value = proposal()
    value["cause"] = ""
    github = GitHub()
    with pytest.raises(AnalysisError):
        runner.run(ALERT, SETTINGS, github=github, logging_session=Logging(), model_session=Model(value), run_url=RUN)
    assert not github.issues and not github.prs
