import json
from types import SimpleNamespace

import pytest

from crashfix import runner
from crashfix.github import GitHubError
from crashfix.models import Alert
from test_publish import GitHub as PublicationGitHub, PARENT, RUN, SOURCE, TEST, proposal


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
        return Response({"entries": [{"jsonPayload": {
            "name": f"projects/kap-chat/apps/{ALERT.app_id}/events/occurrence", "eventId": "occurrence",
            "receivedTime": "2026-12-02T04:44:10Z", "eventTime": "2026-12-01T04:28:36Z",
            "issue": {"id": "issue"}, "version": {"displayVersion": "5.2.5"},
            "breadcrumbs": [{"name": f"event-{n}", "params": {"screen_name": "ShopActivity",
                                "email": "private@example.com", "access_token": "private-token"}} for n in range(13)],
            "exceptions": [{"type": "IllegalStateException", "frames": [{"file": "Counter.kt", "line": 1,
                               "symbol": "Counter.value", "owner": "DEVELOPER"}]}],
            "user": {"id": "private-user"},
        }}]})


class Model:
    def __init__(self): self.requests = []
    def post(self, url, **kwargs):
        assert url == "https://api.openai.com/v1/responses"
        self.requests.append(kwargs["json"])
        return Response({"status": "completed", "output": [{"type": "message", "content": [
            {"type": "output_text", "text": json.dumps(proposal())}]}]})


def test_logging_to_source_analysis_and_immediate_paired_pr_without_merge(monkeypatch):
    monkeypatch.setenv("CRASHLYTICS_OPENAI_API_KEY", "test-api-key")
    github, logging, model = GitHub(), Logging(), Model()
    result = runner.run(ALERT, SETTINGS, github=github, logging_session=logging, model_session=model, run_url=RUN)
    assert set(result["pull_requests"]) == {"production", "develop"}
    assert len(model.requests) == 1 and logging.calls == 1
    evidence = json.loads(model.requests[0]["input"][0]["content"])
    assert evidence["event"]["eventId"] == "occurrence"
    assert len(evidence["event"]["breadcrumbs"]) == 13
    assert evidence["event"]["exceptions"][0]["frames"][0]["line"] == 1
    assert evidence["event"]["_source_revisions"]["release_mapping_confirmed"] is False
    assert "private-user" not in json.dumps(evidence) and "private-token" not in json.dumps(evidence)
    posts = [body for method, path, body in github.calls if method == "POST" and path.endswith("/pulls")]
    assert all(not body["draft"] and TEST in body["body"] for body in posts)
    assert not any("/merge" in path for _, path, _ in github.calls)


def test_interrupted_second_pr_resumes_without_logging_or_model_recharge(monkeypatch):
    monkeypatch.setenv("CRASHLYTICS_OPENAI_API_KEY", "test-api-key")
    github, logging, model = GitHub(), Logging(), Model()
    github.fail_develop_once = True
    with pytest.raises(RuntimeError, match="interruption"):
        runner.run(ALERT, SETTINGS, github=github, logging_session=logging, model_session=model, run_url=RUN)
    before = len(github.calls)
    result = runner.run(ALERT, SETTINGS, github=github, logging_session=logging, model_session=model, run_url=RUN)
    assert set(result["pull_requests"]) == {"production", "develop"}
    assert len(model.requests) == logging.calls == 1
    writes = [(method, path) for method, path, _ in github.calls[before:] if method != "GET"]
    assert writes == [("POST", "/repos/example/app/pulls")]


def test_foreign_app_is_rejected_before_any_external_work():
    with pytest.raises(ValueError, match="Firebase app"):
        runner.run(ALERT, SimpleNamespace(app_id="other"), github=object())
