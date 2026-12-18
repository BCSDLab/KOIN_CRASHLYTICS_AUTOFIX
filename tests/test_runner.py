import hashlib
import json
from types import SimpleNamespace

import pytest

from crashfix import handoff, runner, verification
from crashfix.github import GitHubError
from crashfix.models import Alert
from crashfix.verification import manifest_digest, verification_request, verified_candidate
from test_publish import GitHub as PublicationGitHub, PARENT, RUN, SOURCE, TEST, proposal
from test_analysis import call, tool_results, usage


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
    def __init__(self, value=None, *, read_back=False):
        self.requests = []
        value = proposal() if value is None else value
        self.files = value["files"]
        self.report = {key: item for key, item in value.items() if key != "files"}
        self.read_back = read_back

    def post(self, url, **kwargs):
        assert url == "https://api.openai.com/v1/responses"
        body = kwargs["json"]
        self.requests.append(body)
        turn = len(self.requests)
        if self.read_back and turn in (1, 3):
            output = [call("read_file", {
                "checkout": "production", "path": SOURCE, "start": 1, "end": 1, "offset": 0,
            }, f"read-{turn}")]
        elif self.files and turn == (2 if self.read_back else 1):
            output = [
                call("Edit", {"path": self.files[0]["path"], "oldText": ORIGINAL,
                              "newText": self.files[0]["content"]}, "edit"),
                call("Write", self.files[1], "test"),
            ]
        else:
            output = [{"type": "message", "content": [
                {"type": "output_text", "text": json.dumps(self.report)},
            ]}]
        return Response({"status": "completed", "usage": usage(), "output": output})


def prepare(monkeypatch, github, model=None, logging=None, evidence=None):
    monkeypatch.setenv("CRASHLYTICS_OPENAI_API_KEY", "isolated-key")
    return runner.prepare_candidate(ALERT, SETTINGS, github=github, model_session=model or Model(),
                                    logging_session=logging or Logging(), evidence=evidence)


def proof_for(candidate):
    request = verification_request(candidate, runner.APP_REPOSITORY)
    return {"state": "passed", "baseSha": request["baseSha"], "headSha": "9" * 40,
            "manifestSha256": manifest_digest(request["manifest"]),
            "passedChecks": [
                *("base-fail-fixed-pass:" + test["path"].partition("/src/")[0] + ":" + test["className"]
                  for test in request["regression_tests"]),
                "preserved-behavior:koin:CounterExistingTest", "relevant-static-build",
            ],
            "unverifiedChecks": ["original-apk-avd-replay", "full-android-build"]}


def test_logging_to_draft_and_verified_develop_pr(monkeypatch, tmp_path):
    github, logging, model = GitHub(), Logging(), Model(read_back=True)
    candidate = prepare(monkeypatch, github, model, logging)
    assert not github.prs and not any(method == "POST" for method, _, _ in github.calls)
    initial_read = json.loads(tool_results(model.requests[1])[-1]["output"])
    edited_read = json.loads(tool_results(model.requests[-1])[-1]["output"])
    assert initial_read["file"] == "1: " + ORIGINAL.rstrip("\n")
    assert edited_read["file"] == "1: " + model.files[0]["content"].rstrip("\n")
    assert candidate["proposal"]["files"] == model.files
    evidence = json.loads(model.requests[0]["input"][0]["content"])
    assert evidence["event"]["eventId"] == "occurrence"
    assert [crumb["title"] for crumb in evidence["event"]["breadcrumbs"]] == [f"event-{n}" for n in range(13)]
    frame_ref = evidence["event"]["exceptions"][0]["frames"]["$frame_refs"][0]
    assert evidence["trace"]["frames"][frame_ref]["frame"]["line"] == 1
    assert evidence["event"]["_source_revisions"]["release_mapping_confirmed"] is False
    assert "private-user" not in json.dumps(evidence) and "private-token" not in json.dumps(evidence)

    proof = proof_for(candidate)
    proof_path = tmp_path / "proof.json"
    proof_path.write_text(json.dumps(proof))
    result = runner.publish_candidate(ALERT, SETTINGS, candidate, proof_path, RUN, github=github)
    assert set(result["pull_requests"]) == {"develop"}
    assert result["head_sha"] != proof["headSha"]
    assert not any("/issues" in path or "/merge" in path for _, path, _ in github.calls)


@pytest.mark.parametrize("invalid", ["failed", "unverified", "changed-file", "foreign-alert", "missing"])
def test_unverified_candidate_cannot_write_to_github(monkeypatch, tmp_path, invalid):
    github = GitHub()
    candidate = prepare(monkeypatch, github)
    proof = proof_for(candidate)
    proof_path = tmp_path / "proof.json"
    if invalid in {"failed", "unverified"}:
        proof["state"] = invalid
    elif invalid == "changed-file":
        candidate["proposal"]["files"][0]["content"] += "// not tested\n"
    elif invalid == "foreign-alert":
        candidate["alert_identity"] = "a" * 64
    if invalid != "missing":
        proof_path.write_text(json.dumps(proof))
    def deny_write_token(*_args):
        pytest.fail("Unverified candidate attempted to mint a write token")

    monkeypatch.setattr(runner, "app_client", deny_write_token)
    with pytest.raises((ValueError, OSError)):
        runner.publish_candidate(ALERT, SETTINGS, candidate, proof_path, RUN)


@pytest.mark.parametrize("kind", ["fatal", "nonfatal", "anr", "regression", "velocity"])
def test_native_dispatch_kinds_and_json_remain_compatible(kind):
    value = json.loads(ALERT.to_json())
    value["kind"] = kind
    alert = Alert.from_input(value)
    bundle = runner.collect(alert, SETTINGS, github=GitHub(), logging_session=Logging())
    assert bundle["event"]["eventId"] == "occurrence"
    assert json.loads(alert.to_json()) == value


def test_verification_request_binds_actual_candidate_bytes():
    value = {"alert_identity": ALERT.identity, "base_sha": PARENT, "proposal": proposal()}
    value["proposal"]["files"][1]["content"] = value["proposal"]["files"][1]["content"].replace(
        "package example", "package `in`.koreatech.koin",
    )
    request = verification_request(value, runner.APP_REPOSITORY)
    assert request["source"] == "crashlytics" and request["repository"] == runner.APP_REPOSITORY
    assert request["baseSha"] == PARENT
    assert request["regression_tests"][0]["className"] == "in.koreatech.koin.CounterTest"
    assert {item["path"]: item["sha256"] for item in request["manifest"]} == {
        item["path"]: hashlib.sha256(item["content"].encode()).hexdigest() for item in value["proposal"]["files"]
    }


@pytest.mark.parametrize("invalid", ["base", "head", "manifest", "regression", "baseline", "build", "coverage",
                                     "foreign-module", "conflicting-baseline"])
def test_verification_requires_immutable_source_and_all_required_checks(tmp_path, invalid):
    value = {"alert_identity": ALERT.identity, "base_sha": PARENT, "proposal": proposal()}
    proof = proof_for(value)
    path = tmp_path / "proof.json"
    path.write_text(json.dumps(proof))
    assert verified_candidate(value, runner.APP_REPOSITORY, path) == proof
    if invalid == "base":
        proof["baseSha"] = "b" * 40
    elif invalid == "head":
        proof["headSha"] = PARENT
    elif invalid == "manifest":
        proof["manifestSha256"] = "a" * 64
    elif invalid == "coverage":
        proof["unverifiedChecks"] = []
    elif invalid == "foreign-module":
        proof["passedChecks"][1] = "preserved-behavior:domain:example.CounterExistingTest"
    elif invalid == "conflicting-baseline":
        proof["unverifiedChecks"].append("no-existing-behavior-tests:koin")
    else:
        del proof["passedChecks"][["regression", "baseline", "build"].index(invalid)]
    path.write_text(json.dumps(proof))
    with pytest.raises(ValueError):
        verified_candidate(value, runner.APP_REPOSITORY, path)


@pytest.mark.parametrize(
    "regression_modules,overrides,prepare_minutes,minutes",
    [(1, {}, "15", "47"), (5, {}, "15", "191"), (15, {}, "15", "335"),
     (15, {"job_minutes": 120, "prepare_seconds": 840}, "16", "94")],
)
def test_prepared_verification_budget_includes_each_module_and_cleanup(
    tmp_path, monkeypatch, regression_modules, overrides, prepare_minutes, minutes,
):
    for key, value in overrides.items():
        monkeypatch.setitem(verification._BUDGET, key, value)
    value = proposal()
    if regression_modules > 1:
        template = value["files"][1]["content"]
        value["files"][1:] = [
            {"path": f"feature/mod{index}/src/test/java/example/CounterTest.kt", "content": template}
            for index in range(regression_modules)
        ]
        value["regression_tests"] = [{"path": item["path"], "behavior": "Retains callback behavior"}
                                     for item in value["files"][1:]]
    candidate = {"alert_identity": ALERT.identity, "base_sha": PARENT, "proposal": value}
    encrypted, verifier_input, outputs = (tmp_path / name for name in ("candidate.enc", "input.json", "outputs"))
    monkeypatch.setenv("CRASHLYTICS_GITHUB_APP_PRIVATE_KEY", "isolated-key")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("CRASHLYTICS_ALERT", ALERT.to_json())
    monkeypatch.setenv("GITHUB_OUTPUT", str(outputs))
    monkeypatch.setattr("sys.argv", ["verify", "prepare", "--candidate", str(encrypted), "--output", str(verifier_input)])
    handoff.seal(candidate, encrypted, purpose="candidate")
    assert verification.main() == 0
    assert dict(line.split("=", 1) for line in outputs.read_text().splitlines()) == {
        "base": PARENT, "prepare_minutes": prepare_minutes, "verification_minutes": minutes,
    }


def test_verified_no_baseline_is_disclosed_in_develop_pr(tmp_path, monkeypatch):
    github = GitHub()
    candidate = prepare(monkeypatch, github)
    proof = proof_for(candidate)
    proof["passedChecks"].remove("preserved-behavior:koin:CounterExistingTest")
    proof["unverifiedChecks"].append("no-existing-behavior-tests:koin")
    path = tmp_path / "proof.json"
    path.write_text(json.dumps(proof))
    runner.publish_candidate(ALERT, SETTINGS, candidate, path, RUN, github=github)
    request = next(body for method, url, body in github.calls if method == "POST" and url.endswith("/pulls"))
    assert request["base"] == "develop"
    assert "- no-existing-behavior-tests:koin" in request["body"].split("## 미검증 범위", 1)[1]


def test_retry_uses_encrypted_candidate_without_new_model_requests(monkeypatch, tmp_path):
    monkeypatch.setenv("CRASHLYTICS_GITHUB_APP_PRIVATE_KEY", "isolated-key")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    github, model = GitHub(), Model()
    candidate = prepare(monkeypatch, github, model)
    envelope = tmp_path / "candidate.enc"
    handoff.seal(candidate, envelope, purpose="candidate")
    proof_path = tmp_path / "proof.json"
    proof_path.write_text(json.dumps(proof_for(candidate)))
    github.fail_develop_once = True
    with pytest.raises(RuntimeError, match="interruption"):
        runner.publish_candidate(ALERT, SETTINGS, candidate, proof_path, RUN, github=github)
    before = len(github.calls)
    calls = len(model.requests)
    resumed = runner.publish_candidate(ALERT, SETTINGS, handoff.unseal(envelope, purpose="candidate"),
                                       proof_path, RUN, github=github)
    assert set(resumed["pull_requests"]) == {"develop"}
    assert len(model.requests) == calls
    assert [(method, path) for method, path, _ in github.calls[before:] if method != "GET"] == [
        ("POST", "/repos/" + github.repository + "/pulls"),
    ]


def test_foreign_app_is_rejected_before_any_external_work():
    with pytest.raises(ValueError, match="Firebase app"):
        runner.prepare_candidate(ALERT, SimpleNamespace(app_id="other"), github=object())


@pytest.mark.parametrize("invalid", ["empty_patch", "unsafe_path", "missing_preservation", "missing_cause"])
def test_invalid_report_or_draft_never_mutates_github(monkeypatch, invalid):
    from crashfix.analysis import AnalysisError

    value = proposal()
    if invalid == "empty_patch":
        value["files"] = []
    elif invalid == "unsafe_path":
        value["files"][0]["path"] = "../outside.kt"
    elif invalid == "missing_preservation":
        value["preserved_behaviors"] = []
    else:
        value["files"] = []
        value["cause"] = ""
    github = GitHub()
    with pytest.raises(AnalysisError):
        prepare(monkeypatch, github, Model(value))
    assert not github.prs and not any(method == "POST" for method, _, _ in github.calls)
