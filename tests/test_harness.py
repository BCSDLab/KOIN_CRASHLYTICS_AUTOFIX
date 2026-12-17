import hashlib
import hmac
import json

import pytest

from crashfix import handoff, runner
from crashfix.harness import HarnessError, Worker, manifest_digest
from crashfix.verification import verification_request, verified_candidate
from test_runner import ALERT, SETTINGS, GitHub, Logging, PARENT, proof_for
from test_publish import HEAD, proposal


REPOSITORY = "BCSDLab/KOIN_ANDROID"


class Response:
    def __init__(self, value, status=200):
        self.value = value
        self.status_code = status
        self.content = json.dumps(value).encode()

    def json(self):
        if isinstance(self.value, str):
            raise ValueError("malformed secret response")
        return self.value


class Session:
    def __init__(self, value=None, status=200):
        self.value, self.status, self.calls = value, status, []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return Response(self.value, self.status)


@pytest.fixture
def delegated(monkeypatch):
    monkeypatch.setenv("HARNESS_RUN_ID", "wf-" + "a" * 64)
    monkeypatch.setenv("HARNESS_WORKER_ORIGIN", "https://trusted.example")
    monkeypatch.setenv("HARNESS_CALLBACK_SECRET", "private-callback-secret")
    monkeypatch.setenv("GITHUB_RUN_ID", "123")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    monkeypatch.setenv("GITHUB_SHA", "f" * 40)
    monkeypatch.setenv("CRASHLYTICS_GITHUB_APP_PRIVATE_KEY", "test-encryption-key")


def receipt(phase, status="recorded"):
    return {"version": 1, "status": status, "runId": "wf-" + "a" * 64, "phase": phase}


def test_callback_binds_exact_method_path_body_run_and_phase(delegated, monkeypatch):
    monkeypatch.setattr("crashfix.harness.time.time", lambda: 123456)
    session = Session(receipt("failure"))
    worker = Worker(ALERT, SETTINGS, session=session)
    worker.request("POST", "failure", {"code": "analysis-failed"})
    method, url, sent = session.calls[0]
    path = "/workflow/runs/" + worker.run_id + "/failure"
    assert method == "POST" and url == "https://trusted.example" + path
    expected = hmac.new(b"private-callback-secret", b"123456.POST." + path.encode() + b"." + sent["data"], hashlib.sha256).hexdigest()
    assert sent["headers"]["X-Koin-Signature"] == expected
    body = json.loads(sent["data"])
    assert body["identity"] == f"crashlytics/kap-chat/{ALERT.app_id}/issue"
    assert body["githubRunId"] == "123" and body["githubHeadSha"] == "f" * 40
    assert body["githubRunAttempt"] == 1 and "secret" not in body
    assert sent["allow_redirects"] is False


@pytest.mark.parametrize("response,status", [
    ({"error": "private data"}, 200), (receipt("publication"), 200),
    (dict(receipt("failure"), runId="wf-other"), 200),
    (dict(receipt("failure"), status="error"), 200), ("malformed", 200),
    (receipt("failure"), 302), (receipt("failure"), 401), (receipt("failure"), 503),
])
def test_callback_errors_never_look_recorded_or_retry(delegated, response, status):
    session = Session(response, status)
    with pytest.raises(HarnessError) as error:
        Worker(ALERT, SETTINGS, session=session).request("POST", "failure", {"code": "analysis-failed"})
    assert "private data" not in str(error.value)
    assert len(session.calls) == 1


def test_evidence_receipt_contains_real_occurrence_not_delivery_and_no_plaintext(delegated, tmp_path):
    bundle = runner.collect(ALERT, SETTINGS, github=GitHub(), logging_session=Logging())
    artifact = tmp_path / "evidence.enc"
    handoff.seal(bundle, artifact, purpose="evidence")
    session = Session(receipt("evidence"))
    Worker(ALERT, SETTINGS, session=session).record_evidence(bundle, artifact)
    body = json.loads(session.calls[0][2]["data"])
    assert body["nativeEventId"] == "occurrence" and body["nativeEventId"] != ALERT.alert_id
    assert body["evidenceSha256"] == hashlib.sha256(artifact.read_bytes()).hexdigest()
    assert body["sourceSha"] is None
    assert "breadcrumbs" not in body and "event" not in body
    assert b"occurrence" not in artifact.read_bytes()


@pytest.mark.parametrize("kind", ["fatal", "nonfatal", "anr", "regression", "velocity"])
def test_native_dispatch_kinds_and_json_remain_compatible(kind):
    value = json.loads(ALERT.to_json())
    value["kind"] = kind
    alert = type(ALERT).from_input(value)
    bundle = runner.collect(alert, SETTINGS, github=GitHub(), logging_session=Logging())
    assert bundle["event"]["eventId"] == "occurrence"
    assert json.loads(alert.to_json()) == value


def candidate():
    return {"alert_identity": ALERT.identity, "base_sha": PARENT, "proposal": proposal()}


def test_verification_request_binds_actual_candidate_bytes():
    value = candidate()
    value["proposal"]["files"][1]["content"] = value["proposal"]["files"][1]["content"].replace(
        "package example", "package `in`.koreatech.koin",
    )
    request = verification_request(value, REPOSITORY)
    assert request["source"] == "crashlytics" and request["repository"] == REPOSITORY
    assert request["baseSha"] == PARENT
    assert request["regression_tests"][0]["className"] == "in.koreatech.koin.CounterTest"
    assert {item["path"]: item["sha256"] for item in request["manifest"]} == {
        item["path"]: hashlib.sha256(item["content"].encode()).hexdigest() for item in value["proposal"]["files"]
    }


def test_delegated_receipts_distinguish_candidate_and_published_commit(delegated):
    proof = proof_for(candidate())
    session = Session(receipt("verification"))
    worker = Worker(ALERT, SETTINGS, session=session)
    worker.verification(proof)
    session.value = receipt("publication")
    worker.publication({"branch": "fix/crashlytics-" + ALERT.identity[:16], "base_sha": PARENT,
                        "head_sha": HEAD, "manifest_sha256": proof["manifestSha256"],
                        "pull_requests": {"develop": {"number": 22}}})
    verification, publication = [json.loads(call[2]["data"]) for call in session.calls]
    assert verification["headSha"] == proof["headSha"] != publication["headSha"] == HEAD
    assert verification["manifestSha256"] == publication["manifestSha256"]
    assert "issueNumber" not in publication
    assert publication["pullRequests"] == [{"number": 22, "base": "develop"}]


def test_rerun_callback_keeps_native_source_and_run_binding(delegated, monkeypatch):
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    session = Session(receipt("failure", "duplicate"))
    worker = Worker(ALERT, SETTINGS, session=session)
    worker.request("POST", "failure", {"code": "analysis-failed", "identity": "forged"})
    sent = session.calls[0][2]
    assert json.loads(sent["data"])["identity"] == f"crashlytics/kap-chat/{ALERT.app_id}/issue"
    assert json.loads(sent["data"])["githubRunAttempt"] == 2
    assert sent["headers"]["X-Koin-GitHub-Run-Attempt"] == "2"


@pytest.mark.parametrize("invalid", ["base", "head", "manifest", "regression", "baseline", "build", "coverage"])
def test_verification_requires_immutable_source_and_all_required_checks(tmp_path, invalid):
    value = candidate()
    proof = proof_for(value)
    path = tmp_path / "proof.json"
    path.write_text(json.dumps(proof))
    assert verified_candidate(value, REPOSITORY, path) == proof
    if invalid == "base":
        proof["baseSha"] = "b" * 40
    elif invalid == "head":
        proof["headSha"] = PARENT
    elif invalid == "manifest":
        proof["manifestSha256"] = "a" * 64
    elif invalid == "coverage":
        proof["unverifiedChecks"] = []
    else:
        del proof["passedChecks"][["regression", "baseline", "build"].index(invalid)]
    path.write_text(json.dumps(proof))
    with pytest.raises(ValueError):
        verified_candidate(value, REPOSITORY, path)
