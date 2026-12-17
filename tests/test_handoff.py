import copy
import json
from pathlib import Path

import pytest

from crashfix import handoff, runner
from test_runner import ALERT, SETTINGS, GitHub, Logging, Model, PARENT


@pytest.fixture
def key(monkeypatch):
    monkeypatch.setenv("CRASHLYTICS_GITHUB_APP_PRIVATE_KEY", "isolated-test-encryption-key")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")


def test_collected_occurrence_can_be_consumed_without_second_logging_read(tmp_path, monkeypatch, key):
    monkeypatch.setenv("CRASHLYTICS_OPENAI_API_KEY", "isolated-model-key")
    github, logging, model = GitHub(), Logging(), Model()
    bundle = runner.collect(ALERT, SETTINGS, github=github, logging_session=logging)
    path = tmp_path / "evidence.enc"
    handoff.seal(bundle, path, purpose="evidence")
    assert b"occurrence" not in path.read_bytes() and b"private-token" not in path.read_bytes()
    recovered = handoff.validate_evidence(handoff.unseal(path, purpose="evidence"), ALERT)
    logging_reads_after_collection = logging.calls
    candidate = runner.prepare_candidate(ALERT, SETTINGS, github=github, model_session=model, evidence=recovered)
    assert candidate["base_sha"] == PARENT and candidate["proposal"]["files"] == model.files
    assert logging.calls == logging_reads_after_collection and len(model.requests) == 2
    supplied = json.loads(model.requests[0]["input"][0]["content"])
    assert supplied["event"]["eventId"] == "occurrence"
    assert supplied["event"]["name"] == bundle["event"]["name"]
    assert supplied["event"]["_source_revisions"]["production"] == PARENT
    assert "private-user" not in json.dumps(supplied) and "private-token" not in json.dumps(supplied)


@pytest.mark.parametrize("change", ["run", "purpose", "key", "ciphertext"])
def test_artifact_cannot_be_replayed_into_another_run_or_modified(tmp_path, monkeypatch, key, change):
    path = tmp_path / "evidence.enc"
    handoff.seal({"private": "not-public"}, path, purpose="evidence")
    purpose = "evidence"
    if change == "run":
        monkeypatch.setenv("GITHUB_RUN_ID", "99999")
    elif change == "purpose":
        purpose = "reproduction"
    elif change == "key":
        monkeypatch.setenv("CRASHLYTICS_GITHUB_APP_PRIVATE_KEY", "different-encryption-key")
    else:
        raw = bytearray(path.read_bytes())
        raw[-1] ^= 1
        path.write_bytes(raw)
    with pytest.raises(ValueError, match="authentication"):
        handoff.unseal(path, purpose=purpose)


@pytest.mark.parametrize("field,value", [("production_sha", "production"), ("release_sha", "v5.2.5")])
def test_mutable_source_reference_cannot_replace_the_collected_revision(field, value):
    bundle = runner.collect(ALERT, SETTINGS, github=GitHub(), logging_session=Logging())
    bundle[field] = value
    with pytest.raises(ValueError, match="pinned"):
        handoff.validate_evidence(bundle, ALERT)


def test_evidence_for_another_native_issue_is_not_consumed():
    bundle = runner.collect(ALERT, SETTINGS, github=GitHub(), logging_session=Logging())
    forged = copy.deepcopy(bundle)
    forged["event"]["issue"]["id"] = "unrelated-native-issue"
    with pytest.raises(ValueError, match="identity"):
        handoff.validate_evidence(forged, ALERT)


def test_private_device_evidence_is_only_serialized_as_ciphertext(tmp_path, key):
    logs = tmp_path / "observations"
    logs.mkdir()
    (logs / "device.log").write_text("private user example@example.com access_token=secret")
    artifact = tmp_path / "device-logs.enc"
    handoff.seal_logs(logs, artifact)
    assert artifact.read_bytes().startswith(b"CFX1")
    assert b"example@example.com" not in artifact.read_bytes() and b"access_token" not in artifact.read_bytes()
    (logs / "outside.log").symlink_to(Path(__file__))
    with pytest.raises(ValueError, match="symlinks"):
        handoff.seal_logs(logs, artifact)
