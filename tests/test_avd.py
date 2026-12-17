import json

import pytest

from crashfix import avd, handoff, runner
from crashfix.distribution import ApkUnavailable
from test_handoff import key
from test_runner import ALERT, SETTINGS, GitHub, Logging
from test_notifications import ALERT as REPLAY_ALERT, GitHub as PriorityGitHub, evidence as reproduced_evidence


def evidence(tmp_path):
    bundle = runner.collect(ALERT, SETTINGS, github=GitHub(), logging_session=Logging())
    sealed = tmp_path / "evidence.enc"
    handoff.seal(bundle, sealed, purpose="evidence")
    return bundle, sealed


def test_unavailable_original_apk_is_inconclusive(tmp_path, monkeypatch, key):
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "outputs"))
    _, sealed = evidence(tmp_path)
    def unavailable(*args, **kwargs):
        raise ApkUnavailable("No original version/build APK")
    monkeypatch.setattr(avd, "download_apk", unavailable)
    work = tmp_path / "replay"
    avd.prepare(sealed, work, SETTINGS, distribution_session=object())
    report = avd.seal_result(work)
    assert report["status"] == "inconclusive" and report["priority"] == "unconfirmed"
    assert (tmp_path / "outputs").read_text() == "ready=false\n"
    assert not (work / "plan.json").exists()
    assert handoff.unseal(work / "reproduction.enc", purpose="reproduction")["status"] == "inconclusive"


def test_worker_failure_cannot_be_reported_as_reproduced_or_high_priority(tmp_path, key):
    bundle, _ = evidence(tmp_path)
    work = tmp_path / "replay"
    work.mkdir()
    (work / "context.json").write_text(json.dumps(bundle))
    report = avd.seal_result(work)
    assert report["status"] == "inconclusive" and report["priority"] == "unconfirmed"
    assert report["limitations"] == ["emulator_or_replay_worker_failed"]


def test_forged_status_without_observed_original_error_is_not_published(tmp_path, key):
    bundle, _ = evidence(tmp_path)
    work = tmp_path / "replay"
    work.mkdir()
    (work / "context.json").write_text(json.dumps(bundle))
    forged = avd._inconclusive(ALERT, bundle["event"], "no_observation")
    forged.update(status="reproduced", priority="high")
    (work / "report.json").write_text(json.dumps(forged))
    with pytest.raises(ValueError, match="unverified"):
        avd.seal_result(work)
    assert not (work / "reproduction.enc").exists()


def test_encrypted_issue_checkpoint_can_be_prioritized_without_publication_artifact(tmp_path, monkeypatch, key, reproduced_evidence):
    event, reproduced = reproduced_evidence
    bundle = {
        "alert": json.loads(REPLAY_ALERT.to_json()), "event": event,
        "production_sha": "1" * 40, "release_sha": None,
    }
    evidence_path, result_path, issue_path = (tmp_path / name for name in ("evidence.enc", "reproduction.enc", "issue.enc"))
    issue = {"number": 31, "url": "https://github.com/example/app/issues/31"}
    handoff.seal(bundle, evidence_path, purpose="evidence")
    handoff.seal(reproduced, result_path, purpose="reproduction")
    handoff.seal({"alert_identity": REPLAY_ALERT.identity, "issue": issue}, issue_path, purpose="issue")
    github = PriorityGitHub()
    monkeypatch.setattr(avd, "app_client", lambda *args, **kwargs: github)
    result = avd.report(evidence_path, result_path, SETTINGS, operation="promote-issue", issue=issue_path)
    assert result["status"] == "promoted" and result["priority"] == "high"
    assert {"name": "high priority"} in github.issue["labels"]
    assert not any("/pulls/" in path for _, path, _ in github.calls)


def test_cached_plan_prepares_original_apk_without_another_model_call(tmp_path, monkeypatch, key):
    monkeypatch.delenv("CRASHLYTICS_OPENAI_API_KEY", raising=False)
    outputs = tmp_path / "outputs"
    monkeypatch.setenv("GITHUB_OUTPUT", str(outputs))
    bundle, sealed = evidence(tmp_path)
    plan = {"actions": [], "limitations": ["Session state was not captured"], "requires_private_state": True}
    cached = tmp_path / "cached-plan.enc"
    handoff.seal({"evidence": bundle, "plan": plan}, cached, purpose="replay-plan")

    def download(session, app, event, destination):
        assert app == ALERT.app_id and event == bundle["event"]
        destination.write_bytes(b"original-apk")
        return {"version": event["version"]}

    monkeypatch.setattr(avd, "download_apk", download)
    work = tmp_path / "replay"
    avd.prepare(sealed, work, SETTINGS, github=object(), distribution_session=object(), plan_in=cached)

    assert "ready=true" in outputs.read_text().splitlines()
    assert (work / "app.apk").read_bytes() == b"original-apk"
    assert json.loads((work / "plan.json").read_text()) == plan
    assert handoff.unseal(work / "plan.enc", purpose="replay-plan") == {"evidence": bundle, "plan": plan}


@pytest.mark.parametrize("changed", ["occurrence", "production_sha"])
def test_cached_plan_for_other_evidence_cannot_replay(tmp_path, key, changed):
    bundle, sealed = evidence(tmp_path)
    other = json.loads(json.dumps(bundle))
    if changed == "occurrence":
        other["event"]["breadcrumbs"] = [{"name": "different_user_path"}]
    else:
        other["production_sha"] = "2" * 40
    recorded = tmp_path / "plan.enc"
    handoff.seal({"evidence": other, "plan": {"actions": []}}, recorded, purpose="replay-plan")
    with pytest.raises(ValueError, match="different occurrence or source"):
        avd.prepare(sealed, tmp_path / "replay", SETTINGS, plan_in=recorded)
