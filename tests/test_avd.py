import json

import pytest

from crashfix import avd, handoff, runner
from crashfix.distribution import ApkUnavailable
from test_handoff import key
from test_runner import ALERT, SETTINGS, GitHub, Logging, Model, RUN
from test_notifications import ALERT as REPLAY_ALERT, GitHub as PriorityGitHub, evidence as reproduced_evidence


def evidence(tmp_path):
    bundle = runner.collect(ALERT, SETTINGS, github=GitHub(), logging_session=Logging())
    sealed = tmp_path / "evidence.enc"
    handoff.seal(bundle, sealed, purpose="evidence")
    return bundle, sealed


def test_unavailable_original_apk_does_not_block_fix_pr_publication(tmp_path, monkeypatch, key):
    monkeypatch.setenv("CRASHLYTICS_OPENAI_API_KEY", "isolated-api-key")
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "outputs"))
    bundle, sealed = evidence(tmp_path)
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
    result = runner.run(ALERT, SETTINGS, github=GitHub(), model_session=Model(), evidence=bundle, run_url=RUN)
    assert set(result["pull_requests"]) == {"production", "develop"}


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
