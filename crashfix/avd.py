"""Independent breadcrumb replay and reporting; never a prerequisite to fix PRs."""
from __future__ import annotations

import argparse
import json
import os
import re
import tempfile
from pathlib import Path

import requests

from .config import APP_REPOSITORY, BUNDLE_ID, load_settings
from .distribution import ApkUnavailable, download_apk
from .github import app_client
from .handoff import seal, seal_logs, unseal, validate_evidence
from .models import Alert
from .notifications import notify, promote, promote_issue
from .reproduction import create_plan, reproduce, verify_report
from .source import RepositorySources


_ANDROID_API = {"7": 24, "7.0": 24, "7.1": 25, "8": 26, "8.0": 26, "8.1": 27,
                "9": 28, "10": 29, "11": 30, "12": 31, "12L": 32,
                "13": 33, "14": 34, "15": 35, "16": 36, "17": 37}


def _summary(text: str) -> None:
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as output:
            output.write(text + "\n\n")


def _output(**values) -> None:
    if os.environ.get("GITHUB_OUTPUT"):
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            for key, value in values.items():
                output.write(f"{key}={value}\n")


def _api_level(event: dict) -> tuple[int, bool]:
    operating_system = event.get("operatingSystem", {})
    version = operating_system.get("displayVersion", "") if isinstance(operating_system, dict) else ""
    if isinstance(version, str):
        match = re.match(r"^(\d+(?:\.\d+)?L?)", version)
        version = match[1] if match else ""
        if version not in _ANDROID_API and version.endswith(".0"):
            version = version[:-2]
    else:
        version = ""
    return _ANDROID_API.get(version, 35), version in _ANDROID_API


def _read_context(work: Path) -> tuple[dict, Alert]:
    bundle = validate_evidence(json.loads((work / "context.json").read_text()))
    return bundle, Alert.from_input(bundle["alert"])


def _inconclusive(alert: Alert, event: dict, reason: str) -> dict:
    return {"status": "inconclusive", "alert_identity": alert.identity,
            "event_id": event["eventId"], "package": BUNDLE_ID,
            "version": event.get("version", {}), "observation": {},
            "limitations": [reason], "actions_executed": 0}


def prepare(evidence: Path, work: Path, settings, *, github=None, distribution_session=None, model_session=None,
            plan_in: Path | None = None) -> None:
    bundle = validate_evidence(unseal(evidence, purpose="evidence"))
    alert, event = Alert.from_input(bundle["alert"]), bundle["event"]
    if alert.app_id != settings.app_id:
        raise ValueError("Reproduction does not belong to the configured app")
    plan = None
    if plan_in is not None:
        recorded = unseal(plan_in, purpose="replay-plan")
        if recorded.get("evidence") != bundle or not isinstance(recorded.get("plan"), dict):
            raise ValueError("Replay plan belongs to different occurrence or source evidence")
        plan = recorded["plan"]
    work.mkdir(parents=True, exist_ok=True)
    context = work / "context.json"
    context.write_text(json.dumps(bundle, ensure_ascii=False))
    context.chmod(0o600)
    _output(ready="false")
    if distribution_session is None:
        import google.auth
        from google.auth.transport.requests import AuthorizedSession
        credentials, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        distribution_session = AuthorizedSession(credentials)
    try:
        binary = download_apk(distribution_session, alert.app_id, event, work / "app.apk")
    except ApkUnavailable:
        (work / "report.json").write_text(json.dumps(_inconclusive(alert, event, "original_apk_unavailable")))
        _summary("## AVD 재현\n\n원본 버전·빌드 APK를 확보하지 못해 실행하지 않았습니다. 재현 성공 또는 high priority로 처리하지 않습니다. 수정 PR 경로는 계속 진행합니다.")
        return
    (work / "binary.json").write_text(json.dumps(binary))
    if plan is None:
        github = github or app_client(settings, APP_REPOSITORY, {"contents": "read"})
        with tempfile.TemporaryDirectory(prefix="crashlytics-replay-source-") as temporary:
            production = Path(temporary) / "production"
            github.checkout(bundle["production_sha"], production)
            release_sha = bundle["release_sha"]
            release = production if release_sha == bundle["production_sha"] else None
            if release_sha is not None and release is None:
                release = Path(temporary) / "release"
                github.checkout(release_sha, release)
            plan = create_plan(model_session or requests.Session(), os.environ["CRASHLYTICS_OPENAI_API_KEY"],
                               settings.model, alert, event, RepositorySources(production, release))
    (work / "plan.json").write_text(json.dumps(plan, ensure_ascii=False))
    seal({"evidence": bundle, "plan": plan}, work / "plan.enc", purpose="replay-plan")
    api_level, confirmed = _api_level(event)
    (work / "environment.json").write_text(json.dumps({"api_level": api_level,
        "original_os_version_matched": confirmed, "profile": "pixel_2", "original_hardware": False}))
    _output(ready="true", api_level=api_level)


def replay(work: Path) -> dict:
    bundle, alert = _read_context(work)
    event = bundle["event"]
    plan = json.loads((work / "plan.json").read_text())
    report = reproduce(alert, event, plan, work / "app.apk", work / "observations")
    report["binary"] = json.loads((work / "binary.json").read_text())
    report["environment"] = json.loads((work / "environment.json").read_text())
    if report.get("status") == "reproduced" and not verify_report(alert, event, report):
        raise ValueError("AVD result does not prove the recorded error")
    report["priority"] = "high" if verify_report(alert, event, report) else "unconfirmed"
    (work / "report.json").write_text(json.dumps(report, ensure_ascii=False))
    return report


def seal_result(work: Path) -> dict:
    bundle, alert = _read_context(work)
    event = bundle["event"]
    report_path = work / "report.json"
    report = (json.loads(report_path.read_text()) if report_path.exists()
              else _inconclusive(alert, event, "emulator_or_replay_worker_failed"))
    verified = verify_report(alert, event, report)
    if report.get("status") == "reproduced" and not verified:
        raise ValueError("Refusing an unverified reproduced result")
    report["priority"] = "high" if verified else "unconfirmed"
    seal(report, work / "reproduction.enc", purpose="reproduction")
    seal_logs(work / "observations", work / "device-logs.enc")
    status = report.get("status")
    if status not in {"reproduced", "not_reproduced", "inconclusive"}:
        raise ValueError("Invalid reproduction status")
    _summary(f"## AVD 재현 결과\n\n상태: `{status}` · priority: `{report['priority']}`\n\n"
             "실기기 원래 조건의 재현이나 근본 원인 확정과는 구분합니다. 원본 로그는 암호화 artifact에만 보관합니다. 자동 머지는 없습니다.")
    return report


def report(evidence: Path, result: Path, settings, *, operation: str, publication: Path | None = None, issue: Path | None = None) -> dict:
    bundle = validate_evidence(unseal(evidence, purpose="evidence"))
    alert, event = Alert.from_input(bundle["alert"]), bundle["event"]
    if alert.app_id != settings.app_id:
        raise ValueError("Report does not belong to the configured app")
    reproduction = unseal(result, purpose="reproduction")
    if operation == "notify":
        run_url = f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
        crash_url = (f"https://console.firebase.google.com/project/{settings.project_id}/crashlytics/"
                     f"app/android:{BUNDLE_ID}/issues/{alert.issue_id}")
        outcome = notify(requests.Session(), os.environ.get("SLACK_BOT_TOKEN", ""),
                         os.environ.get("SLACK_CHANNEL_ID", ""), alert, event, reproduction, run_url, crash_url)
        _summary("## 재현 Slack 알림\n\n결과: `" + outcome["status"] + "`\n\n"
                 "`not_configured`는 미발송입니다. SLACK_BOT_TOKEN secret과 SLACK_CHANNEL_ID repository variable을 설정해야 합니다.")
        if outcome["status"] not in {"sent", "not_configured", "not_reproduced"}:
            raise RuntimeError("Slack notification failed: " + outcome["status"])
        return outcome
    if operation == "promote-issue":
        if issue is None:
            raise ValueError("Issue priority requires the analyzed issue artifact")
        recorded = unseal(issue, purpose="issue")
        if recorded.get("alert_identity") != alert.identity:
            raise ValueError("Analyzed issue belongs to another alert")
        github = app_client(settings, APP_REPOSITORY, {"issues": "write"})
        outcome = promote_issue(github, alert, event, reproduction, recorded.get("issue"))
        _summary("## 원인 분석 이슈 우선순위\n\n결과: `" + outcome["status"] + "`\n\n"
                 "수정 PR 게시 실패와 무관하게 동일 오류가 재현된 분석 이슈에 `high priority`를 추가합니다.")
        if outcome["status"] == "label_conflict":
            raise RuntimeError("Issue priority label conflicts with an existing label")
        return outcome
    if operation != "promote" or publication is None:
        raise ValueError("Priority reporting requires a publication artifact")
    published = unseal(publication, purpose="publication")
    if published.get("alert_identity") != alert.identity:
        raise ValueError("Publication belongs to another alert")
    github = app_client(settings, APP_REPOSITORY, {"contents": "read", "pull_requests": "write", "issues": "write"})
    outcome = promote(github, alert, event, reproduction, published.get("publication"))
    _summary("## 재현 오류 우선순위\n\n결과: `" + outcome["status"] + "`\n\n원본 오류 일치가 확인된 현재 수정 PR에만 `high priority`를 추가합니다.")
    if outcome["status"] in {"publication_mismatch", "label_conflict"}:
        raise RuntimeError("Priority label could not be safely applied: " + outcome["status"])
    return outcome


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "replay", "seal", "notify", "promote", "promote-issue"))
    parser.add_argument("--work", type=Path)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--result", type=Path)
    parser.add_argument("--publication", type=Path)
    parser.add_argument("--issue", type=Path)
    parser.add_argument("--plan-in", type=Path)
    args = parser.parse_args()
    if args.operation in {"prepare", "replay", "seal"} and args.work is None:
        parser.error("--work is required")
    if args.operation in {"prepare", "notify", "promote", "promote-issue"} and args.evidence is None:
        parser.error("--evidence is required")
    if args.operation in {"notify", "promote", "promote-issue"} and args.result is None:
        parser.error("--result is required")
    if args.operation == "promote" and args.publication is None:
        parser.error("--publication is required")
    if args.operation == "promote-issue" and args.issue is None:
        parser.error("--issue is required")
    if args.operation == "prepare":
        prepare(args.evidence, args.work, load_settings(), plan_in=args.plan_in)
    elif args.operation == "replay":
        replay(args.work)
    elif args.operation == "seal":
        seal_result(args.work)
    else:
        report(args.evidence, args.result, load_settings(), operation=args.operation,
               publication=args.publication, issue=args.issue)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
