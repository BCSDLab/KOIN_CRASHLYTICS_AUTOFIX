from __future__ import annotations

import argparse
import json
import os
import re
import tempfile
from pathlib import Path

import requests

from .analysis import analyze, validate_proposal
from .config import APP_REPOSITORY, BUNDLE_ID, load_settings
from .evidence import fetch_event
from .github import GitHubError, app_client
from .models import Alert
from .publish import publish, publish_issue, resume_publication
from .source import RepositorySources
from .handoff import seal, unseal, validate_evidence


_PRIVATE_KEYS = {"user", "installationuuid", "sessionid", "crashlyticssessionid", "userid", "user_id",
                 "email", "phone", "password", "authorization", "access_token", "refresh_token", "cookie"}


def scrub(value):
    if isinstance(value, dict):
        return {key: scrub(item) for key, item in value.items() if key.casefold() not in _PRIVATE_KEYS}
    if isinstance(value, list):
        return [scrub(item) for item in value]
    if isinstance(value, str):
        value = re.sub(r"(?i)bearer\s+[A-Za-z0-9._~+/-]+=*", "Bearer [REDACTED]", value)
        value = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "[EMAIL]", value)
        value = re.sub(r"(?i)((?:access_token|refresh_token|password|api_key|token)[=:]\s*)[^\s&;,]+", r"\1[REDACTED]", value)
        return value
    return value


def _release_sha(github, version: str) -> str | None:
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?", version):
        return None
    try:
        ref = github.rest("GET", f"/repos/{github.repository}/git/ref/tags/v{version}")["object"]
    except GitHubError as error:
        if error.status == 404:
            return None
        raise
    for _ in range(8):
        if ref["type"] == "commit":
            return ref["sha"]
        if ref["type"] != "tag":
            raise ValueError("Release tag does not resolve to a commit")
        ref = github.rest("GET", f"/repos/{github.repository}/git/tags/{ref['sha']}")["object"]
    raise ValueError("Release tag chain exceeds limit")


def collect(alert: Alert, settings, *, github=None, logging_session=None) -> dict:
    if alert.app_id != settings.app_id:
        raise ValueError("Alert does not belong to the configured Firebase app")
    github = github or app_client(settings, APP_REPOSITORY, {"contents": "read"})
    if logging_session is None:
        import google.auth
        from google.auth.transport.requests import AuthorizedSession
        credentials, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/logging.read"])
        logging_session = AuthorizedSession(credentials)
    event = fetch_event(logging_session, settings.project_id, alert)
    production_sha = github.rest("GET", f"/repos/{github.repository}/git/ref/heads/production")["object"]["sha"]
    version = event.get("version", {}).get("displayVersion") or alert.app_version
    return validate_evidence({
        "alert": json.loads(alert.to_json()), "event": scrub(event), "production_sha": production_sha,
        "release_sha": _release_sha(github, version),
    }, alert)


def _checkpoint_issue(alert: Alert, issue: dict, destination: Path | None) -> None:
    if destination is None:
        return
    seal({"alert_identity": alert.identity, "issue": issue}, destination, purpose="issue")
    print("GitHub 원인 분석 이슈: " + issue["url"])
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
            summary.write("## 원인 분석 이슈\n\n" + issue["url"] + "\n\n"
                          "수정안 검증·PR 게시와 별도로 이 분석 이슈는 보존합니다.\n\n")


def run(alert: Alert, settings, *, github=None, logging_session=None, model_session=None, run_url="", evidence=None, issue_out=None) -> dict:
    if alert.app_id != settings.app_id:
        raise ValueError("Alert does not belong to the configured Firebase app")
    github = github or app_client(settings, APP_REPOSITORY, {"contents": "write", "pull_requests": "write", "issues": "write"})
    resumed = resume_publication(github, alert, run_url)
    if resumed is not None:
        _checkpoint_issue(alert, resumed["issue"], issue_out)
        return resumed
    bundle = validate_evidence(evidence, alert) if evidence is not None else collect(
        alert, settings, github=github, logging_session=logging_session,
    )
    event = bundle["event"]
    production_sha, release_sha = bundle["production_sha"], bundle["release_sha"]
    with tempfile.TemporaryDirectory(prefix="crashlytics-proposal-") as temporary:
        root = Path(temporary)
        production = root / "production"
        github.checkout(production_sha, production)
        release = None
        if release_sha == production_sha:
            release = production
        elif release_sha is not None:
            release = root / "release"
            github.checkout(release_sha, release)
        sources = RepositorySources(production, release)
        safe_event = scrub(event)
        safe_event["_source_revisions"] = {"production": production_sha, "release": release_sha,
                                            "release_mapping_confirmed": release_sha is not None}
        safe_alert = Alert.from_input(scrub(json.loads(alert.to_json())))
        proposal = analyze(
            model_session or requests.Session(), os.environ["CRASHLYTICS_OPENAI_API_KEY"],
            settings.model, safe_alert, safe_event, sources,
        )
        crashlytics_url = (
            f"https://console.firebase.google.com/project/{settings.project_id}/crashlytics/"
            f"app/android:{BUNDLE_ID}/issues/{alert.issue_id}"
        )
        issue = publish_issue(github, alert, proposal, run_url, crashlytics_url=crashlytics_url)
        _checkpoint_issue(alert, issue, issue_out)
        validate_proposal(proposal, production)
        return publish(
            github, alert, proposal, production_sha, run_url, crashlytics_url=crashlytics_url, issue=issue,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze one Crashlytics event and open paired fix PRs; never merge.")
    parser.add_argument("--alert", default=os.environ.get("CRASHLYTICS_ALERT"))
    evidence_args = parser.add_mutually_exclusive_group()
    evidence_args.add_argument("--evidence-out", type=Path)
    evidence_args.add_argument("--evidence-in", type=Path)
    parser.add_argument("--publication-out", type=Path)
    parser.add_argument("--issue-out", type=Path)
    args = parser.parse_args()
    if not args.alert:
        parser.error("--alert or CRASHLYTICS_ALERT is required")
    settings = load_settings()
    run_url = (
        f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
        if os.environ.get("GITHUB_RUN_ID") else ""
    )
    alert = Alert.from_input(args.alert)
    if args.evidence_out:
        seal(collect(alert, settings), args.evidence_out, purpose="evidence")
        print("Collected one occurrence for independent proposal and AVD jobs")
        return 0
    evidence = unseal(args.evidence_in, purpose="evidence") if args.evidence_in else None
    result = run(alert, settings, run_url=run_url, evidence=evidence, issue_out=args.issue_out)
    if args.publication_out:
        seal({"alert_identity": alert.identity, "publication": result}, args.publication_out, purpose="publication")
    print(json.dumps(result, ensure_ascii=False))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
            summary.write("## Crashlytics 수정 초안\n\n자동 머지는 사용하지 않습니다. 앱 CI에서 회귀 테스트 결과를 확인하세요.\n\n")
            for branch, pull in result["pull_requests"].items():
                summary.write(f"- {branch}: {pull['url']}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
