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
from .draft import DraftWorkspace
from .evidence import fetch_event
from .github import GitHubError, app_client
from .models import Alert
from .publish import publish
from .source import RepositorySources
from .handoff import seal, unseal, validate_evidence
from .harness import Worker
from .verification import verified_candidate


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


def prepare_candidate(alert: Alert, settings, *, github=None, logging_session=None, model_session=None, evidence=None) -> dict:
    if alert.app_id != settings.app_id:
        raise ValueError("Alert does not belong to the configured Firebase app")
    github = github or app_client(settings, APP_REPOSITORY, {"contents": "read"})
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
        with DraftWorkspace(production) as draft:
            report = analyze(
                model_session or requests.Session(), os.environ["CRASHLYTICS_OPENAI_API_KEY"],
                settings.model, safe_alert, safe_event, sources, draft,
            )
            proposal = {**report, "files": draft.collect()}
        validate_proposal(proposal, production)
        return {"alert_identity": alert.identity, "base_sha": production_sha, "proposal": proposal}


def publish_candidate(alert, settings, candidate, proof_path, run_url, *, worker, github=None):
    if alert.app_id != settings.app_id or candidate.get("alert_identity") != alert.identity:
        raise ValueError("Candidate belongs to another alert")
    proof = verified_candidate(candidate, APP_REPOSITORY, proof_path)
    worker.verification(proof)
    github = github or app_client(settings, APP_REPOSITORY, {"contents": "write", "pull_requests": "write"})
    crashlytics_url = (
        f"https://console.firebase.google.com/project/{settings.project_id}/crashlytics/"
        f"app/android:{BUNDLE_ID}/issues/{alert.issue_id}"
    )
    result = publish(github, alert, candidate["proposal"], candidate["base_sha"], proof, run_url,
                     crashlytics_url=crashlytics_url)
    worker.publication(result)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect, draft or publish an independently verified Crashlytics fix.")
    parser.add_argument("--alert", default=os.environ.get("CRASHLYTICS_ALERT"))
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--evidence-out", type=Path)
    mode.add_argument("--candidate-out", type=Path)
    mode.add_argument("--candidate-in", type=Path)
    parser.add_argument("--evidence-in", type=Path)
    parser.add_argument("--proof-in", type=Path)
    args = parser.parse_args()
    if not args.alert:
        parser.error("--alert or CRASHLYTICS_ALERT is required")
    if bool(args.evidence_in) != bool(args.candidate_out) or bool(args.proof_in) != bool(args.candidate_in):
        parser.error("Candidate preparation requires --evidence-in; publication requires --proof-in")
    settings = load_settings()
    run_url = (
        f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
        if os.environ.get("GITHUB_RUN_ID") else ""
    )
    alert = Alert.from_input(args.alert)
    worker = Worker(alert, settings)
    if args.evidence_out:
        try:
            if args.evidence_out.exists():
                bundle = validate_evidence(unseal(args.evidence_out, purpose="evidence"), alert)
            else:
                bundle = collect(alert, settings)
                seal(bundle, args.evidence_out, purpose="evidence")
            worker.record_evidence(bundle, args.evidence_out)
        except Exception:
            worker.request("POST", "failure", {"code": "evidence-failed"})
            raise
        print("Collected one occurrence for independent jobs")
        return 0
    if args.candidate_out:
        try:
            evidence = unseal(args.evidence_in, purpose="evidence")
            candidate = prepare_candidate(alert, settings, evidence=evidence)
            seal(candidate, args.candidate_out, purpose="candidate")
        except Exception:
            worker.request("POST", "failure", {"code": "analysis-failed"})
            raise
        return 0
    candidate = unseal(args.candidate_in, purpose="candidate")
    result = publish_candidate(alert, settings, candidate, args.proof_in, run_url, worker=worker)
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
