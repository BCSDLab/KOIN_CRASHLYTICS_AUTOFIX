"""Run-scoped Worker transport. Secrets never travel in dispatch inputs or JSON."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

import requests


class HarnessError(RuntimeError):
    pass


def canonical_identity(alert, settings):
    return f"crashlytics/{settings.project_id}/{alert.app_id}/{alert.issue_id}"


def manifest_digest(manifest):
    return hashlib.sha256(json.dumps(sorted(manifest, key=lambda x: x["path"]), separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


class Worker:
    def __init__(self, alert, settings, *, session=None):
        self.alert = alert
        self.identity = canonical_identity(alert, settings)
        self.run_id = os.environ.get("HARNESS_RUN_ID", "")
        self.origin = os.environ.get("HARNESS_WORKER_ORIGIN", "").rstrip("/")
        self.secret = os.environ.get("HARNESS_CALLBACK_SECRET", "")
        self.session = session or requests.Session()
        self.enabled = bool(self.run_id)
        if not self.enabled:
            return
        parsed = urlsplit(self.origin)
        if (not re.fullmatch(r"wf-[a-f0-9]{64}", self.run_id) or parsed.scheme != "https"
                or not parsed.hostname or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment or not self.secret):
            raise HarnessError("Invalid trusted Worker configuration")
        run, attempt, sha = (os.environ.get(key, "") for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA"))
        if (not re.fullmatch(r"[0-9]{1,24}", run) or not re.fullmatch(r"[1-9][0-9]{0,8}", attempt)
                or not re.fullmatch(r"[a-f0-9]{40}", sha)):
            raise HarnessError("Invalid delegated GitHub run")
        self.binding = {"version": 1, "source": "crashlytics", "identity": self.identity,
                        "githubRunId": run, "githubRunAttempt": int(attempt), "githubHeadSha": sha}

    def request(self, method, phase, payload=None):
        if not self.enabled:
            return None
        if phase not in {"evidence", "publication", "verification", "failure"} or method != "POST":
            raise HarnessError("Invalid workflow callback phase")
        path = f"/workflow/runs/{self.run_id}/{phase}"
        body = json.dumps({**payload, **self.binding}, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
        timestamp = str(int(time.time()))
        signed = timestamp.encode() + b"." + method.encode() + b"." + path.encode() + b"." + body
        headers = {"X-Koin-Timestamp": timestamp, "X-Koin-Signature": hmac.new(self.secret.encode(), signed, hashlib.sha256).hexdigest(),
                   "Content-Type": "application/json", "X-Koin-GitHub-Run-Id": self.binding["githubRunId"],
                   "X-Koin-GitHub-Run-Attempt": str(self.binding["githubRunAttempt"]), "X-Koin-GitHub-Head-Sha": self.binding["githubHeadSha"]}
        try:
            response = self.session.request(method, self.origin + path, data=body, headers=headers, timeout=30, allow_redirects=False)
            if response.status_code != 200 or len(response.content) > 2 * 1024 * 1024:
                raise HarnessError("Worker callback rejected")
            value = response.json()
            if (not isinstance(value, dict) or "error" in value or value.get("version") != 1
                    or value.get("status") not in {"recorded", "duplicate"}
                    or value.get("runId") != self.run_id or value.get("phase") != phase):
                raise HarnessError("Invalid Worker response")
            return value
        except (requests.RequestException, ValueError):
            raise HarnessError("Worker request failed") from None

    def record_evidence(self, bundle, artifact: Path):
        if not self.enabled:
            return
        event = bundle["event"]
        self.request("POST", "evidence", {"appVersion": self.alert.app_version, "sourceSha": None,
            "occurredAt": event.get("eventTime"),
            "nativeEventId": event.get("eventId"), "evidenceSha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
            "contextSha256": hashlib.sha256(json.dumps(bundle, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()})

    def publication(self, result):
        if not self.enabled:
            return
        self.request("POST", "publication", {"branch": result["branch"],
            "baseSha": result["base_sha"], "headSha": result["head_sha"], "manifestSha256": result["manifest_sha256"],
            "pullRequests": [{"number": pr["number"], "base": base} for base, pr in result["pull_requests"].items()]})

    def verification(self, proof):
        self.request("POST", "verification", {"status": proof["state"], "baseSha": proof["baseSha"],
            "headSha": proof["headSha"], "manifestSha256": proof["manifestSha256"],
            "passedChecks": proof["passedChecks"], "unverifiedChecks": proof["unverifiedChecks"]})
