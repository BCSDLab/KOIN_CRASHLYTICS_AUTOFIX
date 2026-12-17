"""Signed Cloud Function ingress and read-only shared-harness cutover checks."""
from __future__ import annotations

import hashlib
import hmac
import os
import time
from urllib.parse import urlsplit

import requests

from .config import APP_REPOSITORY, AUTOMATION_REPOSITORY


class ForwardingError(RuntimeError):
    pass


def harness_origin() -> str:
    value = os.environ.get("AUTOFIX_HARNESS_ORIGIN", "").rstrip("/")
    try:
        url = urlsplit(value)
        valid = (url.scheme == "https" and url.hostname and url.port in (None, 443)
                 and not url.username and not url.password and not url.path
                 and not url.query and not url.fragment and not any(char.isspace() for char in value))
    except ValueError:
        valid = False
    if not valid:
        raise ForwardingError("A trusted HTTPS AUTOFIX_HARNESS_ORIGIN is required")
    return value


def _request(method: str, path: str, body: bytes, expected_status: int, session=None):
    origin = harness_origin()
    secret = os.environ.get("CRASHLYTICS_FORWARD_SECRET", "")
    if not 32 <= len(secret) <= 512 or any(char.isspace() for char in secret):
        raise ForwardingError("A dedicated CRASHLYTICS_FORWARD_SECRET is required")
    timestamp = str(int(time.time()))
    signature = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    headers = {"X-Koin-Timestamp": timestamp, "X-Koin-Signature": signature,
               "Accept": "application/json"}
    if method == "POST":
        headers["Content-Type"] = "application/json"
    try:
        response = (session or requests).request(
            method, origin + path, data=body, headers=headers,
            timeout=20, allow_redirects=False,
        )
    except requests.RequestException:
        raise ForwardingError("Shared harness transport failed") from None
    if response.status_code != expected_status:
        raise ForwardingError(f"Shared harness refused the request (HTTP {response.status_code})")
    return response


def forward_alert(alert, *, session=None) -> None:
    _request("POST", "/webhooks/crashlytics", alert.to_json().encode(), 202, session)


def preflight(settings, *, session=None) -> dict:
    response = _request("GET", "/webhooks/crashlytics/preflight", b"", 200, session)
    try:
        binding = response.json()
    except ValueError:
        raise ForwardingError("Shared harness returned invalid preflight JSON") from None
    expected = {
        "configured": True, "source": "crashlytics", "project": settings.project_id,
        "firebaseApp": settings.app_id, "repository": APP_REPOSITORY,
        "baseBranch": "production", "targetBranches": ["develop"],
        "workflowRepository": AUTOMATION_REPOSITORY, "workflowFile": "autofix.yml",
    }
    if not isinstance(binding, dict) or any(binding.get(key) != value for key, value in expected.items()):
        raise ForwardingError("Shared harness capture or publication policy mismatch")
    return binding
