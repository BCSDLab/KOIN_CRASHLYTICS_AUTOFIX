import hashlib
import hmac
import json
from types import SimpleNamespace

import pytest
import requests

from crashfix import forwarding
from crashfix.config import APP_REPOSITORY, AUTOMATION_REPOSITORY
from crashfix.models import Alert


ORIGIN = "https://bcsd-error-automation.bcsdlab.workers.dev"
SECRET = "isolated-forward-secret-" + "a" * 32
ALERT = Alert("native-issue", "1:123:android:app", "5.2.5", "native-delivery",
              "2026-12-02T04:44:11Z", "오류", "비공개 원문", "nonfatal")
SETTINGS = SimpleNamespace(project_id="test-project", app_id=ALERT.app_id)


def binding():
    return {"configured": True, "source": "crashlytics", "project": SETTINGS.project_id,
            "firebaseApp": SETTINGS.app_id, "repository": APP_REPOSITORY,
            "baseBranch": "production", "targetBranches": ["develop"],
            "workflowRepository": AUTOMATION_REPOSITORY, "workflowFile": "autofix.yml"}


class Session:
    def __init__(self, status=202, payload=None):
        self.status, self.payload, self.calls = status, payload, []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return SimpleNamespace(status_code=self.status, json=lambda: self.payload)


@pytest.fixture(autouse=True)
def configuration(monkeypatch):
    monkeypatch.setenv("AUTOFIX_HARNESS_ORIGIN", ORIGIN)
    monkeypatch.setenv("CRASHLYTICS_FORWARD_SECRET", SECRET)
    monkeypatch.setattr(forwarding.time, "time", lambda: 1800000000)


def test_ingress_signs_exact_native_alert_bytes_without_leaking_a_credential():
    session = Session()
    forwarding.forward_alert(ALERT, session=session)
    method, url, options = session.calls[0]
    assert (method, url) == ("POST", ORIGIN + "/webhooks/crashlytics")
    assert json.loads(options["data"]) == json.loads(ALERT.to_json())
    stamp = options["headers"]["X-Koin-Timestamp"]
    expected = hmac.new(SECRET.encode(), stamp.encode() + b"." + options["data"], hashlib.sha256).hexdigest()
    assert options["headers"]["X-Koin-Signature"] == expected
    assert SECRET not in repr(session.calls)
    assert options["allow_redirects"] is False and options["timeout"] == 20


@pytest.mark.parametrize("status", [200, 204, 301, 403, 503])
def test_only_durable_acceptance_is_reported_without_retry_or_upstream_body(status):
    session = Session(status, {"secret": SECRET})
    with pytest.raises(forwarding.ForwardingError) as error:
        forwarding.forward_alert(ALERT, session=session)
    assert str(status) in str(error.value) and SECRET not in str(error.value)
    assert len(session.calls) == 1


@pytest.mark.parametrize("origin", ["", "http://example.test", "https://user:pass@example.test",
                                     "https://example.test/path", "https://example.test?token=x",
                                     "https://example.test#fragment", "https://example.test:8080",
                                     "https://example.test\n"])
def test_invalid_origin_is_rejected_before_any_credential_is_sent(monkeypatch, origin):
    monkeypatch.setenv("AUTOFIX_HARNESS_ORIGIN", origin)
    session = Session()
    with pytest.raises(forwarding.ForwardingError):
        forwarding.forward_alert(ALERT, session=session)
    assert not session.calls


def test_transport_error_does_not_echo_request_or_token():
    class FailedSession:
        def request(self, *_args, **_kwargs):
            raise requests.ConnectionError("unsafe diagnostic " + SECRET)
    with pytest.raises(forwarding.ForwardingError) as error:
        forwarding.forward_alert(ALERT, session=FailedSession())
    assert SECRET not in str(error.value)


@pytest.mark.parametrize("secret", ["", "short", "a" * 32 + "\n", "a" * 513])
def test_missing_or_invalid_forward_secret_never_reaches_network(monkeypatch, secret):
    monkeypatch.setenv("CRASHLYTICS_FORWARD_SECRET", secret)
    session = Session()
    with pytest.raises(forwarding.ForwardingError):
        forwarding.forward_alert(ALERT, session=session)
    assert not session.calls


def test_preflight_is_read_only_and_verifies_native_scope_and_develop_policy():
    session = Session(200, binding())
    assert forwarding.preflight(SETTINGS, session=session) == binding()
    method, url, options = session.calls[0]
    assert (method, url) == ("GET", ORIGIN + "/webhooks/crashlytics/preflight")
    assert options["data"] == b""
    assert options["headers"]["X-Koin-Signature"] == hmac.new(
        SECRET.encode(), b"1800000000.", hashlib.sha256).hexdigest()


@pytest.mark.parametrize("field,value", [("configured", False), ("project", "other-project"),
    ("firebaseApp", "other-app"), ("repository", "other/repo"), ("baseBranch", "main"),
    ("targetBranches", ["production", "develop"]), ("workflowRepository", "other/automation"),
    ("workflowFile", "crashlytics-autofix.yml")])
def test_cutover_rejects_wrong_scope_and_changed_publication_policy(field, value):
    payload = binding()
    payload[field] = value
    with pytest.raises(forwarding.ForwardingError, match="policy mismatch"):
        forwarding.preflight(SETTINGS, session=Session(200, payload))
