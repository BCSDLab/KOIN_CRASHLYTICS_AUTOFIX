from __future__ import annotations

from datetime import datetime, timezone
import os

from firebase_functions import options
from firebase_functions.alerts import crashlytics_fn
from firebase_functions.params import SecretParam

from crashfix.config import AUTOMATION_REPOSITORY, load_environment, load_settings
from crashfix.github import app_client
from crashfix.models import Alert

load_environment()
options.set_global_options(region="us-east1", max_instances=1, timeout_sec=60,
                           service_account=os.environ.get("AUTOMATION_SERVICE_ACCOUNT"))
_GITHUB_KEY = SecretParam("CRASHLYTICS_GITHUB_APP_PRIVATE_KEY")
_TRIGGER = {"secrets": [_GITHUB_KEY], "app_id": os.environ.get("CRASHLYTICS_APP_ID"), "retry": True}


def dispatch_alert(event, kind: str) -> None:
    settings = load_settings()
    if event.app_id != settings.app_id:
        return
    issue = event.data.payload.issue
    received = event.time
    if isinstance(received, datetime):
        received = received.astimezone(timezone.utc).isoformat()
    alert = Alert.from_input({
        "issue_id": issue.id, "app_id": event.app_id, "app_version": issue.app_version,
        "alert_id": event.id, "received_at": received, "title": issue.title,
        "subtitle": issue.subtitle, "kind": kind,
    })
    github = app_client(settings, AUTOMATION_REPOSITORY, {"actions": "write"})
    github.rest("POST", f"/repos/{AUTOMATION_REPOSITORY}/actions/workflows/autofix.yml/dispatches",
                {"ref": "main", "inputs": {"alert": alert.to_json()}})
    print(f"Dispatched Crashlytics issue {alert.issue_id} to GitHub Actions")


@crashlytics_fn.on_new_fatal_issue_published(**_TRIGGER)
def crashlyticsNewFatal(event: crashlytics_fn.CrashlyticsNewFatalIssueEvent) -> None:
    dispatch_alert(event, "fatal")


@crashlytics_fn.on_new_nonfatal_issue_published(**_TRIGGER)
def crashlyticsNewNonfatal(event: crashlytics_fn.CrashlyticsNewNonfatalIssueEvent) -> None:
    dispatch_alert(event, "nonfatal")


@crashlytics_fn.on_new_anr_issue_published(**_TRIGGER)
def crashlyticsNewAnr(event: crashlytics_fn.CrashlyticsNewAnrIssueEvent) -> None:
    dispatch_alert(event, "anr")


@crashlytics_fn.on_regression_alert_published(**_TRIGGER)
def crashlyticsRegression(event: crashlytics_fn.CrashlyticsRegressionAlertEvent) -> None:
    dispatch_alert(event, "regression")


@crashlytics_fn.on_velocity_alert_published(**_TRIGGER)
def crashlyticsVelocity(event: crashlytics_fn.CrashlyticsVelocityAlertEvent) -> None:
    dispatch_alert(event, "velocity")
