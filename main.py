from __future__ import annotations

from datetime import datetime, timezone
import os

from firebase_functions import alerts_fn, options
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
    github.rest(
        "POST", f"/repos/{AUTOMATION_REPOSITORY}/actions/workflows/autofix.yml/dispatches",
        {"ref": "main", "inputs": {"alert": alert.to_json()}},
    )
    print(f"Dispatched Crashlytics issue {alert.issue_id} to GitHub Actions")


@alerts_fn.on_alert_published(alert_type=alerts_fn.AlertType.CRASHLYTICS_NEW_FATAL_ISSUE, **_TRIGGER)
def crashlyticsNewFatal(event: alerts_fn.OnAlertPublishedEvent) -> None:
    dispatch_alert(event, "fatal")


@alerts_fn.on_alert_published(alert_type=alerts_fn.AlertType.CRASHLYTICS_NEW_NONFATAL_ISSUE, **_TRIGGER)
def crashlyticsNewNonfatal(event: alerts_fn.OnAlertPublishedEvent) -> None:
    dispatch_alert(event, "nonfatal")


@alerts_fn.on_alert_published(alert_type=alerts_fn.AlertType.CRASHLYTICS_NEW_ANR_ISSUE, **_TRIGGER)
def crashlyticsNewAnr(event: alerts_fn.OnAlertPublishedEvent) -> None:
    dispatch_alert(event, "anr")


@alerts_fn.on_alert_published(alert_type=alerts_fn.AlertType.CRASHLYTICS_REGRESSION, **_TRIGGER)
def crashlyticsRegression(event: alerts_fn.OnAlertPublishedEvent) -> None:
    dispatch_alert(event, "regression")


@alerts_fn.on_alert_published(alert_type=alerts_fn.AlertType.CRASHLYTICS_VELOCITY, **_TRIGGER)
def crashlyticsVelocity(event: alerts_fn.OnAlertPublishedEvent) -> None:
    dispatch_alert(event, "velocity")
