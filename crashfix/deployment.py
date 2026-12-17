from __future__ import annotations

import argparse
import os
from pathlib import Path

from .config import APP_REPOSITORY, AUTOMATION_REPOSITORY, BUNDLE_ID, load_settings
from .github import app_client


def prepare() -> None:
    settings = load_settings()
    values = {
        "CRASHLYTICS_PROJECT_ID": settings.project_id,
        "CRASHLYTICS_APP_ID": settings.app_id,
        "AUTOMATION_SERVICE_ACCOUNT": settings.service_account,
        "CRASHLYTICS_AUTOFIX_BOT_LOGIN": settings.bot_login,
        "CRASHLYTICS_GITHUB_APP_ID": settings.github_app_id,
        "CRASHLYTICS_GITHUB_INSTALLATION_ID": settings.installation_id,
        "OPENAI_MODEL": settings.model,
        "AUTOFIX_GITHUB_REPOSITORY": APP_REPOSITORY,
        "CRASHLYTICS_AUTOMATION_REPOSITORY": AUTOMATION_REPOSITORY,
        "CRASHLYTICS_BUNDLE_ID": BUNDLE_ID,
    }
    Path(f".env.{settings.project_id}").write_text(
        "".join(f"{key}={value}\n" for key, value in values.items()), encoding="utf-8",
    )
    with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf-8") as output:
        output.write(f"GOOGLE_CLOUD_PROJECT={settings.project_id}\n")
        output.write(f"AUTOMATION_SERVICE_ACCOUNT={settings.service_account}\n")


def preflight() -> None:
    import google.auth
    from google.auth.transport.requests import AuthorizedSession
    settings = load_settings()
    app = app_client(settings, APP_REPOSITORY, {"contents": "write", "pull_requests": "write"})
    for branch in ("production", "develop"):
        app.rest("GET", f"/repos/{APP_REPOSITORY}/git/ref/heads/{branch}")
    automation = app_client(settings, AUTOMATION_REPOSITORY, {"actions": "write"})
    workflow_path = ".github/workflows/autofix.yml"
    workflow = automation.rest("GET", f"/repos/{AUTOMATION_REPOSITORY}/actions/workflows/autofix.yml")
    if workflow.get("path") != workflow_path or workflow.get("state") != "active":
        raise RuntimeError("Standalone autofix workflow is not active")
    credentials, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    session = AuthorizedSession(credentials)
    response = session.post(
        "https://logging.googleapis.com/v2/entries:list",
        json={"resourceNames": [f"projects/{settings.project_id}"], "pageSize": 1,
              "filter": f'logName="projects/{settings.project_id}/logs/firebasecrashlytics.googleapis.com%2Fevents"'},
        timeout=30,
    )
    if response.status_code != 200:
        raise RuntimeError(f"Cloud Logging read preflight failed (HTTP {response.status_code})")
    print("Standalone workflow, Android repository access and Cloud Logging read permission verified")
    print("Crashlytics log entries available:", bool(response.json().get("entries")))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("prepare", "preflight"))
    operation = parser.parse_args().operation
    {"prepare": prepare, "preflight": preflight}[operation]()


if __name__ == "__main__":
    main()
