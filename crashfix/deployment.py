from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from .config import APP_REPOSITORY, AUTOMATION_REPOSITORY, BUNDLE_ID, load_settings
from .github import GitHub, app_client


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
    app = app_client(settings, APP_REPOSITORY, {"contents": "write", "pull_requests": "write", "issues": "write"})
    for branch in ("production", "develop"):
        app.rest("GET", f"/repos/{APP_REPOSITORY}/git/ref/heads/{branch}")
    automation = app_client(settings, AUTOMATION_REPOSITORY, {"actions": "write"})
    automation.rest("GET", f"/repos/{AUTOMATION_REPOSITORY}/actions/workflows/autofix.yml")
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
    print("GitHub repository access, workflow dispatch scope and Cloud Logging read permission verified")
    print("Crashlytics log entries available:", bool(response.json().get("entries")))
    project_number = settings.app_id.split(":")[1]
    releases = session.get(
        f"https://firebaseappdistribution.googleapis.com/v1/projects/{project_number}/apps/{settings.app_id}/releases",
        params={"pageSize": 1}, timeout=30,
    )
    if releases.status_code != 200:
        raise RuntimeError(f"Original APK read preflight failed (HTTP {releases.status_code})")
    print("App Distribution original binary read permission verified")


def retire_workflows() -> None:
    client = GitHub(AUTOMATION_REPOSITORY, os.environ["GH_TOKEN"], "github-actions[bot]")
    root = f"/repos/{AUTOMATION_REPOSITORY}/actions"
    old = {"investigate.yml", "control-crash-queues.yml", "verify-state-access.yml"}
    for page in range(1, 11):
        workflows = client.rest("GET", f"{root}/workflows?per_page=100&page={page}")["workflows"]
        for workflow in workflows:
            if workflow["path"].rsplit("/", 1)[-1] not in old:
                continue
            if workflow["state"] == "active":
                client.rest("PUT", f"{root}/workflows/{workflow['id']}/disable")
            for status in ("queued", "in_progress", "waiting", "pending"):
                runs = client.rest("GET", f"{root}/workflows/{workflow['id']}/runs?status={status}&per_page=100")
                for run in runs["workflow_runs"]:
                    client.rest("POST", f"{root}/runs/{run['id']}/cancel")
        if len(workflows) < 100:
            return
    raise RuntimeError("Workflow inventory exceeded pagination limit")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("prepare", "preflight", "retire-workflows"))
    operation = parser.parse_args().operation
    {"prepare": prepare, "preflight": preflight, "retire-workflows": retire_workflows}[operation]()


if __name__ == "__main__":
    main()
