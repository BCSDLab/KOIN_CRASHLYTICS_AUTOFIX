from __future__ import annotations

import os
import re
from dataclasses import dataclass

APP_REPOSITORY = "BCSDLab/KOIN_ANDROID"
AUTOMATION_REPOSITORY = "BCSDLab/KOIN_CRASHLYTICS_AUTOFIX"
_ENV_KEYS = {
    "CRASHLYTICS_PROJECT_ID", "CRASHLYTICS_APP_ID", "AUTOMATION_SERVICE_ACCOUNT",
    "CRASHLYTICS_AUTOFIX_BOT_LOGIN", "CRASHLYTICS_GITHUB_APP_ID",
    "CRASHLYTICS_GITHUB_INSTALLATION_ID", "OPENAI_MODEL",
}


def load_environment() -> None:
    for line in os.environ.get("CRASHLYTICS_ENV", "").splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            if key in _ENV_KEYS:
                os.environ[key] = value.strip()


@dataclass(frozen=True)
class Settings:
    project_id: str
    app_id: str
    service_account: str
    bot_login: str
    github_app_id: str
    installation_id: str
    model: str


def load_settings() -> Settings:
    load_environment()
    names = (
        "CRASHLYTICS_PROJECT_ID", "CRASHLYTICS_APP_ID", "AUTOMATION_SERVICE_ACCOUNT",
        "CRASHLYTICS_AUTOFIX_BOT_LOGIN", "CRASHLYTICS_GITHUB_APP_ID", "CRASHLYTICS_GITHUB_INSTALLATION_ID",
    )
    values = [os.environ.get(name, "").strip() for name in names]
    if not all(values):
        raise ValueError("Missing Crashlytics deployment configuration")
    project, app, account, bot, app_id, installation = values
    if not re.fullmatch(r"[a-z][a-z0-9-]{4,61}[a-z0-9]", project):
        raise ValueError("Invalid Google Cloud project")
    if not account.endswith(".iam.gserviceaccount.com") or not app_id.isdigit() or not installation.isdigit():
        raise ValueError("Invalid service account or GitHub App configuration")
    return Settings(project, app, account, bot, app_id, installation, os.environ.get("OPENAI_MODEL", "gpt-6.1-sol"))
