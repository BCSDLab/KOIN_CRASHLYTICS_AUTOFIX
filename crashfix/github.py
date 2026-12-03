from __future__ import annotations

import os
import stat
import tempfile
import time
import zipfile
from pathlib import Path

import jwt
import requests


class GitHubError(RuntimeError):
    def __init__(self, status: int, operation: str):
        self.status = status
        super().__init__(f"GitHub {operation} failed (HTTP {status})")


def is_bot_commit(commit: dict, bot_login: str) -> bool:
    """GitHub may sign a bot-authored commit with its web-flow committer."""
    if not isinstance(commit, dict) or (commit.get("author") or {}).get("login") != bot_login:
        return False
    committer = (commit.get("committer") or {}).get("login")
    if committer == bot_login:
        return True
    verification = (commit.get("commit") or {}).get("verification") or {}
    return (committer == "web-flow" and verification.get("verified") is True
            and verification.get("reason") == "valid")


class GitHub:
    def __init__(self, repository: str, token: str, bot_login: str, session=None):
        self.repository = repository
        self.bot_login = bot_login
        self._session = session or requests.Session()
        self._headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                         "X-GitHub-Api-Version": "2022-11-28"}

    def rest(self, method: str, path: str, body=None):
        root = f"/repos/{self.repository}"
        if path != root and not path.startswith(root + "/"):
            raise ValueError("GitHub request outside the configured repository")
        if path.split("?", 1)[0].endswith("/merge") or (isinstance(body, dict) and {"auto_merge", "merge_method"} & body.keys()):
            raise ValueError("Automatic merge is disabled")
        response = self._session.request(method, "https://api.github.com" + path, headers=self._headers,
                                         json=body, timeout=60)
        if not 200 <= response.status_code < 300:
            raise GitHubError(response.status_code, method)
        return None if response.status_code == 204 else response.json()

    def checkout(self, sha: str, destination: Path) -> None:
        if len(sha) != 40 or any(char not in "0123456789abcdef" for char in sha):
            raise ValueError("Archive must be pinned to a commit")
        destination.mkdir(parents=True)
        response = self._session.get(
            f"https://api.github.com/repos/{self.repository}/zipball/{sha}",
            headers=self._headers, timeout=120, stream=True,
        )
        if response.status_code != 200:
            raise GitHubError(response.status_code, "archive download")
        with response, tempfile.TemporaryFile() as temporary:
            size = 0
            for chunk in response.iter_content(1024 * 1024):
                size += len(chunk)
                if size > 512 * 1024 * 1024:
                    raise ValueError("Repository archive exceeds limit")
                temporary.write(chunk)
            temporary.seek(0)
            with zipfile.ZipFile(temporary) as archive:
                extracted = 0
                for member in archive.infolist():
                    parts = Path(member.filename).parts
                    if len(parts) < 2:
                        continue
                    relative = Path(*parts[1:])
                    if member.filename.startswith("/") or ".." in parts or ".git" in parts:
                        raise ValueError("Unsafe archive path")
                    mode = member.external_attr >> 16
                    if stat.S_ISLNK(mode):
                        continue
                    target = destination / relative
                    if member.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                        continue
                    extracted += member.file_size
                    if extracted > 1024 * 1024 * 1024:
                        raise ValueError("Expanded repository archive exceeds limit")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with archive.open(member) as source, target.open("wb") as output:
                        while chunk := source.read(1024 * 1024):
                            output.write(chunk)
                    if mode & 0o111:
                        target.chmod(target.stat().st_mode | 0o111)


def app_client(settings, repository: str, permissions: dict[str, str], session=None) -> GitHub:
    http = session or requests.Session()
    key = os.environ.get("CRASHLYTICS_GITHUB_APP_PRIVATE_KEY", "")
    if not key:
        raise ValueError("Missing GitHub App private key")
    now = int(time.time())
    token = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": settings.github_app_id}, key, algorithm="RS256")
    response = http.post(
        f"https://api.github.com/app/installations/{settings.installation_id}/access_tokens",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
        json={"repositories": [repository.split("/", 1)[1]], "permissions": permissions}, timeout=30,
    )
    if response.status_code != 201:
        raise GitHubError(response.status_code, "installation token")
    value = response.json().get("token")
    if not isinstance(value, str) or not value:
        raise ValueError("GitHub did not return an installation token")
    return GitHub(repository, value, settings.bot_login, http)
