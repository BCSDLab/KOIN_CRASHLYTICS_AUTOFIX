"""Run-bound encrypted artifacts: this Actions repository is public."""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import tarfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .models import Alert

_MAX_BYTES = 32 * 1024 * 1024
_PURPOSES = {"evidence", "candidate", "issue", "publication", "reproduction", "device-logs", "replay-plan"}


def _cipher(purpose: str, run_id: str | None):
    run_id = run_id or os.environ.get("GITHUB_RUN_ID", "")
    key = os.environ.get("CRASHLYTICS_GITHUB_APP_PRIVATE_KEY", "")
    if purpose not in _PURPOSES or not re.fullmatch(r"[0-9]{1,24}", run_id) or not key:
        raise ValueError("Encrypted artifacts require a purpose, Actions run ID and App private key")
    derived = hashlib.sha256(b"crashfix-artifacts-v1\0" + key.encode()).digest()
    return AESGCM(derived), ("crashfix-artifacts-v1:" + purpose + ":" + run_id).encode()


def seal(value: dict, path: Path, *, purpose: str, run_id: str | None = None) -> None:
    content = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
    _seal_bytes(content, Path(path), purpose=purpose, run_id=run_id)


def _seal_bytes(content: bytes, path: Path, *, purpose: str, run_id: str | None = None):
    if len(content) > _MAX_BYTES:
        raise ValueError("Artifact exceeds the encrypted handoff limit")
    cipher, binding = _cipher(purpose, run_id)
    nonce = os.urandom(12)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"CFX1" + nonce + cipher.encrypt(nonce, content, binding))
    path.chmod(0o600)


def unseal(path: Path, *, purpose: str, run_id: str | None = None) -> dict:
    path = Path(path)
    if path.is_symlink() or path.stat().st_size > _MAX_BYTES + 32:
        raise ValueError("Invalid encrypted artifact")
    data = path.read_bytes()
    if len(data) < 32 or data[:4] != b"CFX1":
        raise ValueError("Invalid encrypted artifact")
    cipher, binding = _cipher(purpose, run_id)
    try:
        value = json.loads(cipher.decrypt(data[4:16], data[16:], binding))
    except Exception:
        raise ValueError("Encrypted artifact authentication failed") from None
    if not isinstance(value, dict):
        raise ValueError("Encrypted artifact must contain an object")
    return value


def validate_evidence(value: dict, alert: Alert | None = None) -> dict:
    if not isinstance(value, dict) or set(value) != {"alert", "event", "production_sha", "release_sha"}:
        raise ValueError("Invalid evidence handoff")
    recorded = Alert.from_input(value["alert"])
    if alert is not None and recorded != alert:
        raise ValueError("Evidence belongs to another alert")
    for key in ("production_sha", "release_sha"):
        if key == "release_sha" and value[key] is None:
            continue
        if not isinstance(value[key], str) or not re.fullmatch(r"[a-f0-9]{40}", value[key]):
            raise ValueError("Evidence source must be pinned to a commit")
    event = value["event"]
    if not isinstance(event, dict) or not isinstance(event.get("eventId"), str) or not event["eventId"]:
        raise ValueError("Missing individual occurrence")
    if (not isinstance(event.get("name"), str) or not isinstance(event.get("issue"), dict)
            or not isinstance(event.get("version"), dict)):
        raise ValueError("Invalid occurrence identity fields")
    name = event["name"].split("/")
    if (len(name) != 6 or name[0] != "projects" or name[2] != "apps" or name[3] != recorded.app_id
            or name[4] != "events" or not name[5]
            or event["issue"].get("id") != recorded.issue_id
            or event["version"].get("displayVersion") != recorded.app_version):
        raise ValueError("Evidence occurrence identity mismatch")
    return value


def seal_logs(directory: Path, destination: Path) -> None:
    """Never upload plaintext device logs, XML, screenshots, or signed APK URLs."""
    total = 0
    count = 0
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        if Path(directory).exists():
            for path in sorted(Path(directory).rglob("*")):
                if path.is_symlink():
                    raise ValueError("Device evidence cannot contain symlinks")
                if not path.is_file():
                    continue
                total += path.stat().st_size
                count += 1
                if total > _MAX_BYTES or count > 128:
                    raise ValueError("Device evidence archive exceeds limit")
                archive.add(path, arcname=path.relative_to(directory).as_posix(), recursive=False)
    _seal_bytes(stream.getvalue(), Path(destination), purpose="device-logs")
