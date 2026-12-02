"""Read an original APK, never rebuild or substitute the current app for a crash."""
from __future__ import annotations

import hashlib
import re
import zipfile
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import requests


class DistributionError(RuntimeError):
    pass


class ApkUnavailable(DistributionError):
    pass


def _download_url(value: str) -> str:
    try:
        url = urlsplit(value)
        safe = (url.scheme == "https" and url.hostname in {
            "firebaseappdistribution.googleapis.com", "storage.googleapis.com",
            "firebasestorage.googleapis.com",
        } and url.port in (None, 443) and url.username is None and url.password is None and not url.fragment)
    except (ValueError, TypeError):
        safe = False
    if not safe:
        raise DistributionError("Untrusted App Distribution binary URL")
    return value


def _download(session, url: str, destination: Path) -> str:
    for _ in range(6):
        response = session.get(_download_url(url), stream=True, allow_redirects=False, timeout=120)
        with response:
            if response.status_code in (301, 302, 303, 307, 308):
                url = urljoin(url, response.headers.get("Location", ""))
                _download_url(url)
                continue
            if response.status_code != 200:
                raise DistributionError(f"APK download failed (HTTP {response.status_code})")
            digest = hashlib.sha256()
            size = 0
            with destination.open("wb") as output:
                for chunk in response.iter_content(1024 * 1024):
                    size += len(chunk)
                    if size > 512 * 1024 * 1024:
                        raise DistributionError("APK exceeds size limit")
                    digest.update(chunk)
                    output.write(chunk)
            return digest.hexdigest()
    raise DistributionError("APK redirect limit exceeded")


def download_apk(session, app_id: str, event: dict, destination: Path, *, download_session=None) -> dict:
    match = re.fullmatch(r"1:([0-9]+):android:[a-zA-Z0-9]+", app_id)
    version = event.get("version", {})
    if not isinstance(version, dict):
        raise DistributionError("Invalid Android version identity")
    display, build = version.get("displayVersion"), version.get("buildVersion")
    if not match or not isinstance(display, str) or not display:
        raise DistributionError("Invalid Android app/version identity")
    if not isinstance(build, str) or not re.fullmatch(r"[0-9]{1,12}", build):
        raise ApkUnavailable("The original build code is required; never substitute a different build")
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    endpoint = f"https://firebaseappdistribution.googleapis.com/v1/projects/{match[1]}/apps/{app_id}/releases"
    page_token = ""
    seen = set()
    candidates = 0
    aab_seen = False
    for _ in range(20):
        params = {"pageSize": 100, "orderBy": "createTime desc"}
        if page_token:
            params["pageToken"] = page_token
        response = session.get(endpoint, params=params, timeout=30)
        if response.status_code != 200:
            raise DistributionError(f"App Distribution release read failed (HTTP {response.status_code})")
        data = response.json()
        releases = data.get("releases", [])
        if not isinstance(releases, list):
            raise DistributionError("Malformed App Distribution release list")
        for release in releases:
            if (not isinstance(release, dict) or release.get("displayVersion") != display
                    or (build is not None and release.get("buildVersion") != build)):
                continue
            candidates += 1
            if candidates > 5:
                raise ApkUnavailable("Too many matching binaries; no original APK was established")
            # Signed URLs are never sent the service account's OAuth Authorization header.
            try:
                digest = _download(download_session or requests.Session(), release.get("binaryDownloadUri"), destination)
            except DistributionError:
                raise
            except Exception:
                raise DistributionError("APK download transport failed; signed URL omitted") from None
            try:
                with zipfile.ZipFile(destination) as archive:
                    files = set(archive.namelist())
            except (OSError, zipfile.BadZipFile):
                raise DistributionError("Downloaded release is not a valid Android archive") from None
            if "AndroidManifest.xml" not in files:
                aab_seen |= "base/manifest/AndroidManifest.xml" in files
                destination.unlink()
                continue
            name = release.get("name", "")
            if not re.fullmatch(rf"projects/{match[1]}/apps/{re.escape(app_id)}/releases/[A-Za-z0-9_-]+", name):
                raise DistributionError("Release resource identity mismatch")
            return {"resource": name, "sha256": digest, "displayVersion": display,
                    "buildVersion": release.get("buildVersion"), "original_apk": True}
        page_token = data.get("nextPageToken", "")
        if not isinstance(page_token, str):
            raise DistributionError("Malformed App Distribution pagination")
        if not page_token:
            reason = ("Only AAB binaries are available; re-signing a rebuilt APK cannot establish original-build reproduction"
                      if aab_seen else "No original APK matches the reported version/build in App Distribution")
            raise ApkUnavailable(reason)
        if page_token in seen:
            raise DistributionError("App Distribution repeated its page token")
        seen.add(page_token)
    raise ApkUnavailable("Original APK search exceeded the release pagination limit")
