"""Explicit stage-only setup and native crash trigger; no fabricated export events."""
from __future__ import annotations

import argparse
import base64
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path

from .config import APP_REPOSITORY, AUTOMATION_REPOSITORY, BUNDLE_ID, load_settings
from .distribution import download_apk
from .github import app_client
from .reproduction import _launch, _log_lines, _run, _start, _stop, _tap_target

PROJECT = "kongjak-autofix-stage-a7c921"
APP = "1:121690764257:android:97e8f137f03bd16ee118a0"
NUMBER = "121690764257"
REPOSITORY = "kongwoojin/crashlytics-autofix-stage"
HOST = "kongwoojin/CRASHLYTICS_AUTOFIX"
PACKAGE = "in.koreatech.koin.autofixstage"


def guard(settings) -> None:
    if (settings.project_id, settings.app_id, APP_REPOSITORY, AUTOMATION_REPOSITORY, BUNDLE_ID) != (
            PROJECT, APP, REPOSITORY, HOST, PACKAGE):
        raise ValueError("Stage operation refused: project, app, repositories and package must all match the isolated sandbox")


def access(settings) -> None:
    guard(settings)
    app = app_client(settings, REPOSITORY, {"contents": "write", "issues": "write", "pull_requests": "write"})
    for branch in ("production", "develop"):
        app.rest("GET", f"/repos/{REPOSITORY}/git/ref/heads/{branch}")
    print("Real stage repository issue/PR access verified")
    host = app_client(settings, HOST, {"actions": "write"})
    host.rest("GET", f"/repos/{HOST}/actions/workflows/autofix.yml")
    print("Real stage host workflow dispatch scope verified")


def _session():
    import google.auth
    from google.auth.transport.requests import AuthorizedSession
    credentials, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    return AuthorizedSession(credentials)


def validate_client_config(content: bytes) -> None:
    value = json.loads(content)
    project = value.get("project_info", {})
    clients = value.get("client", [])
    if project.get("project_id") != PROJECT or project.get("project_number") != NUMBER:
        raise ValueError("Client configuration belongs to another Firebase project")
    if not any(client.get("client_info", {}).get("mobilesdk_app_id") == APP
               and client.get("client_info", {}).get("android_client_info", {}).get("package_name") == PACKAGE
               and any(key.get("current_key") for key in client.get("api_key", [])) for client in clients):
        raise ValueError("Real stage Android application configuration is required")


def configuration(destination: Path, settings, *, session=None) -> None:
    guard(settings)
    response = (session or _session()).get(
        f"https://firebase.googleapis.com/v1beta1/projects/{PROJECT}/androidApps/{APP}/config", timeout=30)
    if response.status_code != 200:
        raise RuntimeError(f"Stage Android configuration read failed (HTTP {response.status_code})")
    try:
        content = base64.b64decode(response.json()["configFileContents"], validate=True)
        validate_client_config(content)
    except (ValueError, TypeError, KeyError):
        raise ValueError("Stage Android configuration was invalid; contents omitted") from None
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(content)
    destination.chmod(0o600)
    print("Downloaded real SDK client configuration for the isolated stage app")


def upload(apk: Path, version: str, build: str, settings, *, session=None) -> None:
    guard(settings)
    http = session or _session()
    with apk.open("rb") as binary:
        response = http.post(
            f"https://firebaseappdistribution.googleapis.com/upload/v1/projects/{NUMBER}/apps/{APP}/releases:upload",
            headers={"Content-Type": "application/octet-stream", "X-Goog-Upload-Protocol": "raw",
                     "X-Goog-Upload-File-Name": "stage-original.apk"}, data=binary, timeout=180)
    if response.status_code != 200:
        raise RuntimeError(f"Original stage APK upload failed (HTTP {response.status_code})")
    operation = response.json()
    name = operation.get("name", "")
    if not re.fullmatch(rf"projects/{NUMBER}/apps/{re.escape(APP)}/releases/[A-Za-z0-9_-]+/operations/[A-Za-z0-9_-]+", name):
        raise ValueError("Unexpected stage upload operation resource")
    for _ in range(36):
        if operation.get("done"):
            if operation.get("error"):
                raise RuntimeError("Stage APK upload processing failed")
            release = operation.get("response", {}).get("release", {})
            if release.get("displayVersion") != version or release.get("buildVersion") != build:
                raise ValueError("Uploaded APK is not the requested original stage version/build")
            print("Original stage APK available:", version, build, release.get("name"))
            return
        time.sleep(5)
        response = http.get("https://firebaseappdistribution.googleapis.com/v1/" + name, timeout=30)
        if response.status_code != 200:
            raise RuntimeError(f"Stage APK processing read failed (HTTP {response.status_code})")
        operation = response.json()
    raise RuntimeError("Stage APK processing did not finish within its bounded wait")


def native_crash(apk: Path, output: Path, version: str, build: str, settings) -> None:
    guard(settings)
    output.mkdir(parents=True, exist_ok=True)
    adb = ["adb", "-s", "emulator-5554"]
    _run(adb + ["install", "--no-streaming", str(apk.absolute())], timeout=60)
    package = _run(adb + ["shell", "dumpsys", "package", PACKAGE])
    if (not re.search(r"\bversionCode=" + re.escape(build) + r"(?:\s|$)", package)
            or not re.search(r"^\s*versionName=" + re.escape(version) + r"\s*$", package, re.M)):
        raise ValueError("Installed stage version/build mismatch")
    _run(adb + ["shell", "am", "force-stop", PACKAGE])
    _run(adb + ["logcat", "-c"])
    started = datetime.now(timezone.utc).isoformat()
    with (output / "native-device.log").open("wb") as stream:
        capture = _start(adb + ["logcat", "-b", "main", "-b", "crash", "-v", "threadtime", "AndroidRuntime:E", "*:S"], stream)
        try:
            _launch(adb)
            pid = _run(adb + ["shell", "pidof", PACKAGE]).strip()
            if not pid.isdecimal():
                raise RuntimeError("Stage application did not launch")
            # A real UI control is observed before one tap; no shell-forced throw.
            target = None
            for attempt in range(12):
                _run(adb + ["shell", "uiautomator", "dump", "/sdcard/stage-window.xml"], timeout=8)
                xml = _run(adb + ["exec-out", "cat", "/sdcard/stage-window.xml"], limit=2_000_000)
                (output / "native-window.xml").write_text(xml)
                for label in ("Details", "상세보기"):
                    target = _tap_target(xml, {"attribute": "text", "value": label})
                    if target is not None:
                        break
                if target is not None:
                    break
                if attempt in (2, 5):
                    _run(adb + ["shell", "input", "swipe", "540", "1500", "540", "600", "300"])
                time.sleep(1)
            if target is None:
                raise RuntimeError("Stage Details control was not observed; no crash was triggered")
            time.sleep(5)
            _run(adb + ["shell", "screencap", "-p", "/sdcard/stage-ui.png"])
            _run(adb + ["pull", "/sdcard/stage-ui.png", str(output / "native-ui.png")])
            _run(adb + ["shell", "input", "tap", str(target[0]), str(target[1])])
            for _ in range(40):
                stream.flush()
                logs = (output / "native-device.log").read_text(errors="replace")
                messages = [message for process, tag, message in _log_lines(logs)
                            if process == int(pid) and tag == "AndroidRuntime"]
                if (f"Process: {PACKAGE}, PID: {pid}" in messages
                        and any("java.util.NoSuchElementException" in line for line in messages)
                        and any(PACKAGE + ".domain.PreviewLabelUseCase.invoke" in line for line in messages)):
                    break
                time.sleep(0.5)
            else:
                raise RuntimeError("The expected real stage fatal error was not observed")
            (output / "native-trigger.json").write_text(json.dumps({
                "status": "native_fatal_observed", "package": PACKAGE, "version": version,
                "build": build, "started_at": started, "pid": int(pid),
                "report_ingestion_verified": False,
            }, ensure_ascii=False))
            # Crashlytics sends the previous session on an actual new app run.
            _launch(adb)
            time.sleep(60)
            print("Observed one real stage fatal and relaunched for SDK upload; server ingestion is not yet claimed")
        finally:
            _stop(capture)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("check", "access", "configuration", "upload", "download", "native"))
    parser.add_argument("--path", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--version", default="1.0.5")
    parser.add_argument("--build", default="10005")
    args = parser.parse_args()
    settings = load_settings()
    guard(settings)
    if args.operation in {"configuration", "upload", "download", "native"} and args.path is None:
        parser.error("--path is required")
    if args.operation == "access":
        access(settings)
    elif args.operation == "configuration":
        configuration(args.path, settings)
    elif args.operation == "upload":
        upload(args.path, args.version, args.build, settings)
    elif args.operation == "download":
        download_apk(_session(), APP, {"version": {"displayVersion": args.version, "buildVersion": args.build}}, args.path)
    elif args.operation == "native":
        if args.output is None:
            parser.error("--output is required")
        native_crash(args.path, args.output, args.version, args.build, settings)
    else:
        print("Stage profile verified; production targets are not used")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
