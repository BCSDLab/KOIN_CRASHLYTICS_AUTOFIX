"""Prepare a patch-only verifier handoff and gate publication on independent proof."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path

from .analysis import AnalysisError, patch_module, validate_proposal
from .config import APP_REPOSITORY
from .handoff import unseal
from .models import Alert

_SHA = re.compile(r"[0-9a-f]{40}")
_IDENTIFIER = r"[A-Za-z_$][\w$]*"
_CLASS = re.compile(rf"{_IDENTIFIER}(?:\.{_IDENTIFIER})+", re.ASCII)
_BASELINE_CLASS = re.compile(rf"{_IDENTIFIER}(?:\.{_IDENTIFIER})*", re.ASCII)
_EXCLUSIONS = {"original-apk-avd-replay", "full-android-build"}
_NO_BASELINE = "no-existing-behavior-tests:"
_BUDGET = json.loads(Path(__file__).with_name("verification-budget.json").read_text(encoding="utf-8"))


def manifest_digest(manifest):
    canonical = json.dumps(sorted(manifest, key=lambda item: item["path"]),
                           separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def verification_request(candidate: dict, repository: str) -> dict:
    if (not isinstance(candidate, dict) or set(candidate) != {"alert_identity", "base_sha", "proposal"}
            or repository != "BCSDLab/KOIN_ANDROID"
            or not isinstance(candidate["base_sha"], str) or not _SHA.fullmatch(candidate["base_sha"])):
        raise ValueError("Invalid candidate source binding")
    try:
        proposal = validate_proposal(candidate["proposal"])
    except AnalysisError as error:
        raise ValueError("Invalid candidate proposal") from error
    contents = {item["path"]: item["content"] for item in proposal["files"]}
    manifest = [{"path": path, "sha256": hashlib.sha256(contents[path].encode()).hexdigest()}
                for path in sorted(contents)]
    tests = []
    classes = set()
    for test in proposal["regression_tests"]:
        text = contents[test["path"]]
        package = re.search(r"^\s*package\s+([\w`]+(?:\s*\.\s*[\w`]+)*)", text, re.MULTILINE)
        name = re.search(r"^\s*(?:(?:public|internal|private|protected|open|final|abstract)\s+)*class\s+([A-Za-z_][A-Za-z0-9_]*)", text, re.MULTILINE)
        prefix = re.sub(r"[\s`]", "", package[1]) + "." if package else ""
        class_name = prefix + name[1] if name else ""
        if not _CLASS.fullmatch(class_name):
            raise ValueError("Missing qualified regression class")
        key = (patch_module(test["path"]), class_name)
        if key in classes:
            raise ValueError("Duplicate regression class within one module")
        classes.add(key)
        tests.append({"path": test["path"], "className": class_name})
    return {"source": "crashlytics", "repository": repository, "baseSha": candidate["base_sha"],
            "manifest": manifest, "regression_tests": tests}


def verified_candidate(candidate: dict, repository: str, path: str | Path) -> dict:
    request = verification_request(candidate, repository)
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 128 * 1024:
        raise ValueError("Missing or invalid independent verifier proof")
    proof = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(proof, dict)
            or set(proof) != {"state", "baseSha", "headSha", "manifestSha256", "passedChecks", "unverifiedChecks"}
            or proof["state"] != "passed" or proof["baseSha"] != request["baseSha"]
            or not isinstance(proof["headSha"], str) or not _SHA.fullmatch(proof["headSha"])
            or proof["headSha"] == proof["baseSha"]
            or proof["manifestSha256"] != manifest_digest(request["manifest"])):
        raise ValueError("Independent verifier proof does not pass for the candidate")
    # headSha names a verifier-local object; publication is bound by base and content, not that object ID.
    for key in ("passedChecks", "unverifiedChecks"):
        checks = proof[key]
        if (not isinstance(checks, list) or any(not isinstance(check, str)
                or not re.fullmatch(r"[A-Za-z0-9_$.:/ -]{1,200}", check) for check in checks)
                or len(set(checks)) != len(checks)):
            raise ValueError("Malformed independent verifier checks")
    passed = set(proof["passedChecks"])
    unverified = set(proof["unverifiedChecks"])
    modules = {patch_module(item["path"]) for item in request["manifest"]}
    regressions = {patch_module(test["path"]) + ":" + test["className"]
                   for test in request["regression_tests"]}
    required = {"relevant-static-build", *("base-fail-fixed-pass:" + name for name in regressions)}
    preserved = {check.removeprefix("preserved-behavior:") for check in passed
                 if check.startswith("preserved-behavior:")}
    preserved_modules = {name.partition(":")[0] for name in preserved}
    no_baseline = {check.removeprefix(_NO_BASELINE) for check in unverified if check.startswith(_NO_BASELINE)}
    if (not required.issubset(passed) or preserved_modules | no_baseline != modules
            or preserved_modules & no_baseline
            or any(name in regressions or not _BASELINE_CLASS.fullmatch(name.partition(":")[2]) for name in preserved)
            or passed != required | {"preserved-behavior:" + name for name in preserved}
            or not _EXCLUSIONS.issubset(unverified) or passed & unverified
            or "independent-verifier" in unverified):
        raise ValueError("Independent verifier proof lacks required executed checks")
    return proof


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("prepare",))
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    alert = Alert.from_input(os.environ["CRASHLYTICS_ALERT"])
    candidate = unseal(args.candidate, purpose="candidate")
    if candidate.get("alert_identity") != alert.identity:
        raise ValueError("Candidate belongs to another alert")
    request = verification_request(candidate, APP_REPOSITORY)
    with args.output.open("x", encoding="utf-8") as stream:
        os.fchmod(stream.fileno(), 0o600)
        json.dump({"request": request, "files": candidate["proposal"]["files"]}, stream, separators=(",", ":"))
    if os.environ.get("GITHUB_OUTPUT"):
        regression_modules = {patch_module(test["path"]) for test in request["regression_tests"]}
        changed_modules = {patch_module(item["path"]) for item in request["manifest"]}
        cleanup = _BUDGET["cleanup_seconds"]
        seconds = (
            2 * len(regression_modules) * (_BUDGET["regression_seconds"] + cleanup)
            + 2 * len(changed_modules) * (_BUDGET["baseline_seconds"] + cleanup)
            + _BUDGET["build_seconds"] + cleanup + _BUDGET["verification_overhead_seconds"]
        )
        prepare_seconds = _BUDGET["prepare_seconds"] + cleanup + _BUDGET["prepare_overhead_seconds"]
        prepare_minutes = (prepare_seconds + 59) // 60
        available_minutes = _BUDGET["job_minutes"] - prepare_minutes - _BUDGET["job_overhead_minutes"]
        if available_minutes <= 0:
            raise ValueError("Verification job has no time left after preparation")
        minutes = min((seconds + 59) // 60, available_minutes)
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
            stream.write(
                f"base={request['baseSha']}\nprepare_minutes={prepare_minutes}\nverification_minutes={minutes}\n"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
