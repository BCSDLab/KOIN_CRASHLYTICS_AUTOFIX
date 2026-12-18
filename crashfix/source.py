"""Bounded, read-only source tools over trusted immutable repository snapshots."""
from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path, PurePosixPath

MAX_FILE_BYTES = 512 * 1024
MAX_READ_LINES = 240
MAX_OUTPUT_CHARS = 64 * 1024
MAX_WALK_ENTRIES = 40_000
MAX_FILES = 20_000
MAX_SEARCH_BYTES = 8 * 1024 * 1024
MAX_SEARCH_RESULTS = 80
MAX_TRACE_CONTEXTS = 40
MAX_TRACE_LOOKUPS = 80
MAX_TRACE_CHARS = 120_000
MAX_TRACE_READ_BYTES = 16 * 1024 * 1024
MAX_CANDIDATES = 8
_TEXT_SUFFIXES = frozenset({
    ".kt", ".kts", ".java", ".py", ".js", ".ts", ".tsx", ".jsx", ".json",
    ".xml", ".toml", ".yml", ".yaml", ".gradle", ".properties", ".md", ".txt",
    ".pro", ".rules", ".sh", ".groovy", ".cfg", ".ini", ".html", ".css",
    ".sql", ".dart", ".swift", ".c", ".cc", ".h", ".cpp", ".hpp", ".proto", ".lock",
})
_TEXT_NAMES = frozenset({"Dockerfile", "LICENSE", "Makefile", "gradlew", ".gitignore", ".editorconfig"})
_PRIVATE_PARTS = frozenset({
    ".git", ".hg", ".svn", ".ssh", ".aws", ".azure", ".gcloud", ".config",
    ".kube", ".gnupg", ".docker", "credentials", "secrets", "node_modules",
    ".gradle", ".idea", ".venv", "venv", "__pycache__",
})
_PRIVATE_NAMES = frozenset({
    ".env", ".netrc", ".npmrc", ".pypirc", "credentials", "secrets",
    "key.properties", "local.properties", "gradle.properties", "google-services.json",
    "googleservice-info.plist", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
})
_PRIVATE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore")
_PACKAGE = re.compile(r"^\s*package\s+([\w`]+(?:\s*\.\s*[\w`]+)*)", re.MULTILINE)
_DECLARATION = re.compile(r"\b(?:class|interface|object|record|enum)\s+([\w`]+)")
_TRACE_NOTES = {
    "source_bytes_exhausted": "Source candidate byte budget exhausted; matching is incomplete.",
    "source_ambiguous": "Multiple package/symbol-compatible files remain; source-set/module ambiguity is unresolved.",
    "filename_unconfirmed": "Filename-only matching is unconfirmed without a qualified deobfuscated package/symbol.",
    "source_missing": "No compatible Kotlin/Java source found; missing/generated/obfuscated or external source remains possible.",
    "candidate_limit": f"Only the first {MAX_CANDIDATES} ambiguous source candidates have context.",
    "lookup_limit": "Source context/lookup limit reached; inspect this frame with read/search tools if needed.",
    "release_unavailable": "Release source is unavailable for this frame; current candidates are unconfirmed, not release line mappings.",
    "invalid_release_line": "Reported frame line is absent or outside this release file; no exact line mapping was made.",
    "current_unconfirmed": "Current symbol context is not a confirmed occurrence line.",
}


class SourceError(ValueError):
    """Unsafe, inaccessible, unsupported, or oversized source access."""


def model_event(event: dict, trace: dict) -> dict:
    """Reference canonical trace frames without changing the native occurrence."""
    frames = trace.get("frames", [])
    indices = {origin: index for index, entry in enumerate(frames)
               for origin in entry.get("origins", [])}
    if not indices:
        return event
    result = dict(event)
    blame = indices.get("blameFrame")
    if blame is not None and frames[blame]["frame"] == event.get("blameFrame"):
        result["blameFrame"] = {"$frame_ref": blame}
    for collection in ("exceptions", "threads", "errors"):
        groups = event.get(collection)
        if not isinstance(groups, list):
            continue
        projected = []
        for group_index, group in enumerate(groups):
            values = group.get("frames") if isinstance(group, dict) else None
            references = []
            if isinstance(values, list) and values:
                for frame_index, value in enumerate(values):
                    index = indices.get(f"{collection}[{group_index}].frames[{frame_index}]")
                    if index is None or frames[index]["frame"] != value:
                        break
                    references.append(index)
                else:
                    projected.append({**group, "frames": {"$frame_refs": references}})
                    continue
            projected.append(group)
        result[collection] = projected
    return result


def _parts(path: str) -> tuple[str, ...]:
    if (not isinstance(path, str) or not path or "\\" in path or ":" in path
            or any(ord(char) < 32 for char in path)):
        raise SourceError("Expected a safe relative repository path")
    parts = tuple(path.split("/"))
    if any(part in {"", ".", ".."} for part in parts) or PurePosixPath(path).is_absolute():
        raise SourceError("Expected a safe relative repository path")
    for part in parts:
        lowered = part.lower()
        if (lowered in _PRIVATE_PARTS or lowered in _PRIVATE_NAMES
                or lowered.startswith((".env.", "credentials.", "secrets.", "service-account", "service_account"))
                or lowered.endswith(_PRIVATE_SUFFIXES)
                or (part.startswith(".") and part not in {".github", ".maestro", ".gitignore", ".editorconfig"})):
            raise SourceError("Private or unsupported repository path")
    return parts


def _text_path(path: str) -> bool:
    try:
        parts = _parts(path)
    except SourceError:
        return False
    name = parts[-1]
    return name in _TEXT_NAMES or PurePosixPath(name).suffix.lower() in _TEXT_SUFFIXES


def _package(text: str) -> str | None:
    match = _PACKAGE.search(text)
    return re.sub(r"[\s`]", "", match.group(1)) if match else None


def _line_number(value) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str) and len(value) <= 19 and value.isascii() and value.isdigit():
        number = int(value)
        return number if 0 < number < 2**63 else None
    return None


def _symbol(frame: dict) -> str:
    value = frame.get("symbol")
    return value.replace("`", "").strip() if isinstance(value, str) else ""


def _symbol_lines(text: str, symbol: str) -> list[int]:
    """Locations of declarations, never a claim that a current line was crashed."""
    method = symbol.split("(", 1)[0].rsplit(".", 1)[-1].split("$", 1)[0]
    owner = symbol.split("(", 1)[0].split(".")[-2:-1]
    owner = owner[0].split("$", 1)[0] if owner else ""
    found = []
    method_pattern = re.compile(r"\b" + re.escape(method) + r"\s*\(") if method and method not in {"<init>", "<clinit>"} else None
    for number, line in enumerate(text.splitlines(), 1):
        if method_pattern and method_pattern.search(line):
            # Declaration-like Kotlin/Java lines; call sites are supplied by search().
            if re.search(r"\bfun\b|\b(?:public|private|protected|static|final|synchronized)\b", line):
                found.append(number)
        if owner and any(match.group(1).strip("`") == owner for match in _DECLARATION.finditer(line)):
            found.append(number)
    return list(dict.fromkeys(found))[:4]


class RepositorySources:
    """Expose no shell, environment, git internals, private files, or symlinks.

    Roots are immutable plain snapshots supplied by the caller. Bounds may make
    searches incomplete; literal search returns at most 80 hits over 8 MiB of text.
    """

    def __init__(self, production: Path, release: Path | None):
        self._roots = {}
        for name, root in (("production", production), ("release", release)):
            if root is None:
                continue
            candidate = Path(root).absolute()
            if candidate.is_symlink() or not candidate.is_dir():
                raise SourceError(f"{name} must be a plain snapshot directory")
            self._roots[name] = candidate
        self._paths: dict[str, list[str]] = {}
        self._walk_limited: dict[str, bool] = {}
        self.production = self._roots["production"]
        self.release = self._roots.get("release")

    def _root(self, checkout: str) -> Path:
        if checkout not in {"production", "release"} or checkout not in self._roots:
            raise SourceError("Unknown or unavailable checkout")
        return self._roots[checkout]

    def _load(self, checkout: str, path: str, *, byte_budget: list[int] | None = None) -> str:
        parts = _parts(path)
        if not _text_path(path):
            raise SourceError("Only repository text/code/build/documentation files are readable")
        root = self._root(checkout)
        descriptor = None
        try:
            descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            for part in parts[:-1]:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
                os.close(descriptor)
                descriptor = child
            child = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_FILE_BYTES:
                raise SourceError("Source must be a bounded regular text file")
            if byte_budget is not None and metadata.st_size > byte_budget[0]:
                raise SourceError("Source exceeds the remaining search/trace byte budget")
            with os.fdopen(descriptor, "rb") as stream:
                descriptor = None
                read_limit = MAX_FILE_BYTES + 1 if byte_budget is None else min(MAX_FILE_BYTES + 1, byte_budget[0])
                content = stream.read(read_limit)
            if byte_budget is not None:
                byte_budget[0] -= len(content)
            if len(content) > MAX_FILE_BYTES or b"\x00" in content:
                raise SourceError("Source must be a bounded regular text file")
            return content.decode("utf-8")
        except (OSError, UnicodeError) as exc:
            raise SourceError("Source is inaccessible, non-UTF8, or contains a symlink") from exc
        finally:
            if descriptor is not None:
                os.close(descriptor)

    def _files(self, checkout: str) -> list[str]:
        root = self._root(checkout)
        if checkout in self._paths:
            return self._paths[checkout]
        found = []
        count = 0
        limited = False
        # os.walk never follows directory symlinks; _load additionally rejects
        # symlinks at every component using openat/O_NOFOLLOW to avoid TOCTOU.
        for directory, directories, files in os.walk(root, followlinks=False):
            relative = Path(directory).relative_to(root)
            count += len(directories) + len(files)
            if count > MAX_WALK_ENTRIES:
                limited = True
                break
            safe_directories = []
            for name in sorted(directories):
                path = (relative / name).as_posix()
                try:
                    _parts(path)
                except SourceError:
                    continue
                if len((relative / name).parts) <= 32 and not (Path(directory) / name).is_symlink():
                    safe_directories.append(name)
            directories[:] = safe_directories
            for name in sorted(files):
                path = (relative / name).as_posix()
                if _text_path(path) and not (Path(directory) / name).is_symlink():
                    found.append(path)
                    if len(found) >= MAX_FILES:
                        limited = True
                        break
            if limited:
                break
        self._paths[checkout] = sorted(found)
        self._walk_limited[checkout] = limited
        return self._paths[checkout]

    def list_files(self, checkout: str) -> list[str]:
        """Return at most 2,000 safe paths; use literal search for specific callers."""
        return self._files(checkout)[:2000]

    def read(self, checkout: str, path: str, start: int = 1, end: int = 240, *,
             max_output_chars: int | None = MAX_OUTPUT_CHARS) -> str:
        if (isinstance(start, bool) or isinstance(end, bool)
                or not isinstance(start, int) or not isinstance(end, int)
                or start < 1 or end < start or end - start + 1 > MAX_READ_LINES):
            raise SourceError("Read requires positive ordered line bounds, at most 240 lines")
        lines = self._load(checkout, path).splitlines()
        if start > len(lines):
            raise SourceError("Start line is outside the source file")
        result = "\n".join(f"{number}: {lines[number - 1]}" for number in range(start, min(end, len(lines)) + 1))
        if max_output_chars is not None and len(result) > max_output_chars:
            raise SourceError("Requested source exceeds the output bound; request fewer lines")
        return result

    def search(self, checkout: str, query: str) -> list[dict]:
        if not isinstance(query, str) or not query.strip() or len(query) > 256:
            raise SourceError("Search requires a nonempty literal query of at most 256 characters")
        matches = []
        byte_budget = [MAX_SEARCH_BYTES]
        for path in self._files(checkout):
            if byte_budget[0] <= 0:
                break
            try:
                text = self._load(checkout, path, byte_budget=byte_budget)
            except SourceError:
                continue
            for number, line in enumerate(text.splitlines(), 1):
                if query in line:
                    matches.append({"path": path, "line": number, "text": line[:500]})
                    if len(matches) >= MAX_SEARCH_RESULTS:
                        return matches
        return matches

    def _locate(self, checkout: str, frame: dict, byte_budget: list[int]) -> tuple[list[tuple[str, str, str | None]], list[str]]:
        symbol = _symbol(frame)
        filename = frame.get("file")
        filename = filename.replace("\\", "/") if isinstance(filename, str) else ""
        basename = filename.rsplit("/", 1)[-1]
        paths = self._files(checkout)
        if basename.endswith((".kt", ".java")):
            candidates = [path for path in paths if PurePosixPath(path).name == basename]
            if "/" in filename:
                suffix_matches = [path for path in candidates if filename.endswith("/" + path) or path == filename or path.endswith("/" + filename)]
                if suffix_matches:
                    candidates = suffix_matches
        else:
            owner_parts = symbol.split("(", 1)[0].split(".")[:-1]
            stems = {part.split("$", 1)[0] for part in owner_parts if part and part[0].isupper()}
            stems |= {stem[:-2] for stem in tuple(stems) if stem.endswith("Kt")}
            candidates = [path for path in paths if PurePosixPath(path).suffix in {".kt", ".java"} and PurePosixPath(path).stem in stems]
        found = []
        notes = []
        for path in candidates:
            if byte_budget[0] <= 0:
                notes.append("source_bytes_exhausted")
                break
            try:
                text = self._load(checkout, path, byte_budget=byte_budget)
            except SourceError:
                continue
            package = _package(text)
            if "." in symbol:
                if package and not symbol.startswith(package + "."):
                    continue
                qualified_owner = symbol[len(package) + 1:] if package else symbol
                owner = qualified_owner.split(".", 1)[0].split("$", 1)[0]
                stem = PurePosixPath(path).stem
                declarations = {match.group(1).strip("`") for match in _DECLARATION.finditer(text)}
                jvm_name = re.search(r'@file:JvmName\("([^"]+)"\)', text)
                if path.endswith(".kt"):
                    declarations.add(stem + "Kt")
                if jvm_name:
                    declarations.add(jvm_name.group(1))
                if owner not in declarations:
                    continue
            found.append((path, text, package))
        if len(found) > 1:
            notes.append("source_ambiguous")
        if found and "." not in symbol:
            notes.append("filename_unconfirmed")
        if not found:
            notes.append("source_missing")
        if len(found) > MAX_CANDIDATES:
            notes.append("candidate_limit")
        return found[:MAX_CANDIDATES], notes

    @staticmethod
    def _context(text: str, line: int | None) -> str:
        lines = text.splitlines()
        if not lines:
            return ""
        start, end = (max(1, line - 5), min(len(lines), line + 5)) if line else (1, min(30, len(lines)))
        context = "\n".join(f"{number}: {lines[number - 1]}" for number in range(start, end + 1))
        if len(context) > MAX_OUTPUT_CHARS:
            return ""
        return context

    @staticmethod
    def _current_line(release_text: str, current_text: str, line: int | None) -> tuple[int | None, str]:
        if line is None:
            return None, "no_valid_release_line"
        if release_text == current_text:
            return line, "identical_snapshot_file"
        before, current = release_text.splitlines(), current_text.splitlines()
        start, end = max(0, line - 3), min(len(before), line + 2)
        anchor = before[start:end]
        # One repeated/blank line cannot establish a reliable cross-version map.
        if len(anchor) >= 3 and any(value.strip() for value in anchor):
            positions = [index for index in range(len(current) - len(anchor) + 1)
                         if current[index:index + len(anchor)] == anchor]
            if len(positions) == 1:
                return positions[0] + line - start, "unique_unchanged_release_context"
        return None, "changed_source_no_frame_line_mapping"

    def trace(self, event: dict) -> dict:
        if not isinstance(event, dict):
            raise SourceError("Expected an individual Crashlytics event")
        records = []
        if isinstance(event.get("blameFrame"), dict):
            records.append(("blameFrame", event["blameFrame"], True))
        for collection in ("exceptions", "threads", "errors"):
            groups = event.get(collection, [])
            if not isinstance(groups, list):
                continue
            for group_index, group in enumerate(groups):
                if not isinstance(group, dict) or not isinstance(group.get("frames", []), list):
                    continue
                for frame_index, frame in enumerate(group.get("frames", [])):
                    if isinstance(frame, dict):
                        records.append((f"{collection}[{group_index}].frames[{frame_index}]", frame, group.get("blamed") is True))
        records.sort(key=lambda record: (
            0 if record[0] == "blameFrame" else 1 if record[1].get("blamed") is True else 2 if record[1].get("owner") == "DEVELOPER" else 3 if record[2] else 4
        ))
        has_release = "release" in self._roots
        checkout = "release" if has_release else "production"
        notes = [
            "Blamed/developer frames are investigative leads, not proof of root cause; construction/recording frames may only report another defect.",
            "All exception/thread/error frames remain in the event evidence; source context is bounded and ambiguity is not resolved by guessing.",
        ]
        if not has_release:
            notes.append("No release snapshot is available: production source is unconfirmed and reported frame line numbers are not applied to it.")
        frames = []
        by_frame = {}
        note_definitions = {}
        contextualized = 0
        lookups = 0
        context_chars = 0
        byte_budget = [MAX_TRACE_READ_BYTES]

        def add_notes(target: dict, codes: list[str]) -> None:
            for code in codes:
                note_definitions[code] = _TRACE_NOTES[code]
                if code not in target["notes"]:
                    target["notes"].append(code)

        def context(text: str, line: int | None) -> str:
            nonlocal context_chars
            result = self._context(text, line)
            if context_chars + len(result) > MAX_TRACE_CHARS:
                if not any("context character limit" in note for note in notes):
                    notes.append("Source context character limit reached; use bounded read/search for further investigation.")
                return ""
            context_chars += len(result)
            return result

        for origin, frame, _ in records:
            # Only exact JSON frame data coalesces; ownership, blame, line types,
            # and any additional crash facts remain distinct.
            key = json.dumps(frame, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            if key in by_frame:
                by_frame[key]["origins"].append(origin)
                continue
            entry = {"origins": [origin], "frame": frame, "candidates": [], "notes": []}
            by_frame[key] = entry
            frames.append(entry)
            if contextualized >= MAX_TRACE_CONTEXTS or lookups >= MAX_TRACE_LOOKUPS:
                add_notes(entry, ["lookup_limit"])
                continue
            lookups += 1
            located, location_notes = self._locate(checkout, frame, byte_budget)
            add_notes(entry, location_notes)
            if not located and has_release:
                current, current_notes = self._locate("production", frame, byte_budget)
                add_notes(entry, ["release_unavailable"])
                located = current
                add_notes(entry, current_notes)
                frame_checkout = "production"
            else:
                frame_checkout = checkout
            if located:
                contextualized += 1
            reported = _line_number(frame.get("line"))
            for path, text, package in located:
                valid = reported is not None and reported <= len(text.splitlines())
                line = reported if frame_checkout == "release" and valid else None
                symbol_lines = _symbol_lines(text, _symbol(frame))
                candidate = {"checkout": frame_checkout, "path": path, "package": package,
                             "reported_line": reported, "line": line,
                             "line_mapping": "release_frame_line" if line else "unconfirmed_symbol_context",
                             "symbol_locations": symbol_lines,
                             "context": context(text, line or (symbol_lines[0] if symbol_lines else None)),
                             "notes": []}
                if not valid and frame_checkout == "release":
                    add_notes(candidate, ["invalid_release_line"])
                if frame_checkout == "production":
                    add_notes(candidate, ["current_unconfirmed"])
                if frame_checkout == "release":
                    counterparts, counterpart_notes = self._locate("production", frame, byte_budget)
                    candidate["production_counterparts"] = []
                    add_notes(candidate, counterpart_notes)
                    for current_path, current_text, current_package in counterparts:
                        current_line, mapping = self._current_line(text, current_text, line)
                        current_symbols = _symbol_lines(current_text, _symbol(frame))
                        candidate["production_counterparts"].append({
                            "checkout": "production", "path": current_path, "package": current_package,
                            "line": current_line, "line_mapping": mapping,
                            "symbol_locations": current_symbols,
                            "context": context(current_text, current_line or (current_symbols[0] if current_symbols else None)),
                        })
                entry["candidates"].append(candidate)
        for name in self._roots:
            self._files(name)
            if self._walk_limited[name]:
                notes.append(f"{name} file enumeration reached its safety bound; source search is incomplete.")
        return {"checkouts": {"production": "production", "release": "release" if has_release else None},
                "frames": frames, "notes": notes, "note_definitions": note_definitions,
                "limits": {"contextualized_frames": contextualized, "max_contextualized_frames": MAX_TRACE_CONTEXTS,
                           "max_frame_lookups": MAX_TRACE_LOOKUPS, "max_context_characters": MAX_TRACE_CHARS,
                           "max_trace_read_bytes": MAX_TRACE_READ_BYTES,
                           "max_candidates_per_frame": MAX_CANDIDATES, "search_results": MAX_SEARCH_RESULTS,
                           "search_bytes": MAX_SEARCH_BYTES}}
