"""Apply bounded edits only to candidate text, never to the production snapshot."""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from .source import MAX_FILE_BYTES, MAX_READ_LINES, SourceError, _parts

_MAX_FILES = 16
_MAX_CONTENT_BYTES = 200_000
_MAX_EDIT_MATCH_BYTES = 256_000
_PATH_PATTERN = re.compile(r'[A-Za-z0-9_./$()-]+')
_TOOL_FIELDS = {'Edit': {'path', 'oldText', 'newText'}, 'Write': {'path', 'content'}}


class DraftError(ValueError):
    """An invalid or unsuccessful candidate file operation."""


def _safe_path(path: str) -> tuple[str, ...]:
    from .analysis import AnalysisError, validate_path

    if not isinstance(path, str) or len(path) > 4095 or not _PATH_PATTERN.fullmatch(path):
        raise DraftError('Invalid source path')
    try:
        validate_path(path)
        return _parts(path)
    except (AnalysisError, SourceError) as exc:
        raise DraftError(str(exc)) from exc


def _text(content: bytes, limit: int) -> str:
    if len(content) > limit or b'\x00' in content:
        raise DraftError('Source edit exceeds text limit or contains NUL')
    try:
        return content.decode('utf-8')
    except UnicodeError as exc:
        raise DraftError('Source must be UTF-8 text') from exc


def _validate_text(value: str, limit: int) -> None:
    if not isinstance(value, str) or len(value) > limit or '\x00' in value:
        raise DraftError('Invalid tool text')
    try:
        if len(value.encode('utf-8')) > limit:
            raise DraftError('Tool text exceeds byte limit')
    except UnicodeError as exc:
        raise DraftError('Tool text must be UTF-8') from exc


def _read_bytes(root: Path, parts: tuple[str, ...], limit: int, *, missing_ok: bool = False) -> bytes | None:
    directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = None
    try:
        descriptor = os.open(root, directory)
        try:
            for part in parts[:-1]:
                child = os.open(part, directory, dir_fd=descriptor)
                os.close(descriptor)
                descriptor = child
            child = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
        except FileNotFoundError:
            if missing_ok:
                return None
            raise
        os.close(descriptor)
        descriptor = child
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > limit:
            raise DraftError('Source must be a bounded regular file')
        with os.fdopen(descriptor, 'rb') as stream:
            descriptor = None
            content = stream.read(limit + 1)
        if len(content) > limit:
            raise DraftError('Source exceeds byte limit')
        return content
    except OSError as exc:
        raise DraftError('Source is inaccessible or contains a symlink') from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)


class DraftWorkspace:
    """Keep accepted candidate text separate from the immutable production snapshot."""

    def __init__(self, production: Path):
        self._production = production.absolute()
        self._edits: dict[str, str] = {}

    def __enter__(self) -> DraftWorkspace:
        return self

    def __exit__(self, *_exc) -> None:
        self._edits.clear()

    def apply(self, name: str, args: dict) -> str:
        from .analysis import _is_test

        if not isinstance(name, str) or name not in _TOOL_FIELDS:
            raise DraftError('Unsupported draft tool')
        if not isinstance(args, dict) or set(args) != _TOOL_FIELDS[name]:
            raise DraftError('Unexpected tool input fields')
        path = args['path']
        parts = _safe_path(path)
        if name == 'Write':
            _validate_text(args['content'], _MAX_CONTENT_BYTES)
            if not args['content'].strip():
                raise DraftError('Empty draft content is not allowed')
        else:
            _validate_text(args['oldText'], _MAX_EDIT_MATCH_BYTES)
            _validate_text(args['newText'], _MAX_CONTENT_BYTES)
            if not args['oldText']:
                raise DraftError('Edit requires nonempty old text')

        original = _read_bytes(self._production, parts, MAX_FILE_BYTES, missing_ok=True)
        if original is None and not _is_test(path):
            raise DraftError('Production edits must target existing source')
        current = self._edits.get(path)
        if name == 'Edit' and current is None and original is not None and len(original) > _MAX_EDIT_MATCH_BYTES:
            raise DraftError('Edit requires bounded regular source')
        base = None if original is None else _text(original, MAX_FILE_BYTES)
        before = base if current is None else current
        if name == 'Edit':
            if before is None:
                raise DraftError('Edit requires an existing source or draft test')
            old = args['oldText']
            at = before.find(old)
            if at < 0 or before.find(old, at + len(old)) >= 0:
                raise DraftError('Edit old text must occur exactly once')
            content = before[:at] + args['newText'] + before[at + len(old):]
            _validate_text(content, _MAX_CONTENT_BYTES)
        else:
            content = args['content']
        if not content.strip():
            raise DraftError('Empty draft content is not allowed')
        if content == before:
            return f'No change to {path}'
        if content == base:
            del self._edits[path]
            return f'Reverted {path}'
        if current is None and len(self._edits) >= _MAX_FILES:
            raise DraftError('Draft file count exceeds 16')
        self._edits[path] = content
        return f'Updated {path}'

    def has_edit(self, path: str) -> bool:
        return isinstance(path, str) and path in self._edits

    def read(self, path: str, start: int, end: int) -> str:
        if (isinstance(start, bool) or isinstance(end, bool)
                or not isinstance(start, int) or not isinstance(end, int)
                or start < 1 or end < start or end - start + 1 > MAX_READ_LINES):
            raise DraftError('Read requires positive ordered line bounds, at most 240 lines')
        if not self.has_edit(path):
            raise DraftError('No draft for source path')
        lines = self._edits[path].splitlines()
        if start > len(lines):
            raise DraftError('Start line is outside the source file')
        return '\n'.join(f'{number}: {lines[number - 1]}' for number in range(start, min(end, len(lines)) + 1))

    def collect(self) -> list[dict[str, str]]:
        return [{'path': path, 'content': self._edits[path]} for path in sorted(self._edits)]
