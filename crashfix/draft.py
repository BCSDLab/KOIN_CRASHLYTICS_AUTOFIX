"""Candidate-only writes through the pinned shared file executor."""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

from .source import MAX_FILE_BYTES, MAX_READ_LINES, SourceError, _parts

_MAX_FILES = 16
_MAX_CONTENT_BYTES = 200_000
_MAX_EDIT_MATCH_BYTES = 256_000
_MAX_REQUEST_BYTES = 3_000_000
_MAX_RESPONSE_BYTES = 1_024
_TIMEOUT_SECONDS = 5
_EXECUTOR_PATH = Path(__file__).resolve().parents[1] / 'verify' / 'patch-tool.mjs'
_SHARED_MODULE = Path('packages/autofix/src/executor-model.mjs')
_PATH_PATTERN = re.compile(r'[A-Za-z0-9_./$()-]+')
_TOOL_FIELDS = {'Edit': {'path', 'oldText', 'newText'}, 'Write': {'path', 'content'}}
_EXECUTOR_ERRORS = {
    'match': 'Edit old text must occur exactly once',
    'size': 'Source edit exceeds text limit',
    'unavailable': 'Shared file executor is unavailable',
    'rejected': 'Shared file executor rejected the write',
}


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


def _harness_checkout() -> Path:
    path = Path(os.environ.get('CRASHLYTICS_HARNESS_PATH', ''))
    if not path.is_absolute():
        raise DraftError('CRASHLYTICS_HARNESS_PATH must be an absolute pinned checkout path')
    try:
        root = path.resolve(strict=True)
        module = root / _SHARED_MODULE
        if module.resolve(strict=True) == module and module.is_file():
            return root
    except (OSError, RuntimeError):
        pass
    raise DraftError('Pinned shared file executor was not found')


def _execute(root: Path, path: str, name: str, args: dict) -> None:
    request = json.dumps({'path': path, 'name': name, 'args': args}, ensure_ascii=False,
                         separators=(',', ':')).encode('utf-8')
    if len(request) > _MAX_REQUEST_BYTES:
        raise DraftError('Shared file executor request exceeds byte limit')
    harness = _harness_checkout()
    try:
        result = subprocess.run(
            ['node', str(_EXECUTOR_PATH), str(harness)], input=request, cwd=root,
            env={'PATH': os.environ.get('PATH', os.defpath)}, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=_TIMEOUT_SECONDS, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DraftError('Shared file executor did not finish') from exc
    if result.returncode or len(result.stdout) > _MAX_RESPONSE_BYTES:
        raise DraftError('Invalid shared file executor response')
    try:
        response = json.loads(result.stdout)
    except (ValueError, RecursionError) as exc:
        raise DraftError('Invalid shared file executor response') from exc
    if isinstance(response, dict):
        if set(response) == {'ok'} and response['ok'] is True:
            return
        if set(response) == {'error'} and isinstance(response['error'], str):
            raise DraftError(_EXECUTOR_ERRORS.get(response['error'], 'Invalid shared file executor response'))
    raise DraftError('Invalid shared file executor response')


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
        before = original if current is None else current.encode('utf-8')
        if name == 'Edit' and before is None:
            raise DraftError('Edit requires an existing source or draft test')
        # Node reads UTF-8 permissively; reject invalid bytes before it could replace them.
        if before is not None and current is None:
            _text(before, MAX_FILE_BYTES)

        # 실패한 쓰기가 이전 후보나 운영 스냅샷을 바꾸지 않도록 대상 파일만 별도로 준비한다.
        try:
            with tempfile.TemporaryDirectory(prefix='crashlytics-draft-') as directory:
                root = Path(directory)
                if before is not None:
                    target = root.joinpath(*parts)
                    target.parent.mkdir(parents=True)
                    target.write_bytes(before)
                _execute(root, path, name, args)
                after = _read_bytes(root, parts, _MAX_CONTENT_BYTES)
        except OSError as exc:
            raise DraftError('Could not prepare draft file') from exc

        content = _text(after, _MAX_CONTENT_BYTES)
        if not content.strip():
            raise DraftError('Empty draft content is not allowed')
        if after == before:
            return f'No change to {path}'
        if after == original:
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
