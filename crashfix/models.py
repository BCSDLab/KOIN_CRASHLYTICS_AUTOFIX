from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone


def parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("A timezone is required")
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class Alert:
    issue_id: str
    app_id: str
    app_version: str
    alert_id: str
    received_at: str
    title: str
    subtitle: str
    kind: str

    @classmethod
    def from_input(cls, value: str | dict) -> Alert:
        data = json.loads(value) if isinstance(value, str) else value
        if not isinstance(data, dict) or set(data) != set(cls.__dataclass_fields__):
            raise ValueError("Invalid Crashlytics dispatch input")
        if any(not isinstance(item, str) or "\x00" in item for item in data.values()):
            raise ValueError("Invalid Crashlytics input field")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", data["issue_id"]):
            raise ValueError("Invalid Crashlytics issue id")
        if not re.fullmatch(r"[A-Za-z0-9:._-]{1,256}", data["app_id"]):
            raise ValueError("Invalid Firebase app id")
        for key, limit in (("app_version", 128), ("alert_id", 256), ("title", 2000), ("subtitle", 4000)):
            if len(data[key]) > limit or (key in {"app_version", "alert_id"} and not data[key].strip()):
                raise ValueError(f"Invalid Crashlytics {key}")
        if data["kind"] not in {"fatal", "nonfatal", "anr", "regression", "velocity"}:
            raise ValueError("Invalid Crashlytics alert type")
        parse_time(data["received_at"])
        return cls(**data)

    @property
    def identity(self) -> str:
        value = json.dumps([self.app_id, self.issue_id, self.app_version], separators=(",", ":"))
        return hashlib.sha256(value.encode()).hexdigest()

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False, separators=(",", ":"))
