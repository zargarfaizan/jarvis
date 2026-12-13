"""Append-only JSON Lines log of what Jarvis decided and did.

One line per event: authorization decisions, engagement changes, every
container started (with its full command), AI requests (sizes and hashes,
never content), report writes and stops. Text is redacted before writing.
No usernames or hostnames are recorded.
"""

from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path

from jarvis.redact import redact

LOG_NAME = "audit-log.jsonl"


def _clean(value):
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    return value


class AuditLog:
    def __init__(self, path: Path):
        self.path = Path(path)

    @classmethod
    def in_workdir(cls, workdir: Path) -> "AuditLog":
        return cls(Path(workdir) / LOG_NAME)

    def write(self, event: str, **fields) -> dict:
        entry = {"time": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                 "event": event, **_clean(fields)}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(entry, sort_keys=False, default=str)
        # O_APPEND keeps concurrent writers from interleaving within a line.
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, (line + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        return entry

    def read(self) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return out


class NullLog(AuditLog):
    """For code paths and tests that don't keep a log."""

    def __init__(self):
        super().__init__(Path(os.devnull))
        self.entries: list[dict] = []

    def write(self, event: str, **fields) -> dict:
        entry = {"event": event, **_clean(fields)}
        self.entries.append(entry)
        return entry

    def read(self) -> list[dict]:
        return list(self.entries)
