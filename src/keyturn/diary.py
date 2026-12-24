"""Append-only, hash-chained diary stored as JSON Lines.

The chain shows edits, reordering and removal inside the file. It cannot show
that records were cut from the *end*; that needs external anchoring, which is
out of scope for this version.
"""

from __future__ import annotations

import json
import os
import threading
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from keyturn.canonical import canonical_json, sha256_hex
from keyturn.models import utcnow

GENESIS_HASH = "0" * 64


def rfc3339(time: datetime) -> str:
    return time.isoformat().replace("+00:00", "Z")


class DiaryError(Exception):
    """An existing diary cannot be extended because its chain is broken."""


class VerifyResult(BaseModel):
    ok: bool
    records: int
    first_bad_line: int | None = None
    problem: str | None = None


class Diary:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        result, self._last_hash = _scan(self.path) if self.path.exists() else (None, GENESIS_HASH)
        if result is not None and not result.ok:
            raise DiaryError(f"{self.path}: line {result.first_bad_line}: {result.problem}")

    def append(self, record: dict[str, Any]) -> str:
        """Complete, hash and durably write one record. Returns its id."""
        with self._lock:
            body = {
                "record_id": str(uuid.uuid4()),
                "timestamp": rfc3339(utcnow()),
                **record,
                "prev_hash": self._last_hash,
            }
            body.pop("record_hash", None)
            if "duration_ms" in body:
                body["duration_ms"] = round(float(body["duration_ms"]), 3)
            record_hash = sha256_hex(canonical_json(body))
            line = canonical_json({**body, "record_hash": record_hash}) + b"\n"
            with self.path.open("ab") as file:
                file.write(line)
                file.flush()
                os.fsync(file.fileno())
            self._last_hash = record_hash
            return str(body["record_id"])

    @staticmethod
    def verify(path: str | Path) -> VerifyResult:
        return _scan(Path(path))[0]


def _scan(path: Path) -> tuple[VerifyResult, str]:
    """Check every line. Returns the result and the hash of the last good record."""
    previous, count = GENESIS_HASH, 0
    with path.open("rb") as file:
        for number, line in enumerate(file, start=1):
            problem, record_hash = _check_line(line, previous)
            if problem:
                return VerifyResult(ok=False, records=count, first_bad_line=number, problem=problem), previous
            previous, count = record_hash, number
    return VerifyResult(ok=True, records=count), previous


def _check_line(line: bytes, previous: str) -> tuple[str | None, str]:
    if not line.endswith(b"\n"):
        return "incomplete line", ""
    try:
        record = json.loads(line)
    except ValueError:
        return "not valid JSON", ""
    if not isinstance(record, dict) or "record_hash" not in record:
        return "not a diary record", ""
    if canonical_json(record) != line[:-1]:
        return "not in canonical form", ""
    record_hash = record.pop("record_hash")
    if sha256_hex(canonical_json(record)) != record_hash:
        return "record_hash does not match the content", ""
    if record.get("prev_hash") != previous:
        return "prev_hash does not match the previous record", ""
    return None, record_hash
