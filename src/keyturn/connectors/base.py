"""Interfaces between the engine and the outside world."""

from __future__ import annotations

from datetime import datetime
from typing import Protocol

from keyturn.models import Evidence, Finding


class WitnessSource(Protocol):
    name: str

    def query(self, asset: str, signal: str, since: datetime, until: datetime) -> list[Evidence]: ...

    def get(self, evidence_id: str) -> Evidence | None: ...

    def findings(self, incident_id: str) -> list[Finding]: ...


class ActionSink(Protocol):
    def execute(self, action: str, args: dict) -> dict: ...


class AlertSink(Protocol):
    def raise_alert(self, kind: str, detail: dict) -> None: ...
