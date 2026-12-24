"""In-memory connectors for tests, the evaluation and development."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from typing import Any

from pydantic import TypeAdapter

from keyturn.diary import Diary
from keyturn.engine import Engine
from keyturn.leases import Lease, LeaseStore
from keyturn.models import Evidence, Finding, UtcDatetime
from keyturn.policy import Policy


class ReplaySource:
    """Serves recorded telemetry and findings. The query window includes both ends."""

    def __init__(self, telemetry: Iterable[Evidence], findings: Iterable[Finding] = (), name: str = "replay") -> None:
        self.name = name
        self._telemetry = list(telemetry)
        self._findings = list(findings)

    @classmethod
    def from_scenario(cls, scenario: dict[str, Any]) -> ReplaySource:
        return cls(
            [Evidence.model_validate(e) for e in scenario.get("telemetry", [])],
            [Finding.model_validate(f) for f in scenario.get("findings", [])],
        )

    def query(self, asset: str, signal: str, since: datetime, until: datetime) -> list[Evidence]:
        return [
            e for e in self._telemetry
            if e.asset == asset and e.signal == signal and since <= e.timestamp <= until
        ]

    def get(self, evidence_id: str) -> Evidence | None:
        return next((e for e in self._telemetry if e.evidence_id == evidence_id), None)

    def findings(self, incident_id: str) -> list[Finding]:
        return [f for f in self._findings if f.incident_id == incident_id]


class RecordingSink:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    def execute(self, action: str, args: dict) -> dict:
        self.calls.append((action, args))
        return {"status": "ok"}


class RecordingAlertSink:
    def __init__(self) -> None:
        self.alerts: list[tuple[str, dict]] = []

    def raise_alert(self, kind: str, detail: dict) -> None:
        self.alerts.append((kind, detail))


def replay_engine(scenario: dict[str, Any], policy: Policy, diary: Diary) -> Engine:
    """Wire an engine to one scenario: its telemetry, its lease and its frozen clock."""
    now = TypeAdapter(UtcDatetime).validate_python(scenario["now"])
    leases = LeaseStore()
    leases.grant(Lease.model_validate(scenario["lease"]))
    sink = RecordingSink()
    return Engine(policy, leases, [ReplaySource.from_scenario(scenario)], {name: sink for name in policy.actions},
                  RecordingAlertSink(), diary, clock=lambda: now)
