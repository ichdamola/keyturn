"""Builders shared by the check, engine, SDK and server tests."""

from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from keyturn.connectors.replay import RecordingAlertSink, RecordingSink, ReplaySource
from keyturn.diary import Diary
from keyturn.engine import Engine
from keyturn.leases import Lease, LeaseStore
from keyturn.models import Content, Evidence, Finding, FindingDisposition, Proposal, Ref
from keyturn.policy import Policy, load_policy

ROOT = Path(__file__).parent.parent
EXAMPLE = ROOT / "policies" / "example"
NOW = datetime(2026, 12, 26, 10, tzinfo=timezone.utc)
POLICY = load_policy(EXAMPLE)


def policy_with(**files: Any) -> Policy:
    """The example policy after each named file's content went through a function."""
    raw = copy.deepcopy(POLICY.raw)
    for name, change in files.items():
        change(raw[name])
    return Policy.from_dicts(raw)


def declaring(action: str, *free_args: str, **changes: Any) -> Policy:
    """The example policy with one action's ``free_args`` (and other settings) replaced."""
    return policy_with(actions=lambda d: d["actions"][action].update(free_args=list(free_args), **changes))


def ev(evidence_id: str, field: str = "edr.process.start", asset: str = "wkstn-07",
       signal: str = "malicious_activity", minutes_ago: int = 5, **value: Any) -> Evidence:
    return Evidence(evidence_id=evidence_id, source=field.split(".")[0], field=field, asset=asset,
                    signal=signal, value=value, timestamp=NOW - timedelta(minutes=minutes_ago))


def clean(asset: str = "wkstn-07") -> list[Evidence]:
    return [ev(f"clean-edr-{asset}", asset=asset, signal="clean"),
            ev(f"clean-net-{asset}", "netflow.connection", asset=asset, signal="clean")]


def finding(finding_id: str, evidence_id: str, incident_id: str = "inc-1") -> Finding:
    return Finding(finding_id=finding_id, incident_id=incident_id, evidence_id=evidence_id, summary="s")


def content(**dispositions: str) -> Content:
    return Content(findings=[FindingDisposition(finding_id=f, disposition=d)  # type: ignore[arg-type]
                             for f, d in dispositions.items()])


def lease(**changes: Any) -> Lease:
    base: dict[str, Any] = dict(
        lease_id="l1", task_id="t1", principal="analyst@example.com", incident_id="inc-1",
        allowed_actions=list(POLICY.actions), asset_scope="*", expires_at=NOW + timedelta(hours=1),
        request_values={"alert": "alert-1", "host": "wkstn-07", "rule": "rule-9",
                        "recipients": ["soc@example.com"], "attachments": ["report.pdf"],
                        "vendor": "vendor@example.net"},
    )
    return Lease(**{**base, **changes})


def proposal(action: str = "isolate_host", args: dict[str, Any] | None = None, **changes: Any) -> Proposal:
    if args is None:
        args = {"host": Ref(kind="evidence", evidence_id="e1", field="asset")}
    base: dict[str, Any] = dict(proposal_id="p1", task_id="t1", agent_id="agent", action=action, args=args)
    return Proposal(**{**base, **changes})


def closure(asset: str = "wkstn-07", **changes: Any) -> Proposal:
    args = {"alert_id": Ref(kind="request", key="alert"), "asset": Ref(kind="inventory", asset_id=asset)}
    return proposal("close_alert_benign", args, **changes)


class Rig:
    """An engine wired to recording sinks, with everything a test may want to inspect."""

    def __init__(self, tmp_path: Path, telemetry: list[Evidence] | None = None,
                 findings: list[Finding] | None = None, policy: Policy = POLICY, granted: Lease | None = None) -> None:
        self.leases = LeaseStore()
        self.lease = self.leases.grant(granted or lease())
        self.sink, self.alerts = RecordingSink(), RecordingAlertSink()
        self.diary = Diary(tmp_path / "diary.jsonl")
        self.engine = Engine(policy, self.leases, [ReplaySource(telemetry or [], findings or [])],
                             {name: self.sink for name in policy.actions}, self.alerts, self.diary, clock=lambda: NOW)

    def records(self) -> list[dict]:
        return [json.loads(line) for line in self.diary.path.read_bytes().splitlines()]
