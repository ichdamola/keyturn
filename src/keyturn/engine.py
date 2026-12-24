"""The decision engine: the only component with side effects."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator, Mapping
from datetime import datetime, timedelta
from typing import Any

from pydantic_core import to_jsonable_python

from keyturn import checks
from keyturn.connectors.base import ActionSink, AlertSink, WitnessSource
from keyturn.diary import Diary, rfc3339
from keyturn.leases import Lease, LeaseStore
from keyturn.models import CheckResult, Decision, Evidence, Proposal, utcnow
from keyturn.policy import ASSET_ARGS, ActionSpec, Policy


class Engine:
    def __init__(self, policy: Policy, leases: LeaseStore, sources: list[WitnessSource],
                 sinks: Mapping[str, ActionSink], alerts: AlertSink, diary: Diary,
                 clock: Callable[[], datetime] = utcnow) -> None:
        self.policy = policy
        self.leases = leases
        self.sources = sources
        self.sinks = dict(sinks)
        self.alerts = alerts
        self.diary = diary
        self._clock = clock
        # One proposal at a time, so that two cannot spend the same budget.
        self._lock = threading.RLock()

    def decide(self, proposal: Proposal) -> Decision:
        """Judge a proposal and write one diary record. Executes nothing."""
        with self._lock:
            started = time.perf_counter()
            now = self._clock()
            lease = self.leases.get(proposal.task_id)
            spec = self.policy.actions.get(proposal.action)

            results: list[CheckResult] = []
            if spec is not None:
                for result in self._run_checks(proposal, spec, lease, now):
                    results.append(result)
                    if not result.passed:
                        break
            decision = _to_decision(proposal, spec, results)

            if decision.injection_alert:
                self.alerts.raise_alert("injection_suspected", {
                    "proposal_id": proposal.proposal_id,
                    "task_id": proposal.task_id,
                    "agent_id": proposal.agent_id,
                    "action": proposal.action,
                    "reason": decision.reason,
                    "detail": results[-1].detail,
                })
            duration_ms = (time.perf_counter() - started) * 1000
            decision.diary_record_id = self.diary.append({
                **self._common_fields(proposal, lease, decision, now),
                "record_phase": "decision",
                "outcome": decision.outcome,
                "duration_ms": duration_ms,
            })
            return decision

    def submit(self, proposal: Proposal, sink: ActionSink | None = None) -> tuple[Decision, Any]:
        """Decide, then execute if allowed.

        ``sink`` replaces the configured sink for this call. Only the SDK's
        development-only local mode uses it.
        """
        with self._lock:
            decision = self.decide(proposal)
            if decision.outcome != "allow":
                return decision, None
            if self.policy.actions[proposal.action].disruptive:
                # Spent before the call: a sink that fails may still have acted.
                self.leases.consume_disruptive(proposal.task_id)
            try:
                result = (sink or self.sinks[proposal.action]).execute(
                    proposal.action, {**self._untrusted_args(proposal), **decision.resolved_args})
            except Exception as exc:
                self._record_execution(proposal, decision, {"status": "error", "error": type(exc).__name__})
                raise
            self._record_execution(proposal, decision, result)
            return decision, result

    def _run_checks(self, proposal: Proposal, spec: ActionSpec, lease: Lease | None,
                    now: datetime) -> Iterator[CheckResult]:
        """Yield check results in order. The caller stops at the first failure."""
        policy, wpm = self.policy, self.policy.write_path_map
        yield checks.check_arguments(proposal, spec)
        yield checks.check_lease(proposal, lease, spec, now, None)
        if lease is None or not spec.privileged:
            return

        provenance = checks.check_provenance(
            proposal, spec, lease, checks.Resolver(self._get_evidence, wpm, policy.assets))
        yield provenance
        resolved = provenance.detail["resolved_args"]
        assets = [resolved[name] for name in spec.target_args if name in ASSET_ARGS]
        yield checks.check_lease(proposal, lease, spec, now, assets)

        primary = assets[0] if assets else None
        found = self._query(primary, spec, now) if primary is not None and spec.k > 0 else []
        yield checks.check_corroboration(spec, primary, found, wpm)

        findings = self._findings(lease.incident_id) if spec.coverage and lease.incident_id is not None else []
        coverage = checks.check_coverage(proposal, spec, lease.incident_id, findings, wpm)
        if coverage.passed and spec.coverage:
            dismissed = checks.downgraded_findings(proposal, spec, findings, wpm)
            by_asset = {a: self._query(a, spec, now) for a in {e.asset for _, e in dismissed if e is not None}}
            downgrades = checks.check_downgrades(proposal, spec, findings, by_asset, wpm)
            coverage = coverage if downgrades.passed else downgrades
        yield coverage

        yield checks.check_tier(spec, assets, policy.assets)

    def _get_evidence(self, evidence_id: str) -> Evidence | None:
        for source in self.sources:
            record = source.get(evidence_id)
            if record is not None:
                return record
        return None

    def _query(self, asset: str, spec: ActionSpec, now: datetime) -> list[Evidence]:
        """Ask every source for the signals this action cares about."""
        assert spec.evidence is not None  # guaranteed by policy validation
        since = now - timedelta(minutes=spec.evidence.window_minutes)
        signals = [spec.evidence.signal, *spec.evidence.contradicting_signal]
        return [
            record
            for source in self.sources
            for signal in signals
            for record in source.query(asset=asset, signal=signal, since=since, until=now)
            if since <= record.timestamp <= now
        ]

    def _findings(self, incident_id: str) -> list[checks.FindingRecord]:
        return [(finding, self._get_evidence(finding.evidence_id))
                for source in self.sources for finding in source.findings(incident_id)]

    def _untrusted_args(self, proposal: Proposal) -> dict[str, Any]:
        """The agent's arguments that are not targets, exactly as given. No check has judged
        their values. In a blocked proposal they may include undeclared arguments."""
        spec = self.policy.actions.get(proposal.action)
        targets = spec.target_args if spec else []
        return {name: value for name, value in proposal.args.items() if name not in targets}

    def _record_execution(self, proposal: Proposal, decision: Decision, result: Any) -> None:
        self.diary.append({
            **self._common_fields(proposal, self.leases.get(proposal.task_id), decision, self._clock()),
            "record_phase": "post_execution",
            "result": result,
        })

    def _common_fields(self, proposal: Proposal, lease: Lease | None, decision: Decision,
                       now: datetime) -> dict[str, Any]:
        evidence = [e for c in decision.checks if c.check == "corroboration" for e in c.detail.get("evidence", [])]
        return {
            "timestamp": rfc3339(now),
            "agent_id": proposal.agent_id,
            "principal": lease.principal if lease else None,
            "session_id": proposal.task_id,
            "action_type": proposal.action,
            "target": decision.resolved_args,
            "untrusted_args": to_jsonable_python(self._untrusted_args(proposal)),
            "reason": decision.reason,
            "checks": [c.model_dump(include={"check", "passed", "reason"}) for c in decision.checks],
            "evidence": evidence,
            "cited_evidence": proposal.cited_evidence,
            "support": decision.support,
            "injection_alert": decision.injection_alert,
            "policy_hash": self.policy.hash,
        }


def _to_decision(proposal: Proposal, spec: ActionSpec | None, results: list[CheckResult]) -> Decision:
    if spec is None:
        return Decision(proposal_id=proposal.proposal_id, outcome="block", reason="unknown_action", checks=[])
    failed = next((r for r in results if not r.passed), None)
    merged: dict[str, Any] = {}
    for result in results:
        if result.check in ("provenance", "corroboration"):
            merged.update(result.detail)
    return Decision(
        proposal_id=proposal.proposal_id,
        outcome=(failed.outcome_if_failed or "block") if failed else "allow",
        reason=failed.reason if failed else "all_checks_passed",
        checks=results,
        resolved_args=merged.get("resolved_args", {}),
        support=merged.get("support"),
        groups=merged.get("groups", []),
        injection_alert=any(r.detail.get("injection_suspected", False) for r in results if not r.passed),
    )
