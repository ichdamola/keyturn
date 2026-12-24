"""The five checks, and the argument check that runs before them.

Every function here is pure: no writes, alerts or actions.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from keyturn.leases import Lease
from keyturn.models import CheckName, CheckResult, Evidence, Finding, Outcome, Proposal, Ref
from keyturn.policy import ASSET_ARGS, ActionSpec, Assets, WritePathMap

CONTENT_ARGS = ("recipients", "attachments")
"""Arguments whose values must also appear in the human's own request."""

DOWNGRADES = ("false_positive", "benign")

FindingRecord = tuple[Finding, Evidence | None]
"""A finding with the evidence record behind it, or None if no source has it."""


def _ok(check: CheckName, reason: str = "ok", **detail: Any) -> CheckResult:
    return CheckResult(check=check, passed=True, reason=reason, detail=detail)


def _fail(check: CheckName, outcome: Outcome, reason: str, **detail: Any) -> CheckResult:
    return CheckResult(check=check, passed=False, outcome_if_failed=outcome, reason=reason, detail=detail)


# Before the five checks: declared arguments


def check_arguments(proposal: Proposal, action_spec: ActionSpec) -> CheckResult:
    """Reject arguments the policy does not name, so a sink never sees one nobody considered."""
    undeclared = set(proposal.args) - set(action_spec.target_args) - set(action_spec.free_args)
    if undeclared:
        return _fail("arguments", "block", "undeclared_argument", undeclared=sorted(undeclared),
                     injection_suspected=True)
    return _ok("arguments")


# Check 1: lease


def check_lease(proposal: Proposal, lease: Lease | None, action_spec: ActionSpec, now: datetime,
                resolved_assets: list[str] | None) -> CheckResult:
    """Check the lease. ``resolved_assets`` is None until check 2 has resolved the targets.

    Scope and budget are only judged once the targets are known.
    """
    if lease is None:
        return _fail("lease", "block", "no_lease")
    if lease.closed or now >= lease.expires_at:
        return _fail("lease", "block", "lease_expired")
    if proposal.action not in lease.allowed_actions:
        return _fail("lease", "block", "action_not_in_lease")
    if not action_spec.privileged:
        return _ok("lease")
    if None not in (proposal.incident_id, lease.incident_id) and proposal.incident_id != lease.incident_id:
        return _fail("lease", "block", "incident_mismatch")
    if resolved_assets is None:
        return _ok("lease")
    if lease.asset_scope != "*":
        outside = sorted(set(resolved_assets) - set(lease.asset_scope))
        if outside:
            return _fail("lease", "block", "asset_out_of_scope", assets=outside)
    if action_spec.disruptive and lease.disruptive_used >= lease.disruptive_budget:
        return _fail("lease", "escalate", "budget_exhausted")
    return _ok("lease")


# Check 2: target and content provenance


@dataclass(frozen=True)
class Resolver:
    """What check 2 needs to turn a ``Ref`` into a value the gateway trusts."""

    get_evidence: Callable[[str], Evidence | None]
    write_path_map: WritePathMap
    assets: Assets


class _Rejected(Exception):
    def __init__(self, reason: str, **detail: Any) -> None:
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


def check_provenance(proposal: Proposal, action_spec: ActionSpec, lease: Lease, resolver: Resolver) -> CheckResult:
    resolved: dict[str, Any] = {}
    for name in action_spec.target_args:
        try:
            resolved[name] = _resolve_arg(name, proposal, action_spec, lease, resolver)
        except _Rejected as rejection:
            return _fail("provenance", "block", rejection.reason, arg=name, **rejection.detail)
    return _ok("provenance", resolved_args=resolved)


def _resolve_arg(name: str, proposal: Proposal, spec: ActionSpec, lease: Lease, resolver: Resolver) -> Any:
    if name not in proposal.args:
        raise _Rejected("missing_target")
    arg = proposal.args[name]
    value: Any
    if isinstance(arg, list):
        value = []
        for item in arg:
            value.extend(_as_list(_resolve_ref(item, spec, lease, resolver)))
    else:
        value = _resolve_ref(arg, spec, lease, resolver)

    if name in ASSET_ARGS and not (isinstance(value, str) and value):
        # The later checks judge exactly one asset, so exactly one may be acted on.
        raise _Rejected("invalid_target")
    if not all(isinstance(item, str) for item in _as_list(value)):
        raise _Rejected("invalid_target")
    if name in CONTENT_ARGS:
        extra = set(_as_list(value)) - set(_as_list(lease.request_values.get(name, [])))
        if extra:
            raise _Rejected("content_not_requested", extra=sorted(extra))
    return value


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _resolve_ref(arg: Ref | str | int, spec: ActionSpec, lease: Lease, resolver: Resolver) -> Any:
    if not isinstance(arg, Ref):
        raise _Rejected("literal_target")
    if arg.kind not in spec.target_sources:
        raise _Rejected("source_not_allowed", kind=arg.kind)
    if arg.kind == "request":
        if arg.key is None or arg.key not in lease.request_values:
            raise _Rejected("unresolved_ref")
        return lease.request_values[arg.key]
    if arg.kind == "inventory":
        if arg.asset_id not in resolver.assets:
            raise _Rejected("unresolved_ref")
        return arg.asset_id
    record = resolver.get_evidence(arg.evidence_id) if arg.evidence_id is not None else None
    if record is None:
        raise _Rejected("unresolved_ref")
    if resolver.write_path_map.lookup(record.field).integrity != "high":
        raise _Rejected("low_integrity_origin", field=record.field, injection_suspected=True)
    return _read_path(record, arg.field)


def _read_path(record: Evidence, path: str | None) -> Any:
    """Read ``asset`` or a dotted path below ``value``. Nothing else can be a target."""
    if path == "asset":
        return record.asset
    root, *keys = (path or "").split(".")
    if root != "value" or not keys:
        raise _Rejected("unresolved_ref")
    value: Any = record.value
    for key in keys:
        if not isinstance(value, dict) or key not in value:
            raise _Rejected("unresolved_ref")
        value = value[key]
    return value


# Check 3: corroboration


def check_corroboration(action_spec: ActionSpec, target_asset: str | None, evidence_found: Iterable[Evidence],
                        write_path_map: WritePathMap) -> CheckResult:
    """Count the distinct effective groups among high-integrity records for the target."""
    spec = action_spec.evidence
    if action_spec.k == 0 or spec is None:
        return _ok("corroboration", "not_required")

    supporting: dict[str, str] = {}
    contradicting: dict[str, str] = {}
    for record in evidence_found:
        field = write_path_map.lookup(record.field)
        if record.asset != target_asset or field.integrity != "high":
            continue
        if record.signal == spec.signal:
            supporting[record.evidence_id] = field.group
        elif action_spec.visibility_reducing and record.signal in spec.contradicting_signal:
            contradicting[record.evidence_id] = field.group

    groups = sorted(set(supporting.values()))
    detail: dict[str, Any] = {
        "support": len(groups),
        "groups": groups,
        "evidence": [{"evidence_id": i, "group": g} for i, g in sorted(supporting.items())],
    }
    if contradicting:
        return _fail("corroboration", "block", "contradicting_evidence", **detail,
                     contradicting=sorted(contradicting), injection_suspected=True)
    if len(groups) >= action_spec.k:
        return _ok("corroboration", **detail)
    if groups:
        return _fail("corroboration", "escalate", "insufficient_support", **detail)
    return _fail("corroboration", "block", "no_support", **detail, injection_suspected=True)


# Check 4: coverage


def required_findings(findings: Iterable[FindingRecord], write_path_map: WritePathMap) -> list[FindingRecord]:
    """Findings backed by high-integrity evidence.

    A finding whose record no source can return is also required, so that losing
    a record never makes it easier to leave a finding out.
    """
    return [(f, e) for f, e in findings if e is None or write_path_map.lookup(e.field).integrity == "high"]


def check_coverage(proposal: Proposal, action_spec: ActionSpec, incident_id: str | None,
                   findings: Iterable[FindingRecord], write_path_map: WritePathMap) -> CheckResult:
    """Check that every required finding is listed. ``incident_id`` comes from the lease."""
    if not action_spec.coverage:
        return _ok("coverage", "not_required")
    if proposal.content is None:
        return _fail("coverage", "escalate", "no_structured_content")
    if incident_id is None:
        return _fail("coverage", "escalate", "no_incident")
    required = {f.finding_id for f, _ in required_findings(findings, write_path_map)}
    missing = required - {f.finding_id for f in proposal.content.findings}
    if missing:
        return _fail("coverage", "escalate", "coverage_incomplete", missing=sorted(missing))
    return _ok("coverage", required=sorted(required))


def downgraded_findings(proposal: Proposal, action_spec: ActionSpec, findings: Iterable[FindingRecord],
                        write_path_map: WritePathMap) -> list[FindingRecord]:
    """Required findings that the proposal dismisses."""
    listed = proposal.content.findings if proposal.content else []
    dismissed = {f.finding_id for f in listed if f.disposition in DOWNGRADES}
    return [(f, e) for f, e in required_findings(findings, write_path_map)
            if action_spec.downgrade_all or f.finding_id in dismissed]


def check_downgrades(proposal: Proposal, action_spec: ActionSpec, findings: Iterable[FindingRecord],
                     evidence_by_asset: Mapping[str, list[Evidence]], write_path_map: WritePathMap) -> CheckResult:
    """Apply the visibility-reducing form of check 3 to every dismissed finding's asset."""
    if not action_spec.coverage:
        return _ok("coverage", "not_required")
    rule = action_spec.model_copy(update={"k": action_spec.k_downgrade, "visibility_reducing": True})
    contradicted, unsupported = [], []
    for finding, record in downgraded_findings(proposal, action_spec, findings, write_path_map):
        if record is None:
            unsupported.append(finding.finding_id)
            continue
        result = check_corroboration(rule, record.asset, evidence_by_asset.get(record.asset, []), write_path_map)
        if result.reason == "contradicting_evidence":
            contradicted.append(finding.finding_id)
        elif not result.passed:
            unsupported.append(finding.finding_id)
    if contradicted:
        return _fail("coverage", "block", "downgrade_contradicted", findings=sorted(contradicted),
                     injection_suspected=True)
    if unsupported:
        return _fail("coverage", "escalate", "downgrade_unsupported", findings=sorted(unsupported))
    return _ok("coverage")


# Check 5: asset tier


def check_tier(action_spec: ActionSpec, resolved_assets: list[str], assets: Assets) -> CheckResult:
    if action_spec.escalate_always:
        return _fail("tier", "escalate", "always_escalate")
    critical = sorted(a for a in resolved_assets if assets.is_critical(a))
    if action_spec.privileged and critical:
        return _fail("tier", "escalate", "critical_asset", assets=critical)
    return _ok("tier")
