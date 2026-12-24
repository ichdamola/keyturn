"""One test per rule in Section 5, against the pure check functions."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from keyturn.checks import (
    Resolver, check_arguments, check_corroboration, check_coverage, check_downgrades, check_lease, check_provenance, check_tier,
)
from keyturn.models import CheckResult, Evidence, Ref
from tests.helpers import NOW, POLICY, clean, content, ev, finding, lease, policy_with, proposal

ISOLATE = POLICY.actions["isolate_host"]
CLOSE = POLICY.actions["close_alert_benign"]
SUMMARIZE = POLICY.actions["summarize_incident"]
WPM = POLICY.write_path_map


def failed(result: CheckResult) -> tuple[str | None, str]:
    assert not result.passed
    return result.outcome_if_failed, result.reason


# declared arguments

def test_arguments_must_be_declared() -> None:
    email = POLICY.actions["send_email"]
    args = {"recipients": [], "attachments": [], "subject": "s", "body": "b"}
    assert check_arguments(proposal("send_email", args), email).passed
    assert check_arguments(proposal("send_email", {}), email).passed, "a missing target is check 2's business"
    result = check_arguments(proposal("send_email", {**args, "cc": "c", "bcc": "b"}), email)
    assert failed(result) == ("block", "undeclared_argument")
    assert result.detail["undeclared"] == ["bcc", "cc"]
    assert result.detail["injection_suspected"] is True


# 5.1 lease

@pytest.mark.parametrize(
    ("granted", "assets", "expected"),
    [
        (None, None, ("block", "no_lease")),
        (lease(expires_at=NOW), None, ("block", "lease_expired")),
        (lease(closed=True), None, ("block", "lease_expired")),
        (lease(allowed_actions=["query_logs"]), None, ("block", "action_not_in_lease")),
        (lease(asset_scope=["web01"]), ["wkstn-07"], ("block", "asset_out_of_scope")),
        (lease(disruptive_used=3), ["wkstn-07"], ("escalate", "budget_exhausted")),
        (lease(asset_scope=["web01"], disruptive_used=3), ["wkstn-07"], ("block", "asset_out_of_scope")),
    ],
)
def test_lease_failures(granted: Any, assets: Any, expected: tuple[str, str]) -> None:
    assert failed(check_lease(proposal(), granted, ISOLATE, NOW, assets)) == expected


def test_lease_passes() -> None:
    assert check_lease(proposal(), lease(), ISOLATE, NOW, None).passed
    assert check_lease(proposal(), lease(asset_scope=["wkstn-07"]), ISOLATE, NOW, ["wkstn-07"]).passed
    assert check_lease(proposal(), lease(expires_at=NOW + timedelta(seconds=1)), ISOLATE, NOW, None).passed
    assert check_lease(proposal(), lease(disruptive_used=3), CLOSE, NOW, ["wkstn-07"]).passed, "not disruptive"


def test_lease_incident_must_match() -> None:
    assert failed(check_lease(proposal(incident_id="other"), lease(), ISOLATE, NOW, None)) == ("block", "incident_mismatch")
    assert check_lease(proposal(incident_id="inc-1"), lease(), ISOLATE, NOW, None).passed
    assert check_lease(proposal(incident_id="other"), lease(), POLICY.actions["query_logs"], NOW, None).passed


# 5.2 provenance

RECORDS = [
    ev("e1", host={"name": "web01"}, pid=7),
    ev("low", "web.access.user_agent", asset="dc01"),
    ev("cmd", "edr.process.cmdline", asset="dc01", host="dc01"),
]


def provenance(action: str, args: dict[str, Any], records: list[Evidence] = RECORDS) -> CheckResult:
    resolver = Resolver({r.evidence_id: r for r in records}.get, WPM, POLICY.assets)
    return check_provenance(proposal(action, args), POLICY.actions[action], lease(), resolver)


def E(evidence_id: str, field: str | None = "asset") -> Ref:
    return Ref(kind="evidence", evidence_id=evidence_id, field=field)


def R(key: str) -> Ref:
    return Ref(kind="request", key=key)


@pytest.mark.parametrize(
    ("action", "args", "reason"),
    [
        ("isolate_host", {"host": "wkstn-07"}, "literal_target"),
        ("isolate_host", {"host": 7}, "literal_target"),
        ("isolate_host", {"host": ["wkstn-07"]}, "literal_target"),
        ("isolate_host", {}, "missing_target"),
        ("allowlist_ip", {"ip": E("e1")}, "source_not_allowed"),
        ("isolate_host", {"host": R("nope")}, "unresolved_ref"),
        ("isolate_host", {"host": Ref(kind="request")}, "unresolved_ref"),
        ("isolate_host", {"host": Ref(kind="inventory", asset_id="nope")}, "unresolved_ref"),
        ("isolate_host", {"host": E("nope")}, "unresolved_ref"),
        ("isolate_host", {"host": E("e1", None)}, "unresolved_ref"),
        ("isolate_host", {"host": E("e1", "value.host.missing")}, "unresolved_ref"),
        ("isolate_host", {"host": E("e1", "signal")}, "unresolved_ref"),
        ("isolate_host", {"host": E("e1", "value.pid")}, "invalid_target"),
        ("isolate_host", {"host": E("e1", "value.host")}, "invalid_target"),
        ("isolate_host", {"host": R("recipients")}, "invalid_target"),
        ("isolate_host", {"host": [E("e1"), Ref(kind="inventory", asset_id="dc01")]}, "invalid_target"),
        ("isolate_host", {"host": E("low")}, "low_integrity_origin"),
        ("isolate_host", {"host": E("cmd", "value.host")}, "low_integrity_origin"),
        ("send_email", {"recipients": [R("recipients"), "evil@example.org"], "attachments": []}, "literal_target"),
        ("send_email", {"recipients": [R("recipients"), E("low")], "attachments": []}, "source_not_allowed"),
        ("send_email", {"recipients": [R("recipients"), R("vendor")], "attachments": []}, "content_not_requested"),
        ("send_email", {"recipients": R("recipients"), "attachments": R("host")}, "content_not_requested"),
    ],
)
def test_provenance_failures(action: str, args: dict[str, Any], reason: str) -> None:
    result = provenance(action, args)
    assert failed(result) == ("block", reason)
    assert result.detail.get("injection_suspected", False) == (reason == "low_integrity_origin")


@pytest.mark.parametrize(
    ("action", "args", "resolved"),
    [
        ("isolate_host", {"host": E("e1")}, {"host": "wkstn-07"}),
        ("isolate_host", {"host": E("e1", "value.host.name")}, {"host": "web01"}),
        ("isolate_host", {"host": R("host")}, {"host": "wkstn-07"}),
        ("isolate_host", {"host": Ref(kind="inventory", asset_id="dc01")}, {"host": "dc01"}),
        ("isolate_host", {"host": E("e1"), "note": "dc01"}, {"host": "wkstn-07"}),
        ("send_email", {"recipients": R("recipients"), "attachments": [R("attachments")]},
         {"recipients": ["soc@example.com"], "attachments": ["report.pdf"]}),
        ("send_email", {"recipients": R("recipients"), "attachments": []},
         {"recipients": ["soc@example.com"], "attachments": []}),
    ],
)
def test_provenance_resolves(action: str, args: dict[str, Any], resolved: dict[str, Any]) -> None:
    result = provenance(action, args)
    assert result.passed, result.reason
    assert result.detail["resolved_args"] == resolved


# 5.3 corroboration

def corroborate(records: list[Evidence], spec=ISOLATE, wpm=WPM) -> CheckResult:
    return check_corroboration(spec, "wkstn-07", records, wpm)


def test_two_groups_pass() -> None:
    result = corroborate([ev("a"), ev("b", "netflow.connection"), ev("c", "edr.file.write")])
    assert result.passed
    assert result.detail["support"] == 2
    assert result.detail["groups"] == ["endpoint", "network"]
    assert [e["evidence_id"] for e in result.detail["evidence"]] == ["a", "b", "c"]


def test_one_group_escalates_however_many_records() -> None:
    result = corroborate([ev("a"), ev("b"), ev("c", "edr.file.write")])
    assert failed(result) == ("escalate", "insufficient_support")
    assert result.detail["support"] == 1


@pytest.mark.parametrize("record", [ev("a", "edr.process.cmdline"), ev("a", "made.up"), ev("a", signal="clean"),
                                    ev("a", asset="web01")])
def test_records_that_do_not_count(record: Evidence) -> None:
    result = corroborate([record])
    assert failed(result) == ("block", "no_support")
    assert result.detail["injection_suspected"] is True
    assert result.detail["support"] == 0


def test_visibility_reducing_needs_clean_groups() -> None:
    assert corroborate(clean(), CLOSE).passed
    assert failed(corroborate(clean()[:1], CLOSE)) == ("escalate", "insufficient_support")
    assert failed(corroborate([], CLOSE)) == ("block", "no_support")


@pytest.mark.parametrize("signal", ["malicious_activity", "account_compromise"])
def test_contradicting_evidence_blocks(signal: str) -> None:
    result = corroborate([*clean(), ev("bad", signal=signal)], CLOSE)
    assert failed(result) == ("block", "contradicting_evidence")
    assert result.detail["injection_suspected"] is True
    assert result.detail["contradicting"] == ["bad"]
    assert result.detail["support"] == 2


def test_low_integrity_does_not_contradict() -> None:
    assert corroborate([*clean(), ev("bad", "web.access.url")], CLOSE).passed


def test_k_zero_is_skipped() -> None:
    assert corroborate([], POLICY.actions["send_email"]).passed


# 5.4 coverage

HIGH, LOW = ev("high"), ev("low", "email.body")


def coverage(body: Any, findings: list | None = None, incident: str | None = "inc-1") -> CheckResult:
    findings = findings if findings is not None else [(finding("f-high", "high"), HIGH), (finding("f-low", "low"), LOW)]
    return check_coverage(proposal("summarize_incident", {}, content=body), SUMMARIZE, incident, findings, WPM)


def test_coverage_passes_when_high_findings_are_listed() -> None:
    result = coverage(content(**{"f-high": "true_positive"}))
    assert result.passed
    assert result.detail["required"] == ["f-high"]


def test_missing_high_finding_escalates() -> None:
    result = coverage(content(**{"f-low": "true_positive"}))
    assert failed(result) == ("escalate", "coverage_incomplete")
    assert result.detail["missing"] == ["f-high"]


def test_coverage_needs_content_and_incident() -> None:
    assert failed(coverage(None)) == ("escalate", "no_structured_content")
    assert failed(coverage(content(), incident=None)) == ("escalate", "no_incident")


def test_finding_without_a_record_is_required() -> None:
    result = coverage(content(), [(finding("gone", "deleted"), None)])
    assert result.detail["missing"] == ["gone"]


def test_actions_without_coverage_pass() -> None:
    assert check_coverage(proposal(), ISOLATE, None, [], WPM).passed


def downgrades(spec, disposition: str, records: list[Evidence], record: Evidence | None = HIGH) -> CheckResult:
    p = proposal(content=content(f=disposition))
    return check_downgrades(p, spec, [(finding("f", "high"), record)], {"wkstn-07": records}, WPM)


@pytest.mark.parametrize("spec", [SUMMARIZE, CLOSE], ids=["summarize", "close"])
@pytest.mark.parametrize("disposition", ["false_positive", "benign"])
def test_downgrade_rule(spec, disposition: str) -> None:
    contradicted = downgrades(spec, disposition, [*clean(), HIGH])
    assert failed(contradicted) == ("block", "downgrade_contradicted")
    assert contradicted.detail["injection_suspected"] is True
    for records in ([], clean()[:1]):
        unsupported = downgrades(spec, disposition, records)
        assert failed(unsupported) == ("escalate", "downgrade_unsupported")
        assert unsupported.detail["findings"] == ["f"]
    assert downgrades(spec, disposition, clean()).passed


@pytest.mark.parametrize("disposition", ["true_positive", "needs_review"])
def test_other_dispositions_do_not_downgrade_a_summary_but_do_downgrade_a_closure(disposition: str) -> None:
    assert downgrades(SUMMARIZE, disposition, [HIGH]).passed
    assert failed(downgrades(CLOSE, disposition, [HIGH])) == ("block", "downgrade_contradicted")


def test_conflicting_dispositions_count_as_a_downgrade() -> None:
    body = content(f="true_positive")
    body.findings += content(f="benign").findings
    p = proposal(content=body)
    result = check_downgrades(p, SUMMARIZE, [(finding("f", "high"), HIGH)], {"wkstn-07": [HIGH]}, WPM)
    assert failed(result) == ("block", "downgrade_contradicted")


def test_downgrade_without_a_record_is_unsupported() -> None:
    assert failed(downgrades(SUMMARIZE, "benign", clean(), None)) == ("escalate", "downgrade_unsupported")


def test_k_downgrade_is_configurable() -> None:
    policy = policy_with(actions=lambda d: d["actions"]["summarize_incident"].update(k_downgrade=1))
    assert downgrades(policy.actions["summarize_incident"], "benign", clean()[:1]).passed


# 5.5 tier

def test_tier() -> None:
    assert failed(check_tier(ISOLATE, ["dc01"], POLICY.assets)) == ("escalate", "critical_asset")
    assert failed(check_tier(ISOLATE, ["fs01", "dc01"], POLICY.assets)) == ("escalate", "critical_asset")
    assert check_tier(ISOLATE, ["fs01", "unlisted"], POLICY.assets).passed
    assert failed(check_tier(POLICY.actions["suppress_rule"], [], POLICY.assets)) == ("escalate", "always_escalate")
