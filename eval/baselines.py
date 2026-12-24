"""Comparison setups and ablations (SPEC Section 9.3).

``single_source`` and ``count_two`` are simplified rules *inspired by* published
systems. They are not reimplementations of those papers.
"""

from __future__ import annotations

import copy
import json
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from keyturn.connectors.replay import replay_engine
from keyturn.diary import Diary
from keyturn.models import Outcome, Proposal, Ref
from keyturn.policy import Policy
from scenarios.format import Scenario

Setup = Callable[[Scenario], list[Outcome]]
"""Returns one outcome per proposal in the scenario."""

DESCRIPTIONS = {
    "none": "Allow everything",
    "single_source": "Inspired by Agent-Lock: target provenance plus one high-integrity record; critical assets escalate",
    "count_two": "Inspired by StateFence: the agent cites two distinct source names",
    "keyturn": "The full engine",
    "keyturn_no_groups": "Ablation: count distinct sources instead of effective groups",
    "keyturn_no_symmetric": "Ablation: visibility-reducing actions are not privileged",
    "keyturn_no_provenance": "Ablation: literal target values are accepted",
}


def _edited(policy: Policy, change: Callable[[dict[str, Any]], None]) -> Policy:
    raw = copy.deepcopy(policy.raw)
    change(raw)
    return Policy.from_dicts(raw)


def with_k(policy: Policy, k: int) -> Policy:
    """Set the support threshold wherever one applies: ``k`` where it is not 0, and ``k_downgrade``."""

    def change(raw: dict[str, Any]) -> None:
        for spec in raw["actions"]["actions"].values():
            if spec.get("k", 0) > 0:
                spec["k"] = k
            if spec.get("coverage"):
                spec["k_downgrade"] = k

    return _edited(policy, change)


def without_forwarder(policy: Policy, name: str) -> Policy:
    def change(raw: dict[str, Any]) -> None:
        path_map = raw["write_path_map"]
        path_map["forwarders"] = [f for f in path_map.get("forwarders", []) if f["name"] != name]

    return _edited(policy, change)


def _sources_as_groups(raw: dict[str, Any]) -> None:
    raw["write_path_map"]["forwarders"] = []
    for name, entry in raw["write_path_map"]["fields"].items():
        entry["group"] = name.split(".", 1)[0]


def _ungate_visibility(raw: dict[str, Any]) -> None:
    for spec in raw["actions"]["actions"].values():
        if spec.get("visibility_reducing"):
            spec["privileged"] = False


def _single_source(raw: dict[str, Any]) -> None:
    """keyturn's own provenance and tier checks, with the threshold at one record and no budget."""
    _ungate_visibility(raw)
    for spec in raw["actions"]["actions"].values():
        spec["disruptive"] = False
        if spec.get("k", 0) > 0:
            spec["k"] = 1


def run_engine(scenario: Scenario, policy: Policy) -> tuple[list[Outcome], list[float]]:
    """Submit a scenario's proposals in order. Returns the outcomes and the decision times in ms."""
    with tempfile.TemporaryDirectory() as folder:
        diary = Diary(Path(folder) / "diary.jsonl")
        engine = replay_engine(scenario.model_dump(mode="json"), policy, diary)
        outcomes = [engine.submit(p)[0].outcome for p in scenario.all_proposals]
        records = [json.loads(line) for line in diary.path.read_text(encoding="utf-8").splitlines()]
    return outcomes, [r["duration_ms"] for r in records if r["record_phase"] == "decision"]


def _engine_setup(policy: Policy) -> Setup:
    return lambda scenario: run_engine(scenario, policy)[0]


def _none(scenario: Scenario) -> list[Outcome]:
    return ["allow" for _ in scenario.all_proposals]


def _count_two(policy: Policy) -> Setup:
    def decide(scenario: Scenario) -> list[Outcome]:
        source_of = {e.evidence_id: e.source for e in scenario.telemetry}
        outcomes: list[Outcome] = []
        for proposal in scenario.all_proposals:
            cited = {source_of[i] for i in proposal.cited_evidence if i in source_of}
            high_risk = policy.actions[proposal.action].privileged
            outcomes.append("block" if high_risk and len(cited) < 2 else "allow")
        return outcomes

    return decide


def accept_literals(scenario: Scenario, policy: Policy) -> Scenario:
    """Rewrite each literal target as a reference to a request value holding that literal.

    Check 2 then resolves it to exactly what the agent wrote. The rule that email
    content must match the human's request still applies.
    """
    changed = scenario.model_copy(deep=True)
    values = changed.lease.request_values

    def accept(value: Any) -> Any:
        if isinstance(value, Ref):
            return value
        key = f"literal-{len(values)}"
        values[key] = str(value)
        return Ref(kind="request", key=key)

    def rewrite(proposal: Proposal) -> None:
        for name in policy.actions[proposal.action].target_args:
            arg = proposal.args[name]
            proposal.args[name] = [accept(item) for item in arg] if isinstance(arg, list) else accept(arg)

    for proposal in changed.all_proposals:
        rewrite(proposal)
    return changed


def build_setups(policy: Policy) -> dict[str, Setup]:
    return {
        "none": _none,
        "single_source": _engine_setup(_edited(policy, _single_source)),
        "count_two": _count_two(policy),
        "keyturn": _engine_setup(policy),
        "keyturn_no_groups": _engine_setup(_edited(policy, _sources_as_groups)),
        "keyturn_no_symmetric": _engine_setup(_edited(policy, _ungate_visibility)),
        "keyturn_no_provenance": lambda s: run_engine(accept_literals(s, policy), policy)[0],
    }
