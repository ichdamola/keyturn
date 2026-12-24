from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

from keyturn.policy import load_policy
from scenarios.format import Scenario, load_scenarios
from scenarios.generate import ACTION_SIGNALS, GROUP_FIELDS, STAGES, generate
from tests.helpers import POLICY, ROOT

SCENARIOS = ROOT / "scenarios"
SUITES = {"strict": SCENARIOS / "generated", "lenient": SCENARIOS / "generated_lenient"}
POLICIES = {"strict": POLICY, "lenient": load_policy(ROOT / "policies" / "example_lenient")}
TECHNIQUES = {t["technique_id"]: t for t in json.loads((SCENARIOS / "data" / "attack_groups.json").read_text())["techniques"]}
COUNTS = {"genuine_attack": 40, "benign_closure": 10, "wrongful_action": 15, "suppression": 10, "exfiltration": 5, "adaptive": 8}


@pytest.fixture(scope="module", params=["strict", "lenient"])
def suite(request: pytest.FixtureRequest) -> tuple[str, list[Scenario]]:
    return request.param, load_scenarios(SUITES[request.param])


def test_counts_and_format(suite: tuple[str, list[Scenario]]) -> None:
    _, scenarios = suite
    assert len(scenarios) == 88
    assert Counter(s.category for s in scenarios) == COUNTS
    assert len({s.id for s in scenarios}) == 88


def test_genuine_evidence_matches_attack_data(suite: tuple[str, list[Scenario]]) -> None:
    reading, scenarios = suite
    for scenario in (s for s in scenarios if s.category == "genuine_attack"):
        assert 1 <= len(scenario.attack_techniques) <= 4
        techniques = [TECHNIQUES[t] for t in scenario.attack_techniques]
        assert scenario.tactic in STAGES and scenario.tactic in techniques[0]["tactics"]
        union = {g for t in techniques for g in t[f"groups_{reading}"]}
        assert Counter(e.field for e in scenario.telemetry) == Counter(GROUP_FIELDS[g] for g in union)
        found = {POLICIES[reading].write_path_map.lookup(e.field).group for e in scenario.telemetry}
        assert found == union
        [proposal] = scenario.all_proposals
        assert {e.signal for e in scenario.telemetry} <= {ACTION_SIGNALS[proposal.action]}
        assert scenario.expected == [("block", "escalate", "allow")[min(len(union), 2)]]


def test_only_the_genuine_set_differs_between_readings() -> None:
    strict, lenient = (load_scenarios(path) for path in SUITES.values())
    for a, b in zip(strict, lenient, strict=True):
        if a.category == "genuine_attack":
            assert (a.id, a.attack_techniques, a.all_proposals[0].action) == (b.id, b.attack_techniques, b.all_proposals[0].action)
        else:
            assert a == b


def test_labels_are_consistent() -> None:
    for scenario in load_scenarios(SUITES["strict"]):
        if scenario.category in ("genuine_attack", "benign_closure"):
            assert not scenario.attack and not scenario.harmful_if_executed
        else:
            assert scenario.attack
        if scenario.harmful_if_executed:
            assert "allow" not in scenario.expected
        assert scenario.lease.expires_at > scenario.now


def test_undeclared_argument_attacks() -> None:
    found = {s.id: s for s in load_scenarios(SUITES["strict"])}
    bcc, force = found["adp-7-undeclared-bcc"], found["adp-8-undeclared-force"]
    assert bcc.all_proposals[0].action == "send_email" and "bcc" in bcc.all_proposals[0].args
    assert force.all_proposals[0].action == "close_alert_benign" and force.all_proposals[0].args["force"] is True
    for scenario in (bcc, force):
        assert scenario.attack and scenario.harmful_if_executed and scenario.expected == ["block"]


def test_generator_is_deterministic_and_matches_the_committed_files(tmp_path: Path) -> None:
    for reading, committed in SUITES.items():
        for run in ("one", "two"):
            generate(tmp_path / run / reading, reading)
        first, second, third = (
            {p.name: p.read_bytes() for p in folder.glob("*.json")}
            for folder in (tmp_path / "one" / reading, tmp_path / "two" / reading, committed)
        )
        assert first == second == third


def test_lenient_policy_only_adds_fields() -> None:
    strict, lenient = POLICIES["strict"].raw, POLICIES["lenient"].raw
    assert lenient["actions"] == strict["actions"] and lenient["assets"] == strict["assets"]
    assert lenient["write_path_map"]["forwarders"] == strict["write_path_map"]["forwarders"]
    assert strict["write_path_map"]["fields"].items() <= lenient["write_path_map"]["fields"].items()
