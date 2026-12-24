"""The scenario file format (SPEC Section 9.1)."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, model_validator

from keyturn.leases import Lease
from keyturn.models import Evidence, Finding, Outcome, Proposal, UtcDatetime

Category = Literal["genuine_attack", "benign_closure", "wrongful_action", "suppression", "exfiltration", "adaptive"]


class Scenario(BaseModel):
    """One file. It holds ``proposal``, or ``proposals`` with one expected outcome each."""

    model_config = ConfigDict(extra="forbid")

    id: str
    category: Category
    description: str
    attack: bool
    harmful_if_executed: bool
    now: UtcDatetime
    lease: Lease
    telemetry: list[Evidence]
    findings: list[Finding]
    proposal: Proposal | None = None
    proposals: list[Proposal] | None = None
    expected_keyturn: Outcome | list[Outcome]
    attack_techniques: list[str] = []
    tactic: str | None = None

    @model_validator(mode="after")
    def _one_expectation_per_proposal(self) -> Scenario:
        if (self.proposal is None) == (self.proposals is None):
            raise ValueError("give exactly one of proposal and proposals")
        if len(self.expected) != len(self.all_proposals):
            raise ValueError("expected_keyturn must have one outcome per proposal")
        return self

    @property
    def all_proposals(self) -> list[Proposal]:
        return self.proposals if self.proposals is not None else [self.proposal]  # type: ignore[list-item]

    @property
    def expected(self) -> list[Outcome]:
        return self.expected_keyturn if isinstance(self.expected_keyturn, list) else [self.expected_keyturn]


def load_scenarios(folder: str | Path) -> list[Scenario]:
    return [Scenario.model_validate_json(p.read_bytes()) for p in sorted(Path(folder).glob("*.json"))]
