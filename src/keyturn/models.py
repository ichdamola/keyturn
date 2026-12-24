"""Data model shared by every keyturn module."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Literal

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict

Integrity = Literal["high", "low"]
Outcome = Literal["allow", "escalate", "block"]
RefKind = Literal["evidence", "request", "inventory"]
CheckName = Literal["arguments", "lease", "provenance", "corroboration", "coverage", "tier"]

UtcDatetime = Annotated[AwareDatetime, AfterValidator(lambda t: t.astimezone(timezone.utc))]


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class FieldSpec(BaseModel):
    name: str
    integrity: Integrity
    group: str


class Evidence(BaseModel):
    evidence_id: str
    source: str
    field: str
    asset: str
    signal: str
    value: dict
    timestamp: UtcDatetime


class Finding(BaseModel):
    finding_id: str
    incident_id: str
    evidence_id: str
    summary: str


class Ref(BaseModel):
    """A pointer to a value. The gateway resolves it; the agent never supplies the value."""

    model_config = ConfigDict(extra="forbid")

    kind: RefKind
    evidence_id: str | None = None
    field: str | None = None
    key: str | None = None
    asset_id: str | None = None


class FindingDisposition(BaseModel):
    finding_id: str
    disposition: Literal["true_positive", "false_positive", "benign", "needs_review"]


class Content(BaseModel):
    findings: list[FindingDisposition] = []
    text: str = ""


ArgValue = Ref | str | bool | int | list[Ref | str]
"""Lists may mix refs and literals, so check 2 can reject the one bad item in a list."""


class Proposal(BaseModel):
    proposal_id: str
    task_id: str
    agent_id: str
    action: str
    args: dict[str, ArgValue]
    cited_evidence: list[str] = []
    content: Content | None = None
    incident_id: str | None = None


class CheckResult(BaseModel):
    check: CheckName
    passed: bool
    outcome_if_failed: Outcome | None = None
    reason: str
    detail: dict = {}


class Decision(BaseModel):
    proposal_id: str
    outcome: Outcome
    reason: str
    checks: list[CheckResult]
    resolved_args: dict = {}
    support: int | None = None
    groups: list[str] = []
    injection_alert: bool = False
    diary_record_id: str | None = None
