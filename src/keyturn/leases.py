"""Leases: what a human allowed an agent to do, on what, and for how long."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from keyturn.models import UtcDatetime


class LeaseGrant(BaseModel):
    """What a human decides when granting a lease."""

    model_config = ConfigDict(extra="forbid")

    lease_id: str
    task_id: str
    principal: str
    incident_id: str | None
    allowed_actions: list[str]
    asset_scope: list[str] | Literal["*"]
    expires_at: UtcDatetime
    disruptive_budget: int = 3
    request_values: dict[str, str | list[str]] = {}
    """Values from the human's own request."""


class Lease(LeaseGrant):
    """A grant plus the state the gateway keeps about it."""

    disruptive_used: int = 0
    closed: bool = False


class LeaseStore:
    """In-memory store holding one lease per task."""

    def __init__(self) -> None:
        self._leases: dict[str, Lease] = {}

    def grant(self, lease: Lease) -> Lease:
        self._leases[lease.task_id] = lease
        return lease

    def get(self, task_id: str) -> Lease | None:
        return self._leases.get(task_id)

    def close(self, task_id: str) -> None:
        self._leases[task_id].closed = True

    def consume_disruptive(self, task_id: str) -> None:
        self._leases[task_id].disruptive_used += 1
