"""HTTP API. It has no authentication: add that before any real deployment."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI

from keyturn.diary import Diary, VerifyResult
from keyturn.engine import Engine
from keyturn.leases import Lease, LeaseGrant
from keyturn.models import Decision, Proposal


class ProposalResponse(Decision):
    """The decision, plus the sink's result when the action was executed."""

    result: Any = None


def create_app(engine: Engine) -> FastAPI:
    app = FastAPI(title="keyturn")

    @app.post("/v1/leases", status_code=201)
    def grant_lease(grant: LeaseGrant) -> Lease:
        return engine.leases.grant(Lease(**grant.model_dump()))

    @app.post("/v1/proposals")
    def submit_proposal(proposal: Proposal) -> ProposalResponse:
        decision, result = engine.submit(proposal)
        return ProposalResponse(**decision.model_dump(), result=result)

    @app.get("/v1/diary/verify")
    def verify_diary() -> VerifyResult:
        return Diary.verify(engine.diary.path)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "policy_hash": engine.policy.hash}

    return app
