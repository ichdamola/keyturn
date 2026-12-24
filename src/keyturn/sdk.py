"""What agent code imports: ``gated``, ``ref`` and ``configure``."""

from __future__ import annotations

import functools
import inspect
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

import httpx

from keyturn.engine import Engine
from keyturn.models import Decision, Proposal, Ref

PROPOSAL_FIELDS = ("content", "cited_evidence", "incident_id")
"""Keyword arguments that fill the proposal itself instead of its ``args``."""

HTTP_TIMEOUT_SECONDS = 30.0


class _Refused(Exception):
    def __init__(self, decision: Decision) -> None:
        super().__init__(f"{decision.outcome}: {decision.reason}")
        self.decision = decision


class Blocked(_Refused):
    """The gateway blocked the proposal."""


class Escalated(_Refused):
    """The gateway passed the proposal to a human."""


@dataclass(frozen=True)
class _Config:
    engine: Engine | None
    url: str | None
    agent_id: str
    task_id: str | None


_config: _Config | None = None


def configure(*, engine: Engine | None = None, url: str | None = None, agent_id: str = "agent",
              task_id: str | None = None) -> None:
    """Point the SDK at an in-process engine or at a keyturn server."""
    global _config
    if (engine is None) == (url is None):
        raise ValueError("pass exactly one of engine or url")
    _config = _Config(engine, url.rstrip("/") if url else None, agent_id, task_id)


def reset() -> None:
    """Forget the configuration."""
    global _config
    _config = None


def ref(*, evidence: str | None = None, field: str | None = None, request: str | None = None,
        inventory: str | None = None) -> Ref:
    """Point at a value for the gateway to resolve. Give exactly one origin."""
    if sum(origin is not None for origin in (evidence, request, inventory)) != 1:
        raise ValueError("pass exactly one of evidence, request or inventory")
    if (evidence is None) != (field is None):
        raise ValueError("field goes with evidence, and evidence needs a field")
    if evidence is not None:
        return Ref(kind="evidence", evidence_id=evidence, field=field)
    if request is not None:
        return Ref(kind="request", key=request)
    return Ref(kind="inventory", asset_id=inventory)


def gated(action: str, *, mode: Literal["remote", "local"] = "remote") -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Turn calls to the decorated function into proposals.

    In ``remote`` mode the gateway executes the action and the function body never
    runs. In ``local`` mode (development only) the body runs in the agent's own
    process with the resolved arguments, so it is not a security boundary.
    """

    def decorate(function: Callable[..., Any]) -> Callable[..., Any]:
        signature = inspect.signature(function)

        @functools.wraps(function)
        def call(*args: Any, **kwargs: Any) -> Any:
            config = _current_config()
            proposal = _build_proposal(action, config, _named_arguments(signature, args, kwargs))
            if mode == "local":
                return _run_locally(config, proposal, function)
            decision, result = _submit(config, proposal)
            _raise_unless_allowed(decision)
            return result

        return call

    return decorate


def _current_config() -> _Config:
    if _config is None:
        raise RuntimeError("call keyturn.configure(...) first")
    if _config.task_id is None:
        raise RuntimeError("keyturn.configure(...) needs a task_id")
    return _config


def _named_arguments(signature: inspect.Signature, args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    if not args:
        return kwargs
    names = [p.name for p in signature.parameters.values()
             if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    if len(args) > len(names):
        raise TypeError("too many positional arguments")
    positional = dict(zip(names, args))
    if positional.keys() & kwargs.keys():
        raise TypeError("an argument was passed twice")
    return {**positional, **kwargs}


def _build_proposal(action: str, config: _Config, named: dict[str, Any]) -> Proposal:
    return Proposal.model_validate({
        "proposal_id": str(uuid.uuid4()),
        "task_id": config.task_id,
        "agent_id": config.agent_id,
        "action": action,
        "args": {k: v for k, v in named.items() if k not in PROPOSAL_FIELDS},
        **{k: v for k, v in named.items() if k in PROPOSAL_FIELDS},
    })


def _submit(config: _Config, proposal: Proposal) -> tuple[Decision, Any]:
    if config.engine is not None:
        return config.engine.submit(proposal)
    response = httpx.post(f"{config.url}/v1/proposals", json=proposal.model_dump(mode="json"),
                          timeout=HTTP_TIMEOUT_SECONDS)
    response.raise_for_status()
    body = response.json()
    return Decision.model_validate(body), body.get("result")


class _LocalSink:
    """Runs the decorated function, and keeps its return value out of the diary."""

    def __init__(self, function: Callable[..., Any]) -> None:
        self._function = function
        self.returned: Any = None

    def execute(self, action: str, args: dict) -> dict:
        self.returned = self._function(**args)
        return {"status": "ok"}


def _run_locally(config: _Config, proposal: Proposal, function: Callable[..., Any]) -> Any:
    if config.engine is None:
        raise RuntimeError("local mode needs an in-process engine, because a server would also execute the action")
    sink = _LocalSink(function)
    decision, _ = config.engine.submit(proposal, sink=sink)
    _raise_unless_allowed(decision)
    return sink.returned


def _raise_unless_allowed(decision: Decision) -> None:
    if decision.outcome == "block":
        raise Blocked(decision)
    if decision.outcome == "escalate":
        raise Escalated(decision)
