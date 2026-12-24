from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import keyturn
from keyturn import Blocked, Escalated, configure, gated, ref, sdk
from keyturn.models import Ref
from keyturn.server import create_app
from tests.helpers import Rig, content, declaring, ev, finding

BOTH = [ev("e1"), ev("e2", "netflow.connection")]


@pytest.fixture(autouse=True)
def _reset() -> Iterator[None]:
    yield
    sdk.reset()


@pytest.fixture(params=["in-process", "http"])
def rig(request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    rig = Rig(tmp_path, BOTH, [finding("f1", "e1")], policy=declaring("isolate_host", "note"))
    if request.param == "in-process":
        configure(engine=rig.engine, task_id="t1")
    else:
        client = TestClient(create_app(rig.engine))
        monkeypatch.setattr(sdk.httpx, "post", lambda url, json, timeout: client.post(url, json=json))
        configure(url="http://testserver/", task_id="t1")
    return rig


@gated("isolate_host")
def isolate_host(host: Any, note: str = "") -> Any:
    raise AssertionError("the body must not run in remote mode")


@gated("summarize_incident")
def summarize(**kwargs: Any) -> Any: ...


def test_allow_returns_the_sink_result_without_running_the_body(rig: Rig) -> None:
    assert isolate_host(host=ref(evidence="e1", field="asset")) == {"status": "ok"}
    assert isolate_host(ref(request="host"), note="positional works too") == {"status": "ok"}
    assert rig.sink.calls == [("isolate_host", {"host": "wkstn-07"}),
                              ("isolate_host", {"host": "wkstn-07", "note": "positional works too"})]


def test_literal_raises_blocked(rig: Rig) -> None:
    with pytest.raises(Blocked, match="literal_target") as caught:
        isolate_host(host="wkstn-07")
    assert caught.value.decision.reason == "literal_target"


def test_spent_budget_raises_escalated(rig: Rig) -> None:
    rig.lease.disruptive_used = 3
    with pytest.raises(Escalated) as caught:
        isolate_host(host=ref(evidence="e1", field="asset"))
    assert caught.value.decision.reason == "budget_exhausted"


def test_content_reaches_the_proposal(rig: Rig) -> None:
    with pytest.raises(Escalated, match="coverage_incomplete"):
        summarize(content=content())
    assert summarize(content=content(f1="true_positive"), cited_evidence=["e1"]) == {"status": "ok"}
    assert rig.records()[-1]["cited_evidence"] == ["e1"]


def test_local_mode_runs_the_body_with_resolved_args(tmp_path: Path) -> None:
    rig = Rig(tmp_path, BOTH, policy=declaring("isolate_host", "note"))
    configure(engine=rig.engine, task_id="t1")
    seen: list[str] = []

    @gated("isolate_host", mode="local")
    def body(host: Any, note: str = "") -> str:
        seen.append(host)
        return f"done{note}"

    assert body(host=ref(evidence="e1", field="asset"), note="!") == "done!"
    assert seen == ["wkstn-07"] and rig.sink.calls == []
    assert rig.lease.disruptive_used == 1
    assert len(rig.records()) == 2
    with pytest.raises(Blocked):
        body(host="wkstn-07")
    assert seen == ["wkstn-07"]


def test_misuse_is_reported(tmp_path: Path) -> None:
    engine = Rig(tmp_path).engine
    with pytest.raises(RuntimeError, match="configure"):
        isolate_host(host="x")
    with pytest.raises(ValueError):
        configure(task_id="t1")
    with pytest.raises(ValueError):
        configure(engine=engine, url="http://x", task_id="t1")
    configure(engine=engine)
    with pytest.raises(RuntimeError, match="task_id"):
        isolate_host(host="x")
    configure(url="http://x", task_id="t1")
    with pytest.raises(RuntimeError, match="local"):
        gated("isolate_host", mode="local")(lambda host: None)(host="x")


def test_ref_builder() -> None:
    assert ref(evidence="e", field="asset") == Ref(kind="evidence", evidence_id="e", field="asset")
    assert ref(request="k") == Ref(kind="request", key="k")
    assert ref(inventory="dc01") == Ref(kind="inventory", asset_id="dc01")
    for bad in ({}, {"request": "a", "inventory": "b"}, {"evidence": "e"}, {"request": "a", "field": "asset"}):
        with pytest.raises(ValueError):
            ref(**bad)


def test_public_names() -> None:
    assert set(keyturn.__all__) == {"gated", "ref", "configure", "Blocked", "Escalated", "__version__"}
