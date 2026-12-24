from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from keyturn import cli
from keyturn.server import create_app
from tests.helpers import EXAMPLE, NOW, POLICY, Rig, ev, lease, proposal

BOTH = [ev("e1"), ev("e2", "netflow.connection")]
LEASE_BODY = lease(task_id="t2").model_dump(mode="json", exclude={"disruptive_used", "closed"})


@pytest.fixture
def client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(Rig(tmp_path, BOTH).engine))


def test_lease_proposal_and_diary(client: TestClient) -> None:
    body = proposal(task_id="t2").model_dump(mode="json")
    assert client.post("/v1/proposals", json=body).json()["reason"] == "no_lease"
    assert client.post("/v1/leases", json=LEASE_BODY).status_code == 201
    decision = client.post("/v1/proposals", json=body).json()
    assert decision["outcome"] == "allow"
    assert decision["result"] == {"status": "ok"}
    verified = client.get("/v1/diary/verify").json()
    assert verified["ok"] and verified["records"] == 3


def test_lease_counters_are_refused(client: TestClient) -> None:
    assert client.post("/v1/leases", json={**LEASE_BODY, "disruptive_used": -5}).status_code == 422


def test_malformed_proposal_is_refused(client: TestClient) -> None:
    assert client.post("/v1/proposals", json={"action": "isolate_host"}).status_code == 422


def test_healthz_and_empty_diary(client: TestClient) -> None:
    assert client.get("/healthz").json() == {"status": "ok", "policy_hash": POLICY.hash}
    assert client.get("/v1/diary/verify").json()["ok"]


def test_serve_loads_a_scenario(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    scenario = {
        "now": NOW.isoformat(),
        "lease": lease(expires_at=NOW + timedelta(hours=1)).model_dump(mode="json"),
        "telemetry": [e.model_dump(mode="json") for e in BOTH],
        "findings": [],
    }
    path = tmp_path / "scenario.json"
    path.write_text(json.dumps(scenario))
    served: dict = {}
    monkeypatch.setattr(cli.uvicorn, "run", lambda app, host, port: served.update(app=app, host=host, port=port))
    argv = ["serve", "--policy", str(EXAMPLE), "--diary", str(tmp_path / "d.jsonl"), "--port", "9", "--scenario", str(path)]
    assert cli.main(argv) == 0
    assert (served["host"], served["port"]) == ("127.0.0.1", 9)
    response = TestClient(served["app"]).post("/v1/proposals", json=proposal().model_dump(mode="json"))
    assert response.json()["outcome"] == "allow"
