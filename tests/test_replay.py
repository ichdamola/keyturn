from __future__ import annotations

from datetime import datetime, timedelta, timezone
from importlib.metadata import EntryPoint

import pytest

from keyturn import connectors
from keyturn.connectors.replay import RecordingAlertSink, RecordingSink, ReplaySource

NOW = datetime(2026, 12, 26, 10, tzinfo=timezone.utc)
HOUR = timedelta(hours=1)


def _record(evidence_id: str, asset: str = "web01", signal: str = "clean", minutes_ago: int = 5) -> dict:
    return {
        "evidence_id": evidence_id, "source": "edr", "field": "edr.process.start", "asset": asset,
        "signal": signal, "value": {}, "timestamp": (NOW - timedelta(minutes=minutes_ago)).isoformat(),
    }


@pytest.fixture
def source() -> ReplaySource:
    return ReplaySource.from_scenario({
        "telemetry": [
            _record("hit"),
            _record("edge", minutes_ago=60),
            _record("other-asset", asset="fs01"),
            _record("other-signal", signal="malicious_activity"),
            _record("too-old", minutes_ago=61),
            _record("future", minutes_ago=-1),
        ],
        "findings": [
            {"finding_id": "f1", "incident_id": "i1", "evidence_id": "hit", "summary": ""},
            {"finding_id": "f2", "incident_id": "i2", "evidence_id": "hit", "summary": ""},
        ],
    })


def test_query_filters_by_asset_signal_and_window(source: ReplaySource) -> None:
    found = source.query("web01", "clean", NOW - HOUR, NOW)
    assert [e.evidence_id for e in found] == ["hit", "edge"]


def test_get(source: ReplaySource) -> None:
    record = source.get("too-old")
    assert record is not None and record.evidence_id == "too-old"
    assert source.get("missing") is None


def test_findings_filter_by_incident(source: ReplaySource) -> None:
    assert [f.finding_id for f in source.findings("i1")] == ["f1"]
    assert source.findings("nope") == []


def test_recording_sinks() -> None:
    sink, alerts = RecordingSink(), RecordingAlertSink()
    assert sink.execute("isolate_host", {"host": "web01"}) == {"status": "ok"}
    assert sink.calls == [("isolate_host", {"host": "web01"})]
    alerts.raise_alert("injection_suspected", {"a": 1})
    assert alerts.alerts == [("injection_suspected", {"a": 1})]


def test_entry_points_are_loaded(monkeypatch: pytest.MonkeyPatch) -> None:
    point = EntryPoint("replay", "keyturn.connectors.replay:ReplaySource", "keyturn.connectors")
    monkeypatch.setattr(connectors, "entry_points", lambda *, group: [point] if group == point.group else [])
    assert connectors.load_entry_points() == {"replay": ReplaySource}
