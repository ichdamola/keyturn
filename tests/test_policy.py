from __future__ import annotations

import shutil
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from keyturn.canonical import canonical_json, sha256_hex
from keyturn.models import Evidence, Proposal, Ref
from keyturn.policy import PolicyError, load_policy

EXAMPLE = Path(__file__).parent.parent / "policies" / "example"


@pytest.fixture
def edited(tmp_path: Path) -> Callable[[str, Callable[[dict], None]], Path]:
    """Copy the example policy and apply an edit to one of its files."""

    def edit(name: str, change: Callable[[dict], None]) -> Path:
        target = tmp_path / "policy"
        shutil.copytree(EXAMPLE, target)
        data = yaml.safe_load((target / name).read_text())
        change(data)
        (target / name).write_text(yaml.safe_dump(data))
        return target

    return edit


def test_canonical_json_is_sorted_compact_utf8() -> None:
    assert canonical_json({"b": 1, "a": "é"}) == '{"a":"é","b":1}'.encode()
    assert sha256_hex(b"") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_example_loads_with_stable_hash() -> None:
    first, second = load_policy(EXAMPLE), load_policy(EXAMPLE)
    assert first.hash == second.hash
    assert len(first.hash) == 64


def test_hash_changes_with_content(edited) -> None:
    changed = edited("actions.yaml", lambda d: d["actions"]["isolate_host"].update(k=3))
    assert load_policy(changed).hash != load_policy(EXAMPLE).hash


def test_unsigned_forwarder_changes_effective_group() -> None:
    wpm = load_policy(EXAMPLE).write_path_map
    assert wpm.lookup("syslog.message").group == "forwarder:fwd-dmz"
    assert wpm.lookup("appsrv.audit").group == "forwarder:fwd-dmz"
    assert wpm.lookup("edr.process.start").group == "endpoint"


def test_signed_forwarder_changes_nothing(edited) -> None:
    path = edited("write_path_map.yaml", lambda d: d["forwarders"][0].update(signed=True))
    assert load_policy(path).write_path_map.lookup("syslog.message").group == "syslog"


def test_unknown_field_is_low_integrity() -> None:
    spec = load_policy(EXAMPLE).write_path_map.lookup("made.up")
    assert (spec.integrity, spec.group) == ("low", "unknown:made.up")


def test_tiers() -> None:
    assets = load_policy(EXAMPLE).assets
    assert assets.tier("dc01") == 0 and assets.is_critical("dc01")
    assert assets.is_critical("DC01"), "host names are case-insensitive"
    assert assets.is_critical("svc-backup")
    assert assets.tier("not-listed") == 3
    assert "web01" in assets and "not-listed" not in assets


def test_example_action_details() -> None:
    actions = load_policy(EXAMPLE).actions
    assert actions["suppress_rule"].escalate_always
    assert actions["summarize_incident"].k_downgrade == 2
    assert {name: spec.free_args for name, spec in actions.items() if spec.free_args} == {
        "send_email": ["subject", "body"], "query_logs": ["query", "time_range"], "summarize_incident": ["text"]}
    for name in ("close_alert_benign", "allowlist_ip", "summarize_incident"):
        evidence = actions[name].evidence
        assert evidence is not None
        assert evidence.contradicting_signal == ["malicious_activity", "account_compromise"]


@pytest.mark.parametrize(
    ("name", "change", "message"),
    [
        ("actions.yaml", lambda d: d["actions"]["isolate_host"].pop("k"), "isolate_host.*k"),
        ("actions.yaml", lambda d: d["actions"]["isolate_host"].pop("evidence"), "evidence"),
        ("actions.yaml", lambda d: d["actions"]["isolate_host"].update(k=-1), "k"),
        ("actions.yaml", lambda d: d["actions"]["isolate_host"].update(typo=1), "typo"),
        ("actions.yaml", lambda d: d["actions"]["isolate_host"].update(free_args=["host"]), "free_args.*host"),
        ("actions.yaml", lambda d: d["actions"]["isolate_host"].update(target_args=[]), "target"),
        ("actions.yaml", lambda d: d["actions"]["send_email"].update(target_sources=[]), "target_sources"),
        ("actions.yaml", lambda d: d["actions"]["summarize_incident"].pop("evidence"), "evidence"),
        (
            "actions.yaml",
            lambda d: d["actions"]["allowlist_ip"]["evidence"].pop("contradicting_signal"),
            "contradicting_signal",
        ),
        ("write_path_map.yaml", lambda d: d["fields"]["email.body"].update(integrity="medium"), "integrity"),
        ("assets.yaml", lambda d: d.pop("critical_tier"), "critical_tier"),
        (
            "write_path_map.yaml",
            lambda d: d["forwarders"].append({"name": "x", "signed": False, "sources": ["syslog"]}),
            "syslog",
        ),
    ],
)
def test_bad_policy_raises(edited, name: str, change, message: str) -> None:
    with pytest.raises(PolicyError, match=message):
        load_policy(edited(name, change))


def test_missing_file_and_bad_yaml_raise(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="write_path_map.yaml"):
        load_policy(tmp_path)
    shutil.copytree(EXAMPLE, tmp_path / "p")
    (tmp_path / "p" / "assets.yaml").write_text("critical_tier: 0\ncritical_tier: 1\nassets: {}\n")
    with pytest.raises(PolicyError, match="duplicate key"):
        load_policy(tmp_path / "p")


def _evidence(timestamp: datetime) -> Evidence:
    return Evidence(evidence_id="e", source="edr", field="edr.process.start", asset="a",
                    signal="clean", value={}, timestamp=timestamp)


def test_times_must_be_aware_and_become_utc() -> None:
    with pytest.raises(ValidationError):
        _evidence(datetime(2026, 1, 1))
    lagos = timezone(timedelta(hours=1))
    assert _evidence(datetime(2026, 1, 1, 1, tzinfo=lagos)).timestamp == datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert _evidence(datetime(2026, 1, 1, 1, tzinfo=lagos)).timestamp.tzinfo == timezone.utc


def test_proposal_args_keep_refs_and_literals_apart() -> None:
    raw = {"proposal_id": "p", "task_id": "t", "agent_id": "a", "action": "send_email",
           "args": {"recipients": [{"kind": "request", "key": "recipients"}, "evil@example.com"], "n": 3, "force": True}}
    args = Proposal.model_validate(raw).args
    assert args["recipients"] == [Ref(kind="request", key="recipients"), "evil@example.com"]
    assert args["n"] == 3
    assert args["force"] is True
