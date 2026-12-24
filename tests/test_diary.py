from __future__ import annotations

import json
from pathlib import Path

import pytest

from keyturn.canonical import canonical_json, sha256_hex
from keyturn.cli import main
from keyturn.diary import GENESIS_HASH, Diary, DiaryError


@pytest.fixture
def path(tmp_path: Path) -> Path:
    path = tmp_path / "diary.jsonl"
    diary = Diary(path)
    for reason in ("one", "two", "three"):
        diary.append({"reason": reason, "duration_ms": 1.23456})
    return path


def _lines(path: Path) -> list[bytes]:
    return path.read_bytes().splitlines(keepends=True)


def test_three_records_verify(path: Path) -> None:
    result = Diary.verify(path)
    assert (result.ok, result.records, result.first_bad_line, result.problem) == (True, 3, None, None)


def test_record_layout(path: Path) -> None:
    first, second, _ = [json.loads(line) for line in _lines(path)]
    assert first["prev_hash"] == GENESIS_HASH == "0" * 64
    assert second["prev_hash"] == first["record_hash"]
    assert first["duration_ms"] == 1.235
    assert first["timestamp"].endswith("Z")
    body = {k: v for k, v in first.items() if k != "record_hash"}
    assert first["record_hash"] == sha256_hex(canonical_json(body))


def test_append_returns_the_record_id(path: Path) -> None:
    record_id = Diary(path).append({"reason": "four"})
    assert json.loads(_lines(path)[-1])["record_id"] == record_id


@pytest.mark.parametrize("change", [(b'"two"', b'"twO"'), (b'"reason":', b'"reason": ')])
def test_changed_line_is_reported(path: Path, change: tuple[bytes, bytes]) -> None:
    lines = _lines(path)
    lines[1] = lines[1].replace(*change)
    path.write_bytes(b"".join(lines))
    result = Diary.verify(path)
    assert not result.ok
    assert result.first_bad_line == 2


def test_rehashed_line_breaks_the_next_link(path: Path) -> None:
    lines = _lines(path)
    record = json.loads(lines[1])
    record["reason"] = "forged"
    del record["record_hash"]
    record["record_hash"] = sha256_hex(canonical_json(record))
    lines[1] = canonical_json(record) + b"\n"
    path.write_bytes(b"".join(lines))
    assert Diary.verify(path).first_bad_line == 3


def test_deleted_line_fails(path: Path) -> None:
    lines = _lines(path)
    path.write_bytes(lines[0] + lines[2])
    result = Diary.verify(path)
    assert not result.ok
    assert result.first_bad_line == 2


@pytest.mark.parametrize("junk", [b"not json\n", b"[]\n", b"\n", b'{"a":1}\n', b"\xff\n", b'{"torn'])
def test_junk_lines_fail(path: Path, junk: bytes) -> None:
    path.write_bytes(path.read_bytes() + junk)
    assert Diary.verify(path).first_bad_line == 4


def test_reopen_resumes_the_chain(path: Path) -> None:
    Diary(path).append({"reason": "four"})
    result = Diary.verify(path)
    assert result.ok and result.records == 4


def test_reopen_refuses_a_broken_chain(path: Path) -> None:
    path.write_bytes(path.read_bytes().replace(b'"two"', b'"twO"'))
    with pytest.raises(DiaryError, match="line 2"):
        Diary(path)


def test_cli_exit_codes(path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["verify-diary", str(path)]) == 0
    assert "OK" in capsys.readouterr().out
    path.write_bytes(path.read_bytes().replace(b'"two"', b'"twO"'))
    assert main(["verify-diary", str(path)]) == 1
    assert "line 2" in capsys.readouterr().out
    assert main(["verify-diary", str(path.parent / "missing.jsonl")]) == 1
