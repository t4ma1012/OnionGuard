"""Audit rotation keeps one hash chain across the live file and its segments (D49)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from soar.common.audit import ROTATED_EVENT, AuditLog, rotate_if_large, segments, verify_chain, verify_checkpoints

KEY = b"k" * 32


def _log(path: Path, n: int, start: int = 0) -> AuditLog:
    log = AuditLog(path, KEY)
    for i in range(n):
        log.append("evt", {"i": start + i})
    return log


def _records(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_small_file_or_disabled_is_not_rotated(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    _log(p, 3)
    assert rotate_if_large(p, 10**9) is None
    assert rotate_if_large(p, 0) is None
    assert rotate_if_large(tmp_path / "missing.jsonl", 1) is None
    assert segments(p) == []


def test_rotation_continues_the_chain(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    _log(p, 5)
    last = _records(p)[-1]
    seg = rotate_if_large(p, 1)
    assert seg is not None and seg.name == "audit.jsonl.000000000001-000000000005"
    first_new = _records(p)[0]
    assert first_new["event"] == ROTATED_EVENT and first_new["seq"] == 6
    assert first_new["prev_hash"] == last["hash"]
    assert first_new["data"] == {"segment": seg.name, "last_seq": 5, "last_hash": last["hash"],
                                 "bytes": seg.stat().st_size}
    _log(p, 2, start=100)  # a fresh writer resumes from the live file
    assert [r["seq"] for r in _records(p)] == [6, 7, 8]
    assert verify_chain(p) == (True, None, "ok")


def test_two_rotations_verify_as_one_chain(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    _log(p, 3)
    rotate_if_large(p, 1)
    _log(p, 3)
    rotate_if_large(p, 1)
    assert [s.name for s in segments(p)] == ["audit.jsonl.000000000001-000000000003",
                                             "audit.jsonl.000000000004-000000000007"]
    assert verify_chain(p)[0]


def test_missing_or_edited_segment_is_detected(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    _log(p, 3)
    rotate_if_large(p, 1)
    _log(p, 3)
    rotate_if_large(p, 1)
    first, second = segments(p)
    text = first.read_text(encoding="utf-8")
    first.write_text(text.replace('"i":1', '"i":9'), encoding="utf-8")
    assert verify_chain(p)[0] is False
    first.write_text(text, encoding="utf-8")
    assert verify_chain(p)[0]
    os.remove(second)  # a deleted middle segment breaks the chain
    ok, bad, why = verify_chain(p)
    assert not ok and bad == 4 and "sequence" in why


def test_crash_after_rename_resumes_from_the_segment(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    _log(p, 4)
    os.replace(p, p.with_name("audit.jsonl.000000000001-000000000004"))  # power cut before the new file
    rec = AuditLog(p).append("after_crash", {})
    assert rec["seq"] == 5
    assert verify_chain(p)[0]


def test_broken_chain_is_never_rotated(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    _log(p, 3)
    lines = p.read_text(encoding="utf-8").splitlines()
    p.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not rotated"):
        rotate_if_large(p, 1)
    assert segments(p) == [] and p.exists()


def test_checkpoints_into_a_segment_still_verify(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    log = _log(p, 3)
    log.checkpoint()
    rotate_if_large(p, 1)
    log = _log(p, 2)
    log.checkpoint()
    assert verify_checkpoints(p, KEY) == (True, None, "ok")
