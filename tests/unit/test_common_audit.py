"""Unit tests for soar.common.audit (hash chain, tamper detection, checkpoints, CLI)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from soar.common.audit import AuditLog, verify_chain, verify_checkpoints
from soar.common.crypto import canonical_json, sha256_hex


def _write_sample_log(path: Path, count: int = 3, hmac_key: bytes | None = None) -> AuditLog:
    audit = AuditLog(path, hmac_key=hmac_key)
    for idx in range(1, count + 1):
        audit.append("test_event", {"index": idx})
    return audit


def test_audit_append_resume_and_verify_ok(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    audit1 = AuditLog(log_path)
    r1 = audit1.append("ingest", {"count": 1})
    r2 = audit1.append("triage", {"alert_id": "evt-1"})

    # Re-open from disk and append a 3rd record
    audit2 = AuditLog(log_path)
    r3 = audit2.append("policy", {"decision": "deny"})

    assert r1["seq"] == 1
    assert r1["prev_hash"] == "0" * 64
    assert r2["seq"] == 2
    assert r2["prev_hash"] == r1["hash"]
    assert r3["seq"] == 3
    assert r3["prev_hash"] == r2["hash"]

    ok, bad_seq, reason = verify_chain(log_path)
    assert ok is True
    assert bad_seq is None
    assert reason == "ok"


def test_tamper_modify_middle_line(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    _write_sample_log(log_path, count=3)

    lines = log_path.read_text(encoding="utf-8").splitlines()
    rec2 = json.loads(lines[1])
    rec2["data"]["index"] = 999
    lines[1] = canonical_json(rec2)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, bad_seq, _ = verify_chain(log_path)
    assert ok is False
    assert bad_seq == 2


def test_tamper_delete_line(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    _write_sample_log(log_path, count=3)

    lines = log_path.read_text(encoding="utf-8").splitlines()
    del lines[1]
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, bad_seq, _ = verify_chain(log_path)
    assert ok is False
    assert bad_seq == 2


def test_tamper_insert_line(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    _write_sample_log(log_path, count=3)

    lines = log_path.read_text(encoding="utf-8").splitlines()
    rec1 = json.loads(lines[0])
    forged_body = {
        "seq": 2,
        "ts": "2026-11-08T07:00:00+00:00",
        "event": "forged",
        "data": {"index": 42},
        "prev_hash": rec1["hash"],
    }
    forged = {**forged_body, "hash": sha256_hex(rec1["hash"] + canonical_json(forged_body))}
    lines.insert(1, canonical_json(forged))
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, bad_seq, _ = verify_chain(log_path)
    assert ok is False
    assert bad_seq == 3


def test_tamper_reorder_lines(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    _write_sample_log(log_path, count=3)

    lines = log_path.read_text(encoding="utf-8").splitlines()
    lines[1], lines[2] = lines[2], lines[1]
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, bad_seq, _ = verify_chain(log_path)
    assert ok is False
    assert bad_seq == 2


def test_checkpoint_hmac_verify_and_wrong_key_fails(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    key = b"correct-hmac-key"
    audit = _write_sample_log(log_path, count=2, hmac_key=key)
    ckpt = audit.checkpoint()
    assert ckpt["seq"] == 2
    assert Path(f"{log_path}.ckpt").exists()

    ok, bad_seq, _ = verify_checkpoints(log_path, key)
    assert ok is True
    assert bad_seq is None

    ok_bad, bad_seq_bad, _ = verify_checkpoints(log_path, b"wrong-hmac-key")
    assert ok_bad is False
    assert bad_seq_bad == 2


def test_cli_verify_exit_codes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log_path = tmp_path / "audit.jsonl"
    key = b"cli-hmac-key"
    audit = _write_sample_log(log_path, count=2, hmac_key=key)

    # 1. Valid chain without checkpoint
    res_ok = subprocess.run(
        [sys.executable, "-m", "soar.common.audit", "verify", str(log_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ok.returncode == 0
    assert "OK" in res_ok.stdout

    # 2. With checkpoint and valid key
    audit.checkpoint()
    monkeypatch.delenv("SOAR_HMAC_KEY_FILE", raising=False)
    monkeypatch.setenv("SOAR_HMAC_KEY", "cli-hmac-key")
    res_ckpt_ok = subprocess.run(
        [sys.executable, "-m", "soar.common.audit", "verify", str(log_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ckpt_ok.returncode == 0
    assert "OK" in res_ckpt_ok.stdout

    # 3. With checkpoint and wrong key -> exit 1
    monkeypatch.setenv("SOAR_HMAC_KEY", "bad-hmac-key")
    res_ckpt_bad = subprocess.run(
        [sys.executable, "-m", "soar.common.audit", "verify", str(log_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ckpt_bad.returncode == 1
    assert "FAIL" in res_ckpt_bad.stdout

    # 4. With checkpoint and no key -> fail closed (exit 1)
    monkeypatch.delenv("SOAR_HMAC_KEY", raising=False)
    res_no_key = subprocess.run(
        [sys.executable, "-m", "soar.common.audit", "verify", str(log_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_no_key.returncode == 1
    assert "FAIL" in res_no_key.stdout

    # 5. Tampered audit log -> exit 1
    lines = log_path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[0])
    rec["event"] = "tampered"
    lines[0] = canonical_json(rec)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    res_tampered = subprocess.run(
        [sys.executable, "-m", "soar.common.audit", "verify", str(log_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_tampered.returncode == 1
    assert "FAIL" in res_tampered.stdout
