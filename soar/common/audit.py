"""Tamper-evident append-only JSONL audit log with hash chain and HMAC checkpoints."""

from __future__ import annotations

import argparse
import json
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from soar.common.compat import UTC
from soar.common.crypto import canonical_json, hmac_sha256_hex, hmac_verify, load_hmac_key, sha256_hex

_GENESIS_HASH = "0" * 64
_REQUIRED_RECORD_KEYS = frozenset({"seq", "ts", "event", "data", "prev_hash", "hash"})
_REQUIRED_CKPT_KEYS = frozenset({"seq", "hash", "hmac"})


class AuditLog:
    """Append-only tamper-evident JSONL audit log."""

    def __init__(self, path: str | Path, hmac_key: bytes | None = None) -> None:
        self.path = Path(path)
        self._hmac_key = hmac_key
        self._last_seq = 0
        self._last_hash = _GENESIS_HASH
        self._lock = threading.Lock()  # one writer at a time inside this process
        self._load_tail()

    def _load_tail(self) -> None:
        if not self.path.exists():
            return
        content = self.path.read_text(encoding="utf-8")
        if not content:
            return
        lines = content.splitlines()
        if not lines[-1].strip():
            raise ValueError("Corrupt audit log: trailing blank line")
        last = json.loads(lines[-1])
        if not isinstance(last, dict) or not (_REQUIRED_RECORD_KEYS <= last.keys()):
            raise ValueError("Corrupt audit log: invalid last record")
        seq = last["seq"]
        digest = last["hash"]
        if not isinstance(seq, int) or isinstance(seq, bool) or not isinstance(digest, str):
            raise ValueError("Corrupt audit log: invalid seq or hash type in last record")
        self._last_seq = seq
        self._last_hash = digest

    def append(self, event: str, data: dict[str, Any]) -> dict[str, Any]:
        """Append a single chained audit record and fsync to disk."""
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            seq = self._last_seq + 1
            ts = datetime.now(UTC).isoformat()
            prev_hash = self._last_hash
            body: dict[str, Any] = {
                "seq": seq,
                "ts": ts,
                "event": event,
                "data": data,
                "prev_hash": prev_hash,
            }
            digest = sha256_hex(prev_hash + canonical_json(body))
            record: dict[str, Any] = {**body, "hash": digest}
            line = canonical_json(record) + "\n"
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
            self._last_seq = seq
            self._last_hash = digest
            return record

    def checkpoint(self) -> dict[str, Any]:
        """Write an HMAC-signed checkpoint for the latest record to <path>.ckpt."""
        if self._hmac_key is None:
            raise ValueError("HMAC key is required to create a checkpoint")
        if self._last_seq == 0:
            raise ValueError("Cannot checkpoint an empty audit log")
        mac = hmac_sha256_hex(self._hmac_key, f"{self._last_seq}:{self._last_hash}")
        ckpt: dict[str, Any] = {
            "seq": self._last_seq,
            "hash": self._last_hash,
            "hmac": mac,
        }
        ckpt_path = Path(f"{self.path}.ckpt")
        ckpt_path.parent.mkdir(parents=True, exist_ok=True)
        with ckpt_path.open("a", encoding="utf-8") as fh:
            fh.write(canonical_json(ckpt) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return ckpt


def verify_chain(path: str | Path) -> tuple[bool, int | None, str]:
    """Verify hash-chain integrity of an audit JSONL file.

    Detects field edits, deletions, insertions, and reordered lines.
    Returns ``(ok, first_bad_seq, reason)``.
    """
    audit_path = Path(path)
    if not audit_path.exists():
        return (False, None, "audit file does not exist")
    content = audit_path.read_text(encoding="utf-8")
    if content == "":
        return (True, None, "empty audit log")

    lines = content.splitlines()
    expected_seq = 1
    expected_prev_hash = _GENESIS_HASH

    for line in lines:
        if not line.strip():
            return (False, expected_seq, f"blank line at seq {expected_seq}")
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            return (False, expected_seq, f"invalid JSON at seq {expected_seq}: {exc}")
        if not isinstance(record, dict):
            return (False, expected_seq, f"record is not an object at seq {expected_seq}")
        if not (_REQUIRED_RECORD_KEYS <= record.keys()):
            return (False, expected_seq, f"missing required fields at seq {expected_seq}")

        seq = record["seq"]
        if not isinstance(seq, int) or isinstance(seq, bool) or seq != expected_seq:
            return (False, expected_seq, f"sequence mismatch: expected {expected_seq}, got {seq!r}")

        prev_hash = record["prev_hash"]
        if prev_hash != expected_prev_hash:
            return (False, expected_seq, f"prev_hash mismatch at seq {expected_seq}")

        body = {k: v for k, v in record.items() if k != "hash"}
        expected_hash = sha256_hex(expected_prev_hash + canonical_json(body))
        if record["hash"] != expected_hash:
            return (False, expected_seq, f"hash mismatch at seq {expected_seq}")

        expected_prev_hash = expected_hash
        expected_seq += 1

    return (True, None, "ok")


def verify_checkpoints(path: str | Path, key: bytes) -> tuple[bool, int | None, str]:
    """Verify HMAC signatures in ``<path>.ckpt`` against *key* and the audit log."""
    audit_path = Path(path)
    ckpt_path = Path(f"{audit_path}.ckpt")
    if not ckpt_path.exists():
        return (False, None, "checkpoint file does not exist")

    audit_hashes: dict[int, str] = {}
    if audit_path.exists():
        for idx, line in enumerate(audit_path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                return (False, idx, f"blank line in audit log at line {idx}")
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return (False, idx, f"corrupt JSON in audit log at line {idx}")
            if isinstance(rec, dict):
                seq_val = rec.get("seq")
                hash_val = rec.get("hash")
                if isinstance(seq_val, int) and not isinstance(seq_val, bool) and isinstance(hash_val, str):
                    audit_hashes[seq_val] = hash_val

    ckpt_lines = ckpt_path.read_text(encoding="utf-8").splitlines()
    if not ckpt_lines:
        return (False, None, "checkpoint file is empty")

    for idx, line in enumerate(ckpt_lines, start=1):
        if not line.strip():
            return (False, None, f"blank line in checkpoint at line {idx}")
        try:
            ckpt = json.loads(line)
        except json.JSONDecodeError as exc:
            return (False, None, f"invalid JSON in checkpoint line {idx}: {exc}")
        if not isinstance(ckpt, dict) or not (_REQUIRED_CKPT_KEYS <= ckpt.keys()):
            return (False, None, f"missing required checkpoint fields at line {idx}")

        seq = ckpt["seq"]
        digest = ckpt["hash"]
        mac = ckpt["hmac"]
        if (
            not isinstance(seq, int)
            or isinstance(seq, bool)
            or not isinstance(digest, str)
            or not isinstance(mac, str)
        ):
            return (False, None, f"invalid checkpoint field types at line {idx}")

        if not hmac_verify(key, f"{seq}:{digest}", mac):
            return (False, seq, f"checkpoint HMAC mismatch at seq {seq}")
        if audit_hashes.get(seq) != digest:
            return (False, seq, f"checkpoint hash does not match audit log at seq {seq}")

    return (True, None, "ok")


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint: ``python -m soar.common.audit verify <file>``."""
    parser = argparse.ArgumentParser(prog="soar.common.audit")
    subparsers = parser.add_subparsers(dest="command", required=True)
    verify_parser = subparsers.add_parser("verify", help="Verify audit log hash chain")
    verify_parser.add_argument("file", help="Path to audit JSONL file")

    args = parser.parse_args(argv)
    if args.command == "verify":
        ok, bad_seq, reason = verify_chain(args.file)
        if not ok:
            print(f"FAIL: seq={bad_seq} reason={reason}")
            return 1

        ckpt_path = Path(f"{args.file}.ckpt")
        if ckpt_path.exists():
            has_key = bool(
                os.environ.get("SOAR_HMAC_KEY_FILE", "").strip()
                or os.environ.get("SOAR_HMAC_KEY", "").strip()
            )
            if not has_key:
                # Fail closed: without the key, a fully rewritten chain would look valid.
                print("FAIL: checkpoint file exists but no HMAC key configured (set SOAR_HMAC_KEY_FILE)")
                return 1
            try:
                key = load_hmac_key()
            except Exception as exc:
                print(f"FAIL: could not load HMAC key: {exc}")
                return 1
            ckpt_ok, ckpt_seq, ckpt_reason = verify_checkpoints(args.file, key)
            if not ckpt_ok:
                print(f"FAIL: checkpoint seq={ckpt_seq} reason={ckpt_reason}")
                return 1
            print("OK (chain and checkpoints verified)")
            return 0

        print("OK")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
