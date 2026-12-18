"""Tamper-evident append-only JSONL audit log with hash chain and HMAC checkpoints."""

from __future__ import annotations

import argparse
import json
import os
import re
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from soar.common.compat import UTC
from soar.common.crypto import canonical_json, hmac_sha256_hex, hmac_verify, load_hmac_key, sha256_hex

_GENESIS_HASH = "0" * 64
_REQUIRED_RECORD_KEYS = frozenset({"seq", "ts", "event", "data", "prev_hash", "hash"})
_REQUIRED_CKPT_KEYS = frozenset({"seq", "hash", "hmac"})
ROTATED_EVENT = "audit_rotated"


def _segment_re(path: Path) -> re.Pattern[str]:
    return re.compile(re.escape(path.name) + r"\.(\d{12})-(\d{12})$")


def segments(path: str | Path) -> list[Path]:
    """Rotated parts of *path* (``<name>.<first seq>-<last seq>``), oldest first; the live file is not included."""
    p = Path(path)
    pat = _segment_re(p)
    found = [(int(m.group(1)), q) for q in p.parent.glob(p.name + ".*") if (m := pat.fullmatch(q.name))]
    return [q for _, q in sorted(found)]


def _last_record(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines:
        return None
    if not lines[-1].strip():
        raise ValueError("Corrupt audit log: trailing blank line")
    last = json.loads(lines[-1])
    if not isinstance(last, dict) or not (_REQUIRED_RECORD_KEYS <= last.keys()):
        raise ValueError("Corrupt audit log: invalid last record")
    return last


def rotate_if_large(path: str | Path, max_bytes: int) -> Path | None:
    """Start-up rotation: move a live file larger than *max_bytes* to ``<name>.<first>-<last>``.

    The chain is not restarted: the new live file continues seq and prev_hash from the segment and
    opens with an ``audit_rotated`` record, so ``verify_chain`` checks all parts as one chain.
    Segments are never deleted here. Call only while no other writer holds the file (start-up).
    """
    p = Path(path)
    if max_bytes <= 0 or not p.exists() or p.stat().st_size <= max_bytes:
        return None
    ok, bad, why = verify_chain(p)
    if not ok:  # never bury a broken chain inside a segment: leave it for a human
        raise ValueError(f"audit log not rotated, chain invalid at seq {bad}: {why}")
    first = json.loads(p.read_text(encoding="utf-8").split("\n", 1)[0])
    last = _last_record(p)
    assert last is not None
    seg = p.with_name(f"{p.name}.{first['seq']:012d}-{last['seq']:012d}")
    if seg.exists():
        raise ValueError(f"audit segment already exists: {seg}")
    os.replace(p, seg)
    dir_fd = os.open(p.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    info = {"segment": seg.name, "last_seq": last["seq"], "last_hash": last["hash"], "bytes": seg.stat().st_size}
    AuditLog(p).append(ROTATED_EVENT, info)
    return seg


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
        last = _last_record(self.path)
        if last is None:  # empty live file: continue the chain of the newest segment (crash right after rotation)
            parts = segments(self.path)
            last = _last_record(parts[-1]) if parts else None
        if last is None:
            return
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
    """Verify hash-chain integrity of an audit JSONL file and its rotated segments, as one chain.

    Detects field edits, deletions, insertions, reordered lines and a missing or altered segment
    (each part must start exactly where the previous one ended, the first at seq 1 / genesis).
    Returns ``(ok, first_bad_seq, reason)``.
    """
    audit_path = Path(path)
    parts = segments(audit_path)
    if not audit_path.exists() and not parts:
        return (False, None, "audit file does not exist")
    lines: list[str] = []
    for part in [*parts, audit_path]:
        if part.exists():
            lines += part.read_text(encoding="utf-8").splitlines()
    if not lines:
        return (True, None, "empty audit log")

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
    audit_lines: list[str] = []
    for part in [*segments(audit_path), audit_path]:  # checkpoints may point into rotated segments
        if part.exists():
            audit_lines += part.read_text(encoding="utf-8").splitlines()
    if audit_lines:
        for idx, line in enumerate(audit_lines, start=1):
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
