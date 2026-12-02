"""Unit tests for integration stores, transport, DLQ, and normalization."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address
from pathlib import Path

import pytest

from soar.common.compat import UTC
from soar.common.crypto import sha256_hex
from soar.integration.checkpoint import CheckpointStore
from soar.integration.dedup import DedupStore, dedup_key
from soar.integration.dlq import DeadLetterQueue
from soar.integration.normalize import (
    parse_zeek_line,
    suricata_alert_to_normalized,
    zeek_record,
)
from soar.integration.transport import (
    FileInfo,
    LocalFileTransport,
    SshSftpTransport,
    _require_bytes,
    file_id,
    parse_fingerprint,
    tail_hash,
)
from soar.integration.zeek_store import ZeekStore


async def test_local_transport_and_file_id(tmp_path: Path) -> None:
    transport = LocalFileTransport()
    empty_file = tmp_path / "empty.log"
    empty_file.write_bytes(b"")
    sample_bytes = b'{"a":1}\n{"b":2}\n'
    data_file = tmp_path / "eve-2026-12-01-10:00.json"
    data_file.write_bytes(sample_bytes)

    listed = await transport.list_files(str(tmp_path), "eve-*.json")
    assert len(listed) == 1
    assert listed[0].path == str(data_file)
    assert listed[0].inode is not None
    assert listed[0].size == len(sample_bytes)

    assert await transport.stat(str(tmp_path / "missing.json")) is None
    assert await transport.read(str(data_file), 8, 7) == b'{"b":2}'
    assert await transport.read_all(str(data_file)) == sample_bytes

    # file_id uses ino:<inode> when inode present, fp:... when inode is None
    assert (await file_id(transport, listed[0])).startswith("ino:")
    no_ino_empty = FileInfo(path=str(empty_file), inode=None, size=0)
    assert await file_id(transport, no_ino_empty) == "fp:empty"
    no_ino_data = FileInfo(path=str(data_file), inode=None, size=listed[0].size)
    expected_fid = f"fp:{len(sample_bytes)}:{sha256_hex(sample_bytes)}"
    assert await file_id(transport, no_ino_data) == expected_fid
    assert parse_fingerprint(expected_fid) == (len(sample_bytes), sha256_hex(sample_bytes))
    assert await tail_hash(transport, str(data_file), len(sample_bytes)) == sha256_hex(sample_bytes)
    assert await tail_hash(transport, str(data_file), 0) is None


def test_ssh_sftp_transport_requires_known_hosts_and_is_readonly(tmp_path: Path) -> None:
    key_file = tmp_path / "id_ed25519"
    key_file.write_text("fake-key", encoding="utf-8")
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("", encoding="utf-8")

    with pytest.raises(ValueError, match="known_hosts"):
        SshSftpTransport(host="10.10.1.2", client_keys=key_file, known_hosts="")

    with pytest.raises(ValueError, match="key"):
        SshSftpTransport(host="10.10.1.2", client_keys=(), known_hosts=known_hosts)

    ssh_transport = SshSftpTransport(
        host="10.10.1.2",
        username="soar-reader",
        client_keys=key_file,
        known_hosts=known_hosts,
    )
    for forbidden_method in ("write", "put", "remove", "unlink", "rename", "rmdir", "mkdir"):
        assert not hasattr(ssh_transport, forbidden_method)


def test_sftp_read_result_must_be_bytes() -> None:
    assert _require_bytes(b"abc") == b"abc"
    with pytest.raises(TypeError, match="expected bytes"):
        _require_bytes("abc")


def test_checkpoint_store_get_set_roundtrip(tmp_path: Path) -> None:
    store = CheckpointStore(tmp_path / "soar.db")
    try:
        assert store.get("suricata:eve") is None
        saved = store.set("suricata:eve", "/nsm/suricata/eve-10.json", "ino:123", 512, 1700000000.5)
        assert saved.offset == 512

        loaded = store.get("suricata:eve")
        assert loaded is not None
        assert loaded.stream == "suricata:eve"
        assert loaded.path == "/nsm/suricata/eve-10.json"
        assert loaded.file_id == "ino:123"
        assert loaded.offset == 512
        assert loaded.last_ts == 1700000000.5

        store.set("suricata:eve", "/nsm/suricata/eve-11.json", "fp:abc", 0, None)
        updated = store.get("suricata:eve")
        assert updated is not None
        assert updated.path == "/nsm/suricata/eve-11.json"
        assert updated.file_id == "fp:abc"
        assert updated.offset == 0
        assert updated.last_ts is None
    finally:
        store.close()


def test_dedup_key_stability_and_store_prune(tmp_path: Path) -> None:
    dt_utc = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    dt_offset = dt_utc.astimezone(timezone(timedelta(hours=7)))

    k1 = dedup_key("suricata", "9000003", dt_utc, "1001")
    k2 = dedup_key("suricata", "9000003", dt_offset, "1001")
    k3 = dedup_key("suricata", "9000003", "2026-12-01T10:00:00Z", "1001")
    k4 = dedup_key("suricata", "9000003", dt_utc.timestamp(), "1001")
    assert k1 == k2 == k3 == k4

    k_diff = dedup_key("suricata", "9000004", dt_utc, "1001")
    assert k1 != k_diff

    store = DedupStore(tmp_path / "soar.db")
    try:
        assert store.check_and_add(k1, seen_at=100.0) is True
        assert store.check_and_add(k1, seen_at=200.0) is False
        assert store.check_and_add(k_diff, seen_at=300.0) is True

        pruned = store.prune(250.0)
        assert pruned == 1
        # k1 was pruned so it can be added again; k_diff remains
        assert store.check_and_add(k1, seen_at=400.0) is True
        assert store.check_and_add(k_diff, seen_at=400.0) is False
    finally:
        store.close()


def test_dlq_writes_truncated_jsonl_and_never_crashes(tmp_path: Path) -> None:
    dlq_path = tmp_path / "dlq.jsonl"
    dlq = DeadLetterQueue(dlq_path)
    long_raw = "x" * 5000
    rec = dlq.write("zeek:conn.log", "/nsm/zeek/conn.log", 42, "bad json", long_raw)
    assert rec is not None
    assert len(rec["raw"]) == 2048

    lines = dlq_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["stream"] == "zeek:conn.log"
    assert parsed["offset"] == 42
    assert len(parsed["raw"]) == 2048

    # Unwritable path (directory) should not crash caller
    bad_dlq = DeadLetterQueue(tmp_path)
    assert bad_dlq.write("s", "p", 0, "err", "raw") is None


def test_normalize_suricata_and_zeek() -> None:
    non_alert = {"timestamp": "2026-12-01T10:00:00Z", "event_type": "flow"}
    assert suricata_alert_to_normalized(non_alert, "eve.json") is None

    eve_rec = {
        "timestamp": "2026-12-01T10:00:05+0000",
        "event_type": "alert",
        "src_ip": "10.10.10.10",
        "src_port": 44444,
        "dest_ip": "10.10.10.20",
        "dest_port": 21,
        "proto": "TCP",
        "flow_id": 123456,
        "community_id": "1:comm",
        "alert": {
            "signature": "FIXTURE exact signature text",
            "signature_id": 9000010,
            "severity": 2,
        },
    }
    norm = suricata_alert_to_normalized(eve_rec, "/nsm/suricata/eve-2026-12-01-10:00.json")
    assert norm is not None
    assert norm.source == "suricata"
    assert norm.signature == "FIXTURE exact signature text"
    assert norm.original_ref.sid_or_uid == "9000010"
    assert norm.severity_raw == "2"
    assert norm.src_ip == IPv4Address("10.10.10.10")
    assert norm.dst_ip == IPv4Address("10.10.10.20")
    assert norm.dst_port == 21
    assert norm.flow_id == "123456"
    assert norm.community_id == "1:comm"
    assert norm.direction_basis == "alert_src_assumed"
    assert norm.attacker_ip == IPv4Address("10.10.10.10")
    assert norm.victim_ip == IPv4Address("10.10.10.20")
    assert norm.victim_port == 21

    # Zeek parsing: blank/comment ignored, epoch and ISO8601 supported, TSV raises ValueError
    assert parse_zeek_line("") is None
    assert parse_zeek_line("#separator \\x09") is None
    z_epoch = parse_zeek_line('{"ts": 1700000000.5, "uid": "U1"}')
    assert z_epoch is not None and z_epoch["ts"] == 1700000000.5
    z_iso = parse_zeek_line('{"ts": "2026-12-01T10:00:00Z", "uid": "U2"}')
    assert z_iso is not None and z_iso["ts"] == datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC).timestamp()

    with pytest.raises(ValueError):
        parse_zeek_line("1700000000.5\tU1\t10.10.10.10\t21")

    ftp_raw = {
        "ts": 1700000001.0,
        "uid": "Uftp1",
        "id.orig_h": "10.10.10.10",
        "id.orig_p": 45000,
        "id.resp_h": "10.10.10.20",
        "id.resp_p": 21,
        "user": "admin",
        "password": "top-secret-password",
        "command": "PASS",
        "arg": "<redacted>",
        "reply_code": 530,
        "reply_msg": "Login incorrect.",
        "extra_unused": "drop-me",
    }
    ftp_clean = zeek_record("ftp", ftp_raw)
    assert "password" not in ftp_clean
    assert "extra_unused" not in ftp_clean
    assert ftp_clean["log"] == "ftp"
    assert ftp_clean["reply_code"] == 530


def test_zeek_store_query_and_prune(tmp_path: Path) -> None:
    store = ZeekStore(tmp_path / "soar.db")
    try:
        base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
        for i in range(5):
            store.add(
                {
                    "log": "ftp",
                    "uid": f"U{i}",
                    "ts": (base + timedelta(seconds=i * 10)).timestamp(),
                    "id.orig_h": "10.10.10.10",
                    "id.orig_p": 45000 + i,
                    "id.resp_h": "10.10.10.20",
                    "id.resp_p": 21,
                    "reply_code": 530,
                }
            )
        rows, total = store.query(
            "ftp",
            orig_h="10.10.10.10",
            resp_h="10.10.10.20",
            resp_p=21,
            t_from=base,
            t_to=base + timedelta(seconds=40),
            limit=2,
        )
        assert total == 5
        assert len(rows) == 2

        removed = store.prune(base + timedelta(seconds=25))
        assert removed == 3
        _, remaining = store.query("ftp")
        assert remaining == 2
    finally:
        store.close()


def test_checkpoint_store_migrates_legacy_table_and_stores_tail_hash(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE checkpoints (
            stream TEXT PRIMARY KEY,
            path TEXT NOT NULL,
            file_id TEXT NOT NULL,
            offset INTEGER NOT NULL CHECK (offset >= 0),
            last_ts REAL
        )
        """
    )
    conn.execute(
        "INSERT INTO checkpoints (stream, path, file_id, offset, last_ts) VALUES (?, ?, ?, ?, ?)",
        ("suricata:eve", "/nsm/suricata/eve-1.json", "fp:abc", 100, 1700000000.0),
    )
    conn.close()

    store = CheckpointStore(db_path)
    try:
        cols = {str(r["name"]) for r in store.conn.execute("PRAGMA table_info(checkpoints)").fetchall()}
        assert "tail_hash" in cols
        legacy = store.get("suricata:eve")
        assert legacy is not None
        assert legacy.tail_hash is None
        saved = store.set("suricata:eve", "/nsm/suricata/eve-1.json", "fp:100:abc", 100, 1700000000.0, "deadbeef")
        assert saved.tail_hash == "deadbeef"
        reloaded = store.get("suricata:eve")
        assert reloaded is not None and reloaded.tail_hash == "deadbeef"
    finally:
        store.close()


def test_dlq_redacts_secrets_and_normalize_rejects_bool_ports(tmp_path: Path) -> None:
    dlq_path = tmp_path / "dlq_secret.jsonl"
    dlq = DeadLetterQueue(dlq_path)
    rec = dlq.write(
        "zeek:ftp.log",
        "/nsm/zeek/ftp.log",
        10,
        "bad json",
        '{"password":"hunter2","uri":"/login?token=tok123","cmd":"PASS secretpw" broken',
    )
    assert rec is not None
    raw_written = dlq_path.read_text(encoding="utf-8")
    assert "hunter2" not in raw_written
    assert "tok123" not in raw_written
    assert "secretpw" not in raw_written
    assert "[REDACTED]" in raw_written

    eve_bool_port = {
        "timestamp": "2026-12-01T10:00:05Z",
        "event_type": "alert",
        "src_ip": "10.10.10.10",
        "src_port": True,
        "dest_ip": "10.10.10.20",
        "dest_port": False,
        "proto": "TCP",
        "alert": {"signature": "Test bool port", "signature_id": 9000011, "severity": 2},
    }
    norm = suricata_alert_to_normalized(eve_bool_port, "eve.json")
    assert norm is not None
    assert norm.src_port is None
    assert norm.dst_port is None

    z_bool = zeek_record(
        "conn",
        {
            "ts": 1700000000.0,
            "uid": "Ubool1",
            "id.orig_h": "10.10.10.10",
            "id.orig_p": True,
            "id.resp_h": "10.10.10.20",
            "id.resp_p": False,
        },
    )
    assert z_bool["id.orig_p"] is None
    assert z_bool["id.resp_p"] is None
