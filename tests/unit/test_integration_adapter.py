"""Unit tests for FileEveZeekAdapter, ZeekHeuristics, rotation, and edge cases."""

from __future__ import annotations

import gzip
import json
from collections.abc import Callable
from datetime import datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path
from typing import Literal

import pytest

from fixtures.build import append_lines, build_so_tree, rotate_eve
from soar.common.audit import AuditLog, verify_chain
from soar.common.compat import UTC
from soar.common.config import Settings
from soar.integration.adapter_a_file import FileEveZeekAdapter
from soar.integration.checkpoint import CheckpointStore
from soar.integration.dedup import DedupStore
from soar.integration.dlq import DeadLetterQueue
from soar.integration.transport import FileInfo, LocalFileTransport, Transport
from soar.integration.zeek_store import ZeekStore


class _NoInodeTransport:
    """Transport wrapper returning inode=None (simulating SFTP v3)."""

    def __init__(self, inner: Transport) -> None:
        self._inner = inner

    async def list_files(self, directory: str, glob: str) -> list[FileInfo]:
        files = await self._inner.list_files(directory, glob)
        return [FileInfo(path=f.path, inode=None, size=f.size) for f in files]

    async def stat(self, path: str) -> FileInfo | None:
        info = await self._inner.stat(path)
        if info is None:
            return None
        return FileInfo(path=info.path, inode=None, size=info.size)

    async def read(self, path: str, offset: int, max_bytes: int) -> bytes:
        return await self._inner.read(path, offset, max_bytes)

    async def read_all(self, path: str) -> bytes:
        return await self._inner.read_all(path)

    async def realpath(self, path: str) -> str:
        return await self._inner.realpath(path)

    async def close(self) -> None:
        await self._inner.close()


class _FlakyTransport:
    """Transport wrapper that raises OSError for the first *fail_times* calls."""

    def __init__(self, inner: Transport, fail_times: int) -> None:
        self._inner = inner
        self._remaining_failures = fail_times
        self.calls = 0

    def _maybe_fail(self) -> None:
        self.calls += 1
        if self._remaining_failures > 0:
            self._remaining_failures -= 1
            raise OSError("simulated transient SFTP error")

    async def list_files(self, directory: str, glob: str) -> list[FileInfo]:
        self._maybe_fail()
        return await self._inner.list_files(directory, glob)

    async def stat(self, path: str) -> FileInfo | None:
        self._maybe_fail()
        return await self._inner.stat(path)

    async def read(self, path: str, offset: int, max_bytes: int) -> bytes:
        self._maybe_fail()
        return await self._inner.read(path, offset, max_bytes)

    async def read_all(self, path: str) -> bytes:
        self._maybe_fail()
        return await self._inner.read_all(path)

    async def realpath(self, path: str) -> str:
        self._maybe_fail()
        return await self._inner.realpath(path)

    async def close(self) -> None:
        await self._inner.close()


def _make_settings(
    nsm_root: Path,
    work_dir: Path,
    *,
    zeek_logs: list[str] | None = None,
    late_window_seconds: int = 120,
    ftp_530_threshold: int = 10,
    s0_threshold: int = 100,
    transport_max_retries: int = 3,
    start_from: Literal["oldest", "live_end"] = "oldest",
) -> Settings:
    return Settings(
        so_host="10.10.1.2",
        so_user="soar-reader",
        ssh_key_path=str(work_dir / "fake_key"),
        ssh_known_hosts_path=str(work_dir / "known_hosts"),
        eve_dir=str(nsm_root / "suricata"),
        eve_glob="eve-*.json",
        zeek_dir=str(nsm_root / "zeek" / "logs" / "current"),
        zeek_logs=zeek_logs if zeek_logs is not None else ["conn.log", "ftp.log", "http.log", "dns.log"],
        checkpoint_db=str(work_dir / "soar.db"),
        audit_path=str(work_dir / "audit.jsonl"),
        dlq_path=str(work_dir / "dlq.jsonl"),
        start_from=start_from,
        late_window_seconds=late_window_seconds,
        ftp_window_seconds=60,
        ftp_530_threshold=ftp_530_threshold,
        s0_window_seconds=10,
        s0_threshold=s0_threshold,
        transport_max_retries=transport_max_retries,
        transport_retry_base_seconds=0.0,
        transport_retry_max_seconds=0.0,
    )


def _open_adapter(
    settings: Settings,
    transport: Transport,
    *,
    clock: Callable[[], datetime] | None = None,
) -> tuple[FileEveZeekAdapter, CheckpointStore, DedupStore, ZeekStore, DeadLetterQueue, AuditLog]:
    ckpt = CheckpointStore(settings.checkpoint_db)
    dedup = DedupStore(ckpt.conn)
    zeek_store = ZeekStore(ckpt.conn)
    dlq = DeadLetterQueue(settings.dlq_path)
    audit = AuditLog(settings.audit_path)
    adapter = FileEveZeekAdapter(
        settings,
        transport,
        ckpt,
        dedup,
        zeek_store,
        dlq,
        audit,
        clock=clock,
    )
    return (adapter, ckpt, dedup, zeek_store, dlq, audit)


def _eve_alert_line(ts: datetime, sid: int, sig: str, flow_id: int) -> str:
    return json.dumps(
        {
            "timestamp": ts.isoformat(),
            "event_type": "alert",
            "src_ip": "10.10.10.10",
            "src_port": 44444,
            "dest_ip": "10.10.10.20",
            "dest_port": 21,
            "proto": "TCP",
            "flow_id": flow_id,
            "community_id": f"1:f{flow_id}",
            "alert": {"signature": sig, "signature_id": sid, "severity": 2},
        }
    )


async def test_fixture_tree_end_to_end_uc02_uc05_dlq_password_and_restart(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    paths = build_so_tree(nsm, base)

    settings = _make_settings(nsm, work)
    adapter, ckpt, _dedup, zeek_store, _dlq, _audit = _open_adapter(settings, LocalFileTransport())
    try:
        alerts = await adapter.poll()

        # 2 live Suricata alerts + 1 UC02 Zeek FTP 530 alert + 1 UC05 Zeek S0 alert
        suricata_alerts = [a for a in alerts if a.source == "suricata"]
        zeek_alerts = [a for a in alerts if a.source == "zeek"]
        assert len(suricata_alerts) == 2
        assert {a.signature for a in suricata_alerts} == {"FIXTURE test alert 1", "FIXTURE test alert 2"}

        assert len(zeek_alerts) == 2
        ftp_alert = next(a for a in zeek_alerts if a.dst_port == 21)
        assert ftp_alert.signature == "SOAR zeek-heuristic: repeated FTP 530 login failures"
        assert ftp_alert.original_ref.sid_or_uid.startswith("heuristic:ftp_530:")
        assert ftp_alert.severity_raw is None
        assert ftp_alert.src_ip == IPv4Address("10.10.10.10")
        assert ftp_alert.dst_ip == IPv4Address("10.10.10.20")

        s0_alert = next(a for a in zeek_alerts if a.dst_port == 80)
        assert s0_alert.signature == "SOAR zeek-heuristic: SYN flood (S0) single source"
        assert s0_alert.original_ref.sid_or_uid.startswith("heuristic:conn_s0:")
        assert s0_alert.severity_raw is None

        # Password field must be stripped from zeek_store
        ftp_rows, ftp_total = zeek_store.query("ftp", limit=100)
        assert ftp_total == 30
        assert all("password" not in row for row in ftp_rows)

        # Malformed conn.log line routed to DLQ
        dlq_lines = Path(settings.dlq_path).read_text(encoding="utf-8").splitlines()
        assert len(dlq_lines) == 1
        assert "conn.log" in dlq_lines[0]

        # Audit chain is valid and recorded integration_poll
        ok, _, _ = verify_chain(settings.audit_path)
        assert ok is True
    finally:
        await adapter.close()
        ckpt.close()

    # Restart with new adapter on the same DB -> no duplicates
    adapter2, ckpt2, _, _, _, _ = _open_adapter(settings, LocalFileTransport())
    try:
        alerts2 = await adapter2.poll()
        assert alerts2 == []

        # Append a new EVE alert after restart -> must be read (no gap)
        append_lines(
            paths["eve_live"],
            [_eve_alert_line(base + timedelta(seconds=30), 9000010, "FIXTURE post-restart", 2001)],
        )
        alerts3 = await adapter2.poll()
        assert len(alerts3) == 1
        assert alerts3[0].signature == "FIXTURE post-restart"
    finally:
        await adapter2.close()
        ckpt2.close()


async def test_uc02_zeek_only_and_late_event_in_late_window(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    (nsm / "suricata").mkdir(parents=True)
    zeek_dir = nsm / "zeek" / "logs" / "current"
    zeek_dir.mkdir(parents=True)
    ftp_log = zeek_dir / "ftp.log"

    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    t0 = base.timestamp()
    # Poll 1: 8 FTP 530 lines in [0, 60) (below threshold 10) + 1 event at t0 + 65 (within late window 10)
    lines1 = [
        json.dumps(
            {
                "ts": t0 + i * 2.0,
                "uid": f"Uftp{i}",
                "id.orig_h": "10.10.10.10",
                "id.orig_p": 45000 + i,
                "id.resp_h": "10.10.10.20",
                "id.resp_p": 21,
                "user": "admin",
                "password": f"pw{i}",
                "command": "PASS",
                "reply_code": 530,
            }
        )
        for i in range(8)
    ]
    # Advance watermark to t0 + 65 (window_end=60 + late_window=10 = 70, so window [0, 60) stays OPEN)
    lines1.append(
        json.dumps(
            {
                "ts": t0 + 65.0,
                "uid": "Uwm1",
                "id.orig_h": "10.10.10.11",
                "id.orig_p": 46000,
                "id.resp_h": "10.10.10.20",
                "id.resp_p": 21,
                "command": "USER",
                "reply_code": 230,
            }
        )
    )
    ftp_log.write_text("\n".join(lines1) + "\n", encoding="utf-8")

    settings = _make_settings(
        nsm,
        work,
        zeek_logs=["ftp.log"],
        late_window_seconds=10,
        ftp_530_threshold=10,
    )
    now_holder = {"now": base + timedelta(seconds=65)}
    adapter, ckpt, _, zeek_store, _, _ = _open_adapter(
        settings,
        LocalFileTransport(),
        clock=lambda: now_holder["now"],
    )
    try:
        assert await adapter.poll() == []

        # Poll 2: 3 late events arrive for window [0, 60) (total 11 >= 10), then clock moves past 70
        lines2 = [
            json.dumps(
                {
                    "ts": t0 + 40.0 + i,
                    "uid": f"Ulate{i}",
                    "id.orig_h": "10.10.10.10",
                    "id.orig_p": 45100 + i,
                    "id.resp_h": "10.10.10.20",
                    "id.resp_p": 21,
                    "command": "PASS",
                    "reply_code": 530,
                }
            )
            for i in range(3)
        ]
        append_lines(ftp_log, lines2)
        now_holder["now"] = base + timedelta(seconds=71)

        alerts = await adapter.poll()
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.source == "zeek"
        assert alert.dst_port == 21
        assert alert.signature == "SOAR zeek-heuristic: repeated FTP 530 login failures"
        assert alert.original_ref.sid_or_uid == "heuristic:ftp_530:Uftp0"
        assert alert.severity_raw is None
        assert json.loads(alert.raw_excerpt)["count"] == 11

        # Password never stored
        rows, _ = zeek_store.query("ftp")
        assert all("password" not in r for r in rows)
    finally:
        await adapter.close()
        ckpt.close()


async def test_eve_rotation_partial_line_zero_byte_and_gzip_recovery(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    suri = nsm / "suricata"
    suri.mkdir(parents=True)
    (nsm / "zeek" / "logs" / "current").mkdir(parents=True)

    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    eve1 = suri / "eve-2026-12-01-10:00.json"
    # Live file starts at 0 bytes
    eve1.write_bytes(b"")

    settings = _make_settings(nsm, work, zeek_logs=[])
    adapter, ckpt, _, _, _, _ = _open_adapter(settings, LocalFileTransport())
    try:
        assert await adapter.poll() == []

        # Write 1 complete line + 1 incomplete trailing line (no '\n')
        line1 = _eve_alert_line(base, 9000001, "FIXTURE alert 1", 101)
        line2 = _eve_alert_line(base + timedelta(seconds=1), 9000002, "FIXTURE alert 2", 102)
        half = line2[:40]
        rest = line2[40:] + "\n"
        eve1.write_text(line1 + "\n" + half, encoding="utf-8")

        alerts1 = await adapter.poll()
        assert [a.signature for a in alerts1] == ["FIXTURE alert 1"]
        saved_ckpt = ckpt.get("suricata:eve")
        assert saved_ckpt is not None
        assert saved_ckpt.offset == len((line1 + "\n").encode("utf-8"))

        # Complete line2 and rotate: append line3 to old file AND create new eve2 simultaneously
        eve1.write_text(line1 + "\n" + half + rest, encoding="utf-8")
        line3 = _eve_alert_line(base + timedelta(seconds=2), 9000003, "FIXTURE alert 3", 103)
        append_lines(eve1, [line3])
        eve2 = rotate_eve(nsm, "eve-2026-12-01-11:00.json", gzip_old=False)
        line4 = _eve_alert_line(base + timedelta(hours=1), 9000004, "FIXTURE alert 4", 104)
        append_lines(eve2, [line4])

        alerts2 = await adapter.poll()
        assert [a.signature for a in alerts2] == ["FIXTURE alert 2", "FIXTURE alert 3", "FIXTURE alert 4"]

        # Append line5 to eve2, then gzip eve2 mid-stream and create eve3
        line5 = _eve_alert_line(base + timedelta(hours=1, seconds=5), 9000005, "FIXTURE alert 5", 105)
        append_lines(eve2, [line5])
        eve3 = rotate_eve(nsm, "eve-2026-12-01-12:00.json", gzip_old=True)
        assert Path(f"{eve2}.gz").exists()
        assert not eve2.exists()
        line6 = _eve_alert_line(base + timedelta(hours=2), 9000006, "FIXTURE alert 6", 106)
        append_lines(eve3, [line6])

        alerts3 = await adapter.poll()
        assert [a.signature for a in alerts3] == ["FIXTURE alert 5", "FIXTURE alert 6"]
        assert await adapter.poll() == []
    finally:
        await adapter.close()
        ckpt.close()


async def test_transport_retry_and_exhaustion(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    suri = nsm / "suricata"
    suri.mkdir(parents=True)
    (nsm / "zeek" / "logs" / "current").mkdir(parents=True)

    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    eve1 = suri / "eve-2026-12-01-10:00.json"
    append_lines(eve1, [_eve_alert_line(base, 9000001, "FIXTURE retry ok", 301)])

    # Case 1: fails 2 times then succeeds (max_retries=3)
    settings_ok = _make_settings(nsm, work, zeek_logs=[], transport_max_retries=3)
    flaky_ok = _FlakyTransport(LocalFileTransport(), fail_times=2)
    adapter_ok, ckpt_ok, _, _, _, _ = _open_adapter(settings_ok, flaky_ok)
    try:
        alerts = await adapter_ok.poll()
        assert len(alerts) == 1
        assert alerts[0].signature == "FIXTURE retry ok"
        assert await adapter_ok.poll() == []
    finally:
        await adapter_ok.close()
        ckpt_ok.close()

    # Case 2: fails more than max_retries -> audit error, checkpoint NOT advanced, returns []
    work2 = tmp_path / "work2"
    append_lines(eve1, [_eve_alert_line(base + timedelta(seconds=5), 9000002, "FIXTURE after fail", 302)])
    settings_fail = _make_settings(nsm, work2, zeek_logs=[], transport_max_retries=1)
    flaky_fail = _FlakyTransport(LocalFileTransport(), fail_times=5)
    adapter_fail, ckpt_fail, _, _, _, _ = _open_adapter(settings_fail, flaky_fail)
    try:
        res_fail = await adapter_fail.poll()
        assert res_fail == []
        assert ckpt_fail.get("suricata:eve") is None
        audit_text = Path(settings_fail.audit_path).read_text(encoding="utf-8")
        assert "integration_transport_error" in audit_text
    finally:
        await adapter_fail.close()
        ckpt_fail.close()


async def test_no_inode_transport_eve_and_zeek_rotation(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    suri = nsm / "suricata"
    zeek_dir = nsm / "zeek" / "logs" / "current"
    suri.mkdir(parents=True)
    zeek_dir.mkdir(parents=True)

    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    eve1 = suri / "eve-2026-12-01-10:00.json"
    conn_log = zeek_dir / "conn.log"

    # Start Zeek conn.log as 0 bytes (fp:empty) -> populate -> must NOT emit rotation audit
    eve1.write_bytes(b"")
    conn_log.write_bytes(b"")

    settings = _make_settings(nsm, work, zeek_logs=["conn.log"])
    transport = _NoInodeTransport(LocalFileTransport())
    fake_now = {"now": base}
    adapter, ckpt, _, zeek_store, _, _ = _open_adapter(
        settings, transport, clock=lambda: fake_now["now"]
    )
    try:
        assert await adapter.poll() == []
        conn_ckpt_empty = ckpt.get("zeek:conn.log")
        assert conn_ckpt_empty is not None
        assert conn_ckpt_empty.file_id == "fp:empty"

        # Write initial data (at least 512 bytes so prefix fingerprint is full 512B)
        initial_conn = [
            json.dumps(
                {
                    "ts": base.timestamp() + i,
                    "uid": f"Cinit{i:03d}",
                    "id.orig_h": "10.10.10.10",
                    "id.orig_p": 40000 + i,
                    "id.resp_h": "10.10.10.20",
                    "id.resp_p": 21,
                    "proto": "tcp",
                    "conn_state": "SF",
                }
            )
            for i in range(6)
        ]
        append_lines(conn_log, initial_conn)
        append_lines(eve1, [_eve_alert_line(base, 9000001, "FIXTURE sftp eve 1", 401)])

        alerts1 = await adapter.poll()
        assert [a.signature for a in alerts1] == ["FIXTURE sftp eve 1"]
        audit_before_rot = Path(settings.audit_path).read_text(encoding="utf-8")
        assert "zeek_rotation_gap" not in audit_before_rot

        # Simulate Zeek rotation: replace conn.log with a brand-new larger file with different header bytes
        rotated_conn = [
            json.dumps(
                {
                    "ts": base.timestamp() + 100 + i,
                    "uid": f"Crot{i:03d}",
                    "id.orig_h": "10.10.10.99",
                    "id.orig_p": 55000 + i,
                    "id.resp_h": "10.10.10.20",
                    "id.resp_p": 80,
                    "proto": "tcp",
                    "conn_state": "SF",
                }
            )
            for i in range(8)
        ]
        conn_log.write_text("\n".join(rotated_conn) + "\n", encoding="utf-8")

        # Also simulate EVE rotation via gzip + new file
        append_lines(eve1, [_eve_alert_line(base + timedelta(seconds=5), 9000002, "FIXTURE sftp eve 2", 402)])
        eve2 = rotate_eve(nsm, "eve-2026-12-01-11:00.json", gzip_old=True)
        append_lines(eve2, [_eve_alert_line(base + timedelta(hours=1), 9000003, "FIXTURE sftp eve 3", 403)])

        alerts2 = await adapter.poll()
        assert [a.signature for a in alerts2] == ["FIXTURE sftp eve 2", "FIXTURE sftp eve 3"]
        # Within zeek_rotation_wait_seconds, Zeek keeps old checkpoint waiting for .log.gz
        assert "zeek_rotation_gap" not in Path(settings.audit_path).read_text(encoding="utf-8")

        # Advance fake clock past zeek_rotation_wait_seconds -> gap audited and new file read
        fake_now["now"] = base + timedelta(seconds=settings.zeek_rotation_wait_seconds + 1)
        assert await adapter.poll() == []

        audit_after_rot = Path(settings.audit_path).read_text(encoding="utf-8")
        assert "zeek_rotation_gap" in audit_after_rot

        rows, total = zeek_store.query("conn", limit=50)
        assert total == 14
        uids = {r["uid"] for r in rows}
        assert "Crot000" in uids and "Crot007" in uids
    finally:
        await adapter.close()
        ckpt.close()


async def test_zeek_non_json_tsv_goes_to_dlq(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    (nsm / "suricata").mkdir(parents=True)
    zeek_dir = nsm / "zeek" / "logs" / "current"
    zeek_dir.mkdir(parents=True)
    conn_log = zeek_dir / "conn.log"
    conn_log.write_text(
        "#separator \\x09\n1700000000.0\tCtsv1\t10.10.10.10\t44444\t10.10.10.20\t21\ttcp\n",
        encoding="utf-8",
    )

    settings = _make_settings(nsm, work, zeek_logs=["conn.log"])
    adapter, ckpt, _, zeek_store, _, _ = _open_adapter(settings, LocalFileTransport())
    try:
        assert await adapter.poll() == []
        _, total = zeek_store.query("conn")
        assert total == 0
        dlq_lines = Path(settings.dlq_path).read_text(encoding="utf-8").splitlines()
        assert len(dlq_lines) == 1
        assert "not valid JSON" in json.loads(dlq_lines[0])["error"]
    finally:
        await adapter.close()
        ckpt.close()


async def test_no_inode_small_file_append_and_same_prefix_tail_check(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    (nsm / "suricata").mkdir(parents=True)
    zeek_dir = nsm / "zeek" / "logs" / "current"
    zeek_dir.mkdir(parents=True)
    conn_log = zeek_dir / "conn.log"

    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)

    def _conn_line(
        uid: str,
        offset_sec: float,
        *,
        resp_p: int = 21,
        conn_state: str = "SF",
    ) -> str:
        return json.dumps(
            {
                "ts": base.timestamp() + offset_sec,
                "uid": uid,
                "id.orig_h": "10.10.10.10",
                "id.orig_p": 41000,
                "id.resp_h": "10.10.10.20",
                "id.resp_p": resp_p,
                "proto": "tcp",
                "conn_state": conn_state,
            }
        )

    # Start with < 512 bytes, then append while still < 512 and then cross 512 bytes
    conn_log.write_text(_conn_line("Csmall1", 1.0) + "\n", encoding="utf-8")
    assert conn_log.stat().st_size < 512

    settings = _make_settings(nsm, work, zeek_logs=["conn.log"])
    transport = _NoInodeTransport(LocalFileTransport())
    adapter, ckpt, _, zeek_store, _, _ = _open_adapter(settings, transport)
    try:
        await adapter.poll()
        ckpt1 = ckpt.get("zeek:conn.log")
        assert ckpt1 is not None and ckpt1.file_id.startswith("fp:")
        assert ckpt1.tail_hash is not None

        append_lines(conn_log, [_conn_line("Csmall2", 2.0)])
        assert conn_log.stat().st_size < 512
        await adapter.poll()

        append_lines(conn_log, [_conn_line(f"Csmall{i}", float(i)) for i in range(3, 8)])
        assert conn_log.stat().st_size > 512
        await adapter.poll()

        _, total = zeek_store.query("conn", limit=50)
        assert total == 7
        audit_text = Path(settings.audit_path).read_text(encoding="utf-8")
        assert "zeek_rotation_gap" not in audit_text
    finally:
        await adapter.close()
        ckpt.close()

    # Part 2: New rotated file shares identical 520B header and is >= old offset -> tail_hash catches it
    nsm2 = tmp_path / "nsm2"
    work2 = tmp_path / "work2"
    (nsm2 / "suricata").mkdir(parents=True)
    zeek_dir2 = nsm2 / "zeek" / "logs" / "current"
    zeek_dir2.mkdir(parents=True)
    conn2 = zeek_dir2 / "conn.log"
    header = "# " + ("Z" * 520)
    conn2.write_text(header + "\n" + _conn_line("Cold1", 1.0) + "\n", encoding="utf-8")

    settings2 = _make_settings(nsm2, work2, zeek_logs=["conn.log"])
    fake_now2 = {"now": base}
    adapter2, ckpt2, _, zeek_store2, _, _ = _open_adapter(
        settings2, _NoInodeTransport(LocalFileTransport()), clock=lambda: fake_now2["now"]
    )
    try:
        await adapter2.poll()
        _, t1 = zeek_store2.query("conn", limit=50)
        assert t1 == 1

        # Replace with same 520B header + 2 new records differing in tail bytes (larger than previous offset)
        conn2.write_text(
            header
            + "\n"
            + _conn_line("Cnew1", 10.0, resp_p=8080, conn_state="S0")
            + "\n"
            + _conn_line("Cnew2", 11.0, resp_p=8080, conn_state="S0")
            + "\n",
            encoding="utf-8",
        )
        # First poll detects tail_hash mismatch and holds old checkpoint waiting for .log.gz
        await adapter2.poll()
        _, t_wait = zeek_store2.query("conn", limit=50)
        assert t_wait == 1

        # Advance fake clock past zeek_rotation_wait_seconds -> gap audited and new file read
        fake_now2["now"] = base + timedelta(seconds=settings2.zeek_rotation_wait_seconds + 1)
        await adapter2.poll()
        rows2, t2 = zeek_store2.query("conn", limit=50)
        assert t2 == 3
        uids = {r["uid"] for r in rows2}
        assert {"Cold1", "Cnew1", "Cnew2"} == uids
        assert "zeek_rotation_gap" in Path(settings2.audit_path).read_text(encoding="utf-8")
    finally:
        await adapter2.close()
        ckpt2.close()


async def test_eve_rotation_truncated_tail_and_restat_late_append(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    suri = nsm / "suricata"
    suri.mkdir(parents=True)
    (nsm / "zeek" / "logs" / "current").mkdir(parents=True)

    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    eve1 = suri / "eve-2026-12-01-10:00.json"
    line1 = _eve_alert_line(base, 9000001, "FIXTURE complete 1", 501)
    eve1.write_text(line1 + "\n" + '{"timestamp":"2026-12-01T10:00:01Z",', encoding="utf-8")

    settings = _make_settings(nsm, work, zeek_logs=[])
    adapter, ckpt, _, _, _, _ = _open_adapter(settings, LocalFileTransport())
    try:
        alerts1 = await adapter.poll()
        assert [a.signature for a in alerts1] == ["FIXTURE complete 1"]

        # Create newer file eve2 while eve1 still has truncated trailing line
        eve2 = rotate_eve(nsm, "eve-2026-12-01-11:00.json", gzip_old=False)
        append_lines(eve2, [_eve_alert_line(base + timedelta(hours=1), 9000002, "FIXTURE eve2 alert", 502)])

        alerts2 = await adapter.poll()
        assert [a.signature for a in alerts2] == ["FIXTURE eve2 alert"]
        dlq_text = Path(settings.dlq_path).read_text(encoding="utf-8")
        assert "truncated_tail_after_rotation" in dlq_text
        saved_ckpt = ckpt.get("suricata:eve")
        assert saved_ckpt is not None and saved_ckpt.path == str(eve2)
    finally:
        await adapter.close()
        ckpt.close()

    # Case (b): re-stat before leaving old file picks up bytes appended right after initial stat
    nsm2 = tmp_path / "nsm2"
    work2 = tmp_path / "work2"
    suri2 = nsm2 / "suricata"
    suri2.mkdir(parents=True)
    (nsm2 / "zeek" / "logs" / "current").mkdir(parents=True)
    e1 = suri2 / "eve-2026-12-01-10:00.json"
    e1.write_text(_eve_alert_line(base, 9000011, "FIXTURE before restat", 601) + "\n", encoding="utf-8")
    e2 = suri2 / "eve-2026-12-01-11:00.json"
    e2.write_text(_eve_alert_line(base + timedelta(hours=1), 9000012, "FIXTURE new file", 602) + "\n", encoding="utf-8")

    class _LateAppendOnRestatTransport:
        def __init__(self, inner: Transport, target: Path, extra_line: str) -> None:
            self._inner = inner
            self._target = target
            self._extra = extra_line
            self._stat_calls = 0

        async def list_files(self, directory: str, glob: str) -> list[FileInfo]:
            return await self._inner.list_files(directory, glob)

        async def stat(self, path: str) -> FileInfo | None:
            if path == str(self._target):
                self._stat_calls += 1
                if self._stat_calls == 2:
                    append_lines(self._target, [self._extra])
            return await self._inner.stat(path)

        async def read(self, path: str, offset: int, max_bytes: int) -> bytes:
            return await self._inner.read(path, offset, max_bytes)

        async def read_all(self, path: str) -> bytes:
            return await self._inner.read_all(path)

        async def realpath(self, path: str) -> str:
            return await self._inner.realpath(path)

        async def close(self) -> None:
            await self._inner.close()

    settings2 = _make_settings(nsm2, work2, zeek_logs=[])
    ckpt2 = CheckpointStore(settings2.checkpoint_db)
    # Seed checkpoint on e1 at offset 0 to exercise the ckpt-present rotation path
    e1_info = await LocalFileTransport().stat(str(e1))
    assert e1_info is not None
    ckpt2.set("suricata:eve", str(e1), f"ino:{e1_info.inode}", 0, None)
    ckpt2.close()

    late_line = _eve_alert_line(base + timedelta(seconds=5), 9000013, "FIXTURE late restat line", 603)
    adapter2, ckpt2_reopen, _, _, _, _ = _open_adapter(
        settings2,
        _LateAppendOnRestatTransport(LocalFileTransport(), e1, late_line),
    )
    try:
        alerts = await adapter2.poll()
        assert [a.signature for a in alerts] == [
            "FIXTURE before restat",
            "FIXTURE late restat line",
            "FIXTURE new file",
        ]
    finally:
        await adapter2.close()
        ckpt2_reopen.close()


async def test_eve_gzip_error_preserves_checkpoint_and_no_backward_ckpt(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    suri = nsm / "suricata"
    suri.mkdir(parents=True)
    (nsm / "zeek" / "logs" / "current").mkdir(parents=True)

    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    eve0 = suri / "eve-2026-12-01-09:00.json"
    eve0_line = _eve_alert_line(base - timedelta(hours=1), 9000000, "FIXTURE old eve0", 700)
    eve0.write_text(eve0_line + "\n", encoding="utf-8")
    eve1 = suri / "eve-2026-12-01-10:00.json"
    line1 = _eve_alert_line(base, 9000001, "FIXTURE eve1 line1", 701)
    eve1.write_text(line1 + "\n", encoding="utf-8")

    settings = _make_settings(nsm, work, zeek_logs=[])
    adapter, ckpt, _, _, _, _ = _open_adapter(settings, LocalFileTransport())
    try:
        alerts1 = await adapter.poll()
        assert [a.signature for a in alerts1] == ["FIXTURE old eve0", "FIXTURE eve1 line1"]
        ckpt_before = ckpt.get("suricata:eve")
        assert ckpt_before is not None
        assert ckpt_before.path == str(eve1)
        assert ckpt_before.offset == len((line1 + "\n").encode("utf-8"))

        # Rotate eve1 -> corrupt eve1.gz, create eve2
        line2 = _eve_alert_line(base + timedelta(seconds=5), 9000002, "FIXTURE eve1 line2", 702)
        eve1_gz = Path(f"{eve1}.gz")
        eve1_gz.write_bytes(b"corrupted-gzip-bytes")
        eve1.unlink()
        eve2 = suri / "eve-2026-12-01-11:00.json"
        eve2_line = _eve_alert_line(base + timedelta(hours=1), 9000003, "FIXTURE eve2 line3", 703)
        eve2.write_text(eve2_line + "\n", encoding="utf-8")

        alerts_err = await adapter.poll()
        assert alerts_err == []
        ckpt_after_err = ckpt.get("suricata:eve")
        assert ckpt_after_err == ckpt_before
        assert "eve_gzip_error" in Path(settings.audit_path).read_text(encoding="utf-8")

        # Repair eve1.gz -> should recover line2 and advance to eve2
        eve1_gz.write_bytes(gzip.compress((line1 + "\n" + line2 + "\n").encode("utf-8")))
        alerts_rec = await adapter.poll()
        assert [a.signature for a in alerts_rec] == ["FIXTURE eve1 line2", "FIXTURE eve2 line3"]
        ckpt_eve2 = ckpt.get("suricata:eve")
        assert ckpt_eve2 is not None and ckpt_eve2.path == str(eve2)

        # Delete eve2 while eve0 still exists -> checkpoint must NEVER move backwards to eve0
        eve2.unlink()
        assert await adapter.poll() == []
        ckpt_no_back = ckpt.get("suricata:eve")
        assert ckpt_no_back is not None and ckpt_no_back.path == str(eve2)
    finally:
        await adapter.close()
        ckpt.close()


async def test_zeek_shared_uid_dedup_and_atomic_rollback_on_crash(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    suri = nsm / "suricata"
    zeek_dir = nsm / "zeek" / "logs" / "current"
    suri.mkdir(parents=True)
    zeek_dir.mkdir(parents=True)

    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    ts_val = base.timestamp()
    shared_uid = "Ushared001"
    shared_comm = "1:shared001"

    (zeek_dir / "conn.log").write_text(
        json.dumps(
            {
                "ts": ts_val,
                "uid": shared_uid,
                "id.orig_h": "10.10.10.10",
                "id.orig_p": 45000,
                "id.resp_h": "10.10.10.20",
                "id.resp_p": 21,
                "proto": "tcp",
                "conn_state": "SF",
                "community_id": shared_comm,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (zeek_dir / "ftp.log").write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "ts": ts_val,
                        "uid": shared_uid,
                        "id.orig_h": "10.10.10.10",
                        "id.orig_p": 45000,
                        "id.resp_h": "10.10.10.20",
                        "id.resp_p": 21,
                        "user": "admin",
                        "command": "USER",
                        "reply_code": 331,
                        "community_id": shared_comm,
                    }
                ),
                json.dumps(
                    {
                        "ts": ts_val,
                        "uid": shared_uid,
                        "id.orig_h": "10.10.10.10",
                        "id.orig_p": 45000,
                        "id.resp_h": "10.10.10.20",
                        "id.resp_p": 21,
                        "user": "admin",
                        "command": "PASS",
                        "reply_code": 530,
                        "community_id": shared_comm,
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (zeek_dir / "http.log").write_text(
        json.dumps(
            {
                "ts": ts_val,
                "uid": shared_uid,
                "id.orig_h": "10.10.10.10",
                "id.orig_p": 45000,
                "id.resp_h": "10.10.10.20",
                "id.resp_p": 80,
                "method": "GET",
                "uri": "/",
                "community_id": shared_comm,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    settings = _make_settings(nsm, work, zeek_logs=["conn.log", "ftp.log", "http.log"])
    adapter, ckpt, _, zeek_store, _, _ = _open_adapter(settings, LocalFileTransport())
    try:
        await adapter.poll()
        _, conn_cnt = zeek_store.query("conn")
        _, ftp_cnt = zeek_store.query("ftp")
        _, http_cnt = zeek_store.query("http")
        assert conn_cnt == 1
        assert ftp_cnt == 2
        assert http_cnt == 1
    finally:
        await adapter.close()
        ckpt.close()

    # Part B: Simulate crash right before saving checkpoint -> new adapter still returns alert/records
    nsm2 = tmp_path / "nsm2"
    work2 = tmp_path / "work2"
    suri2 = nsm2 / "suricata"
    zeek_dir2 = nsm2 / "zeek" / "logs" / "current"
    suri2.mkdir(parents=True)
    zeek_dir2.mkdir(parents=True)
    (suri2 / "eve-2026-12-01-10:00.json").write_text(
        _eve_alert_line(base, 9000050, "FIXTURE crash recovery", 801) + "\n",
        encoding="utf-8",
    )
    (zeek_dir2 / "ftp.log").write_text(
        "\n".join(
            json.dumps(
                {
                    "ts": ts_val + i,
                    "uid": f"Ucrash{i}",
                    "id.orig_h": "10.10.10.10",
                    "id.orig_p": 45000 + i,
                    "id.resp_h": "10.10.10.20",
                    "id.resp_p": 21,
                    "command": "PASS",
                    "reply_code": 530,
                }
            )
            for i in range(12)
        )
        + "\n",
        encoding="utf-8",
    )

    settings2 = _make_settings(nsm2, work2, zeek_logs=["ftp.log"], ftp_530_threshold=10)
    adapter_crash, ckpt_crash, _, _, _, _ = _open_adapter(
        settings2,
        LocalFileTransport(),
        clock=lambda: base + timedelta(seconds=300),
    )
    try:
        def _boom(*_args: object, **_kwargs: object) -> object:
            raise RuntimeError("simulated crash before checkpoint")

        monkeypatch.setattr(ckpt_crash, "set", _boom)
        with pytest.raises(RuntimeError, match="simulated crash"):
            await adapter_crash.poll()
    finally:
        await adapter_crash.close()
        ckpt_crash.close()

    adapter_ok, ckpt_ok, _, zeek_store_ok, _, _ = _open_adapter(
        settings2,
        LocalFileTransport(),
        clock=lambda: base + timedelta(seconds=300),
    )
    try:
        recovered_alerts = await adapter_ok.poll()
        assert len(recovered_alerts) == 2
        assert {a.source for a in recovered_alerts} == {"suricata", "zeek"}
        _, total_ftp = zeek_store_ok.query("ftp", limit=50)
        assert total_ftp == 12
    finally:
        await adapter_ok.close()
        ckpt_ok.close()


async def test_heuristics_per_log_watermark_burst_then_silence_and_invalid_ip_dlq(
    tmp_path: Path,
) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    (nsm / "suricata").mkdir(parents=True)
    zeek_dir = nsm / "zeek" / "logs" / "current"
    zeek_dir.mkdir(parents=True)

    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    t0 = base.timestamp()

    # Burst UC02 in [t0, t0+30), plus an invalid-IP record, plus far-future conn/http events
    ftp_lines = [
        json.dumps(
            {
                "ts": t0 + i * 2.0,
                "uid": f"Uburst{i}",
                "id.orig_h": "10.10.10.10",
                "id.orig_p": 45000 + i,
                "id.resp_h": "10.10.10.20",
                "id.resp_p": 21,
                "command": "PASS",
                "reply_code": 530,
            }
        )
        for i in range(12)
    ]
    ftp_lines.append(
        json.dumps(
            {
                "ts": t0 + 25.0,
                "uid": "Ubadip",
                "id.orig_h": "not-an-ip",
                "id.orig_p": 45999,
                "id.resp_h": "10.10.10.20",
                "id.resp_p": 21,
                "command": "PASS",
                "reply_code": 530,
            }
        )
    )
    (zeek_dir / "ftp.log").write_text("\n".join(ftp_lines) + "\n", encoding="utf-8")
    (zeek_dir / "conn.log").write_text(
        json.dumps(
            {
                "ts": t0 + 500.0,
                "uid": "Cfuture",
                "id.orig_h": "10.10.10.10",
                "id.orig_p": 50000,
                "id.resp_h": "10.10.10.20",
                "id.resp_p": 80,
                "conn_state": "SF",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    settings = _make_settings(
        nsm,
        work,
        zeek_logs=["conn.log", "ftp.log"],
        late_window_seconds=10,
        ftp_530_threshold=10,
    )
    now_holder = {"now": base + timedelta(seconds=65)}
    adapter, ckpt, _, _, _, _ = _open_adapter(
        settings,
        LocalFileTransport(),
        clock=lambda: now_holder["now"],
    )
    try:
        # conn.log at +500s must NOT close ftp.log window [0, 60) while clock is at +65s (<= 70s)
        assert await adapter.poll() == []

        # Invalid IP routed to DLQ at add_record without raising on repeated polls
        dlq_text = Path(settings.dlq_path).read_text(encoding="utf-8")
        assert "invalid IP" in dlq_text

        # Traffic stops completely; advance wall clock past window_end (60) + late_window (10) -> emits 1 alert
        now_holder["now"] = base + timedelta(seconds=71)
        alerts = await adapter.poll()
        assert len(alerts) == 1
        assert alerts[0].original_ref.sid_or_uid == "heuristic:ftp_530:Uburst0"
        assert await adapter.poll() == []
    finally:
        await adapter.close()
        ckpt.close()
