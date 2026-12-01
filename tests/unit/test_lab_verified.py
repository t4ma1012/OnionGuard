"""Unit and end-to-end tests for lab-verified Phase 2/3 facts (Security Onion Dec 2026)."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path

from fixtures.build import append_lines, build_lab_verified_tree, rotate_zeek
from soar.ai.fallback_rules import rule_based_triage
from soar.ai.validator import validate_triage
from soar.common.audit import AuditLog, verify_chain
from soar.common.config import InventoryHost, Settings
from soar.common.models import EvidenceBundle
from soar.integration.adapter_a_file import FileEveZeekAdapter
from soar.integration.checkpoint import CheckpointStore
from soar.integration.dedup import DedupStore
from soar.integration.dlq import DeadLetterQueue
from soar.integration.evidence import EvidenceBuilder, verify_bundle
from soar.integration.pcap import NoPcapProvider
from soar.integration.service import IntegrationService
from soar.integration.transport import FileInfo, LocalFileTransport, Transport
from soar.integration.zeek_store import ZeekStore

_HMAC_KEY = b"lab-verified-hmac-test-key-32bytes"


class _RealpathSpyTransport:
    """Wraps a Transport and counts realpath calls."""

    def __init__(self, inner: Transport) -> None:
        self._inner = inner
        self.realpath_calls: list[str] = []

    async def list_files(self, directory: str, glob: str) -> list[FileInfo]:
        return await self._inner.list_files(directory, glob)

    async def stat(self, path: str) -> FileInfo | None:
        return await self._inner.stat(path)

    async def read(self, path: str, offset: int, max_bytes: int) -> bytes:
        return await self._inner.read(path, offset, max_bytes)

    async def read_all(self, path: str) -> bytes:
        return await self._inner.read_all(path)

    async def realpath(self, path: str) -> str:
        self.realpath_calls.append(path)
        return await self._inner.realpath(path)

    async def close(self) -> None:
        await self._inner.close()


def _make_settings(
    nsm_root: Path,
    work_dir: Path,
    *,
    zeek_logs: list[str] | None = None,
    zeek_delay_seconds: int = 300,
    late_window_seconds: int = 600,
    ftp_conn_threshold: int = 10,
) -> Settings:
    return Settings(
        so_host="10.10.1.2",
        so_user="soar-reader",
        ssh_key_path=str(work_dir / "fake_key"),
        ssh_known_hosts_path=str(work_dir / "known_hosts"),
        eve_dir=str(nsm_root / "suricata"),
        eve_glob="eve-*.json",
        zeek_dir=str(nsm_root / "zeek" / "logs" / "current"),
        zeek_archive_dir=str(nsm_root / "zeek" / "logs"),
        zeek_logs=zeek_logs
        if zeek_logs is not None
        else ["conn.log", "ftp.log", "http.log", "dns.log", "notice.log"],
        checkpoint_db=str(work_dir / "soar.db"),
        audit_path=str(work_dir / "audit.jsonl"),
        dlq_path=str(work_dir / "dlq.jsonl"),
        start_from="oldest",
        late_window_seconds=late_window_seconds,
        zeek_delay_seconds=zeek_delay_seconds,
        response_signature_ids=[2002383],
        protected_assets=[
            "10.10.10.20",
            "10.10.10.30",
            "10.10.1.2",
            "10.10.1.30",
            "10.10.1.1",
        ],
        ftp_window_seconds=60,
        ftp_530_threshold=10,
        ftp_conn_threshold=ftp_conn_threshold,
        s0_window_seconds=10,
        s0_threshold=100,
        transport_max_retries=1,
        transport_retry_base_seconds=0.0,
        transport_retry_max_seconds=0.0,
        inventory=[
            InventoryHost(
                target_host_id="VIC",
                management_ip="10.10.1.20",
                lab_ip="10.10.10.20",
            )
        ],
    )


def _open_adapter(
    settings: Settings,
    transport: Transport | None = None,
    *,
    clock: Callable[[], datetime] | None = None,
) -> tuple[FileEveZeekAdapter, CheckpointStore, ZeekStore, AuditLog]:
    ckpt = CheckpointStore(settings.checkpoint_db)
    dedup = DedupStore(ckpt.conn)
    zeek_store = ZeekStore(ckpt.conn)
    dlq = DeadLetterQueue(settings.dlq_path)
    audit = AuditLog(settings.audit_path)
    adapter = FileEveZeekAdapter(
        settings,
        transport if transport is not None else LocalFileTransport(),
        ckpt,
        dedup,
        zeek_store,
        dlq,
        audit,
        clock=clock,
    )
    return (adapter, ckpt, zeek_store, audit)


async def test_lab_verified_end_to_end_uc02_never_blocks_victim(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    build_lab_verified_tree(nsm, base)

    settings = _make_settings(nsm, work)
    adapter, ckpt, zeek_store, _ = _open_adapter(
        settings,
        clock=lambda: base + timedelta(seconds=700),
    )
    try:
        alerts = await adapter.poll()
        suri_alert = next(a for a in alerts if a.source == "suricata")
        assert suri_alert.original_ref.sid_or_uid == "2002383"
        assert suri_alert.src_ip == IPv4Address("10.10.10.20")
        assert suri_alert.dst_ip == IPv4Address("10.10.10.10")
        assert suri_alert.direction_basis == "signature_response_rule"
        assert suri_alert.attacker_ip == IPv4Address("10.10.10.10")

        heur_alert = next(a for a in alerts if a.source == "zeek")
        assert heur_alert.signature == "SOAR zeek-heuristic: many short FTP connections"
        assert heur_alert.original_ref.sid_or_uid.startswith("heuristic:ftp_conn:")
        assert heur_alert.direction_basis == "zeek_conn_orig_h"
        assert heur_alert.attacker_ip == IPv4Address("10.10.10.10")
        assert heur_alert.victim_ip == IPv4Address("10.10.10.20")
        assert heur_alert.victim_port == 21

        builder = EvidenceBuilder(settings, zeek_store, NoPcapProvider(), _HMAC_KEY)
        bundle = await builder.build(suri_alert)

        assert bundle.alert.direction_basis == "zeek_conn_orig_h"
        assert bundle.alert.attacker_ip == IPv4Address("10.10.10.10")
        assert bundle.alert.victim_ip == IPv4Address("10.10.10.20")
        assert bundle.alert.victim_port == 21
        assert bundle.correlation.level == "corroborated"
        assert verify_bundle(bundle, _HMAC_KEY) is True

        conn_summary = next(it for it in bundle.evidence_items if it.type == "zeek_conn_summary")
        assert conn_summary.available is True
        assert isinstance(conn_summary.data, dict)
        assert conn_summary.data["sessions"] == 15
        assert conn_summary.data["orig_h"] == "10.10.10.10"
        assert conn_summary.data["resp_h"] == "10.10.10.20"
        assert conn_summary.data["resp_p"] == 21

        ftp_item = next(it for it in bundle.evidence_items if it.type == "zeek_ftp_log")
        assert ftp_item.available is False

        triage = rule_based_triage(bundle, settings)
        assert triage.attack_hypothesis.label == "brute-force-ftp"
        assert triage.attack_hypothesis.mapped_usecase == "UC02"
        assert triage.attack_hypothesis.mitre_attack.included is True
        assert triage.attack_hypothesis.mitre_attack.technique_id == "T1110"
        assert triage.attack_hypothesis.mitre_attack.basis is not None
        assert conn_summary.item_id in triage.attack_hypothesis.mitre_attack.basis
        assert triage.recommended_response.action == "propose_contain_ip"
        assert triage.recommended_response.block_src_ip == IPv4Address("10.10.10.10")
        assert triage.recommended_response.lab_ip == IPv4Address("10.10.10.20")
        assert triage.recommended_response.management_ip == IPv4Address("10.10.1.20")
        assert triage.recommended_response.target_host_id == "VIC"
        assert triage.recommended_response.requires_human_approval is True

        val = validate_triage(triage.model_dump_json(), bundle, settings)
        assert val.ok is True, val.errors

        # Also verify the Zeek ftp_conn heuristic alert produces valid UC02 containment
        heur_bundle = await builder.build(heur_alert)
        heur_triage = rule_based_triage(heur_bundle, settings)
        assert heur_triage.attack_hypothesis.label == "brute-force-ftp"
        assert heur_triage.recommended_response.block_src_ip == IPv4Address("10.10.10.10")
        assert validate_triage(heur_triage.model_dump_json(), heur_bundle, settings).ok is True
    finally:
        await adapter.close()
        ckpt.close()


async def test_response_rule_without_matching_conn_uses_signature_basis(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    paths = build_lab_verified_tree(nsm, base)
    # Remove conn.log so no conn shares community_id with the sid 2002383 response alert
    paths["spool_conn_log"].unlink()

    settings = _make_settings(nsm, work)
    adapter, ckpt, zeek_store, _ = _open_adapter(settings)
    try:
        alerts = await adapter.poll()
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.direction_basis == "signature_response_rule"
        assert alert.attacker_ip == IPv4Address("10.10.10.10")
        assert alert.victim_ip == IPv4Address("10.10.10.20")
        assert alert.victim_port == 21

        bundle = await EvidenceBuilder(settings, zeek_store, NoPcapProvider(), _HMAC_KEY).build(alert)
        assert bundle.alert.direction_basis == "signature_response_rule"
        assert bundle.alert.attacker_ip == IPv4Address("10.10.10.10")
        assert bundle.alert.victim_ip == IPv4Address("10.10.10.20")
        assert verify_bundle(bundle, _HMAC_KEY) is True
    finally:
        await adapter.close()
        ckpt.close()


async def test_symlink_zeek_current_resolved_once_per_poll(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    paths = build_lab_verified_tree(nsm, base)
    assert paths["zeek_dir"].is_symlink()

    transport = _RealpathSpyTransport(LocalFileTransport())
    resolved = await transport.realpath(str(paths["zeek_dir"]))
    assert resolved == os.path.realpath(paths["zeek_spool_dir"])
    transport.realpath_calls.clear()

    settings = _make_settings(nsm, work)
    adapter, ckpt, zeek_store, _ = _open_adapter(settings, transport=transport)
    try:
        await adapter.poll()
        assert transport.realpath_calls == [settings.zeek_dir]
        _, total = zeek_store.query("conn", limit=50)
        assert total == 15

        await adapter.poll()
        assert len(transport.realpath_calls) == 2
    finally:
        await adapter.close()
        ckpt.close()


async def test_zeek_rotation_tail_recovers_archive_no_loss_no_dup_and_midnight(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    paths = build_lab_verified_tree(nsm, base)
    paths["eve_live"].unlink()

    def _conn_line(uid: str, ts_dt: datetime, orig_p: int) -> str:
        return json.dumps(
            {
                "ts": ts_dt.timestamp(),
                "uid": uid,
                "id.orig_h": "10.10.10.10",
                "id.orig_p": orig_p,
                "id.resp_h": "10.10.10.20",
                "id.resp_p": 21,
                "proto": "tcp",
                "duration": 0.1,
                "conn_state": "SF",
                "community_id": f"1:{uid}",
            }
        )

    # Start with 3 lines in current/conn.log
    paths["spool_conn_log"].write_text(
        "\n".join(_conn_line(f"CrotA{i}", base + timedelta(minutes=10 + i), 41000 + i) for i in range(3))
        + "\n",
        encoding="utf-8",
    )

    settings = _make_settings(nsm, work, zeek_logs=["conn.log"])
    adapter, ckpt, zeek_store, _ = _open_adapter(settings, clock=lambda: base + timedelta(hours=2))
    try:
        await adapter.poll()
        _, cnt1 = zeek_store.query("conn", limit=50)
        assert cnt1 == 3

        # Append 2 unread lines right before hourly rotation, rotate into 10:00:00-11:00:00.log.gz,
        # and start new conn.log with 2 records in the 11:00 hour.
        append_lines(
            paths["spool_conn_log"],
            [
                _conn_line("CrotTail1", base + timedelta(minutes=58), 41010),
                _conn_line("CrotTail2", base + timedelta(minutes=59), 41011),
            ],
        )
        rotate_zeek(
            nsm,
            "conn.log",
            base,
            base + timedelta(hours=1),
            new_lines=[
                _conn_line("CrotNew1", base + timedelta(hours=1, seconds=5), 42001),
                _conn_line("CrotNew2", base + timedelta(hours=1, seconds=10), 42002),
            ],
        )

        await adapter.poll()
        rows2, cnt2 = zeek_store.query("conn", limit=50)
        assert cnt2 == 7
        assert {r["uid"] for r in rows2} == {
            "CrotA0",
            "CrotA1",
            "CrotA2",
            "CrotTail1",
            "CrotTail2",
            "CrotNew1",
            "CrotNew2",
        }
        audit_text = Path(settings.audit_path).read_text(encoding="utf-8")
        assert "zeek_rotation_recovered" in audit_text
        assert "zeek_rotation_gap" not in audit_text

        # Re-polling must not duplicate anything
        await adapter.poll()
        _, cnt_dup = zeek_store.query("conn", limit=50)
        assert cnt_dup == 7

        # Midnight crossing: last_ts at 23:55 UTC, rotated to 23:00:00-00:00:00.log.gz
        night = datetime(2026, 12, 1, 23, 55, 0, tzinfo=UTC)
        rotate_zeek(
            nsm,
            "conn.log",
            base + timedelta(hours=1),
            base + timedelta(hours=2),
            new_lines=[_conn_line("Cnight1", night, 43001)],
        )
        await adapter.poll()

        append_lines(
            paths["spool_conn_log"],
            [_conn_line("CnightTail", night + timedelta(minutes=4), 43002)],
        )
        rotate_zeek(
            nsm,
            "conn.log",
            datetime(2026, 12, 1, 23, 0, 0, tzinfo=UTC),
            datetime(2026, 12, 2, 0, 0, 0, tzinfo=UTC),
            new_lines=[_conn_line("CnextDay1", datetime(2026, 12, 2, 0, 0, 5, tzinfo=UTC), 43003)],
        )
        await adapter.poll()
        rows3, cnt3 = zeek_store.query("conn", limit=50)
        assert cnt3 == 10
        assert {"Cnight1", "CnightTail", "CnextDay1"} <= {r["uid"] for r in rows3}
    finally:
        await adapter.close()
        ckpt.close()


async def test_missing_zeek_logs_ignored_silently_no_dlq(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    paths = build_lab_verified_tree(nsm, base)
    assert not (paths["zeek_dir"] / "ftp.log").exists()
    assert not (paths["zeek_dir"] / "http.log").exists()
    assert not (paths["zeek_dir"] / "dns.log").exists()
    assert not (paths["zeek_dir"] / "notice.log").exists()

    settings = _make_settings(
        nsm,
        work,
        zeek_logs=["conn.log", "ftp.log", "http.log", "dns.log", "notice.log"],
    )
    adapter, ckpt, zeek_store, _ = _open_adapter(settings)
    try:
        alerts = await adapter.poll()
        assert len(alerts) >= 1
        assert not Path(settings.dlq_path).exists()
        _, conn_total = zeek_store.query("conn", limit=50)
        assert conn_total == 15
    finally:
        await adapter.close()
        ckpt.close()


async def test_integration_service_defers_until_zeek_delay_and_survives_restart(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    paths = build_lab_verified_tree(nsm, base)
    # Start without Zeek conn.log (simulates Zeek batch delay)
    conn_bytes = paths["spool_conn_log"].read_bytes()
    paths["spool_conn_log"].unlink()

    settings = _make_settings(nsm, work, zeek_delay_seconds=300)
    # Alert event_time is base + 10s, so ready_at = base + 310s
    fake_now = {"ts": base + timedelta(seconds=60)}

    ckpt1 = CheckpointStore(settings.checkpoint_db)
    dedup1 = DedupStore(ckpt1.conn)
    zeek1 = ZeekStore(ckpt1.conn)
    dlq1 = DeadLetterQueue(settings.dlq_path)
    audit1 = AuditLog(settings.audit_path)
    adapter1 = FileEveZeekAdapter(
        settings, LocalFileTransport(), ckpt1, dedup1, zeek1, dlq1, audit1, clock=lambda: fake_now["ts"]
    )
    builder1 = EvidenceBuilder(settings, zeek1, NoPcapProvider(), _HMAC_KEY)
    q1: asyncio.Queue[EvidenceBundle] = asyncio.Queue()
    svc1 = IntegrationService(adapter1, builder1, audit1, q1, clock=lambda: fake_now["ts"])

    try:
        built1 = await svc1.run_once()
        assert built1 == []
        assert q1.empty()
        assert svc1.pending_count() == 1
    finally:
        svc1.close()
        await adapter1.close()
        ckpt1.close()

    # Zeek conn.log arrives later, and service restarts on the same SQLite DB
    paths["spool_conn_log"].write_bytes(conn_bytes)
    fake_now["ts"] = base + timedelta(seconds=200)

    ckpt2 = CheckpointStore(settings.checkpoint_db)
    dedup2 = DedupStore(ckpt2.conn)
    zeek2 = ZeekStore(ckpt2.conn)
    dlq2 = DeadLetterQueue(settings.dlq_path)
    audit2 = AuditLog(settings.audit_path)
    adapter2 = FileEveZeekAdapter(
        settings, LocalFileTransport(), ckpt2, dedup2, zeek2, dlq2, audit2, clock=lambda: fake_now["ts"]
    )
    builder2 = EvidenceBuilder(settings, zeek2, NoPcapProvider(), _HMAC_KEY)
    q2: asyncio.Queue[EvidenceBundle] = asyncio.Queue()
    svc2 = IntegrationService(adapter2, builder2, audit2, q2, clock=lambda: fake_now["ts"])

    try:
        # At +200s (< 310s) still deferred
        assert await svc2.run_once() == []
        assert svc2.pending_count() == 1

        # Advance fake clock past ready_at (event_time has .123456s, so ready at ~310.12s)
        fake_now["ts"] = base + timedelta(seconds=311)
        built2 = await svc2.run_once()
        assert len(built2) == 1
        assert svc2.pending_count() == 0
        assert q2.qsize() == 1

        bundle = built2[0]
        assert bundle.alert.direction_basis == "zeek_conn_orig_h"
        assert bundle.alert.attacker_ip == IPv4Address("10.10.10.10")
        assert bundle.correlation.level == "corroborated"
        assert verify_bundle(bundle, _HMAC_KEY) is True
        assert verify_chain(settings.audit_path)[0] is True
    finally:
        svc2.close()
        await adapter2.close()
        ckpt2.close()


async def test_zeek_real_json_extra_fields_ja4_and_verbatim_community_id(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    (nsm / "suricata").mkdir(parents=True)
    zeek_dir = nsm / "zeek" / "logs" / "current"
    zeek_dir.mkdir(parents=True)

    ts_epoch = 1764583205.789123
    custom_cid = "1:ZmFrZS1jb21tdW5pdHktaWQ="
    (zeek_dir / "conn.log").write_text(
        json.dumps(
            {
                "ts": ts_epoch,
                "uid": "Cja4test01",
                "id.orig_h": "10.10.10.10",
                "id.orig_p": 55123,
                "id.resp_h": "10.10.10.20",
                "id.resp_p": 443,
                "proto": "tcp",
                "service": "ssl",
                "duration": 0.42,
                "orig_bytes": 512,
                "resp_bytes": 1024,
                "conn_state": "SF",
                "community_id": custom_cid,
                "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
                "ja4s": "t130200_1301_234ea6891581",
                "orig_mac_oui": "00:0c:29",
                "resp_mac_oui": "00:50:56",
                "local_orig": True,
                "vlan": 10,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    settings = _make_settings(nsm, work, zeek_logs=["conn.log"])
    adapter, ckpt, zeek_store, _ = _open_adapter(settings)
    try:
        alerts = await adapter.poll()
        assert alerts == []
        assert not Path(settings.dlq_path).exists()

        rows, total = zeek_store.query("conn", limit=10)
        assert total == 1
        assert rows[0]["community_id"] == custom_cid
        assert rows[0]["ts"] == ts_epoch
        assert "ja4" not in rows[0]
        assert "orig_mac_oui" not in rows[0]

        by_cid = zeek_store.query_by_community_id(custom_cid, log="conn")
        assert len(by_cid) == 1
        assert by_cid[0]["uid"] == "Cja4test01"
    finally:
        await adapter.close()
        ckpt.close()
