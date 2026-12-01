"""Unit tests for EvidenceBuilder, PcapProvider, correlation, size cap, and HMAC verify."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from fixtures.build import build_so_tree
from soar.common.audit import AuditLog
from soar.common.compat import UTC
from soar.common.config import Settings
from soar.common.crypto import canonical_json, sha256_hex
from soar.common.models import Integrity, NormalizedAlert, OriginalRef
from soar.integration.adapter_a_file import FileEveZeekAdapter
from soar.integration.adapter_b_es import ElasticQueryAdapter
from soar.integration.adapter_c_connect import ConnectApiAdapter
from soar.integration.checkpoint import CheckpointStore
from soar.integration.dedup import DedupStore
from soar.integration.direction import resolve_static
from soar.integration.dlq import DeadLetterQueue
from soar.integration.evidence import EvidenceBuilder, verify_bundle
from soar.integration.pcap import NoPcapProvider, PcapResult, StaticPcapProvider, flow_key
from soar.integration.transport import LocalFileTransport
from soar.integration.zeek_store import ZeekStore

_TEST_KEY = b"super-secret-test-hmac-key-32bytes"


def _make_settings(
    nsm_root: Path,
    work_dir: Path,
    *,
    zeek_logs: list[str] | None = None,
    evidence_max_items_per_type: int = 10,
    bundle_max_bytes: int = 262_144,
    pcap_max_bytes: int = 2048,
    evidence_before_seconds: int = 300,
    evidence_after_seconds: int = 60,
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
        start_from="oldest",
        late_window_seconds=120,
        ftp_window_seconds=60,
        ftp_530_threshold=10,
        s0_window_seconds=10,
        s0_threshold=100,
        transport_max_retries=1,
        transport_retry_base_seconds=0.0,
        transport_retry_max_seconds=0.0,
        bundle_max_bytes=bundle_max_bytes,
        evidence_max_items_per_type=evidence_max_items_per_type,
        evidence_before_seconds=evidence_before_seconds,
        evidence_after_seconds=evidence_after_seconds,
        pcap_max_bytes=pcap_max_bytes,
    )


def _open_adapter(
    settings: Settings,
) -> tuple[FileEveZeekAdapter, CheckpointStore, ZeekStore]:
    ckpt = CheckpointStore(settings.checkpoint_db)
    dedup = DedupStore(ckpt.conn)
    zeek_store = ZeekStore(ckpt.conn)
    dlq = DeadLetterQueue(settings.dlq_path)
    audit = AuditLog(settings.audit_path)
    adapter = FileEveZeekAdapter(settings, LocalFileTransport(), ckpt, dedup, zeek_store, dlq, audit)
    return (adapter, ckpt, zeek_store)


async def test_uc02_zeek_only_bundle_provenance_truncation_no_password_tc10(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    paths = build_so_tree(nsm, base)
    # Remove Suricata EVE files so this run is strictly Zeek-only (UC02)
    paths["eve_live"].unlink()
    paths["eve_gz"].unlink()

    settings = _make_settings(nsm, work, evidence_max_items_per_type=10)
    adapter, ckpt, zeek_store = _open_adapter(settings)
    try:
        alerts = await adapter.poll()
        ftp_alert = next(a for a in alerts if a.source == "zeek" and a.dst_port == 21)

        builder = EvidenceBuilder(settings, zeek_store, NoPcapProvider(), _TEST_KEY)
        bundle = await builder.build(ftp_alert)

        assert bundle.bundle_id.startswith("ev-bundle-")
        assert len(bundle.evidence_items) >= 2
        assert [it.item_id for it in bundle.evidence_items] == [
            f"{bundle.bundle_id}#item{i}" for i in range(len(bundle.evidence_items))
        ]
        for item in bundle.evidence_items:
            assert item.provenance.adapter == "A"
            assert item.provenance.source in {"zeek", "suricata_pcap"}

        ftp_item = next(it for it in bundle.evidence_items if it.type == "zeek_ftp_log")
        assert ftp_item.available is True
        assert ftp_item.count_total == 30
        assert isinstance(ftp_item.data, list)
        assert len(ftp_item.data) == 10
        assert ftp_item.truncated is True
        assert ftp_item.provenance.extra["reply_code_counts"] == {"331": 15, "530": 15}

        conn_summary = next(it for it in bundle.evidence_items if it.type == "zeek_conn_summary")
        assert conn_summary.available is True
        assert isinstance(conn_summary.data, dict)
        assert conn_summary.data["sessions"] == 1
        assert conn_summary.data["conn_states"] == {"SF": 1}

        # TC10: No PCAP -> pcap_excerpt available=False reason="no_pcap"
        pcap_item = next(it for it in bundle.evidence_items if it.type == "pcap_excerpt")
        assert pcap_item.available is False
        assert pcap_item.reason == "no_pcap"

        # Zeek-only -> partial correlation
        assert bundle.correlation.level == "partial"

        # Password must never appear anywhere in serialized bundle
        serialized = canonical_json(bundle.model_dump(mode="json"))
        assert "secret_pw_" not in serialized and "\"password\":" not in serialized
        assert "secret_pw_" not in serialized

        assert verify_bundle(bundle, _TEST_KEY) is True
    finally:
        await adapter.close()
        ckpt.close()


async def test_uc05_s0_and_http_log_and_suricata_corroborated(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    build_so_tree(nsm, base)

    settings = _make_settings(
        nsm,
        work,
        evidence_max_items_per_type=10,
        evidence_after_seconds=300,
    )
    adapter, ckpt, zeek_store = _open_adapter(settings)
    try:
        alerts = await adapter.poll()
        suricata_ftp = next(a for a in alerts if a.source == "suricata" and a.dst_port == 21)
        s0_alert = next(a for a in alerts if a.source == "zeek" and a.dst_port == 80)

        builder = EvidenceBuilder(settings, zeek_store, NoPcapProvider(), _TEST_KEY)

        # Suricata + Zeek -> corroborated
        suri_bundle = await builder.build(suricata_ftp)
        assert suri_bundle.correlation.level == "corroborated"
        suri_item = next(it for it in suri_bundle.evidence_items if it.type == "suricata_alert")
        assert suri_item.provenance.source == "suricata"
        assert suri_item.provenance.path == suricata_ftp.original_ref.index_or_file
        assert isinstance(suri_item.data, dict)
        assert suri_item.data["sid"] == "9000003"

        # UC05 S0 heuristic -> includes zeek_conn_log sample AND zeek_http_log (port 80)
        s0_bundle = await builder.build(s0_alert)
        conn_log_item = next(it for it in s0_bundle.evidence_items if it.type == "zeek_conn_log")
        assert conn_log_item.available is True
        assert conn_log_item.count_total == 150
        assert isinstance(conn_log_item.data, list)
        assert len(conn_log_item.data) == 10
        assert conn_log_item.truncated is True
        assert all(row["conn_state"] == "S0" for row in conn_log_item.data)

        http_item = next(it for it in s0_bundle.evidence_items if it.type == "zeek_http_log")
        assert http_item.available is True
        assert http_item.count_total == 1
        assert isinstance(http_item.data, list)
        assert http_item.data[0]["method"] == "GET"
    finally:
        await adapter.close()
        ckpt.close()


async def test_missing_ftp_log_produces_unavailable_item(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    paths = build_so_tree(nsm, base)
    paths["ftp_log"].unlink()
    paths["conn_log"].unlink()

    settings = _make_settings(nsm, work, zeek_logs=["conn.log", "ftp.log"])
    adapter, ckpt, zeek_store = _open_adapter(settings)
    try:
        alerts = await adapter.poll()
        suricata_ftp = next(a for a in alerts if a.source == "suricata" and a.dst_port == 21)

        builder = EvidenceBuilder(settings, zeek_store, NoPcapProvider(), _TEST_KEY)
        bundle = await builder.build(suricata_ftp)

        ftp_item = next(it for it in bundle.evidence_items if it.type == "zeek_ftp_log")
        assert ftp_item.available is False
        assert ftp_item.reason == "no_records_in_window"
        assert ftp_item.count_total == 0

        conn_item = next(it for it in bundle.evidence_items if it.type == "zeek_conn_summary")
        assert conn_item.available is False
        assert conn_item.reason == "no_records_in_window"
    finally:
        await adapter.close()
        ckpt.close()


async def test_pcap_partial_truncated_ambiguous_and_available(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    build_so_tree(nsm, base)

    settings = _make_settings(nsm, work, pcap_max_bytes=16)
    adapter, ckpt, zeek_store = _open_adapter(settings)
    try:
        alerts = await adapter.poll()
        suri_alert = next(a for a in alerts if a.source == "suricata" and a.dst_port == 21)

        # 1. Partial PCAP -> partial=True, packet count in note, downgrades corroborated -> partial
        partial_provider = StaticPcapProvider(
            {
                suri_alert.community_id: PcapResult(
                    status="partial",
                    data=b"USER admin\r\n",
                    packets=3,
                    reason="missing_trailing_pkts",
                )
            }
        )
        b_partial = await EvidenceBuilder(settings, zeek_store, partial_provider, _TEST_KEY).build(
            suri_alert
        )
        p_partial = next(it for it in b_partial.evidence_items if it.type == "pcap_excerpt")
        assert p_partial.available is True
        assert p_partial.partial is True
        assert p_partial.note is not None and "3 packets" in p_partial.note
        assert base64.b64decode(p_partial.data_b64 or "") == b"USER admin\r\n"
        assert b_partial.correlation.level == "partial"

        # 2. Truncated PCAP -> truncated=True, bytes_included capped at pcap_max_bytes (16)
        trunc_provider = StaticPcapProvider(
            {
                suri_alert.community_id: PcapResult(
                    status="truncated",
                    data=b"X" * 64,
                    packets=12,
                    reason="stream_depth_1mb",
                )
            }
        )
        b_trunc = await EvidenceBuilder(settings, zeek_store, trunc_provider, _TEST_KEY).build(suri_alert)
        p_trunc = next(it for it in b_trunc.evidence_items if it.type == "pcap_excerpt")
        assert p_trunc.available is True
        assert p_trunc.truncated is True
        assert p_trunc.bytes_included == 16
        assert len(base64.b64decode(p_trunc.data_b64 or "")) == 16
        assert b_trunc.correlation.level == "corroborated"

        # 3. Ambiguous PCAP -> ambiguous=True, data=candidates, downgrades corroborated -> partial
        cands = [
            {"flow_id": "1001", "src_port": 51001, "packets": 12},
            {"flow_id": "1009", "src_port": 51009, "packets": 8},
        ]
        amb_provider = StaticPcapProvider(
            {
                suri_alert.community_id: PcapResult(
                    status="ambiguous",
                    data=b"",
                    packets=None,
                    candidates=cands,
                    reason="multiple_flows",
                )
            }
        )
        b_amb = await EvidenceBuilder(settings, zeek_store, amb_provider, _TEST_KEY).build(suri_alert)
        p_amb = next(it for it in b_amb.evidence_items if it.type == "pcap_excerpt")
        assert p_amb.ambiguous is True
        assert p_amb.data == cands
        assert p_amb.data_b64 is None
        assert b_amb.correlation.level == "partial"

        # 4. Available PCAP exceeding pcap_max_bytes -> automatically truncated
        avail_provider = StaticPcapProvider(
            {
                ("10.10.10.10", "10.10.10.20", 21): PcapResult(
                    status="available",
                    data=b"Z" * 40,
                    packets=4,
                )
            }
        )
        b_avail = await EvidenceBuilder(settings, zeek_store, avail_provider, _TEST_KEY).build(suri_alert)
        p_avail = next(it for it in b_avail.evidence_items if it.type == "pcap_excerpt")
        assert p_avail.truncated is True
        assert p_avail.bytes_included == 16
    finally:
        await adapter.close()
        ckpt.close()


async def test_correlation_conflicting_via_community_id(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    nsm.mkdir(parents=True)
    settings = _make_settings(nsm, work)
    ckpt = CheckpointStore(settings.checkpoint_db)
    zeek_store = ZeekStore(ckpt.conn)
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)

    try:
        zeek_store.add(
            {
                "log": "conn",
                "uid": "Cconf001",
                "ts": base.timestamp(),
                "id.orig_h": "10.10.10.99",
                "id.orig_p": 41111,
                "id.resp_h": "10.10.10.20",
                "id.resp_p": 22,
                "community_id": "1:conflict123",
                "conn_state": "SF",
            }
        )
        alert = NormalizedAlert(
            source="suricata",
            original_ref=OriginalRef(sid_or_uid="9000003", index_or_file="eve-test.json"),
            event_time=base,
            src_ip="10.10.10.10",
            dst_ip="10.10.10.20",
            src_port=51001,
            dst_port=21,
            protocol="tcp",
            signature="FIXTURE test alert",
            community_id="1:conflict123",
        )
        bundle = await EvidenceBuilder(settings, zeek_store, NoPcapProvider(), _TEST_KEY).build(alert)
        assert bundle.correlation.level == "conflicting"
        assert bundle.correlation.community_id == "1:conflict123"
    finally:
        ckpt.close()


async def test_size_cap_and_verify_bundle_tamper_detection(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    build_so_tree(nsm, base)

    settings = _make_settings(
        nsm,
        work,
        evidence_max_items_per_type=30,
        bundle_max_bytes=2600,
    )
    adapter, ckpt, zeek_store = _open_adapter(settings)
    try:
        alerts = await adapter.poll()
        ftp_alert = next(a for a in alerts if a.source == "zeek" and a.dst_port == 21)

        bundle = await EvidenceBuilder(settings, zeek_store, NoPcapProvider(), _TEST_KEY).build(ftp_alert)
        raw_bytes = canonical_json(bundle.model_dump(mode="json")).encode("utf-8")
        assert len(raw_bytes) <= settings.bundle_max_bytes

        ftp_item = next(it for it in bundle.evidence_items if it.type == "zeek_ftp_log")
        assert ftp_item.truncated is True
        assert ftp_item.note == "size_cap"
        assert isinstance(ftp_item.data, list)
        assert len(ftp_item.data) < 30

        # Verification succeeds with right key
        assert verify_bundle(bundle, _TEST_KEY) is True

        # Wrong key fails
        assert verify_bundle(bundle, b"wrong-key") is False

        # Missing integrity fails
        no_int = bundle.model_copy(update={"integrity": None})
        assert verify_bundle(no_int, _TEST_KEY) is False

        # Mutate one field -> fails
        tampered = bundle.model_copy(deep=True)
        tampered.evidence_items[0].count_total = 9999
        assert verify_bundle(tampered, _TEST_KEY) is False

        # Mutate one field AND recompute sha256_bundle without HMAC key -> still fails
        tampered_payload = canonical_json(tampered.model_dump(mode="json", exclude={"integrity"}))
        assert tampered.integrity is not None
        tampered_rehashed = tampered.model_copy(
            update={
                "integrity": Integrity(
                    sha256_bundle=sha256_hex(tampered_payload),
                    hmac_sha256=tampered.integrity.hmac_sha256,
                )
            }
        )
        assert verify_bundle(tampered_rehashed, _TEST_KEY) is False
    finally:
        await adapter.close()
        ckpt.close()


async def test_flow_key_and_adapter_stubs() -> None:
    event_ts = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    alert = NormalizedAlert(
        source="suricata",
        original_ref=OriginalRef(sid_or_uid="9000001", index_or_file="eve.json"),
        event_time=event_ts,
        src_ip="10.10.10.10",
        dst_ip="10.10.10.20",
        src_port=51001,
        dst_port=21,
        protocol="tcp",
        signature="test",
        community_id="1:abc",
    )
    fk = flow_key(alert, 300)
    assert fk["src_ip"] == "10.10.10.10"
    assert fk["dst_ip"] == "10.10.10.20"
    assert fk["src_port"] == 51001
    assert fk["dst_port"] == 21
    assert fk["protocol"] == "tcp"
    assert fk["community_id"] == "1:abc"
    assert fk["time_from"] == (event_ts - timedelta(seconds=300)).isoformat()
    assert fk["time_to"] == (event_ts + timedelta(seconds=300)).isoformat()

    es_adapter = ElasticQueryAdapter()
    with pytest.raises(NotImplementedError):
        await es_adapter.poll()
    await es_adapter.close()

    connect_adapter = ConnectApiAdapter()
    with pytest.raises(NotImplementedError):
        await connect_adapter.poll()
    await connect_adapter.close()


async def test_size_cap_appends_note_and_trims_alert_raw_excerpt(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    nsm.mkdir(parents=True)
    # Empty 4-item bundle skeleton with integrity is ~2.9 KB; 3500 B forces trimming data_b64 + raw_excerpt
    settings = _make_settings(nsm, work, bundle_max_bytes=3500, pcap_max_bytes=1024)
    ckpt = CheckpointStore(settings.checkpoint_db)
    zeek_store = ZeekStore(ckpt.conn)
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)

    try:
        alert = NormalizedAlert(
            source="suricata",
            original_ref=OriginalRef(sid_or_uid="9000011", index_or_file="eve-test.json"),
            event_time=base,
            src_ip="10.10.10.10",
            dst_ip="10.10.10.20",
            src_port=51001,
            dst_port=21,
            protocol="tcp",
            signature="FIXTURE size cap test",
            raw_excerpt="X" * 3500,
            community_id="1:pcapcap1",
        )
        pcap_provider = StaticPcapProvider(
            {
                "1:pcapcap1": PcapResult(
                    status="partial",
                    data=b"Y" * 900,
                    packets=3,
                    reason="missing_trailing_pkts",
                )
            }
        )
        bundle = await EvidenceBuilder(settings, zeek_store, pcap_provider, _TEST_KEY).build(alert)
        raw_bytes = canonical_json(bundle.model_dump(mode="json")).encode("utf-8")
        assert len(raw_bytes) <= settings.bundle_max_bytes
        assert len(bundle.alert.raw_excerpt) < 3500

        pcap_item = next(it for it in bundle.evidence_items if it.type == "pcap_excerpt")
        assert pcap_item.note is not None
        assert "3 packets" in pcap_item.note
        assert pcap_item.note.endswith("; size_cap")
    finally:
        ckpt.close()


async def test_community_id_bidirectional_match_and_s0_heuristic_strict_prefix(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    nsm.mkdir(parents=True)
    settings = _make_settings(nsm, work)
    ckpt = CheckpointStore(settings.checkpoint_db)
    zeek_store = ZeekStore(ckpt.conn)
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)

    try:
        zeek_store.add(
            {
                "log": "conn",
                "uid": "Cbidir1",
                "ts": base.timestamp(),
                "id.orig_h": "10.10.10.10",
                "id.orig_p": 51001,
                "id.resp_h": "10.10.10.20",
                "id.resp_p": 21,
                "community_id": "1:bidir001",
                "conn_state": "SF",
            }
        )
        # Suricata alert fires in reverse direction (server -> client) with spoofed S0 text in signature/excerpt
        alert = NormalizedAlert(
            source="suricata",
            original_ref=OriginalRef(sid_or_uid="9000099", index_or_file="eve-test.json"),
            event_time=base,
            src_ip="10.10.10.20",
            dst_ip="10.10.10.10",
            src_port=21,
            dst_port=51001,
            protocol="tcp",
            signature="Fake (S0) response anomaly",
            raw_excerpt='{"payload":"conn_s0"}',
            community_id="1:bidir001",
        )
        bundle = await EvidenceBuilder(settings, zeek_store, NoPcapProvider(), _TEST_KEY).build(alert)
        assert bundle.alert.direction_basis == "zeek_conn_orig_h"
        assert str(bundle.alert.attacker_ip) == "10.10.10.10"
        assert str(bundle.alert.victim_ip) == "10.10.10.20"
        assert bundle.alert.victim_port == 21
        assert bundle.correlation.level == "corroborated"
        assert not any(it.type == "zeek_conn_log" for it in bundle.evidence_items)

        # Alert without any matching Zeek records: NoPcap -> partial, StaticPcap -> corroborated
        alert_no_zeek = NormalizedAlert(
            source="suricata",
            original_ref=OriginalRef(sid_or_uid="9000100", index_or_file="eve-test.json"),
            event_time=base,
            src_ip="10.10.10.10",
            dst_ip="10.10.10.20",
            src_port=51002,
            dst_port=22,
            protocol="tcp",
            signature="No Zeek record alert",
            community_id="1:pcaponly001",
        )
        bundle_no_pcap = await EvidenceBuilder(
            settings, zeek_store, NoPcapProvider(), _TEST_KEY
        ).build(alert_no_zeek)
        assert bundle_no_pcap.correlation.level == "partial"

        pcap_ok = StaticPcapProvider(
            {"1:pcaponly001": PcapResult(status="available", data=b"OK", packets=1)}
        )
        bundle_with_pcap = await EvidenceBuilder(
            settings, zeek_store, pcap_ok, _TEST_KEY
        ).build(alert_no_zeek)
        assert bundle_with_pcap.correlation.level == "corroborated"
    finally:
        ckpt.close()


async def test_flow_key_uses_resolved_attacker_victim_direction(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    nsm.mkdir(parents=True)
    settings = _make_settings(nsm, work)
    ckpt = CheckpointStore(settings.checkpoint_db)
    zeek_store = ZeekStore(ckpt.conn)
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)

    try:
        raw_alert = NormalizedAlert(
            source="suricata",
            original_ref=OriginalRef(sid_or_uid="2002383", index_or_file="eve-test.json"),
            event_time=base,
            src_ip="10.10.10.20",
            dst_ip="10.10.10.10",
            src_port=21,
            dst_port=51001,
            protocol="tcp",
            signature="ET SCAN Potential FTP Brute-Force attempt response",
            community_id=None,
        )
        alert = resolve_static(raw_alert, settings)
        fk = flow_key(alert, 300)
        assert fk["src_ip"] == "10.10.10.10"
        assert fk["dst_ip"] == "10.10.10.20"
        assert fk["src_port"] == 51001
        assert fk["dst_port"] == 21
        assert fk["attacker_ip"] == "10.10.10.10"
        assert fk["victim_ip"] == "10.10.10.20"
        assert fk["victim_port"] == 21

        pcap_by_tuple = StaticPcapProvider(
            {
                ("10.10.10.10", "10.10.10.20", 51001, 21, "tcp"): PcapResult(
                    status="available",
                    data=b"USER test\r\n",
                    packets=2,
                )
            }
        )
        bundle = await EvidenceBuilder(settings, zeek_store, pcap_by_tuple, _TEST_KEY).build(alert)
        pcap_item = next(it for it in bundle.evidence_items if it.type == "pcap_excerpt")
        assert pcap_item.available is True
        assert base64.b64decode(pcap_item.data_b64 or "") == b"USER test\r\n"
    finally:
        ckpt.close()


async def test_response_rule_direction_conflict_sets_conflicting_correlation(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    nsm.mkdir(parents=True)
    settings = _make_settings(nsm, work)
    ckpt = CheckpointStore(settings.checkpoint_db)
    zeek_store = ZeekStore(ckpt.conn)
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)

    try:
        zeek_store.add(
            {
                "log": "conn",
                "uid": "Crespconf1",
                "ts": base.timestamp(),
                "id.orig_h": "10.10.10.20",
                "id.orig_p": 21,
                "id.resp_h": "10.10.10.10",
                "id.resp_p": 51001,
                "community_id": "1:respconf",
                "conn_state": "SF",
            }
        )
        raw_alert = NormalizedAlert(
            source="suricata",
            original_ref=OriginalRef(sid_or_uid="2002383", index_or_file="eve-test.json"),
            event_time=base,
            src_ip="10.10.10.20",
            dst_ip="10.10.10.10",
            src_port=21,
            dst_port=51001,
            protocol="tcp",
            signature="ET SCAN Potential FTP Brute-Force attempt response",
            community_id="1:respconf",
        )
        alert = resolve_static(raw_alert, settings)
        assert alert.direction_basis == "signature_response_rule"

        bundle = await EvidenceBuilder(settings, zeek_store, NoPcapProvider(), _TEST_KEY).build(alert)
        assert bundle.alert.direction_basis == "unresolved"
        assert bundle.correlation.level == "conflicting"
    finally:
        ckpt.close()
