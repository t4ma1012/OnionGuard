"""Unit tests for soar.ai.targets and soar.ai.fallback_rules."""

from __future__ import annotations

from datetime import datetime
from ipaddress import IPv4Address
from pathlib import Path

from fixtures.build import build_so_tree
from soar.ai.fallback_rules import rule_based_triage
from soar.ai.targets import is_lab_ip, is_mgmt_ip, resolve_target
from soar.ai.validator import validate_triage
from soar.common.audit import AuditLog
from soar.common.compat import UTC
from soar.common.config import InventoryHost, Settings
from soar.common.models import (
    Correlation,
    EvidenceBundle,
    EvidenceItem,
    NormalizedAlert,
    OriginalRef,
    Provenance,
)
from soar.integration.adapter_a_file import FileEveZeekAdapter
from soar.integration.checkpoint import CheckpointStore
from soar.integration.dedup import DedupStore
from soar.integration.dlq import DeadLetterQueue
from soar.integration.evidence import EvidenceBuilder
from soar.integration.pcap import NoPcapProvider
from soar.integration.transport import LocalFileTransport
from soar.integration.zeek_store import ZeekStore


def _make_settings(tmp_path: Path, paths: dict[str, Path] | None = None) -> Settings:
    return Settings(
        so_host="10.10.1.2",
        so_user="soar-reader",
        ssh_key_path="/etc/soar/keys/soar_reader",
        eve_dir=str(paths["suricata_dir"]) if paths else str(tmp_path / "suricata"),
        zeek_dir=str(paths["zeek_dir"]) if paths else str(tmp_path / "zeek"),
        checkpoint_db=str(tmp_path / "soar.db"),
        audit_path=str(tmp_path / "audit.jsonl"),
        dlq_path=str(tmp_path / "dlq.jsonl"),
        inventory=[
            InventoryHost(
                target_host_id="VIC",
                management_ip="10.10.1.20",
                lab_ip="10.10.10.20",
            )
        ],
    )


async def _build_fixture_bundles(tmp_path: Path) -> tuple[Settings, list[EvidenceBundle]]:
    base_time = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    paths = build_so_tree(tmp_path / "nsm", base_time=base_time)
    settings = _make_settings(tmp_path, paths)

    ckpt = CheckpointStore(settings.checkpoint_db)
    dedup = DedupStore(ckpt.conn)
    zeek_store = ZeekStore(ckpt.conn)
    dlq = DeadLetterQueue(settings.dlq_path)
    audit = AuditLog(settings.audit_path)
    adapter = FileEveZeekAdapter(
        settings=settings,
        transport=LocalFileTransport(),
        checkpoint_store=ckpt,
        dedup_store=dedup,
        zeek_store=zeek_store,
        dlq=dlq,
        audit=audit,
    )
    alerts = await adapter.poll()
    builder = EvidenceBuilder(
        settings=settings,
        zeek_store=zeek_store,
        pcap_provider=NoPcapProvider(),
        hmac_key=b"test-hmac-key-material",
    )
    bundles = [await builder.build(alert) for alert in alerts]
    ckpt.close()
    return settings, bundles


def test_targets_helpers(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    assert resolve_target(settings, "10.10.10.20") == {
        "target_host_id": "VIC",
        "management_ip": "10.10.1.20",
        "lab_ip": "10.10.10.20",
    }
    assert resolve_target(settings, "10.10.10.99") is None
    assert resolve_target(settings, "not-an-ip") is None
    assert is_lab_ip("10.10.10.10", settings) is True
    assert is_lab_ip("10.10.1.10", settings) is False
    assert is_mgmt_ip("10.10.1.20", settings) is True
    assert is_mgmt_ip("10.10.10.20", settings) is False


async def test_fallback_uc02_and_uc05_from_fixtures(tmp_path: Path) -> None:
    settings, bundles = await _build_fixture_bundles(tmp_path)

    uc02_bundle = next(
        b for b in bundles if b.alert.original_ref.sid_or_uid.startswith("heuristic:ftp_530:")
    )
    assert uc02_bundle.alert.direction_basis == "zeek_conn_orig_h"
    assert uc02_bundle.alert.attacker_ip == IPv4Address("10.10.10.10")
    assert uc02_bundle.alert.victim_ip == IPv4Address("10.10.10.20")
    assert uc02_bundle.alert.victim_port == 21
    triage_uc02 = rule_based_triage(uc02_bundle, settings)
    assert triage_uc02.attack_hypothesis.label == "brute-force-ftp"
    assert triage_uc02.attack_hypothesis.mapped_usecase == "UC02"
    assert triage_uc02.attack_hypothesis.mitre_attack.included is True
    assert triage_uc02.attack_hypothesis.mitre_attack.technique_id == "T1110"
    assert triage_uc02.recommended_response.action == "propose_contain_ip"
    assert triage_uc02.recommended_response.block_src_ip == IPv4Address("10.10.10.10")
    assert triage_uc02.recommended_response.management_ip == IPv4Address("10.10.1.20")
    assert triage_uc02.recommended_response.lab_ip == IPv4Address("10.10.10.20")
    assert triage_uc02.recommended_response.target_host_id == "VIC"
    assert triage_uc02.recommended_response.policy_hint == "PCY-CONTAIN-FTP-BRUTE"
    assert triage_uc02.recommended_response.requires_human_approval is True
    assert triage_uc02.human_approval_required is True
    assert triage_uc02.confidence.calibrated is False
    assert triage_uc02.confidence.score == 0.5
    assert any("pcap_excerpt" in line for line in triage_uc02.missing_information)
    val_uc02 = validate_triage(triage_uc02.model_dump_json(), uc02_bundle, settings)
    assert val_uc02.ok is True, val_uc02.errors

    uc05_bundle = next(
        b for b in bundles if b.alert.original_ref.sid_or_uid.startswith("heuristic:conn_s0:")
    )
    assert uc05_bundle.alert.direction_basis == "zeek_conn_orig_h"
    assert uc05_bundle.alert.attacker_ip == IPv4Address("10.10.10.10")
    assert uc05_bundle.alert.victim_ip == IPv4Address("10.10.10.20")
    assert uc05_bundle.alert.victim_port == 80
    triage_uc05 = rule_based_triage(uc05_bundle, settings)
    assert triage_uc05.attack_hypothesis.label == "dos"
    assert triage_uc05.attack_hypothesis.mapped_usecase == "UC05"
    assert triage_uc05.attack_hypothesis.mitre_attack.included is True
    assert triage_uc05.attack_hypothesis.mitre_attack.technique_id == "T1499"
    assert "ddos" not in triage_uc05.summary.lower()
    assert triage_uc05.recommended_response.action == "propose_contain_ip"
    assert triage_uc05.recommended_response.policy_hint == "PCY-CONTAIN-DOS"
    val_uc05 = validate_triage(triage_uc05.model_dump_json(), uc05_bundle, settings)
    assert val_uc05.ok is True, val_uc05.errors


def test_fallback_denies_containment_when_unresolvable_or_mgmt_src(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    ftp_rows = [{"command": "PASS", "reply_code": 530} for _ in range(15)]

    def _bundle(src_ip: str, dst_ip: str) -> EvidenceBundle:
        alert = NormalizedAlert(
            internal_id="evt-safety-1",
            source="zeek",
            original_ref=OriginalRef(sid_or_uid="heuristic:ftp_530:C1", index_or_file="ftp.log"),
            event_time=datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC),
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=21,
            protocol="tcp",
            signature="SOAR zeek-heuristic: repeated FTP 530 login failures",
        )
        items = [
            EvidenceItem(
                item_id="ev-b#item0",
                type="zeek_ftp_log",
                data=ftp_rows,
                count_total=15,
                available=True,
                provenance=Provenance(source="zeek", path="/nsm/zeek/ftp.log", adapter="A"),
            ),
            EvidenceItem(
                item_id="ev-b#item1",
                type="pcap_excerpt",
                available=False,
                reason="no_pcap",
                provenance=Provenance(source="suricata_pcap", adapter="A"),
            ),
        ]
        return EvidenceBundle(
            bundle_id="ev-b",
            alert=alert,
            evidence_items=items,
            correlation=Correlation(level="partial", key=f"{src_ip}+{dst_ip}+21"),
        )

    # dst_ip not in inventory (e.g. MS2 10.10.10.30) -> action must be none
    no_target = rule_based_triage(_bundle("10.10.10.10", "10.10.10.30"), settings)
    assert no_target.attack_hypothesis.label == "brute-force-ftp"
    assert no_target.recommended_response.action == "none"
    assert no_target.recommended_response.block_src_ip is None

    # src_ip inside mgmt_cidr (10.10.1.0/24) -> action must be none
    mgmt_src = rule_based_triage(_bundle("10.10.1.50", "10.10.10.20"), settings)
    assert mgmt_src.recommended_response.action == "none"
    assert mgmt_src.recommended_response.management_ip is None

    # Missing PCAP reflected in missing_information
    assert any("pcap_excerpt: không có dữ liệu (no_pcap)" in m for m in mgmt_src.missing_information)


def test_fallback_unknown_alert(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    alert = NormalizedAlert(
        internal_id="evt-unk-1",
        source="suricata",
        original_ref=OriginalRef(sid_or_uid="9999", index_or_file="eve.json"),
        event_time=datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC),
        src_ip="10.10.10.10",
        dst_ip="10.10.10.20",
        dst_port=443,
        protocol="tcp",
        signature="Unclassified TLS anomaly",
    )
    bundle = EvidenceBundle(
        bundle_id="ev-unk",
        alert=alert,
        evidence_items=[
            EvidenceItem(
                item_id="ev-unk#item0",
                type="suricata_alert",
                data={"signature": alert.signature},
                available=True,
                provenance=Provenance(source="suricata", path="eve.json", adapter="A"),
            ),
            EvidenceItem(
                item_id="ev-unk#item1",
                type="pcap_excerpt",
                available=False,
                reason="no_pcap",
                provenance=Provenance(source="suricata_pcap", adapter="A"),
            ),
        ],
        correlation=Correlation(level="partial", key="10.10.10.10+10.10.10.20+443"),
    )
    triage = rule_based_triage(bundle, settings)
    assert triage.attack_hypothesis.label == "unknown"
    assert triage.attack_hypothesis.mitre_attack.included is False
    assert triage.attack_hypothesis.mitre_attack.technique_id is None
    assert triage.recommended_response.action == "none"
    val = validate_triage(triage.model_dump_json(), bundle, settings)
    assert val.ok is True, val.errors


async def test_fallback_ftp_530_uses_reply_code_counts_when_truncated(tmp_path: Path) -> None:
    base_time = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    paths = build_so_tree(tmp_path / "nsm", base_time=base_time)
    settings = _make_settings(tmp_path, paths).model_copy(
        update={"evidence_max_items_per_type": 4}
    )

    ckpt = CheckpointStore(settings.checkpoint_db)
    dedup = DedupStore(ckpt.conn)
    zeek_store = ZeekStore(ckpt.conn)
    dlq = DeadLetterQueue(settings.dlq_path)
    audit = AuditLog(settings.audit_path)
    adapter = FileEveZeekAdapter(
        settings=settings,
        transport=LocalFileTransport(),
        checkpoint_store=ckpt,
        dedup_store=dedup,
        zeek_store=zeek_store,
        dlq=dlq,
        audit=audit,
    )
    try:
        alerts = await adapter.poll()
        ftp_alert = next(a for a in alerts if a.original_ref.sid_or_uid.startswith("heuristic:ftp_530:"))
        builder = EvidenceBuilder(settings, zeek_store, NoPcapProvider(), b"test-hmac-key-material")
        bundle = await builder.build(ftp_alert)

        ftp_item = next(it for it in bundle.evidence_items if it.type == "zeek_ftp_log")
        assert isinstance(ftp_item.data, list)
        assert len(ftp_item.data) == 4
        assert ftp_item.provenance.extra["reply_code_counts"] == {"331": 15, "530": 15}

        triage = rule_based_triage(bundle, settings)
        assert triage.attack_hypothesis.label == "brute-force-ftp"
        assert triage.attack_hypothesis.mapped_usecase == "UC02"
        assert triage.recommended_response.action == "propose_contain_ip"

        # Even if size_cap trims ftp_item.data down to empty [], reply_code_counts still preserves 530 count
        capped = bundle.model_copy(deep=True)
        capped_ftp = next(it for it in capped.evidence_items if it.type == "zeek_ftp_log")
        capped_ftp.data = []
        capped_ftp.truncated = True
        capped_triage = rule_based_triage(capped, settings)
        assert capped_triage.attack_hypothesis.label == "brute-force-ftp"
        assert capped_triage.attack_hypothesis.mapped_usecase == "UC02"
    finally:
        await adapter.close()
        ckpt.close()


def test_fallback_s0_heuristic_requires_zeek_source_and_sid_prefix(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    alert = NormalizedAlert(
        internal_id="evt-spoof-s0",
        source="suricata",
        original_ref=OriginalRef(sid_or_uid="9000777", index_or_file="eve.json"),
        event_time=datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC),
        src_ip="10.10.10.10",
        dst_ip="10.10.10.20",
        dst_port=80,
        protocol="tcp",
        signature="Attacker banner (S0)",
        raw_excerpt='{"payload":"heuristic:conn_s0:fake"}',
    )
    bundle = EvidenceBundle(
        bundle_id="ev-spoof",
        alert=alert,
        evidence_items=[
            EvidenceItem(
                item_id="ev-spoof#item0",
                type="suricata_alert",
                data={"signature": alert.signature},
                available=True,
                provenance=Provenance(source="suricata", path="eve.json", adapter="A"),
            ),
            EvidenceItem(
                item_id="ev-spoof#item1",
                type="zeek_conn_summary",
                data={"sessions": 2, "conn_states": {"S0": 2}},
                count_total=2,
                available=True,
                provenance=Provenance(source="zeek", path="conn.log", adapter="A"),
            ),
            EvidenceItem(
                item_id="ev-spoof#item2",
                type="pcap_excerpt",
                available=False,
                reason="no_pcap",
                provenance=Provenance(source="suricata_pcap", adapter="A"),
            ),
        ],
        correlation=Correlation(level="corroborated", key="10.10.10.10+10.10.10.20+80"),
    )
    triage = rule_based_triage(bundle, settings)
    assert triage.attack_hypothesis.label == "unknown"
    assert triage.recommended_response.action == "none"


def test_fallback_uses_resolved_direction_in_evidence_dos_unknown_and_missing_info(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    base_time = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)

    # 1. Response rule (unknown branch): src_ip=victim 10.10.10.20, attacker_ip=10.10.10.10
    unk_alert = NormalizedAlert(
        internal_id="evt-dir-unk",
        source="suricata",
        original_ref=OriginalRef(sid_or_uid="2002383", index_or_file="eve.json"),
        event_time=base_time,
        src_ip="10.10.10.20",
        dst_ip="10.10.10.10",
        src_port=21,
        dst_port=51001,
        protocol="tcp",
        signature="ET SCAN Potential FTP Brute-Force attempt response",
        attacker_ip="10.10.10.10",
        victim_ip="10.10.10.20",
        victim_port=21,
        direction_basis="signature_response_rule",
    )
    unk_bundle = EvidenceBundle(
        bundle_id="ev-dir-unk",
        alert=unk_alert,
        evidence_items=[
            EvidenceItem(
                item_id="ev-dir-unk#item0",
                type="suricata_alert",
                data={"signature": unk_alert.signature},
                available=True,
                provenance=Provenance(source="suricata", path="eve.json", adapter="A"),
            ),
            EvidenceItem(
                item_id="ev-dir-unk#item1",
                type="pcap_excerpt",
                available=False,
                reason="no_pcap",
                provenance=Provenance(source="suricata_pcap", adapter="A"),
            ),
        ],
        correlation=Correlation(level="partial", key="10.10.10.10+10.10.10.20+21"),
    )
    unk_triage = rule_based_triage(unk_bundle, settings)
    assert "từ 10.10.10.10 tới 10.10.10.20:21" in unk_triage.summary
    ev_map = {e.field: e.value for e in unk_triage.evidence}
    assert ev_map["attacker_ip"] == "10.10.10.10"
    assert ev_map["victim_ip"] == "10.10.10.20"
    assert ev_map["victim_port"] == 21
    assert ev_map["direction_basis"] == "signature_response_rule"
    assert validate_triage(unk_triage.model_dump_json(), unk_bundle, settings).ok is True

    # 2. DoS branch with reversed port_direction & direction warning in missing_information
    dos_alert = NormalizedAlert(
        internal_id="evt-dir-dos",
        source="suricata",
        original_ref=OriginalRef(sid_or_uid="9000888", index_or_file="eve.json"),
        event_time=base_time,
        src_ip="10.10.10.20",
        dst_ip="10.10.10.10",
        src_port=80,
        dst_port=52000,
        protocol="tcp",
        signature="Server flood response",
        attacker_ip="10.10.10.10",
        victim_ip="10.10.10.20",
        victim_port=80,
        direction_basis="port_direction",
    )
    dos_bundle = EvidenceBundle(
        bundle_id="ev-dir-dos",
        alert=dos_alert,
        evidence_items=[
            EvidenceItem(
                item_id="ev-dir-dos#item0",
                type="zeek_conn_summary",
                data={"sessions": 120, "conn_states": {"S0": 120}},
                count_total=120,
                available=True,
                provenance=Provenance(source="zeek", path="conn.log", adapter="A"),
            ),
            EvidenceItem(
                item_id="ev-dir-dos#item1",
                type="pcap_excerpt",
                available=False,
                reason="no_pcap",
                provenance=Provenance(source="suricata_pcap", adapter="A"),
            ),
        ],
        correlation=Correlation(level="corroborated", key="10.10.10.10+10.10.10.20+80"),
    )
    dos_triage = rule_based_triage(dos_bundle, settings)
    assert "10.10.10.10 tới 10.10.10.20:80" in dos_triage.summary
    assert any("port_direction" in m for m in dos_triage.missing_information)
    assert validate_triage(dos_triage.model_dump_json(), dos_bundle, settings).ok is True

    # 3. Unresolved direction -> missing_information includes unresolved warning
    unres_alert = unk_alert.model_copy(
        update={"attacker_ip": None, "victim_ip": None, "victim_port": None, "direction_basis": "unresolved"}
    )
    unres_triage = rule_based_triage(unk_bundle.model_copy(update={"alert": unres_alert}), settings)
    assert any("hướng tấn công chưa xác định" in m for m in unres_triage.missing_information)


def test_fallback_port_scan_heuristic(tmp_path: Path) -> None:
    """UC01 (2026-12-26): port_scan heuristic now proposes containment via PCY-CONTAIN-SCAN."""
    settings = _make_settings(tmp_path)
    alert = NormalizedAlert(
        internal_id="evt-scan-1",
        source="zeek",
        original_ref=OriginalRef(sid_or_uid="heuristic:port_scan:C1", index_or_file="conn.log"),
        event_time=datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC),
        src_ip="10.10.10.10",
        dst_ip="10.10.10.20",
        protocol="tcp",
        signature="SOAR zeek-heuristic: TCP port scan (many distinct ports refused/unanswered)",
        attacker_ip="10.10.10.10",
        victim_ip="10.10.10.20",
        victim_port=None,
        direction_basis="zeek_conn_orig_h",
    )
    bundle = EvidenceBundle(
        bundle_id="ev-scan",
        alert=alert,
        evidence_items=[
            EvidenceItem(
                item_id="ev-scan#item0",
                type="zeek_conn_summary",
                data={
                    "orig_h": "10.10.10.10", "resp_h": "10.10.10.20", "resp_p": None,
                    "sessions": 25, "conn_states": {"REJ": 20, "S0": 5},
                },
                count_total=25,
                available=True,
                provenance=Provenance(source="zeek", path="conn.log", adapter="A"),
            ),
            EvidenceItem(
                item_id="ev-scan#item1",
                type="pcap_excerpt",
                available=False,
                reason="no_pcap",
                provenance=Provenance(source="suricata_pcap", adapter="A"),
            ),
        ],
        correlation=Correlation(level="corroborated", key="10.10.10.10+10.10.10.20+scan"),
    )
    triage = rule_based_triage(bundle, settings)
    assert triage.attack_hypothesis.label == "recon"
    assert triage.attack_hypothesis.mapped_usecase == "UC01"
    assert triage.attack_hypothesis.mitre_attack.included is True
    assert triage.attack_hypothesis.mitre_attack.technique_id == "T1046"
    assert triage.recommended_response.action == "propose_contain_ip"
    assert triage.recommended_response.block_src_ip == IPv4Address("10.10.10.10")
    assert triage.recommended_response.target_host_id == "VIC"
    assert triage.recommended_response.policy_hint == "PCY-CONTAIN-SCAN"
    val = validate_triage(triage.model_dump_json(), bundle, settings)
    assert val.ok is True, val.errors


def test_fallback_port_scan_below_threshold_stays_unknown(tmp_path: Path) -> None:
    """Sessions below scan_ports_threshold and no heuristic sid prefix must not be misclassified."""
    settings = _make_settings(tmp_path)
    alert = NormalizedAlert(
        internal_id="evt-scan-2",
        source="suricata",
        original_ref=OriginalRef(sid_or_uid="1234", index_or_file="eve.json"),
        event_time=datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC),
        src_ip="10.10.10.10",
        dst_ip="10.10.10.20",
        protocol="tcp",
        signature="Some other low-signal alert",
    )
    bundle = EvidenceBundle(
        bundle_id="ev-scan2",
        alert=alert,
        evidence_items=[
            EvidenceItem(
                item_id="ev-scan2#item0",
                type="zeek_conn_summary",
                data={
                    "orig_h": "10.10.10.10", "resp_h": "10.10.10.20", "resp_p": None,
                    "sessions": 3, "conn_states": {"REJ": 3},
                },
                count_total=3,
                available=True,
                provenance=Provenance(source="zeek", path="conn.log", adapter="A"),
            ),
        ],
        correlation=Correlation(level="partial", key="10.10.10.10+10.10.10.20+scan2"),
    )
    triage = rule_based_triage(bundle, settings)
    assert triage.attack_hypothesis.label == "unknown"
    assert triage.recommended_response.action == "none"
