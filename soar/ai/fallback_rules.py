"""Deterministic rule-based triage fallback when LLM is unavailable (spec §12.2)."""

from __future__ import annotations

import ipaddress
from typing import Any

from soar.ai.targets import resolve_target
from soar.common.config import Settings
from soar.common.models import (
    AttackHypothesis,
    AttackLabel,
    Confidence,
    EvidenceBundle,
    EvidenceItem,
    MitreAttack,
    NormalizedAlert,
    RecommendedResponse,
    Severity,
    Triage,
    TriageEvidence,
)
from soar.common.safety import block_target_violation

ENFORCEMENT_TEXT = (
    "endpoint-level containment on victim host (drop traffic to and from block_src_ip on lab iface) "
    "— not network block"
)
_POLICY_HINT_BY_LABEL = {
    "brute-force-ftp": "PCY-CONTAIN-FTP-BRUTE",
    "dos": "PCY-CONTAIN-DOS",
    "recon": "PCY-CONTAIN-SCAN",
    "c2": "PCY-CONTAIN-C2",
    "exfil": "PCY-CONTAIN-DNS-EXFIL",
    "malware": "PCY-CONTAIN-MALWARE",
}


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _is_s0_heuristic(alert: NormalizedAlert) -> bool:
    return (
        alert.source == "zeek"
        and alert.original_ref.sid_or_uid.startswith("heuristic:conn_s0:")
    )


def _is_port_scan_heuristic(alert: NormalizedAlert) -> bool:
    return (
        alert.source == "zeek"
        and alert.original_ref.sid_or_uid.startswith("heuristic:port_scan:")
    )


def _is_ftp_brute_alert(alert: NormalizedAlert, settings: Settings) -> bool:
    sid = alert.original_ref.sid_or_uid
    if alert.source == "suricata" and sid.isdigit():
        return int(sid) in settings.response_signature_ids
    if alert.source == "zeek":
        return sid.startswith("heuristic:ftp_530:") or sid.startswith("heuristic:ftp_conn:")
    return False


def _collect_missing_info(bundle: EvidenceBundle) -> list[str]:
    out: list[str] = []
    for it in bundle.evidence_items:
        if not it.available:
            out.append(f"{it.type}: không có dữ liệu ({it.reason or 'unavailable'}) [{it.item_id}]")
        if it.partial:
            out.append(f"{it.type}: chỉ có một phần dữ liệu [{it.item_id}]")
        if it.truncated:
            out.append(f"{it.type}: dữ liệu đã bị cắt bớt ({it.note or 'truncated'}) [{it.item_id}]")
        if it.ambiguous:
            out.append(f"{it.type}: nhiều flow ứng viên, chưa xác định được [{it.item_id}]")
    if bundle.alert.direction_basis in ("port_direction", "alert_src_assumed"):
        out.append(
            f"hướng tấn công suy từ {bundle.alert.direction_basis}, chưa xác nhận bằng Zeek conn (community_id)"
        )
    elif bundle.alert.direction_basis == "unresolved":
        out.append("hướng tấn công chưa xác định (Suricata và Zeek mâu thuẫn hoặc thiếu dữ liệu)")
    if bundle.correlation.level != "corroborated":
        out.append(f"correlation={bundle.correlation.level}: chưa có ≥2 nguồn độc lập khớp nhau")
    return out


def _network_context_summary(bundle: EvidenceBundle) -> str:
    parts: list[str] = []
    for item in bundle.evidence_items:
        if not item.available:
            continue
        if item.type == "zeek_conn_summary" and isinstance(item.data, dict):
            sessions = item.data.get("sessions", 0)
            states = item.data.get("conn_states", {})
            parts.append(f"zeek_conn_summary: {sessions} phiên, conn_states={states}")
        elif item.type == "zeek_ftp_log" and isinstance(item.data, list):
            parts.append(f"zeek_ftp_log: {item.count_total or len(item.data)} bản ghi FTP")
        elif item.type == "zeek_http_log" and isinstance(item.data, list):
            parts.append(f"zeek_http_log: {item.count_total or len(item.data)} bản ghi HTTP")
    if not parts:
        return "Không có bản ghi ngữ cảnh mạng Zeek khả dụng trong cửa sổ thời gian."
    return "; ".join(parts)


def _find_ftp_530(items: list[EvidenceItem]) -> tuple[EvidenceItem | None, int]:
    best_item: EvidenceItem | None = None
    best_count = 0
    for item in items:
        if item.type != "zeek_ftp_log" or not item.available:
            continue
        data_count = (
            sum(
                1
                for rec in item.data
                if isinstance(rec, dict) and _as_int(rec.get("reply_code")) == 530
            )
            if isinstance(item.data, list)
            else 0
        )
        stats_count = 0
        extra = item.provenance.extra if item.provenance else {}
        counts = extra.get("reply_code_counts") if isinstance(extra, dict) else None
        if isinstance(counts, dict):
            c530 = _as_int(counts.get("530")) or _as_int(counts.get(530)) or 0
            stats_count = min(c530, item.count_total) if item.count_total is not None else c530
        count = max(data_count, stats_count)
        if count > best_count or (best_item is None and count == 0):
            best_item = item
            best_count = count
    return best_item, best_count


def _find_ftp_conn_summary(items: list[EvidenceItem]) -> tuple[EvidenceItem | None, int]:
    best_item: EvidenceItem | None = None
    best_sessions = 0
    for item in items:
        if item.type != "zeek_conn_summary" or not item.available or not isinstance(item.data, dict):
            continue
        if _as_int(item.data.get("resp_p")) != 21:
            continue
        sessions = _as_int(item.data.get("sessions"))
        count = sessions if sessions is not None else (item.count_total or 0)
        if best_item is None or count > best_sessions:
            best_item = item
            best_sessions = count
    return best_item, best_sessions


def _find_conn_s0(
    items: list[EvidenceItem],
) -> tuple[EvidenceItem | None, EvidenceItem | None, int]:
    conn_summary: EvidenceItem | None = None
    conn_log: EvidenceItem | None = None
    s0_count = 0
    for item in items:
        if not item.available:
            continue
        if item.type == "zeek_conn_summary" and isinstance(item.data, dict):
            conn_summary = item
            states = item.data.get("conn_states")
            if isinstance(states, dict):
                s0_count = max(s0_count, _as_int(states.get("S0")) or 0)
        elif item.type == "zeek_conn_log" and isinstance(item.data, list):
            conn_log = item
            log_s0 = sum(
                1 for rec in item.data if isinstance(rec, dict) and rec.get("conn_state") == "S0"
            )
            if s0_count == 0:
                s0_count = item.count_total if item.count_total is not None else log_s0
    return conn_summary, conn_log, s0_count


def _find_beacon_summary(items: list[EvidenceItem]) -> tuple[EvidenceItem | None, int]:
    """Only evidence built from a beacon heuristic alert carries periodic_events."""
    for item in items:
        if item.type == "zeek_conn_summary" and item.available and isinstance(item.data, dict):
            events = _as_int(item.data.get("periodic_events"))
            if events is not None:
                return item, events
    return None, 0


def _find_port_scan_summary(items: list[EvidenceItem]) -> tuple[EvidenceItem | None, int]:
    """zeek_conn_summary for a port-scan alert has resp_p=None (heuristics.py queries every port)."""
    for item in items:
        if item.type == "zeek_conn_summary" and item.available and isinstance(item.data, dict):
            if item.data.get("resp_p") is None:
                sessions = _as_int(item.data.get("sessions")) or 0
                return item, sessions
    return None, 0


def _build_recommended_response(
    label: AttackLabel,
    bundle: EvidenceBundle,
    settings: Settings,
) -> RecommendedResponse:
    if label not in _POLICY_HINT_BY_LABEL:
        return RecommendedResponse(action="none", requires_human_approval=True)

    alert = bundle.alert
    if alert.direction_basis == "unresolved" or alert.attacker_ip is None or alert.victim_ip is None:
        return RecommendedResponse(action="none", requires_human_approval=True)
    target = resolve_target(settings, alert.victim_ip)
    if target is None or block_target_violation(alert.attacker_ip, settings, victim_ip=alert.victim_ip):
        return RecommendedResponse(action="none", requires_human_approval=True)

    policy_hint = _POLICY_HINT_BY_LABEL[label]
    return RecommendedResponse(
        action="propose_contain_ip",
        target_host_id=target["target_host_id"],
        management_ip=ipaddress.ip_address(target["management_ip"]),
        lab_ip=ipaddress.ip_address(target["lab_ip"]),
        block_src_ip=ipaddress.ip_address(str(alert.attacker_ip)),
        enforcement=ENFORCEMENT_TEXT,
        requires_human_approval=True,
        policy_hint=policy_hint,
    )


def rule_based_triage(bundle: EvidenceBundle, settings: Settings) -> Triage:
    """Produce a deterministic, schema- and safety-compliant Triage without an LLM (§12.2)."""
    alert = bundle.alert
    items = bundle.evidence_items

    ftp_item, ftp_530_count = _find_ftp_530(items)
    ftp_conn_item, ftp_conn_sessions = _find_ftp_conn_summary(items)
    conn_summary, conn_log, s0_count = _find_conn_s0(items)
    scan_item, scan_sessions = _find_port_scan_summary(items)
    beacon_item, beacon_events = _find_beacon_summary(items)
    malware_item = next((it for it in items if it.type == "zeek_malware_files" and it.available), None)
    dns_item = next((it for it in items if it.type == "zeek_dns_summary" and it.available), None)
    available_conn = conn_summary or conn_log

    attacker_label = str(alert.attacker_ip or alert.src_ip)
    victim_label = str(alert.victim_ip or alert.dst_ip)
    vport_val = alert.victim_port if alert.victim_port is not None else alert.dst_port

    base_evidence: list[TriageEvidence] = [
        TriageEvidence(field="src_ip", value=str(alert.src_ip), source="normalized_alert"),
        TriageEvidence(field="dst_ip", value=str(alert.dst_ip), source="normalized_alert"),
        TriageEvidence(field="direction_basis", value=alert.direction_basis, source="normalized_alert"),
    ]
    if alert.dst_port is not None:
        base_evidence.append(
            TriageEvidence(field="dst_port", value=alert.dst_port, source="normalized_alert")
        )
    if alert.attacker_ip is not None:
        base_evidence.append(
            TriageEvidence(field="attacker_ip", value=str(alert.attacker_ip), source="normalized_alert")
        )
    if alert.victim_ip is not None:
        base_evidence.append(
            TriageEvidence(field="victim_ip", value=str(alert.victim_ip), source="normalized_alert")
        )
    if alert.victim_port is not None:
        base_evidence.append(
            TriageEvidence(field="victim_port", value=alert.victim_port, source="normalized_alert")
        )

    evidence_refs: list[str] = []
    investigation: list[str]

    if ftp_item is not None and ftp_530_count >= settings.ftp_530_threshold:
        label: AttackLabel = "brute-force-ftp"
        mapped_usecase: str | None = "UC02"
        evidence_refs.append(ftp_item.item_id)
        if conn_summary is not None:
            evidence_refs.append(conn_summary.item_id)
        mitre = MitreAttack(
            technique_id="T1110",
            basis=f"{ftp_item.item_id} (zeek_ftp_log reply_code=530 x{ftp_530_count})",
            included=True,
            note="Khớp luật fallback: số mã 530 vượt ngưỡng brute-force FTP",
        )
        base_evidence.append(
            TriageEvidence(
                field="ftp.log reply_code=530 count",
                value=ftp_530_count,
                source="zeek",
            )
        )
        severity = Severity(
            level="medium",
            basis=f"{ftp_item.item_id}: reply_code=530 count={ftp_530_count}",
        )
        dst_port_str = str(vport_val) if vport_val is not None else "21"
        summary = (
            f"Phát hiện {ftp_530_count} lần đăng nhập FTP thất bại (mã 530) từ "
            f"{attacker_label} tới {victim_label}:{dst_port_str} trong nhật ký Zeek."
        )
        rationale = (
            f"Tài liệu bằng chứng {ftp_item.item_id} ghi nhận {ftp_530_count} bản ghi "
            f"reply_code=530 (>= ngưỡng {settings.ftp_530_threshold})."
        )
        investigation = [
            "Kiểm tra nhật ký xác thực dịch vụ FTP trên máy đích để xác minh có đăng nhập thành công",
            "Đối chiếu PCAP hoặc nhật ký Zeek bổ sung theo địa chỉ nguồn",
        ]
    elif (
        _is_ftp_brute_alert(alert, settings)
        and ftp_conn_item is not None
        and ftp_conn_sessions >= settings.ftp_conn_threshold
    ):
        label = "brute-force-ftp"
        mapped_usecase = "UC02"
        evidence_refs.append(ftp_conn_item.item_id)
        mitre = MitreAttack(
            technique_id="T1110",
            basis=f"{ftp_conn_item.item_id} (zeek_conn_summary resp_p=21 sessions={ftp_conn_sessions})",
            included=True,
            note="Khớp luật fallback: nhiều phiên kết nối ngắn tới cổng 21 vượt ngưỡng brute-force FTP",
        )
        base_evidence.append(
            TriageEvidence(
                field="conn.log resp_p=21 sessions",
                value=ftp_conn_sessions,
                source="zeek",
            )
        )
        severity = Severity(
            level="medium",
            basis=f"{ftp_conn_item.item_id}: resp_p=21 sessions={ftp_conn_sessions}",
        )
        dst_port_str = str(vport_val) if vport_val is not None else "21"
        summary = (
            f"Phát hiện {ftp_conn_sessions} phiên kết nối FTP tới "
            f"{victim_label}:{dst_port_str} từ {attacker_label} trong conn.log (không có ftp.log)."
        )
        rationale = (
            f"Tài liệu bằng chứng {ftp_conn_item.item_id} ghi nhận {ftp_conn_sessions} phiên "
            f"tới cổng 21 (>= ngưỡng {settings.ftp_conn_threshold})."
        )
        investigation = [
            "Kiểm tra nhật ký xác thực dịch vụ FTP (/var/log/vsftpd.log hoặc auth.log) trên máy đích",
            "Đối chiếu PCAP hoặc nhật ký conn.log bổ sung theo địa chỉ nguồn",
        ]
    elif available_conn is not None and (
        s0_count >= settings.s0_threshold or _is_s0_heuristic(alert)
    ):
        label = "dos"
        mapped_usecase = "UC05"
        evidence_refs.append(available_conn.item_id)
        if conn_log is not None and conn_log.item_id != available_conn.item_id:
            evidence_refs.append(conn_log.item_id)
        mitre = MitreAttack(
            technique_id="T1499",
            basis=f"{available_conn.item_id} (conn_state=S0 count={s0_count})",
            included=True,
            note="Khớp luật fallback: flood một nguồn với nhiều phiên S0",
        )
        base_evidence.append(
            TriageEvidence(
                field="conn.log conn_state=S0 count",
                value=s0_count,
                source="zeek",
            )
        )
        severity = Severity(
            level="medium",
            basis=f"{available_conn.item_id}: conn_state=S0 count={s0_count}",
        )
        dst_port_str = str(vport_val) if vport_val is not None else "unknown"
        summary = (
            f"Phát hiện flood kết nối trạng thái S0 từ một nguồn đơn lẻ {attacker_label} "
            f"tới {victim_label}:{dst_port_str} ({s0_count} phiên S0)."
        )
        rationale = (
            f"Bằng chứng {available_conn.item_id} cho thấy flood lưu lượng từ một nguồn "
            f"với {s0_count} phiên conn_state=S0 (không phải tấn công phân tán nhiều nguồn)."
        )
        investigation = [
            "Kiểm tra trạng thái lắng nghe dịch vụ và tài nguyên trên máy đích",
            f"Theo dõi thêm lưu lượng theo {attacker_label} trong conn.log và PCAP nếu có",
        ]
    elif (
        malware_item is not None
        and isinstance(malware_item.data, dict)
        and alert.direction_basis == "zeek_conn_resp_h"
    ):
        label = "malware"
        mapped_usecase = "UC-A"
        hits = _as_int(malware_item.data.get("ioc_hits")) or 0
        evidence_refs.append(malware_item.item_id)
        mitre = MitreAttack(
            technique_id="T1105",
            basis=f"{malware_item.item_id} (file tải về trùng mã băm mã độc x{hits})",
            included=True,
            note="Khớp luật fallback: heuristic malware_file",
        )
        base_evidence.append(TriageEvidence(field="ioc_hits", value=hits, source="zeek"))
        severity = Severity(level="high", basis=f"{malware_item.item_id}: ioc_hits={hits}")
        summary = f"Máy {victim_label} đã tải {hits} file trùng mã băm mã độc đã biết từ {attacker_label}."
        rationale = (
            f"Bằng chứng {malware_item.item_id}: mã băm Zeek tính từ lưu lượng trùng danh sách mã độc. Tải về chưa "
            "chứng minh file đã được chạy, nên cần kiểm tra tiến trình trên máy."
        )
        investigation = [
            "Xem kết quả Strelka của cùng mã băm trong Hunt",
            "Kiểm tra file còn trên máy nạn nhân không và đã được chạy chưa",
        ]
    elif dns_item is not None and isinstance(dns_item.data, dict) and alert.direction_basis == "zeek_conn_resp_h":
        label = "exfil"
        mapped_usecase = "UC-D"
        long_queries = _as_int(dns_item.data.get("long_queries")) or 0
        evidence_refs.append(dns_item.item_id)
        mitre = MitreAttack(
            technique_id="T1048.003",
            basis=f"{dns_item.item_id} (truy vấn DNS dài bất thường x{long_queries})",
            included=True,
            note="Khớp luật fallback: heuristic dns_tunnel",
        )
        base_evidence.append(TriageEvidence(field="long_queries", value=long_queries, source="zeek"))
        severity = Severity(level="high", basis=f"{dns_item.item_id}: long_queries={long_queries}")
        summary = (
            f"Máy {victim_label} gửi {long_queries} truy vấn DNS có tên rất dài tới {attacker_label}, "
            "nghi ngờ dữ liệu đang bị tuồn ra ngoài qua DNS."
        )
        rationale = (
            f"Bằng chứng {dns_item.item_id} có {long_queries} tên khác nhau, mỗi tên chứa một đoạn dài như dữ liệu "
            "mã hóa. Một số dịch vụ hợp lệ cũng dùng tên dài, nên cần giải mã mẫu để xác nhận."
        )
        investigation = [
            "Ghép các đoạn trong tên miền rồi giải mã bằng CyberChef để xem nội dung",
            "Tìm tiến trình trên máy nạn nhân đã gửi các truy vấn này",
        ]
    elif beacon_item is not None and alert.direction_basis == "zeek_conn_resp_h":
        label = "c2"
        mapped_usecase = "UC-C"
        evidence_refs.append(beacon_item.item_id)
        http_item = next((it for it in items if it.type == "zeek_http_log" and it.available), None)
        if http_item is not None:
            evidence_refs.append(http_item.item_id)
        mitre = MitreAttack(
            technique_id="T1071.001" if http_item is not None else "T1071",
            basis=f"{(http_item or beacon_item).item_id} (kết nối đều nhịp x{beacon_events})",
            included=True,
            note="Khớp luật fallback: heuristic beacon",
        )
        base_evidence.append(TriageEvidence(field="periodic_events", value=beacon_events, source="zeek"))
        severity = Severity(level="high", basis=f"{beacon_item.item_id}: periodic_events={beacon_events}")
        port_str = f":{alert.dst_port}" if alert.dst_port is not None else ""
        summary = (
            f"Máy {victim_label} tự gọi ra {attacker_label}{port_str} đều nhịp {beacon_events} lần, "
            "nghi ngờ máy này đã nhiễm và đang liên lạc với máy chủ điều khiển (C2)."
        )
        rationale = (
            f"Bằng chứng {beacon_item.item_id} có {beacon_events} kết nối cách đều nhau, ít dữ liệu, tới cùng một "
            "đích. Phần mềm hợp lệ (cập nhật, giám sát) cũng có thể gọi đều nhịp, nên cần xác minh tiến trình."
        )
        investigation = [
            "Tìm tiến trình trên máy nạn nhân đã mở các kết nối này (Elastic Agent hoặc Osquery)",
            "Kiểm tra file tải về từ cùng địa chỉ trước khi chuỗi kết nối bắt đầu",
        ]
    elif scan_item is not None and _is_port_scan_heuristic(alert):
        label = "recon"
        mapped_usecase = "UC01"
        evidence_refs.append(scan_item.item_id)
        mitre = MitreAttack(
            technique_id="T1046",
            basis=f"{scan_item.item_id} (zeek_conn_summary sessions={scan_sessions}, nhiều cổng đích)",
            included=True,
            note="Khớp luật fallback: heuristic port_scan vượt ngưỡng số phiên/cổng",
        )
        base_evidence.append(
            TriageEvidence(
                field="conn.log distinct-port sessions",
                value=scan_sessions,
                source="zeek",
            )
        )
        severity = Severity(
            level="low",
            basis=f"{scan_item.item_id}: sessions={scan_sessions} (quét cổng, chưa xác nhận khai thác)",
        )
        summary = (
            f"Phát hiện quét cổng (nhiều cổng đích bị REJ/S0/RSTO) từ {attacker_label} "
            f"tới {victim_label} ({scan_sessions} phiên trong cửa sổ quan sát)."
        )
        rationale = (
            f"Bằng chứng {scan_item.item_id} cho thấy {scan_sessions} phiên tới nhiều cổng khác nhau "
            f"(>= ngưỡng {settings.scan_ports_threshold}), khớp heuristic port_scan."
        )
        investigation = [
            "Đối chiếu danh sách cổng bị quét và dịch vụ đang lắng nghe trên máy đích",
            "Theo dõi thêm lưu lượng từ nguồn trong các cửa sổ kế tiếp để phân biệt quét đơn lẻ và trinh sát kéo dài",
        ]
    else:
        label = "unknown"
        mapped_usecase = None
        evidence_refs = [it.item_id for it in items if it.available]
        mitre = MitreAttack(
            technique_id=None,
            basis=None,
            included=False,
            note="Luật fallback chưa đủ căn cứ để gán kỹ thuật MITRE ATT&CK",
        )
        base_evidence.append(
            TriageEvidence(
                field="signature",
                value=alert.signature,
                source="normalized_alert",
            )
        )
        severity_level: str = "medium" if str(alert.severity_raw) in {"1", "2", "high", "medium"} else "low"
        severity = Severity(
            level="medium" if severity_level == "medium" else "low",
            basis=f"normalized_alert.signature={alert.signature}",
        )
        vport_str = f":{vport_val}" if vport_val is not None else ""
        summary = (
            f"Cảnh báo '{alert.signature}' từ {attacker_label} tới {victim_label}{vport_str} "
            "chưa khớp luật phân loại tự động (fallback)."
        )
        rationale = (
            f"Không đạt ngưỡng brute-force FTP ({settings.ftp_530_threshold}), "
            f"flood S0 ({settings.s0_threshold}) hoặc quét cổng ({settings.scan_ports_threshold}) "
            "trên dữ liệu hiện có."
        )
        investigation = [
            "Xem xét thủ công các evidence item liên quan và nhật ký gốc trên Security Onion",
        ]

    for item in items:
        if item.type == "suricata_alert" and item.available and item.item_id not in evidence_refs:
            evidence_refs.append(item.item_id)

    recommended_response = _build_recommended_response(label, bundle, settings)

    return Triage(
        alert_id=alert.internal_id,
        summary=summary,
        attack_hypothesis=AttackHypothesis(
            label=label,
            mapped_usecase=mapped_usecase,
            rationale=rationale,
            mitre_attack=mitre,
        ),
        evidence_refs=evidence_refs,
        severity=severity,
        evidence=base_evidence,
        related_network_context=_network_context_summary(bundle),
        missing_information=_collect_missing_info(bundle),
        confidence=Confidence(
            score=0.5,
            scale="numeric 0.0–1.0",
            calibrated=False,
            note="rule-based fallback, not calibrated",
        ),
        recommended_investigation=investigation,
        recommended_response=recommended_response,
        human_approval_required=True,
    )
