"""Deterministic rule-based triage fallback when LLM is unavailable (spec §12.2)."""

from __future__ import annotations

import ipaddress
from typing import Any

from soar.ai.targets import is_lab_ip, is_mgmt_ip, resolve_target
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

ENFORCEMENT_TEXT = (
    "endpoint-level containment on victim host (drop inbound from block_src_ip on lab iface) "
    "— not network block"
)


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


def _build_recommended_response(
    label: AttackLabel,
    bundle: EvidenceBundle,
    settings: Settings,
) -> RecommendedResponse:
    if label not in {"brute-force-ftp", "dos"}:
        return RecommendedResponse(action="none", requires_human_approval=True)

    alert = bundle.alert
    target = resolve_target(settings, alert.dst_ip)
    if target is None:
        return RecommendedResponse(action="none", requires_human_approval=True)

    if not is_lab_ip(alert.src_ip, settings) or is_mgmt_ip(alert.src_ip, settings):
        return RecommendedResponse(action="none", requires_human_approval=True)

    src_addr = ipaddress.ip_address(str(alert.src_ip))
    mgmt_addr = ipaddress.ip_address(target["management_ip"])
    if src_addr == mgmt_addr:
        return RecommendedResponse(action="none", requires_human_approval=True)

    policy_hint = "PCY-CONTAIN-FTP-BRUTE" if label == "brute-force-ftp" else "PCY-CONTAIN-DOS"
    return RecommendedResponse(
        action="propose_contain_ip",
        target_host_id=target["target_host_id"],
        management_ip=ipaddress.ip_address(target["management_ip"]),
        lab_ip=ipaddress.ip_address(target["lab_ip"]),
        block_src_ip=ipaddress.ip_address(str(alert.src_ip)),
        enforcement=ENFORCEMENT_TEXT,
        requires_human_approval=True,
        policy_hint=policy_hint,
    )


def rule_based_triage(bundle: EvidenceBundle, settings: Settings) -> Triage:
    """Produce a deterministic, schema- and safety-compliant Triage without an LLM (§12.2)."""
    alert = bundle.alert
    items = bundle.evidence_items

    ftp_item, ftp_530_count = _find_ftp_530(items)
    conn_summary, conn_log, s0_count = _find_conn_s0(items)
    available_conn = conn_summary or conn_log

    base_evidence: list[TriageEvidence] = [
        TriageEvidence(field="src_ip", value=str(alert.src_ip), source="normalized_alert"),
        TriageEvidence(field="dst_ip", value=str(alert.dst_ip), source="normalized_alert"),
    ]
    if alert.dst_port is not None:
        base_evidence.append(
            TriageEvidence(field="dst_port", value=alert.dst_port, source="normalized_alert")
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
        dst_port_str = str(alert.dst_port) if alert.dst_port is not None else "21"
        summary = (
            f"Phát hiện {ftp_530_count} lần đăng nhập FTP thất bại (mã 530) từ "
            f"{alert.src_ip} tới {alert.dst_ip}:{dst_port_str} trong nhật ký Zeek."
        )
        rationale = (
            f"Tài liệu bằng chứng {ftp_item.item_id} ghi nhận {ftp_530_count} bản ghi "
            f"reply_code=530 (>= ngưỡng {settings.ftp_530_threshold})."
        )
        investigation = [
            "Kiểm tra nhật ký xác thực dịch vụ FTP trên máy đích để xác minh có đăng nhập thành công",
            "Đối chiếu PCAP hoặc nhật ký Zeek bổ sung theo địa chỉ nguồn",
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
        dst_port_str = str(alert.dst_port) if alert.dst_port is not None else "unknown"
        summary = (
            f"Phát hiện flood kết nối trạng thái S0 từ một nguồn đơn lẻ {alert.src_ip} "
            f"tới {alert.dst_ip}:{dst_port_str} ({s0_count} phiên S0)."
        )
        rationale = (
            f"Bằng chứng {available_conn.item_id} cho thấy flood lưu lượng từ một nguồn "
            f"với {s0_count} phiên conn_state=S0 (không phải tấn công phân tán nhiều nguồn)."
        )
        investigation = [
            "Kiểm tra trạng thái lắng nghe dịch vụ và tài nguyên trên máy đích",
            "Theo dõi thêm lưu lượng theo src_ip trong conn.log và PCAP nếu có",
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
        summary = (
            f"Cảnh báo '{alert.signature}' từ {alert.src_ip} tới {alert.dst_ip} "
            "chưa khớp luật phân loại tự động (fallback)."
        )
        rationale = (
            f"Không đạt ngưỡng brute-force FTP ({settings.ftp_530_threshold}) "
            f"hoặc flood S0 ({settings.s0_threshold}) trên dữ liệu hiện có."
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
