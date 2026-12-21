"""Plain-text message templates (spec §9.2). Only summaries leave the lab: no raw records or payloads."""

from __future__ import annotations

from collections.abc import Sequence

from soar.ai.redact import redact_text
from soar.ai.sanitize import cap, strip_control
from soar.common.models import EvidenceBundle, Triage
from soar.response.state_store import StoredAction

MESSAGE_MAX = 4000  # Telegram limit is 4096, counted in UTF-16 code units
HEAD_MAX = 2600  # what a clipped thread always keeps from its start: title, IPs, proposal, action id
CLIP_MARK = "… [đã lược bớt các dòng giữa] …"

_T: dict[str, dict[str, str]] = {
    "vi": {
        "severity": "mức độ", "basis": "căn cứ", "detection": "Phát hiện", "summary": "AI tóm tắt",
        "evidence": "Bằng chứng", "missing": "Thiếu", "proposal": "Đề xuất", "no_action": "Không đề xuất hành động",
        "denied": "Policy từ chối", "needs_approval": "cần người duyệt", "triage_failed": "AI triage thất bại",
        "merged": "cảnh báo giống nhau đã gộp",
        "src_rules": "⚠️ Nguồn phân tích: LUẬT dự phòng (rule-based), KHÔNG phải LLM",
        "src_llm": "🤖 Nguồn phân tích: LLM",
        "kb": "Tài liệu tham chiếu", "no_kb": "Không có ngữ cảnh KB",
        "endpoint": "ngăn chặn tại máy nạn nhân (endpoint containment, KHÔNG phải chặn ở tầng mạng)",
        "approve": "✅ Duyệt", "reject": "⛔ Từ chối", "view_evidence": "🔍 Bằng chứng", "view_ai": "🧠 Phân tích AI",
        "more_context": "➕ Ngữ cảnh", "rollback": "↩️ Gỡ chặn", "rollback_requested": "Đã yêu cầu gỡ chặn sớm",
        "resolve_review": "🧹 Đã xử lý, đóng review",
        "resolve_requested": "Đã ghi quyết định đóng review, đang hỏi lại VIC",
        "user_not_allowed": "Bạn không có quyền.", "chat_not_registered": "Bạn không có quyền ở chat này.",
        "role_forbidden": "Vai trò của bạn không đủ quyền.", "token_unknown": "Yêu cầu không hợp lệ.",
        "action_unknown": "Yêu cầu không hợp lệ.", "nonce_mismatch": "Yêu cầu không hợp lệ.",
        "already_processed": "Yêu cầu này đã được xử lý", "expired": "Yêu cầu đã hết hạn, không thực thi",
        "approved": "Đã duyệt, chờ kiểm tra policy", "rejected": "Đã từ chối", "view": "OK",
    },
    "en": {
        "severity": "severity", "basis": "basis", "detection": "Detection", "summary": "AI summary",
        "evidence": "Evidence", "missing": "Missing", "proposal": "Proposal", "no_action": "No action proposed",
        "denied": "Policy denied", "needs_approval": "needs human approval", "triage_failed": "AI triage failed",
        "merged": "similar alerts merged",
        "src_rules": "⚠️ Analysis source: rule-based FALLBACK, NOT the LLM", "src_llm": "🤖 Analysis source: LLM",
        "kb": "References", "no_kb": "No KB context",
        "endpoint": "endpoint-level containment on the victim host (NOT a network block)",
        "approve": "✅ Approve", "reject": "⛔ Reject", "view_evidence": "🔍 View Evidence",
        "view_ai": "🧠 View AI Analysis", "more_context": "➕ More context",
        "rollback": "↩️ Unblock", "rollback_requested": "Early removal requested",
        "resolve_review": "🧹 Handled, close review",
        "resolve_requested": "Decision to close the review recorded, asking the victim again",
        "user_not_allowed": "You are not authorised.", "chat_not_registered": "Not authorised in this chat.",
        "role_forbidden": "Your role is not allowed to do this.", "token_unknown": "Invalid request.",
        "action_unknown": "Invalid request.", "nonce_mismatch": "Invalid request.",
        "already_processed": "This request was already processed", "expired": "Expired, nothing executed",
        "approved": "Approved, waiting for policy check", "rejected": "Rejected", "view": "OK",
    },
}


def _units(s: str) -> int:
    return len(s.encode("utf-16-le")) // 2


def fit(body: str, limit: int = MESSAGE_MAX) -> str:
    """Keep the head and the newest lines; replace the middle by an explicit marker (never the head)."""
    if _units(body) <= limit:
        return body
    head = body[:HEAD_MAX]
    if "\n" in head:
        head = head.rsplit("\n", 1)[0]
    while _units(head) > HEAD_MAX:  # wide characters
        head = head[: len(head) // 2]
    room = limit - _units(head) - _units(CLIP_MARK) - 2
    tail: list[str] = []
    for line in reversed(body[len(head) :].split("\n")):
        if _units(line) + 1 > room:
            if not tail:  # the newest line alone is too long: keep its start
                tail = [line[: max(room - 1, 0) // 2]]
            break
        tail.insert(0, line)
        room -= _units(line) + 1
    return "\n".join([head, CLIP_MARK, *tail])


def text(key: str, lang: str = "vi") -> str:
    return _T[lang].get(key, key)


def _line(value: object, limit: int = 300) -> str:
    """One display line from untrusted text: no control chars, no newlines (no forged message lines)."""
    clean = strip_control(str(value)).replace("\n", " ").replace("\t", " ")
    return cap(redact_text(clean)[0], limit)


def _evidence_lines(bundle: EvidenceBundle) -> list[str]:
    out = []
    for i, item in enumerate(bundle.evidence_items):
        if not item.available:
            out.append(f"ev#{i} {item.type}: unavailable ({_line(item.reason, 80)})")
            continue
        flags = [f for f in ("partial", "truncated", "ambiguous") if getattr(item, f)]
        detail = f"count={item.count_total}" if item.count_total is not None else ""
        if item.type == "zeek_conn_summary" and isinstance(item.data, dict):
            detail = f"sessions={item.data.get('sessions')} states={_line(item.data.get('conn_states'), 80)}"
        out.append(f"ev#{i} {item.type} {detail} {','.join(flags)}".rstrip())
    return out


def merged_line(bundle: EvidenceBundle, lang: str = "vi") -> str | None:
    """"N similar alerts merged", with the first and last time; None for a single alert."""
    for item in bundle.evidence_items:
        if item.type == "alert_group" and isinstance(item.data, dict):
            first, last = (str(item.data.get(k))[11:19] for k in ("first_event_time", "last_event_time"))
            return f"🔁 {item.count_total} {text('merged', lang)} ({first} → {last} UTC)"
    return None


def _cap(lines: Sequence[str]) -> str:
    return cap("\n".join(lines), MESSAGE_MAX - 40)


def alert_message(
    bundle: EvidenceBundle,
    triage: Triage | None,
    action: StoredAction | None,
    reasons: Sequence[str] = (),
    lang: str = "vi",
) -> str:
    a = bundle.alert
    head = f"🚨 [{a.internal_id[:16]}] {_line(a.signature, 120)}"
    flow = (
        f"Src {a.src_ip}:{a.src_port} → Dst {a.dst_ip}:{a.dst_port}  proto {_line(a.protocol, 10)}\n"
        f"attacker={a.attacker_ip} victim={a.victim_ip} ({a.direction_basis})"
    )
    lines = [head, flow, f"{text('detection', lang)}: {a.source} sid/uid {_line(a.original_ref.sid_or_uid, 60)}"]
    merged = merged_line(bundle, lang)
    if merged is not None:
        lines.insert(1, merged)
    if triage is None:
        lines.append(text("triage_failed", lang))
    else:
        h, m = triage.attack_hypothesis, triage.attack_hypothesis.mitre_attack
        rules = triage.confidence.note.startswith("rule-based fallback")
        lines.append(text("src_rules" if rules else "src_llm", lang))
        lines += [
            f"{h.label} — {text('severity', lang)}: {triage.severity.level.upper()} "
            f"({text('basis', lang)}: {_line(triage.severity.basis, 150)})",
            f"{text('summary', lang)}: {_line(triage.summary, 600)}",
        ]
        if m.included:
            lines.append(f"MITRE: {m.technique_id} ({_line(m.basis, 120)})")
    lines.append(f"{text('evidence', lang)}:")
    lines += _evidence_lines(bundle)
    if triage and triage.missing_information:
        lines.append(f"{text('missing', lang)}: {_line('; '.join(triage.missing_information), 500)}")
    if action is not None:
        lines.append(
            f"{text('proposal', lang)}: block_src_ip={action.block_src_ip} @ {action.target_host_id} "
            f"{action.duration_minutes}' · {action.policy_id} · {action.action_id} · {text('needs_approval', lang)}"
        )
        lines.append(text("endpoint", lang))
        if action.dry_run:
            lines.append("[DRY-RUN]")
    elif reasons:
        lines.append(f"{text('denied', lang)}: {_line('; '.join(reasons), 500)}")
    else:
        lines.append(text("no_action", lang))
    return _cap(lines)


def evidence_message(bundle: EvidenceBundle, lang: str = "vi") -> str:
    lines = [f"{text('evidence', lang)} {bundle.bundle_id} (correlation={bundle.correlation.level})"]
    return _cap(lines + _evidence_lines(bundle))


def ai_message(triage: Triage, citations: Sequence[dict[str, str]], lang: str = "vi") -> str:
    lines = [
        f"{text('summary', lang)}: {_line(triage.summary, 800)}",
        _line(triage.attack_hypothesis.rationale, 800),
        f"confidence={triage.confidence.score:.2f} (calibrated=false)",
        *(f"- {_line(step, 200)}" for step in triage.recommended_investigation[:6]),
    ]
    return _cap(lines + context_lines(triage, citations, lang))


def context_lines(triage: Triage, citations: Sequence[dict[str, str]], lang: str = "vi") -> list[str]:
    lines = [f"{text('missing', lang)}:", *(f"- {_line(m, 200)}" for m in triage.missing_information[:8])]
    if not citations:
        return lines + [text("no_kb", lang)]
    return lines + [f"{text('kb', lang)}:", *(f"- {_line(c.get('source_url'), 160)}" for c in citations)]
