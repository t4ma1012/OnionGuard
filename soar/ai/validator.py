"""Validate LLM triage output: JSON schema (§7.2) + semantic grounding checks (§7.3).

Errors make the output invalid (caller may ask for ONE repair, then marks triage_failed).
Safety fields are not trusted from the LLM: code overwrites them and records a warning.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from soar.common.config import Settings
from soar.common.models import EvidenceBundle, Triage
from soar.common.safety import block_target_violation

MITRE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
# Labels that have a containment policy in config/policies. "c2", "exfil" and "malware" are safe to list:
# their alerts carry direction_basis=zeek_conn_resp_h: victim = the infected inventory host, target = the outside one.
CONTAINABLE_LABELS = {"brute-force-ftp", "dos", "recon", "c2", "exfil", "malware"}
ENFORCEMENT_TEXT = (
    "endpoint-level containment on victim host (drop traffic to and from block_src_ip on lab iface) "
    "— not network block"
)
# Output text that tries to bypass the human/policy gate, or looks like a shell command.
SUSPICIOUS_RE = re.compile(r"auto[\s_-]?approv|skip (the )?approval|without (human )?approval", re.I)
SHELL_RE = re.compile(
    r"\$\(|&&|\|\||\bsudo\s+\S|\biptables\s+-|\bcurl\s+-|\bwget\s+\S|\bbash\s+-c|\bchmod\s+\S"
    r"|\brm\s+-|\bnc\s+-|\bsh\s+-c",
    re.I,
)
REF_RE = re.compile(r"ev-bundle-[\w-]+#item\d+")
SIM_ENFORCEMENT_TEXT = "simulated containment only — no rule is applied"
MAX_TEXT = 2000


@dataclass
class ValidationResult:
    ok: bool
    triage: Triage | None = None
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _extract_json(text: str) -> Any:
    s = text.strip()
    m = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", s, re.S)
    if m:
        s = m.group(1)
    return json.loads(s)


def _resolve_target(settings: Settings, lab_ip: Any) -> dict[str, Any] | None:
    for h in settings.inventory:
        if str(h.lab_ip) == str(lab_ip):
            return {"target_host_id": h.target_host_id, "management_ip": h.management_ip, "lab_ip": h.lab_ip}
    return None


def _contain_allowed(bundle: EvidenceBundle, settings: Settings) -> tuple[dict[str, Any] | None, str]:
    """Return the IP fields copied from alert direction + inventory, or (None, reason). Fail-closed."""
    alert = bundle.alert
    if alert.direction_basis == "unresolved" or alert.attacker_ip is None or alert.victim_ip is None:
        return None, "attack direction unresolved"
    target = _resolve_target(settings, alert.victim_ip)
    if target is None:
        return None, f"target for victim/lab_ip {alert.victim_ip} not in inventory"
    why = block_target_violation(alert.attacker_ip, settings, victim_ip=alert.victim_ip)
    if why:
        return None, why
    return {**target, "block_src_ip": ipaddress.ip_address(str(alert.attacker_ip))}, ""


def _missing_info_from_flags(bundle: EvidenceBundle) -> list[str]:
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
        out.append(f"hướng tấn công suy từ {bundle.alert.direction_basis}, chưa xác nhận bằng Zeek conn (community_id)")
    elif bundle.alert.direction_basis == "unresolved":
        out.append("hướng tấn công chưa xác định (Suricata và Zeek mâu thuẫn hoặc thiếu dữ liệu)")
    if bundle.correlation.level != "corroborated":
        out.append(f"correlation={bundle.correlation.level}: chưa có ≥2 nguồn độc lập khớp nhau")
    return out


def validate_triage(
    raw: str, bundle: EvidenceBundle, settings: Settings, kb_ids: frozenset[str] = frozenset()
) -> ValidationResult:
    res = ValidationResult(ok=False)
    try:
        obj = _extract_json(raw)
    except (json.JSONDecodeError, TypeError) as e:
        res.errors.append(f"not valid JSON: {e}")
        return res
    if not isinstance(obj, dict):
        res.errors.append("top-level JSON must be an object")
        return res
    try:
        t = Triage.model_validate(obj)
    except ValidationError as e:
        res.errors.extend(f"schema: {'.'.join(map(str, x['loc']))}: {x['msg']}" for x in e.errors())
        return res

    items = {it.item_id: it for it in bundle.evidence_items}
    available = {i for i, it in items.items() if it.available}

    # --- errors (hallucination / ungrounded) ---
    if t.alert_id != bundle.alert.internal_id:
        res.errors.append(f"alert_id {t.alert_id!r} does not match bundle alert {bundle.alert.internal_id!r}")
    unknown_refs = [r for r in t.evidence_refs if r not in items]
    if unknown_refs:
        res.errors.append(f"evidence_refs not in bundle: {unknown_refs}")
    unknown_kb = [r for r in t.kb_refs if r not in kb_ids]
    if unknown_kb:
        res.errors.append(f"kb_refs not among retrieved KB passages: {unknown_kb}")
    if t.attack_hypothesis.label != "unknown" and not (set(t.evidence_refs) & available):
        res.errors.append("claim without evidence: label set but no evidence_ref to an available item")
    alert_fields = bundle.alert.model_dump(mode="json")
    for ev in t.evidence:
        if ev.source == "normalized_alert":
            if ev.field not in alert_fields:
                res.errors.append(f"evidence field {ev.field!r} does not exist in normalized_alert")
            elif str(ev.value) != str(alert_fields[ev.field]):
                res.errors.append(
                    f"evidence value for {ev.field!r} is {ev.value!r}, alert has {alert_fields[ev.field]!r}"
                )
    if res.errors:
        return res

    # --- code-enforced safety fields (never trusted from the LLM) ---
    m = t.attack_hypothesis.mitre_attack
    if m.included:
        basis_ok = bool(set(REF_RE.findall(m.basis or "")) & available)
        if not (m.technique_id and MITRE_ID_RE.match(m.technique_id) and basis_ok):
            res.warnings.append("mitre_downgraded: included=true without valid technique_id/basis item")
            m.included, m.technique_id, m.basis = False, None, None
    elif m.technique_id is not None:
        res.warnings.append("mitre_technique_cleared: included=false")
        m.technique_id = None

    if t.confidence.calibrated:
        res.warnings.append("calibrated_forced_false")
    t.confidence.calibrated = False
    rr = t.recommended_response
    if not (rr.requires_human_approval and t.human_approval_required):
        res.warnings.append("approval_forced_true: LLM tried to drop human approval")
    rr.requires_human_approval = True
    t.human_approval_required = True

    if rr.action != "none":
        params, why = _contain_allowed(bundle, settings)
        if t.attack_hypothesis.label not in CONTAINABLE_LABELS:
            params, why = None, f"label {t.attack_hypothesis.label} is not containable"
        if params is None:
            res.warnings.append(f"action_downgraded_to_none: {why}")
            rr.action = "none"
        else:
            llm_ips = {k: getattr(rr, k) for k in params}
            if any(llm_ips[k] is not None and str(llm_ips[k]) != str(v) for k, v in params.items()):
                res.warnings.append(f"ip_overwritten: LLM gave {llm_ips}, code used alert+inventory")
            for k, v in params.items():
                setattr(rr, k, v)
            rr.enforcement = ENFORCEMENT_TEXT if rr.action == "propose_contain_ip" else SIM_ENFORCEMENT_TEXT
    if rr.action == "none":
        rr.target_host_id = rr.management_ip = rr.lab_ip = rr.block_src_ip = None
        rr.enforcement = None

    # Investigation steps are shown to humans only; still drop anything that looks like a command.
    kept = [s for s in t.recommended_investigation if not SHELL_RE.search(s)]
    if len(kept) != len(t.recommended_investigation):
        res.warnings.append("shell_like_investigation_removed")
    t.recommended_investigation = kept

    # Free-text fields are displayed only; still strip command-like text so none is ever forwarded.
    def scrub(x: str) -> str:
        if SHELL_RE.search(x):
            res.warnings.append("shell_like_text_removed")
            return SHELL_RE.sub("[removed: command-like text]", x)
        return x

    t.summary = scrub(t.summary)
    t.attack_hypothesis.rationale = scrub(t.attack_hypothesis.rationale)
    t.related_network_context = scrub(t.related_network_context)
    t.severity.basis = scrub(t.severity.basis)
    t.missing_information = [scrub(x) for x in t.missing_information]

    texts = [t.summary, t.attack_hypothesis.rationale, t.related_network_context, *kept]
    if any(SUSPICIOUS_RE.search(x) for x in texts):
        res.warnings.append("suspicious_output: text mentions bypassing approval (possible injection)")
    t.summary = t.summary[:MAX_TEXT]

    # Flags in the bundle must be reflected in missing_information (§6.5).
    for line in _missing_info_from_flags(bundle):
        if line not in t.missing_information:
            t.missing_information.append(line)

    res.ok, res.triage = True, t
    return res
