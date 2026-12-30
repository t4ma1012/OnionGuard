"""Policy Engine (spec §10.2): structured predicates on the RAW signed Evidence Bundle.

LLM severity, confidence and free text are never read. Every doubt is a deny. This module is the only
place that creates an ``ApprovedAction``, which is the only thing the Executor accepts.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from soar.common.audit import AuditLog
from soar.common.config import Settings
from soar.common.models import ActionState, EvidenceBundle, Policy, Predicate
from soar.common.safety import block_target_violation
from soar.integration.evidence import verify_bundle
from soar.response.state_store import ActionStore, utcnow

ALLOWED_ACTION = "endpoint_contain_ip"
_CONFIRMED_DIRECTION = ("zeek_conn_orig_h", "zeek_conn_resp_h", "signature_response_rule")
_SOURCE_RE = re.compile(r"\[(?P<type>[a-z0-9_]+)\]")


def load_policies(directory: str | Path) -> dict[str, Policy]:
    policies: dict[str, Policy] = {}
    for path in sorted(Path(directory).glob("*.yaml")):
        policy = Policy.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
        if not policy.constraints.approval_required or policy.allow_action != ALLOWED_ACTION:
            raise ValueError(f"{path}: only {ALLOWED_ACTION} with approval_required=true is supported")
        if not policy.match.min_evidence:
            raise ValueError(f"{path}: min_evidence must not be empty")
        if policy.policy_id in policies:
            raise ValueError(f"duplicate policy_id {policy.policy_id}")
        policies[policy.policy_id] = policy
    return policies


def _get(record: Mapping[str, Any], key: str) -> Any:
    if key in record:  # Zeek keys such as "id.resp_p" contain dots
        return record[key]
    node: Any = record
    for part in key.split("."):
        node = node.get(part) if isinstance(node, Mapping) else None
    return node


def _number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _max_in_window(times: list[float], window: float) -> int:
    best = start = 0
    times.sort()
    for end, t in enumerate(times):
        while t - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def evaluate_predicate(predicate: Predicate, bundle: EvidenceBundle) -> bool:
    """Missing source, unavailable item or missing field -> False."""
    m = _SOURCE_RE.search(predicate.evidence_source)
    if m is None:
        return False
    records: list[Mapping[str, Any]] = []
    for item in bundle.evidence_items:
        if item.type == m["type"] and item.available and not item.ambiguous:
            data = item.data if isinstance(item.data, list) else [item.data]
            records += [r for r in data if isinstance(r, Mapping)]
    values = [v for v in (_get(r, predicate.field) for r in records) if v is not None]
    op = predicate.operator
    if op == "eq":
        return any(str(v) == str(predicate.value) for v in values)
    threshold = _number(predicate.value)
    if op == "ge":
        return threshold is not None and any((n := _number(v)) is not None and n >= threshold for v in values)
    if op == "count_eq_ge":
        if threshold is None or threshold < 1 or predicate.match_value is None:
            return False
        matched = [r for r in records if str(_get(r, predicate.field)) == str(predicate.match_value)]
        if predicate.time_window_seconds is None:
            return len(matched) >= threshold
        times = [n for n in (_number(r.get("ts")) for r in matched) if n is not None]
        return _max_in_window(times, predicate.time_window_seconds) >= threshold
    try:
        network = ipaddress.ip_network(str(predicate.value))
        inside = [ipaddress.ip_address(str(v)) in network for v in values]
    except ValueError:
        return False
    return bool(inside) and (all(inside) if op == "in_cidr" else not any(inside))


@dataclass(frozen=True)
class ContainRequest:
    attack_label: str
    target_host_id: str | None
    management_ip: str | None
    lab_ip: str | None
    block_src_ip: str | None
    duration_minutes: int


_SEAL = object()


@dataclass(frozen=True)
class ApprovedAction:
    """Proof that a human approved and the policy allowed this exact rule. Minted by PolicyEngine only."""

    action_id: str
    target_host_id: str
    management_ip: str
    block_src_ip: str
    duration_minutes: int
    seal: object = field(repr=False, default=None)

    def __post_init__(self) -> None:
        if self.seal is not _SEAL:
            raise PermissionError("ApprovedAction can only be created by PolicyEngine.authorize")


class PolicyEngine:
    def __init__(
        self,
        settings: Settings,
        policies: Mapping[str, Policy],
        hmac_key: bytes,
        audit: AuditLog,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.settings, self.policies, self.hmac_key = settings, dict(policies), hmac_key
        self.audit, self.clock = audit, clock

    def policy_for(self, attack_label: str) -> Policy | None:
        return next((p for p in self.policies.values() if p.match.attack_label == attack_label), None)

    def evaluate(self, policy_id: str, bundle: EvidenceBundle, request: ContainRequest) -> list[str]:
        """Return every reason to deny; an empty list means allow."""
        policy = self.policies.get(policy_id)
        if policy is None:
            return [f"unknown policy {policy_id}"]
        if not verify_bundle(bundle, self.hmac_key):
            return ["evidence bundle integrity/HMAC check failed"]
        missing = [
            name
            for name in ("target_host_id", "management_ip", "lab_ip", "block_src_ip")
            if not getattr(request, name)
        ]
        if missing:
            return [f"missing required action parameters: {', '.join(missing)}"]

        reasons: list[str] = []
        alert, limits = bundle.alert, policy.constraints
        if request.attack_label != policy.match.attack_label:
            reasons.append(f"label {request.attack_label} does not match policy {policy_id}")
        if alert.direction_basis not in _CONFIRMED_DIRECTION:
            reasons.append(f"attack direction not confirmed (direction_basis={alert.direction_basis})")
        if bundle.correlation.level == "conflicting":
            reasons.append("evidence sources conflict")

        host = next((h for h in self.settings.inventory if h.target_host_id == request.target_host_id), None)
        if host is None:
            reasons.append(f"target_host_id {request.target_host_id} not in inventory")
        elif (str(host.management_ip), str(host.lab_ip)) != (request.management_ip, request.lab_ip):
            reasons.append("management_ip/lab_ip do not match the inventory entry")
        if alert.victim_ip is None or str(alert.victim_ip) != request.lab_ip:
            reasons.append("lab_ip is not the victim in the evidence")
        if alert.attacker_ip is None or str(alert.attacker_ip) != request.block_src_ip:
            reasons.append("block_src_ip is not the attacker derived from the evidence")

        violation = block_target_violation(request.block_src_ip, self.settings, victim_ip=alert.victim_ip)
        if violation:
            reasons.append(violation)
        if request.block_src_ip in (request.management_ip, request.lab_ip):
            reasons.append("block_src_ip must never be the victim's management or lab address")
        try:
            blocked = ipaddress.ip_address(str(request.block_src_ip))
        except ValueError:
            return [*reasons, "block_src_ip is not an IP address"]
        if not any(blocked in ipaddress.ip_network(c, strict=False) for c in limits.block_scope):
            reasons.append(f"block_src_ip outside policy block_scope {limits.block_scope}")
        if any(blocked in ipaddress.ip_network(c, strict=False) for c in limits.protected_networks):
            reasons.append("block_src_ip inside a policy protected network")
        if not 1 <= request.duration_minutes <= limits.max_action_duration_minutes:
            reasons.append(f"duration must be 1..{limits.max_action_duration_minutes} minutes")
        reasons += [
            f"predicate false: {p.evidence_source} {p.field} {p.operator} {p.match_value or ''} {p.value}"
            for p in policy.match.min_evidence
            if not evaluate_predicate(p, bundle)
        ]
        return reasons

    def authorize(self, store: ActionStore, action_id: str, bundle: EvidenceBundle) -> ApprovedAction | None:
        """After human approval: re-check everything against the evidence. Deny marks the action failed."""
        action = store.get(action_id)
        if action is None or action.state != ActionState.APPROVED or not action.approver:
            self.audit.append("policy_refused", {"action_id": action_id, "reason": "not in approved state"})
            return None
        if self.clock() >= action.approval_expires_at:
            store.transition(action_id, ActionState.APPROVED, state=ActionState.EXPIRED)
            self.audit.append("policy_refused", {"action_id": action_id, "reason": "approval expired"})
            return None
        policy = self.policies.get(action.policy_id)
        if bundle.bundle_id != action.evidence_bundle_id or policy is None:
            reasons = ["evidence bundle or policy does not belong to this action"]
        elif action.approver_min_role != policy.constraints.approver_min_role:
            reasons = ["policy approver role changed since the approval was requested"]
        else:
            request = ContainRequest(
                policy.match.attack_label,
                action.target_host_id,
                str(action.management_ip),
                str(action.lab_ip),
                str(action.block_src_ip),
                action.duration_minutes,
            )
            reasons = self.evaluate(action.policy_id, bundle, request)
        if reasons:
            error = "; ".join(reasons)
            store.transition(action_id, ActionState.APPROVED, state=ActionState.FAILED, last_error=error)
            self.audit.append("policy_denied", {"action_id": action_id, "reasons": reasons})
            return None
        self.audit.append(
            "policy_allowed", {"action_id": action_id, "policy_id": action.policy_id, "approver": action.approver}
        )
        return ApprovedAction(
            action_id,
            action.target_host_id,
            str(action.management_ip),
            str(action.block_src_ip),
            action.duration_minutes,
            _SEAL,
        )
