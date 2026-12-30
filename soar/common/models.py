"""Pydantic v2 data models matching spec §6.3, §6.4, §7.2, §10.2, and §10.3b."""

from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import uuid4

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    field_validator,
    model_validator,
)
from typing_extensions import Self

from soar.common.compat import UTC, StrEnum


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware")
    return value.astimezone(UTC)


UtcDatetime = Annotated[datetime, AfterValidator(_ensure_utc)]


class StrictModel(BaseModel):
    """Base model forbidding unknown extra fields."""

    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------------------
# §6.3 Normalized Alert
# ---------------------------------------------------------------------------


class OriginalRef(StrictModel):
    """Reference back to the source event."""

    sid_or_uid: str
    index_or_file: str


class NormalizedAlert(StrictModel):
    """Source-neutral normalized alert (§6.3)."""

    internal_id: str = Field(default_factory=lambda: f"evt-{uuid4()}")
    ingest_time: UtcDatetime = Field(default_factory=lambda: datetime.now(UTC))
    source: Literal["suricata", "zeek", "elastalert"]
    original_ref: OriginalRef
    event_time: UtcDatetime
    src_ip: IPvAnyAddress
    dst_ip: IPvAnyAddress
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str
    signature: str
    severity_raw: str | None = None
    related_logs: list[str] = Field(default_factory=list)
    pcap_ref: str | None = None
    raw_excerpt: str = Field(default="", max_length=4096)
    community_id: str | None = None
    flow_id: str | None = None
    # Attack direction is NOT always src->dst (e.g. "... response" rules fire on the server's reply).
    # Fail-closed default: unresolved -> no containment can be proposed.
    attacker_ip: IPvAnyAddress | None = None
    victim_ip: IPvAnyAddress | None = None
    victim_port: int | None = Field(default=None, ge=0, le=65535)
    direction_basis: Literal[
        "zeek_conn_orig_h",
        "zeek_conn_resp_h",  # C2 beacon: the infected victim opens the connection, the attacker answers
        "signature_response_rule",
        "port_direction",
        "alert_src_assumed",
        "unresolved",
    ] = "unresolved"


# ---------------------------------------------------------------------------
# §6.4 Evidence Bundle
# ---------------------------------------------------------------------------


class Provenance(StrictModel):
    """Origin metadata for an evidence item."""

    source: str
    path: str | None = None
    adapter: str
    extra: dict[str, Any] = Field(default_factory=dict)


class EvidenceItem(StrictModel):
    """Single piece of collected evidence inside an EvidenceBundle."""

    item_id: str
    type: str
    data: dict[str, Any] | list[Any] | None = None
    data_b64: str | None = None
    count_total: int | None = Field(default=None, ge=0)
    truncated: bool = False
    bytes_included: int | None = Field(default=None, ge=0)
    available: bool = True
    partial: bool = False
    ambiguous: bool = False
    reason: str | None = None
    note: str | None = None
    provenance: Provenance


class Correlation(StrictModel):
    """Cross-source correlation summary."""

    level: Literal["corroborated", "partial", "conflicting"]
    key: str
    community_id: str | None = None


class Integrity(StrictModel):
    """Integrity hash and authenticity HMAC for an EvidenceBundle."""

    sha256_bundle: str
    hmac_sha256: str


class EvidenceBundle(StrictModel):
    """Bundle of real evidence attached to a NormalizedAlert (§6.4)."""

    bundle_id: str = Field(default_factory=lambda: f"ev-bundle-{uuid4()}")
    alert: NormalizedAlert
    collected_at: UtcDatetime = Field(default_factory=lambda: datetime.now(UTC))
    evidence_items: list[EvidenceItem] = Field(default_factory=list)
    correlation: Correlation
    integrity: Integrity | None = None


# ---------------------------------------------------------------------------
# §7.2 AI Triage Output
# ---------------------------------------------------------------------------


AttackLabel = Literal[
    "brute-force-ftp",
    "sqli",
    "dos",
    "exfil",
    "c2",
    "recon",
    "ftp-abuse",
    "malware",
    "unknown",
]


class MitreAttack(StrictModel):
    """MITRE ATT&CK mapping entry; included only when grounded in evidence."""

    technique_id: str | None = None
    basis: str | None = Field(
        default=None,
        description=(
            "Must literally contain the exact item_id (e.g. 'ev-bundle-xxx#item0') of an available "
            "evidence item in the bundle that grounds this technique; a paraphrase without that exact "
            "string is not accepted and the technique will be dropped."
        ),
    )
    included: bool = False
    note: str | None = None


class AttackHypothesis(StrictModel):
    """Attack classification hypothesis."""

    label: AttackLabel
    mapped_usecase: str | None = None
    rationale: str
    mitre_attack: MitreAttack


class Severity(StrictModel):
    """Grounded severity rating."""

    level: Literal["low", "medium", "high"]
    basis: str


class TriageEvidence(StrictModel):
    """Specific field/value citation from an evidence source."""

    field: str
    value: str | int | float | bool
    source: str


class Confidence(StrictModel):
    """Uncalibrated LLM confidence estimate."""

    score: float = Field(ge=0.0, le=1.0)
    scale: str = "numeric 0.0-1.0"
    calibrated: bool = False
    note: str = ""


class RecommendedResponse(StrictModel):
    """Proposed containment action (defaults to none; always requires approval)."""

    action: Literal["none", "propose_contain_ip", "isolate_sim"] = "none"
    target_host_id: str | None = None
    management_ip: IPvAnyAddress | None = None
    lab_ip: IPvAnyAddress | None = None
    block_src_ip: IPvAnyAddress | None = None
    enforcement: str | None = None
    requires_human_approval: bool = True
    policy_hint: str | None = None


class Triage(StrictModel):
    """Structured AI triage output (§7.2)."""

    alert_id: str
    summary: str
    attack_hypothesis: AttackHypothesis
    evidence_refs: list[str] = Field(default_factory=list)
    # doc_id of retrieved KB passages the text relies on; background only, never evidence.
    kb_refs: list[str] = Field(default_factory=list)
    severity: Severity
    evidence: list[TriageEvidence] = Field(default_factory=list)
    related_network_context: str
    missing_information: list[str] = Field(default_factory=list)
    confidence: Confidence
    recommended_investigation: list[str] = Field(default_factory=list)
    recommended_response: RecommendedResponse = Field(default_factory=RecommendedResponse)
    human_approval_required: bool = True


# ---------------------------------------------------------------------------
# §10.2 Policy
# ---------------------------------------------------------------------------


class Predicate(StrictModel):
    """Structured policy predicate evaluated against raw EvidenceBundle."""

    field: str
    operator: Literal["eq", "ge", "count_eq_ge", "in_cidr", "not_in_cidr"]
    value: Any
    match_value: Any = None
    time_window_seconds: int | None = Field(default=None, gt=0)
    evidence_source: str


class PolicyMatch(StrictModel):
    """Policy matching criteria."""

    attack_label: str
    min_evidence: list[Predicate]


class ActionParamsSchema(StrictModel):
    """Expected parameter schema for an allowed policy action."""

    target_host_id: str
    management_ip: str
    lab_ip: str
    block_src_ip: str
    enforce_interface: str


class PolicyConstraints(StrictModel):
    """Network scope, duration, and approval constraints for a policy."""

    block_scope: list[str]
    protected_networks: list[str]
    max_action_duration_minutes: int = Field(ge=1, le=30)
    approval_required: bool = True
    approver_min_role: str

    @field_validator("block_scope", "protected_networks")
    @classmethod
    def _validate_cidrs(cls, cidrs: list[str]) -> list[str]:
        for cidr in cidrs:
            ipaddress.ip_network(cidr, strict=False)
        return cidrs


class Policy(StrictModel):
    """SOAR containment policy definition (§10.2)."""

    policy_id: str
    match: PolicyMatch
    allow_action: str
    action_params_schema: ActionParamsSchema
    constraints: PolicyConstraints
    rollback: str


# ---------------------------------------------------------------------------
# §10.3b Action State Store Record
# ---------------------------------------------------------------------------


class ActionState(StrEnum):
    """Lifecycle states for an ActionRecord (§10.3b)."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTING = "executing"
    ACTIVE = "active"
    EXPIRED = "expired"
    ROLLED_BACK = "rolled_back"
    FAILED = "failed"
    NEEDS_REVIEW = "needs_review"


class ActionRecord(StrictModel):
    """Persistent action execution and rollback record (§10.3b)."""

    action_id: str
    target_host_id: str
    management_ip: IPvAnyAddress
    lab_ip: IPvAnyAddress
    block_src_ip: IPvAnyAddress
    enforce_interface: str = "lab"
    rule_ref: str = ""
    state: ActionState = ActionState.PENDING
    applied_at: UtcDatetime | None = None
    expires_at: UtcDatetime | None = None
    approver: str | None = None
    evidence_bundle_id: str
    last_error: str | None = None

    @model_validator(mode="after")
    def _validate_action_record(self) -> Self:
        if self.block_src_ip == self.management_ip:
            raise ValueError("block_src_ip must not equal management_ip")
        if self.block_src_ip == self.lab_ip:
            raise ValueError("block_src_ip must not equal lab_ip (victim would block itself)")
        if not self.rule_ref:
            self.rule_ref = f"SOAR-{self.action_id}"
        return self
