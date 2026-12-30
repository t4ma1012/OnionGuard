"""YAML configuration loader with SOAR_ environment variable overrides."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator, model_validator

_ENV_OVERRIDABLE_FIELDS: tuple[str, ...] = (
    "so_host",
    "so_user",
    "ssh_key_path",
    "ssh_known_hosts_path",
    "eve_dir",
    "eve_glob",
    "zeek_dir",
    "zeek_archive_dir",
    "checkpoint_db",
    "audit_path",
    "dlq_path",
    "late_window_seconds",
    "zeek_delay_seconds",
    "zeek_rotation_wait_seconds",
    "ftp_conn_threshold",
    "evidence_before_seconds",
    "evidence_after_seconds",
    "pcap_max_bytes",
    "pcap_dir",
    "bundle_max_bytes",
    "evidence_max_items_per_type",
    "lab_cidr",
    "mgmt_cidr",
    "llm_provider",
    "llm_model",
    "llm_base_url",
    "llm_timeout_seconds",
    "llm_api_key_env",
    "llm_max_tokens",
    "actions_db",
    "analysts_path",
    "alert_max_age_seconds",
)


class InventoryHost(BaseModel):
    """Managed host entry mapping target_host_id to management and lab IPs."""

    model_config = ConfigDict(extra="forbid")

    target_host_id: str
    management_ip: IPvAnyAddress
    lab_ip: IPvAnyAddress


class NoiseRule(BaseModel):
    """One exact Suricata SID that is audited but not triaged when both ends are inside lab_cidr."""

    sid: int = Field(gt=0)
    reason: str = Field(min_length=3, max_length=200)


class MalwareHash(BaseModel):
    """A file known to be malicious; compared with the md5/sha1/sha256 Zeek writes to files.log."""

    model_config = ConfigDict(extra="forbid")

    hash: str = Field(pattern=r"^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$")
    name: str = Field(min_length=3, max_length=100)


class Settings(BaseModel):
    """Application settings loaded from YAML and optional SOAR_* env vars."""

    model_config = ConfigDict(extra="forbid")

    so_host: str
    so_user: str
    ssh_key_path: str
    ssh_known_hosts_path: str = "/etc/soar/known_hosts"
    eve_dir: str = "/nsm/suricata"
    eve_glob: str = "eve-*.json"
    zeek_dir: str = "/nsm/zeek/logs/current"
    zeek_archive_dir: str = "/nsm/zeek/logs"
    zeek_logs: list[str] = Field(
        default_factory=lambda: ["conn.log", "ftp.log", "http.log", "dns.log", "notice.log"]
    )
    checkpoint_db: str = "data/soar.db"
    audit_path: str = "data/audit.jsonl"
    # Rotate the audit file at start-up past this size (hash chain continues across parts); 0 = never.
    audit_rotate_bytes: int = Field(default=64 * 1024 * 1024, ge=0)
    dlq_path: str = "data/dlq.jsonl"
    start_from: Literal["oldest", "live_end"] = "oldest"
    # Zeek writes in batches; logs may appear minutes after the traffic (verified on lab).
    late_window_seconds: int = Field(default=600, ge=0)
    zeek_delay_seconds: int = Field(default=300, ge=0)
    zeek_rotation_wait_seconds: int = Field(default=900, ge=0)
    # Suricata sids that fire on the server RESPONSE (src_ip = victim). 2002383 verified on lab.
    response_signature_ids: list[int] = Field(default_factory=lambda: [2002383])
    # Never a block target (victims, SO, VM5, host). Inventory IPs are added automatically.
    protected_assets: list[IPvAnyAddress] = Field(default_factory=list)
    # Second layer: whole networks that can never contain a block target (defence in depth).
    protected_networks: list[str] = Field(default_factory=list)
    noise_suppress: list[NoiseRule] = Field(default_factory=list)
    malware_hashes: list[MalwareHash] = Field(default_factory=list)
    qa_enabled: bool = False  # answer "/hoi ..." messages from registered analysts (read-only)
    ftp_window_seconds: int = Field(default=60, gt=0)
    ftp_530_threshold: int = Field(default=10, gt=0)
    ftp_conn_threshold: int = Field(default=10, gt=0)
    s0_window_seconds: int = Field(default=10, gt=0)
    s0_threshold: int = Field(default=100, gt=0)
    scan_window_seconds: int = Field(default=30, gt=0)
    scan_ports_threshold: int = Field(default=20, gt=0)
    zeek_retention_seconds: int = Field(default=86400, gt=0)
    dedup_retention_seconds: int = Field(default=86400, gt=0)
    transport_max_retries: int = Field(default=3, ge=0)
    transport_retry_base_seconds: float = Field(default=1.0, ge=0.0)
    transport_retry_max_seconds: float = Field(default=10.0, ge=0.0)
    bundle_max_bytes: int = Field(default=262144, gt=0)
    evidence_max_items_per_type: int = Field(default=50, gt=0)
    evidence_before_seconds: int = Field(default=300, ge=0)
    evidence_after_seconds: int = Field(default=60, ge=0)
    pcap_max_bytes: int = Field(default=2048, gt=0)
    pcap_dir: str | None = None  # SO free: /nsm/suripcap/1 (so-pcap.<epoch>); None = no PCAP evidence
    # Phase 5/6. Real execution is NOT a setting: only the SOAR_EXECUTOR_LIVE=1 environment flag enables it.
    approval_ttl_seconds: int = Field(default=900, gt=0, le=3600)
    # soar.app. Actions live in their own database so log ingestion never blocks approval or rollback.
    actions_db: str = "data/actions.db"
    analysts_path: str = "config/analysts.yaml"
    poll_interval_seconds: float = Field(default=15.0, gt=0.0)
    alert_max_age_seconds: int = Field(default=21600, ge=0)  # older alerts are only audited; 0 = no limit
    policies_dir: str = "config/policies"
    exec_ssh_user: str = "soar-exec"
    exec_ssh_key_path: str = "/etc/soar/keys/soar_exec"
    exec_known_hosts_path: str = "/etc/soar/known_hosts"
    rollback_max_attempts: int = Field(default=5, ge=1)
    rollback_retry_base_seconds: int = Field(default=30, gt=0)
    inventory: list[InventoryHost] = Field(default_factory=list)
    lab_cidr: str = "10.10.10.0/24"
    mgmt_cidr: str = "10.10.1.0/24"
    llm_provider: str = "fake"
    llm_model: str = "TODO(CONFIRM)"  # the operator fills it in; until then the offline fake is used
    llm_base_url: str | None = None
    llm_timeout_seconds: float = Field(default=30.0, gt=0.0)
    llm_api_key_env: str | None = None
    llm_max_tokens: int = Field(default=4096, ge=256, le=65536)
    # Prompt size cap in characters (system+user), 0 = off. Over it, record samples in list evidence are thinned in the
    # PROMPT only (bundle and HMAC untouched; items flagged truncated), then KB passages are dropped from the tail.
    llm_prompt_budget_chars: int = Field(default=0, ge=0, le=400000)
    llm_max_retries: int = Field(default=3, ge=0, le=5)  # HTTP 503; a 429 is retried at most once
    llm_retry_base_seconds: float = Field(default=2.0, ge=0.0)
    llm_retry_max_seconds: float = Field(default=30.0, ge=0.0, le=120.0)
    # After a call gives up on 503 or a timeout: skip the LLM (rules answer) for this long, then probe once. 0 = off.
    llm_min_interval_seconds: float = Field(default=0.0, ge=0.0, le=600.0)  # pacing between real LLM calls
    llm_overload_cooldown_seconds: float = Field(default=0.0, ge=0.0, le=600.0)
    # Alerts of one rule, attacker, victim and port this close to the first one become one bundle. 0 = off.
    alert_merge_window_seconds: int = Field(default=120, ge=0, le=300)

    @field_validator("lab_cidr", "mgmt_cidr")
    @classmethod
    def _validate_cidr(cls, value: str) -> str:
        ipaddress.ip_network(value, strict=True)
        return value

    @model_validator(mode="after")
    def _validate_networks(self) -> Settings:
        lab, mgmt = ipaddress.ip_network(self.lab_cidr), ipaddress.ip_network(self.mgmt_cidr)
        if lab.overlaps(mgmt):
            raise ValueError("lab_cidr and mgmt_cidr must not overlap")
        for cidr in self.protected_networks:
            if ipaddress.ip_network(cidr).overlaps(lab):
                raise ValueError(f"protected_networks {cidr} must not overlap lab_cidr")
        for h in self.inventory:
            if h.lab_ip not in lab or h.management_ip not in mgmt:
                raise ValueError(
                    f"inventory {h.target_host_id}: lab_ip must be in lab_cidr, management_ip in mgmt_cidr"
                )
        return self


def load_settings(path: str | Path = "config/settings.yaml", overrides: bool = True) -> Settings:
    """Load Settings from YAML *path*; with *overrides*, apply SOAR_<FIELD> environment variables."""
    config_path = Path(path)
    if not config_path.exists():
        raise FileNotFoundError(f"Settings file not found: {config_path}")
    loaded: Any = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise ValueError(f"Settings YAML must be a mapping: {config_path}")

    data: dict[str, Any] = dict(loaded)
    for field_name in _ENV_OVERRIDABLE_FIELDS if overrides else ():
        env_key = f"SOAR_{field_name.upper()}"
        env_val = os.environ.get(env_key)
        if env_val is not None and env_val != "":
            data[field_name] = env_val

    return Settings.model_validate(data)
