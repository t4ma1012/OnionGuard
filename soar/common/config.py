"""YAML configuration loader with SOAR_ environment variable overrides."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator

_ENV_OVERRIDABLE_FIELDS: tuple[str, ...] = (
    "so_host",
    "so_user",
    "ssh_key_path",
    "eve_dir",
    "eve_glob",
    "zeek_dir",
    "checkpoint_db",
    "audit_path",
    "late_window_seconds",
    "bundle_max_bytes",
    "evidence_max_items_per_type",
    "lab_cidr",
    "mgmt_cidr",
)


class InventoryHost(BaseModel):
    """Managed host entry mapping target_host_id to management and lab IPs."""

    model_config = ConfigDict(extra="forbid")

    target_host_id: str
    management_ip: IPvAnyAddress
    lab_ip: IPvAnyAddress


class Settings(BaseModel):
    """Application settings loaded from YAML and optional SOAR_* env vars."""

    model_config = ConfigDict(extra="forbid")

    so_host: str
    so_user: str
    ssh_key_path: str
    eve_dir: str = "/nsm/suricata"
    eve_glob: str = "eve-*.json"
    zeek_dir: str = "/nsm/zeek/logs/current"
    zeek_logs: list[str] = Field(
        default_factory=lambda: ["conn.log", "ftp.log", "http.log", "dns.log", "notice.log"]
    )
    checkpoint_db: str = "data/soar.db"
    audit_path: str = "data/audit.jsonl"
    late_window_seconds: int = Field(default=120, ge=0)
    bundle_max_bytes: int = Field(default=262144, gt=0)
    evidence_max_items_per_type: int = Field(default=50, gt=0)
    inventory: list[InventoryHost] = Field(default_factory=list)
    lab_cidr: str = "10.10.10.0/24"
    mgmt_cidr: str = "10.10.1.0/24"

    @field_validator("lab_cidr", "mgmt_cidr")
    @classmethod
    def _validate_cidr(cls, value: str) -> str:
        ipaddress.ip_network(value, strict=True)
        return value


def load_settings(path: str | Path = "config/settings.yaml") -> Settings:
    """Load Settings from YAML *path* and apply SOAR_<FIELD> environment overrides."""
    config_path = Path(path)
    if not config_path.exists():
        raise FileNotFoundError(f"Settings file not found: {config_path}")
    loaded: Any = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise ValueError(f"Settings YAML must be a mapping: {config_path}")

    data: dict[str, Any] = dict(loaded)
    for field_name in _ENV_OVERRIDABLE_FIELDS:
        env_key = f"SOAR_{field_name.upper()}"
        env_val = os.environ.get(env_key)
        if env_val is not None and env_val != "":
            data[field_name] = env_val

    return Settings.model_validate(data)
