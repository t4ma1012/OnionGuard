"""Unit tests for soar.common.config."""

from __future__ import annotations

from ipaddress import IPv4Address
from pathlib import Path

import pytest
from pydantic import ValidationError

from soar.common.config import load_settings

_REPO_ROOT = Path(__file__).resolve().parents[2]


def test_load_sample_settings_yaml(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "SOAR_SO_HOST",
        "SOAR_SO_USER",
        "SOAR_SSH_KEY_PATH",
        "SOAR_LATE_WINDOW_SECONDS",
    ):
        monkeypatch.delenv(var, raising=False)

    settings = load_settings(_REPO_ROOT / "config" / "settings.yaml")
    assert settings.so_host == "10.10.1.2"
    assert settings.so_user == "soar-reader"
    assert settings.ssh_key_path == "/etc/soar/keys/soar_reader"
    assert settings.eve_glob == "eve-*.json"
    assert settings.zeek_dir == "/nsm/zeek/logs/current"
    assert settings.late_window_seconds == 600
    assert settings.bundle_max_bytes == 262144
    assert settings.evidence_max_items_per_type == 50
    assert settings.lab_cidr == "10.10.10.0/24"
    assert settings.mgmt_cidr == "10.10.1.0/24"
    assert len(settings.inventory) == 1
    vic = settings.inventory[0]
    assert vic.target_host_id == "VIC"
    assert vic.management_ip == IPv4Address("10.10.1.20")
    assert vic.lab_ip == IPv4Address("10.10.10.20")


def test_env_overrides_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = tmp_path / "settings.yaml"
    cfg.write_text(
        "\n".join(
            [
                'so_host: "10.10.1.2"',
                'so_user: "soar-reader"',
                'ssh_key_path: "/etc/soar/keys/soar_reader"',
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("SOAR_SO_HOST", "10.10.1.99")
    monkeypatch.setenv("SOAR_LATE_WINDOW_SECONDS", "300")

    settings = load_settings(cfg)
    assert settings.so_host == "10.10.1.99"
    assert settings.late_window_seconds == 300


def test_settings_forbids_extra_fields(tmp_path: Path) -> None:
    cfg = tmp_path / "bad.yaml"
    cfg.write_text(
        "\n".join(
            [
                'so_host: "10.10.1.2"',
                'so_user: "soar-reader"',
                'ssh_key_path: "/etc/soar/keys/soar_reader"',
                "unknown_key: 123",
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_settings(cfg)


def test_settings_rejects_overlapping_nets_and_misplaced_inventory() -> None:
    import pytest
    from pydantic import ValidationError

    from soar.common.config import InventoryHost, Settings

    base = {"so_host": "10.10.1.2", "so_user": "soar-reader", "ssh_key_path": "/k"}
    with pytest.raises(ValidationError):
        Settings(**base, lab_cidr="10.10.0.0/16", mgmt_cidr="10.10.1.0/24")
    with pytest.raises(ValidationError):
        Settings(**base, inventory=[InventoryHost(target_host_id="VIC", management_ip="10.10.10.20",
                                                  lab_ip="10.10.1.20")])


def test_protected_network_must_not_overlap_lab() -> None:
    import pytest
    from pydantic import ValidationError

    from soar.common.config import Settings

    with pytest.raises(ValidationError):
        Settings(so_host="x", so_user="u", ssh_key_path="/k", protected_networks=["10.10.10.0/24"])
