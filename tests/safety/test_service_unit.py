"""scripts/soar-app.service: the sandbox the operator asked for, and no way to switch execution on."""

from __future__ import annotations

from pathlib import Path

from soar.common.config import load_settings

UNIT = Path("scripts/soar-app.service").read_text(encoding="utf-8")
LINES = [line.strip() for line in UNIT.splitlines() if line.strip() and not line.startswith("#")]


def test_required_hardening_and_secrets_source() -> None:
    for wanted in (
        "User=soar", "EnvironmentFile=-/etc/soar/secrets.env", "NoNewPrivileges=true", "ProtectSystem=strict",
        "ProtectHome=true", "PrivateTmp=true", "ReadWritePaths=/var/lib/soar /var/log/soar", "Restart=on-failure",
    ):
        assert wanted in LINES
    assert [x for x in LINES if x.startswith("ReadWritePaths=")] == ["ReadWritePaths=/var/lib/soar /var/log/soar"]


def test_live_execution_cannot_come_from_the_unit_or_the_secrets_file() -> None:
    assert [x for x in LINES if "SOAR_EXECUTOR_LIVE" in x] == ["UnsetEnvironment=SOAR_EXECUTOR_LIVE"]


def test_secrets_file_cannot_redirect_the_key_or_the_approvers() -> None:
    unset = {name for x in LINES if x.startswith("UnsetEnvironment=") for name in x.split("=", 1)[1].split()}
    assert {"SOAR_LLM_BASE_URL", "SOAR_LLM_API_KEY_ENV", "SOAR_ANALYSTS_PATH", "SOAR_SO_HOST"} <= unset


def test_every_state_path_is_a_real_setting_inside_the_writable_directories(monkeypatch: object) -> None:
    env = dict(x.removeprefix("Environment=").split("=", 1) for x in LINES if x.startswith("Environment=SOAR_"))
    for name, value in env.items():
        monkeypatch.setenv(name, value)  # type: ignore[attr-defined]
    settings = load_settings("config/settings.yaml")
    for path in (settings.checkpoint_db, settings.actions_db, settings.audit_path, settings.dlq_path):
        assert path.startswith(("/var/lib/soar/", "/var/log/soar/")), path
    assert settings.ssh_known_hosts_path == "/opt/soar/.ssh/known_hosts"
