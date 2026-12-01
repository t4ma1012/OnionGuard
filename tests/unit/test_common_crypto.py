"""Unit tests for soar.common.crypto and soar.common.logging."""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path

import pytest
import structlog

from soar.common.compat import UTC
from soar.common.crypto import (
    canonical_json,
    hmac_sha256_hex,
    hmac_verify,
    load_hmac_key,
    sha256_hex,
)
from soar.common.logging import setup_logging


def test_canonical_json_deterministic_and_datetime() -> None:
    dt = datetime(2026, 11, 8, 7, 0, 0, tzinfo=UTC)
    a = {"z": 1, "a": "tiếng Việt", "ts": dt}
    b = {"ts": dt, "a": "tiếng Việt", "z": 1}
    assert canonical_json(a) == canonical_json(b)
    assert "tiếng Việt" in canonical_json(a)
    assert canonical_json({"b": 2, "a": 1}) == '{"a":1,"b":2}'


def test_sha256_and_hmac_verify() -> None:
    expected_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert sha256_hex("abc") == expected_abc
    assert sha256_hex(b"abc") == expected_abc

    key = b"secret-test-key"
    mac = hmac_sha256_hex(key, "payload")
    assert hmac_verify(key, "payload", mac) is True
    assert hmac_verify(key, "tampered", mac) is False
    assert hmac_verify(b"wrong-key", "payload", mac) is False


def test_load_hmac_key_rejects_non_0600_and_loads_0600(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SOAR_HMAC_KEY", raising=False)
    key_file = tmp_path / "hmac.key"
    key_file.write_bytes(b"my-0600-secret\n")

    os.chmod(key_file, 0o644)
    monkeypatch.setenv("SOAR_HMAC_KEY_FILE", str(key_file))
    with pytest.raises(PermissionError):
        load_hmac_key()

    os.chmod(key_file, 0o600)
    assert load_hmac_key() == b"my-0600-secret"

    empty_file = tmp_path / "empty.key"
    empty_file.write_bytes(b"\n")
    os.chmod(empty_file, 0o600)
    monkeypatch.setenv("SOAR_HMAC_KEY_FILE", str(empty_file))
    with pytest.raises(ValueError):
        load_hmac_key()


def test_load_hmac_key_env_fallback_and_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SOAR_HMAC_KEY_FILE", raising=False)
    monkeypatch.delenv("SOAR_HMAC_KEY", raising=False)
    with pytest.raises(RuntimeError):
        load_hmac_key()

    monkeypatch.setenv("SOAR_HMAC_KEY", "dev-hmac-key")
    assert load_hmac_key() == b"dev-hmac-key"


def test_logging_redacts_sensitive_keys(capsys: pytest.CaptureFixture[str]) -> None:
    setup_logging("INFO")
    log = structlog.get_logger("test")
    log.info(
        "auth_check",
        api_key="supersecret1",
        bot_token="12345:ABC",
        client_secret="shhh",
        user_password="pw!",
        nested={"hmac_key": "raw-hmac", "host": "10.10.1.2"},
        action="allow",
    )
    captured = capsys.readouterr().out.strip().splitlines()
    assert len(captured) == 1
    payload = json.loads(captured[0])
    assert payload["api_key"] == "***"
    assert payload["bot_token"] == "***"
    assert payload["client_secret"] == "***"
    assert payload["user_password"] == "***"
    assert payload["nested"]["hmac_key"] == "***"
    assert payload["nested"]["host"] == "10.10.1.2"
    assert payload["action"] == "allow"
