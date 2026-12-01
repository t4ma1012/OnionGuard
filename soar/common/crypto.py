"""Cryptographic helpers for canonical JSON, hashing, HMAC, and key loading."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
from pathlib import Path
from typing import Any


def canonical_json(obj: Any) -> str:
    """Serialize *obj* into deterministic canonical JSON."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _to_bytes(data: bytes | str) -> bytes:
    return data.encode("utf-8") if isinstance(data, str) else data


def sha256_hex(data: bytes | str) -> str:
    """Return lowercase SHA-256 hex digest of *data*."""
    return hashlib.sha256(_to_bytes(data)).hexdigest()


def hmac_sha256_hex(key: bytes, data: bytes | str) -> str:
    """Return lowercase HMAC-SHA256 hex digest of *data* under *key*."""
    return hmac.new(key, _to_bytes(data), hashlib.sha256).hexdigest()


def hmac_verify(key: bytes, data: bytes | str, expected_hex: str) -> bool:
    """Constant-time verification of HMAC-SHA256 hex digest."""
    actual = hmac_sha256_hex(key, data)
    return hmac.compare_digest(actual, expected_hex.lower())


def load_hmac_key() -> bytes:
    """Load HMAC secret key from SOAR_HMAC_KEY_FILE (0600 required) or SOAR_HMAC_KEY.

    Fail-closed: raises if permissions are not 0600, file is missing/empty,
    or neither environment variable is set. Never logs key material.
    """
    key_file = os.environ.get("SOAR_HMAC_KEY_FILE", "").strip()
    if key_file:
        path = Path(key_file)
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("HMAC key path is not a regular file")
        mode = stat.S_IMODE(st.st_mode)
        if mode != 0o600:
            raise PermissionError(f"HMAC key file permissions must be 0600, got {oct(mode)}")
        raw = path.read_bytes().rstrip(b"\r\n")
        if not raw:
            raise ValueError("HMAC key file is empty")
        return raw

    env_key = os.environ.get("SOAR_HMAC_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8")

    raise RuntimeError("No HMAC key configured: set SOAR_HMAC_KEY_FILE or SOAR_HMAC_KEY")
