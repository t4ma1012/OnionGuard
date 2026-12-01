"""Data minimization and redaction before sending EvidenceBundles across NIC-EGRESS."""

from __future__ import annotations

from typing import Any

_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "password",
    "passwd",
    "pass",
    "secret",
    "token",
    "cookie",
    "authorization",
    "api_key",
)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return any(tok in lowered for tok in _SENSITIVE_KEY_TOKENS)


def _redact_node(node: Any, *, drop_payload: bool) -> tuple[Any, int]:
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        count = 0
        is_ftp_pass = str(node.get("command", "")).upper() == "PASS"
        for k, v in node.items():
            key_str = str(k)
            if drop_payload and key_str == "data_b64":
                if v is not None:
                    out[k] = None
                    count += 1
                else:
                    out[k] = None
                continue
            if _is_sensitive_key(key_str):
                if v is not None and v != "[REDACTED]":
                    out[k] = "[REDACTED]"
                    count += 1
                else:
                    out[k] = v
                continue
            if is_ftp_pass and key_str == "arg":
                if v is not None and v != "[REDACTED]":
                    out[k] = "[REDACTED]"
                    count += 1
                else:
                    out[k] = v
                continue
            redacted_val, sub_count = _redact_node(v, drop_payload=drop_payload)
            out[k] = redacted_val
            count += sub_count
        return out, count

    if isinstance(node, list):
        out_list: list[Any] = []
        count = 0
        for item in node:
            redacted_item, sub_count = _redact_node(item, drop_payload=drop_payload)
            out_list.append(redacted_item)
            count += sub_count
        return out_list, count

    return node, 0


def redact_bundle(
    bundle_dict: dict[str, Any],
    drop_payload: bool = False,
) -> tuple[dict[str, Any], int]:
    """Return a redacted deep copy of *bundle_dict* and the count of redacted fields."""
    if not isinstance(bundle_dict, dict):
        raise TypeError("bundle_dict must be a dict")
    redacted, count = _redact_node(bundle_dict, drop_payload=drop_payload)
    assert isinstance(redacted, dict)
    return redacted, count
