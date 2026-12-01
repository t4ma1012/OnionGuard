"""Data minimization and redaction before sending EvidenceBundles across NIC-EGRESS."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

_SINGLE_KEY_TOKENS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "cookie",
        "authorization",
        "apikey",
    }
)

_JSON_SECRET_RE = re.compile(
    r'(?i)(["\'](?:password|passwd|passphrase|secret|token|cookie|authorization|api_key|apikey)["\']'
    r'\s*:\s*["\'])([^"\']+)(["\'])'
)
_QUERY_SECRET_RE = re.compile(
    r'(?i)((?:[?&]|(?<![a-z0-9_]))(?:password|passwd|pwd|token|api_key|apikey|secret)=)'
    r'([^&\s"\'<>#;\\]+)'
)
_AUTH_HEADER_RE = re.compile(
    r'(?i)(\bAuthorization\s*:\s*(?:(?:Bearer|Basic|Token)\s+)?)([^\s"\',;\\]+)'
)
_BEARER_RE = re.compile(r'(\bBearer[ \t]+)([A-Za-z0-9._\-~+/=]+)')
_BASIC_RE = re.compile(r'(\bBasic[ \t]+)([A-Za-z0-9+/=._-]{4,})')
_FTP_PASS_RE = re.compile(r'(\bPASS[ \t]+)([^\s"\'\\]+)')


def _is_sensitive_key(key: str) -> bool:
    camel_split = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
    parts = [p for p in re.split(r"[^a-z0-9]+", camel_split.lower()) if p]
    if any(part in _SINGLE_KEY_TOKENS for part in parts):
        return True
    return any(parts[i] == "api" and parts[i + 1] == "key" for i in range(len(parts) - 1))


def _sub_pattern(
    pattern: re.Pattern[str],
    text: str,
    *,
    has_suffix: bool = False,
) -> tuple[str, int]:
    count = 0

    def _replace(match: re.Match[str]) -> str:
        nonlocal count
        secret_val = match.group(2)
        if secret_val == "[REDACTED]":
            return match.group(0)
        count += 1
        suffix = match.group(3) if has_suffix else ""
        return f"{match.group(1)}[REDACTED]{suffix}"

    return pattern.sub(_replace, text), count


def redact_text(text: str) -> tuple[str, int]:
    """Redact inline credentials (URI query params, Auth headers, FTP PASS, JSON secrets)."""
    total = 0
    out = text
    patterns: tuple[tuple[re.Pattern[str], bool], ...] = (
        (_JSON_SECRET_RE, True),
        (_QUERY_SECRET_RE, False),
        (_AUTH_HEADER_RE, False),
        (_BEARER_RE, False),
        (_BASIC_RE, False),
        (_FTP_PASS_RE, False),
    )
    for pat, has_suffix in patterns:
        out, n = _sub_pattern(pat, out, has_suffix=has_suffix)
        total += n
    return out, total


def _redact_node(
    node: Any,
    *,
    drop_payload: bool,
    in_data: bool = False,
    text_redactor: Callable[[str], tuple[str, int]] = redact_text,
) -> tuple[Any, int]:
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
            if key_str == "raw_excerpt" and isinstance(v, str):
                redacted_str, sub_count = text_redactor(v)
                out[k] = redacted_str
                count += sub_count
                continue
            redacted_val, sub_count = _redact_node(
                v,
                drop_payload=drop_payload,
                in_data=in_data or key_str == "data",
                text_redactor=text_redactor,
            )
            out[k] = redacted_val
            count += sub_count
        return out, count

    if isinstance(node, list):
        out_list: list[Any] = []
        count = 0
        for item in node:
            redacted_item, sub_count = _redact_node(
                item,
                drop_payload=drop_payload,
                in_data=in_data,
                text_redactor=text_redactor,
            )
            out_list.append(redacted_item)
            count += sub_count
        return out_list, count

    if in_data and isinstance(node, str):
        return text_redactor(node)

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
