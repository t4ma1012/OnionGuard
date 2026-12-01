"""Structured JSON logging with secret-key redaction via structlog."""

from __future__ import annotations

import logging
from collections.abc import MutableMapping
from typing import Any

import structlog

_SENSITIVE_SUBSTRINGS = (
    "key",
    "token",
    "secret",
    "password",
    "passwd",
    "authorization",
    "cookie",
    "credential",
)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return any(marker in lowered for marker in _SENSITIVE_SUBSTRINGS)


def _redact_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: "***" if _is_sensitive_key(str(k)) else _redact_value(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    return value


def _redact_secrets(
    _logger: Any,
    _method_name: str,
    event_dict: MutableMapping[str, Any],
) -> MutableMapping[str, Any]:
    for k in list(event_dict.keys()):
        if _is_sensitive_key(str(k)):
            event_dict[k] = "***"
        else:
            event_dict[k] = _redact_value(event_dict[k])
    return event_dict


def setup_logging(level: str = "INFO") -> None:
    """Configure structlog JSON logging with automatic redaction of secret fields."""
    numeric_level = logging.getLevelName(level.upper())
    if not isinstance(numeric_level, int):  # getLevelName returns a str for unknown names
        numeric_level = logging.INFO
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.stdlib.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            _redact_secrets,
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(numeric_level),
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=False,
    )
