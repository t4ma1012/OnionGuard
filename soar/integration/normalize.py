"""Normalization and parsing helpers for Suricata EVE and Zeek JSON logs."""

from __future__ import annotations

import json
import math
from datetime import datetime
from typing import Any

from soar.ai.redact import redact_text
from soar.common.compat import UTC, fromisoformat
from soar.common.config import Settings
from soar.common.crypto import canonical_json
from soar.common.models import NormalizedAlert, OriginalRef
from soar.integration.direction import resolve_static

_DEFAULT_SETTINGS = Settings(
    so_host="10.10.1.2",
    so_user="soar-reader",
    ssh_key_path="/etc/soar/keys/soar_reader",
)

_ZEEK_LOG_FIELDS: dict[str, tuple[str, ...]] = {
    "conn": ("proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state", "history"),
    "ftp": ("user", "command", "arg", "reply_code", "reply_msg"),
    "http": (
        "method",
        "host",
        "uri",
        "user_agent",
        "status_code",
        "request_body_len",
        "response_body_len",
    ),
    "files": ("fuid", "mime_type", "filename", "total_bytes", "md5", "sha1", "is_orig"),
    "dns": ("query", "qtype_name", "rcode_name", "answers"),
}


def _parse_port(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    return int(value)


def _parse_iso_utc(raw_ts: Any) -> datetime:
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        raise ValueError(f"Invalid ISO8601 timestamp: {raw_ts!r}")
    dt = fromisoformat(raw_ts.strip())
    if dt.tzinfo is None or dt.utcoffset() is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def parse_zeek_ts(ts_val: Any) -> float:
    """Parse a Zeek timestamp represented as epoch float/int or ISO8601 string."""
    if isinstance(ts_val, int | float) and not isinstance(ts_val, bool):
        val = float(ts_val)
        if not math.isfinite(val):
            raise ValueError(f"Non-finite Zeek timestamp: {ts_val!r}")
        return val
    if isinstance(ts_val, str):
        text = ts_val.strip()
        if not text:
            raise ValueError("Empty Zeek timestamp")
        try:
            val = float(text)
            if not math.isfinite(val):
                raise ValueError(f"Non-finite Zeek timestamp: {ts_val!r}")
            return val
        except ValueError:
            dt = _parse_iso_utc(text)
            return dt.timestamp()
    raise ValueError(f"Unsupported Zeek timestamp type: {ts_val!r}")


def suricata_alert_to_normalized(
    rec: dict[str, Any],
    file: str,
    settings: Settings | None = None,
) -> NormalizedAlert | None:
    """Convert a Suricata EVE record to NormalizedAlert if event_type == 'alert', else None."""
    if rec.get("event_type") != "alert":
        return None

    alert_obj = rec.get("alert")
    if not isinstance(alert_obj, dict):
        raise ValueError("Suricata alert record missing 'alert' object")

    signature = alert_obj.get("signature")
    if not isinstance(signature, str) or not signature:
        raise ValueError("Suricata alert missing 'alert.signature'")

    sig_id = alert_obj.get("signature_id")
    if sig_id is None or isinstance(sig_id, bool):
        raise ValueError("Suricata alert missing 'alert.signature_id'")

    proto = rec.get("proto")
    if not isinstance(proto, str) or not proto.strip():
        raise ValueError("Suricata alert missing 'proto'")

    event_time = _parse_iso_utc(rec.get("timestamp"))
    src_ip = rec.get("src_ip")
    dest_ip = rec.get("dest_ip")
    if src_ip is None or dest_ip is None:
        raise ValueError("Suricata alert missing 'src_ip' or 'dest_ip'")

    src_port = _parse_port(rec.get("src_port"))
    dest_port = _parse_port(rec.get("dest_port"))
    severity = alert_obj.get("severity")
    flow_id = rec.get("flow_id")
    community_id = rec.get("community_id")
    redacted_excerpt, _ = redact_text(canonical_json(rec))

    alert = NormalizedAlert(
        source="suricata",
        original_ref=OriginalRef(sid_or_uid=str(sig_id), index_or_file=file),
        event_time=event_time,
        src_ip=src_ip,
        dst_ip=dest_ip,
        src_port=src_port,
        dst_port=dest_port,
        protocol=proto.strip().lower(),
        signature=signature,
        severity_raw=str(severity) if severity is not None else None,
        raw_excerpt=redacted_excerpt[:4096],
        community_id=str(community_id) if community_id is not None else None,
        flow_id=str(flow_id) if flow_id is not None else None,
    )
    return resolve_static(alert, settings if settings is not None else _DEFAULT_SETTINGS)


def parse_zeek_line(line: str | bytes) -> dict[str, Any] | None:
    """Parse a single Zeek JSON log line, ignoring blank and '#' comment lines.

    Raises ValueError for non-JSON lines (e.g., TSV format) so callers can send them to DLQ.
    """
    text = line.decode("utf-8", errors="strict") if isinstance(line, bytes) else line
    stripped = text.strip()
    if not stripped or stripped.startswith("#"):
        return None
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Zeek line is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Zeek line JSON must be an object")
    if "ts" not in parsed:
        raise ValueError("Zeek record missing 'ts'")
    parsed["ts"] = parse_zeek_ts(parsed["ts"])
    return parsed


def _get_endpoint(rec: dict[str, Any], flat_key: str, nested_key: str) -> Any:
    if flat_key in rec:
        return rec[flat_key]
    nested = rec.get("id")
    if isinstance(nested, dict):
        return nested.get(nested_key)
    return None


def zeek_record(log_type: str, rec: dict[str, Any]) -> dict[str, Any]:
    """Extract a minimal allowlisted Zeek record dict, always stripping ftp 'password'."""
    log_name = log_type[:-4] if log_type.endswith(".log") else log_type
    orig_p = _get_endpoint(rec, "id.orig_p", "orig_p")
    resp_p = _get_endpoint(rec, "id.resp_p", "resp_p")
    out: dict[str, Any] = {
        "log": log_name,
        "uid": rec.get("uid"),
        "ts": parse_zeek_ts(rec["ts"]),
        "id.orig_h": _get_endpoint(rec, "id.orig_h", "orig_h"),
        "id.orig_p": None if isinstance(orig_p, bool) else orig_p,
        "id.resp_h": _get_endpoint(rec, "id.resp_h", "resp_h"),
        "id.resp_p": None if isinstance(resp_p, bool) else resp_p,
    }
    if rec.get("community_id") is not None:
        out["community_id"] = rec["community_id"]

    allowed_fields = _ZEEK_LOG_FIELDS.get(log_name, ())
    for field in allowed_fields:
        if field in rec:
            out[field] = rec[field]

    # Defense-in-depth data minimization: never retain FTP password field.
    out.pop("password", None)
    return out
