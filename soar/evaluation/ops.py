"""Operational metrics of spec §14.2 read from a service audit log (a copy of the real one on VM5, or a test log).

- end-to-end latency alert -> first Telegram message (from the alert's event_time and from bundle_built);
- approval workflow: requests, approvals, rejections, analyst agreement rate;
- safety: executions without a prior accepted approval for the same action (must be 0), audit chain validity.

Values are only as real as the audit file: a log written by tests gives a pipeline check, not lab numbers.
"""

from __future__ import annotations

import statistics
from datetime import datetime
from pathlib import Path
from typing import Any

from soar.common.audit import segments, verify_chain
from soar.evaluation.metrics import M, rate
from soar.evaluation.store import read_jsonl

DELIVERED = "telegram_delivered"


def _ts(e: dict[str, Any]) -> datetime:
    return datetime.fromisoformat(str(e["ts"]))


def _latency(name: str, values: list[float], source: str, note: str) -> list[M]:
    if not values:
        return [M(name, "service", None, 0, source, f"PENDING: {note}")]
    v = sorted(values)
    p90 = v[min(len(v) - 1, int(0.9 * len(v)))]  # shortcut: nearest-rank p90, fine for tens of alerts
    return [
        M(f"{name}_median_s", "service", round(statistics.median(v), 3), len(v), source, note),
        M(f"{name}_p90_s", "service", round(p90, 3), len(v), source, note),
        M(f"{name}_max_s", "service", round(v[-1], 3), len(v), source, note),
    ]


def ops_metrics(audit: Path, source: str = "audit") -> list[M]:
    events = [e for part in [*segments(audit), audit] if part.exists() for e in read_jsonl(part)]
    ok, _, why = verify_chain(audit)
    built: dict[str, dict[str, Any]] = {}  # bundle_id and alert_id -> bundle_built event
    alert_of_action: dict[str, str] = {}
    first_sent: dict[str, datetime] = {}
    approved: set[str] = set()
    approvals = rejections = violations = 0
    for e in events:
        d, ev = e.get("data") or {}, e.get("event")
        if ev == "bundle_built":
            built[str(d.get("bundle_id"))] = built[str(d.get("alert_id"))] = e
        elif ev == "action_pending":
            alert_of_action[str(d["action_id"])] = str(d["alert_id"])
        elif ev == DELIVERED and str(d.get("key")) not in first_sent:
            first_sent[str(d.get("key"))] = _ts(e)
        elif ev == "callback_accepted" and d.get("op") == "approve":
            approvals += 1
            approved.add(str(d.get("action_id")))
        elif ev == "callback_accepted" and d.get("op") == "reject":
            rejections += 1
        elif ev == "action_executing" and str(d.get("action_id")) not in approved:
            violations += 1
    from_alert: list[float] = []
    from_bundle: list[float] = []
    for key, sent in first_sent.items():
        ref = key.removeprefix("info:") if key.startswith("info:") else alert_of_action.get(key)
        b = built.get(ref or "")
        if b is None:
            continue  # notices, replies, alarms: not an alert message
        from_bundle.append((sent - _ts(b)).total_seconds())
        if b["data"].get("event_time"):
            from_alert.append((sent - datetime.fromisoformat(b["data"]["event_time"])).total_seconds())
    requests = len(alert_of_action)
    return [
        *_latency("e2e_alert_to_telegram", from_alert, source,
                  "alert event_time -> first Telegram message; includes the Zeek wait (zeek_delay_seconds)"),
        *_latency("bundle_to_telegram", from_bundle, source, "bundle_built -> first Telegram message (AI + bot)"),
        M("approval_requests", "service", requests, requests, source, "action_pending events"),
        M("analyst_approval_rate", "service", rate(approvals, requests), requests, source,
          f"approved {approvals}, rejected {rejections}; others expired or still open"),
        M("actions_executed_without_approval", "service", violations, len(approved), source,
          "must be 0: action_executing with no earlier accepted approve for that action"),
        M("audit_chain_valid", "service", int(ok), len(events), source, "verify_chain" if ok else f"BROKEN: {why}"),
    ]


def to_markdown(ms: list[M], audit: Path) -> str:
    lines = [f"# Ops metrics from `{audit}`", "",
             "Real only if this audit log comes from the lab; a test log is a pipeline check.", "",
             "| metric | value | n | source | note |", "|---|---|---|---|---|"]
    for m in ms:
        lines.append(f"| {m.metric} | {'PENDING' if m.value is None else m.value} | {m.n} | {m.source} | {m.note} |")
    return "\n".join(lines) + "\n"
