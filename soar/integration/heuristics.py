"""Zeek-based windowed heuristics (UC02 FTP 530 burst and UC05 S0 SYN flood)."""

from __future__ import annotations

import ipaddress
import math
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from soar.common.compat import UTC
from soar.common.crypto import canonical_json
from soar.common.db import connect, transaction
from soar.common.models import NormalizedAlert, OriginalRef
from soar.integration.dlq import DeadLetterQueue

_STATE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS heuristic_state (
    name TEXT PRIMARY KEY,
    value REAL NOT NULL
)
"""

_WINDOWS_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS heuristic_windows (
    rule TEXT NOT NULL,
    orig_h TEXT NOT NULL,
    resp_h TEXT NOT NULL,
    resp_p INTEGER NOT NULL,
    window_start INTEGER NOT NULL,
    window_end INTEGER NOT NULL,
    count INTEGER NOT NULL,
    first_uid TEXT NOT NULL,
    first_ts REAL NOT NULL,
    last_ts REAL NOT NULL,
    closed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (rule, orig_h, resp_h, resp_p, window_start)
)
"""

_RULE_FTP_530 = "ftp_530"
_RULE_FTP_CONN = "ftp_conn"
_RULE_CONN_S0 = "conn_s0"
_SHORT_FTP_MAX_DURATION_SECONDS = 10.0
_RULE_TO_LOG: dict[str, str] = {
    _RULE_FTP_530: "ftp",
    _RULE_FTP_CONN: "conn",
    _RULE_CONN_S0: "conn",
}


@contextmanager
def _maybe_transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    if conn.in_transaction:
        yield conn
    else:
        with transaction(conn):
            yield conn


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        val = float(value)
    except (TypeError, ValueError):
        return None
    return val if math.isfinite(val) else None


def _valid_ip(value: Any) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _to_epoch(value: datetime | float | int) -> float:
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
        return dt.astimezone(UTC).timestamp()
    return float(value)


class ZeekHeuristics:
    """Stateful windowed heuristic detector over normalized Zeek records."""

    def __init__(
        self,
        db: str | Path | sqlite3.Connection,
        ftp_window_seconds: int = 60,
        ftp_530_threshold: int = 10,
        s0_window_seconds: int = 10,
        s0_threshold: int = 100,
        late_window_seconds: int = 120,
        dlq: DeadLetterQueue | None = None,
        ftp_conn_threshold: int = 10,
    ) -> None:
        if isinstance(db, sqlite3.Connection):
            self._conn = db
            self._owns_conn = False
        else:
            self._conn = connect(db)
            self._owns_conn = True
        self._ftp_window_seconds = ftp_window_seconds
        self._ftp_530_threshold = ftp_530_threshold
        self._ftp_conn_threshold = ftp_conn_threshold
        self._s0_window_seconds = s0_window_seconds
        self._s0_threshold = s0_threshold
        self._late_window_seconds = late_window_seconds
        self._dlq = dlq
        with _maybe_transaction(self._conn):
            self._conn.execute(_STATE_SCHEMA_SQL)
            self._conn.execute(_WINDOWS_SCHEMA_SQL)

    @property
    def conn(self) -> sqlite3.Connection:
        """Expose underlying SQLite connection for co-located transactions."""
        return self._conn

    def _update_watermark(self, log_name: str, ts: float) -> float:
        state_key = f"watermark:{log_name}"
        row = self._conn.execute(
            "SELECT value FROM heuristic_state WHERE name = ?",
            (state_key,),
        ).fetchone()
        current = float(row["value"]) if row is not None else ts
        new_wm = max(current, ts)
        self._conn.execute(
            """
            INSERT INTO heuristic_state (name, value)
            VALUES (?, ?)
            ON CONFLICT(name) DO UPDATE SET value = MAX(heuristic_state.value, excluded.value)
            """,
            (state_key, new_wm),
        )
        return new_wm

    def _increment_window(
        self,
        rule: str,
        orig_h: str,
        resp_h: str,
        resp_p: int,
        ts: float,
        uid: str,
        window_seconds: int,
    ) -> None:
        win_start = int(math.floor(ts / window_seconds) * window_seconds)
        win_end = win_start + window_seconds
        row = self._conn.execute(
            """
            SELECT count, first_uid, first_ts, last_ts, closed
            FROM heuristic_windows
            WHERE rule = ? AND orig_h = ? AND resp_h = ? AND resp_p = ? AND window_start = ?
            """,
            (rule, orig_h, resp_h, resp_p, win_start),
        ).fetchone()

        if row is None:
            self._conn.execute(
                """
                INSERT INTO heuristic_windows
                    (rule, orig_h, resp_h, resp_p, window_start, window_end,
                     count, first_uid, first_ts, last_ts, closed)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, 0)
                """,
                (rule, orig_h, resp_h, resp_p, win_start, win_end, uid, ts, ts),
            )
            return

        if int(row["closed"]) != 0:
            return

        new_count = int(row["count"]) + 1
        first_ts = float(row["first_ts"])
        first_uid = str(row["first_uid"])
        if ts < first_ts or (not first_uid and uid):
            if ts < first_ts:
                first_ts = ts
                if uid:
                    first_uid = uid
            elif not first_uid:
                first_uid = uid
        last_ts = max(float(row["last_ts"]), ts)
        self._conn.execute(
            """
            UPDATE heuristic_windows
            SET count = ?, first_uid = ?, first_ts = ?, last_ts = ?
            WHERE rule = ? AND orig_h = ? AND resp_h = ? AND resp_p = ? AND window_start = ?
            """,
            (new_count, first_uid, first_ts, last_ts, rule, orig_h, resp_h, resp_p, win_start),
        )

    def add_record(
        self,
        rec: dict[str, Any],
        *,
        dlq: DeadLetterQueue | None = None,
        path: str = "",
    ) -> None:
        """Record a normalized Zeek event into heuristic windows and advance per-log watermark."""
        ts = float(rec["ts"])
        raw_log = str(rec.get("log", ""))
        log_name = raw_log[:-4] if raw_log.endswith(".log") else raw_log
        raw_orig_h = rec.get("id.orig_h")
        raw_resp_h = rec.get("id.resp_h")
        resp_p = _as_int(rec.get("id.resp_p"))
        uid = str(rec.get("uid") or "")

        orig_ip = _valid_ip(raw_orig_h)
        resp_ip = _valid_ip(raw_resp_h)
        has_bad_orig = raw_orig_h is not None and str(raw_orig_h).strip() != "" and orig_ip is None
        has_bad_resp = raw_resp_h is not None and str(raw_resp_h).strip() != "" and resp_ip is None
        if has_bad_orig or has_bad_resp:
            target_dlq = dlq if dlq is not None else self._dlq
            if target_dlq is not None:
                stream = f"zeek:{log_name}.log" if log_name else "zeek"
                dlq_path = path or (f"{log_name}.log" if log_name else "zeek")
                target_dlq.write(
                    stream,
                    dlq_path,
                    0,
                    f"invalid IP in zeek record: orig_h={raw_orig_h!r}, resp_h={raw_resp_h!r}",
                    canonical_json(rec),
                )
            return

        with _maybe_transaction(self._conn):
            if log_name:
                self._update_watermark(log_name, ts)
            if orig_ip is None or resp_ip is None or resp_p is None:
                return
            if log_name == "ftp" and _as_int(rec.get("reply_code")) == 530:
                self._increment_window(
                    _RULE_FTP_530,
                    orig_ip,
                    resp_ip,
                    resp_p,
                    ts,
                    uid,
                    self._ftp_window_seconds,
                )
            if log_name == "conn":
                if rec.get("conn_state") == "S0":
                    self._increment_window(
                        _RULE_CONN_S0,
                        orig_ip,
                        resp_ip,
                        resp_p,
                        ts,
                        uid,
                        self._s0_window_seconds,
                    )
                dur = _as_float(rec.get("duration"))
                if resp_p == 21 and (dur is None or dur <= _SHORT_FTP_MAX_DURATION_SECONDS):
                    self._increment_window(
                        _RULE_FTP_CONN,
                        orig_ip,
                        resp_ip,
                        resp_p,
                        ts,
                        uid,
                        self._ftp_window_seconds,
                    )

    def flush_closed(self, now: datetime | float | None = None) -> list[NormalizedAlert]:
        """Close windows past per-log watermark or wall-clock *now* + late_window_seconds."""
        now_epoch = datetime.now(UTC).timestamp() if now is None else _to_epoch(now)
        alerts: list[NormalizedAlert] = []
        with _maybe_transaction(self._conn):
            wm_rows = self._conn.execute(
                "SELECT name, value FROM heuristic_state WHERE name LIKE 'watermark:%'"
            ).fetchall()
            watermarks: dict[str, float] = {
                str(r["name"]): float(r["value"]) for r in wm_rows
            }

            rows = self._conn.execute(
                """
                SELECT rule, orig_h, resp_h, resp_p, window_start, window_end,
                       count, first_uid, first_ts, last_ts
                FROM heuristic_windows
                WHERE closed = 0
                ORDER BY window_start ASC, rule ASC, orig_h ASC, resp_h ASC, resp_p ASC
                """
            ).fetchall()

            for row in rows:
                rule = str(row["rule"])
                orig_h = str(row["orig_h"])
                resp_h = str(row["resp_h"])
                resp_p = int(row["resp_p"])
                win_start = int(row["window_start"])
                win_end = int(row["window_end"])
                count = int(row["count"])
                first_uid = str(row["first_uid"])
                first_ts = float(row["first_ts"])

                log_name = _RULE_TO_LOG.get(rule, "")
                wm = watermarks.get(f"watermark:{log_name}")
                effective_time = max(now_epoch, wm) if wm is not None else now_epoch
                if effective_time <= win_end + self._late_window_seconds:
                    continue

                self._conn.execute(
                    """
                    UPDATE heuristic_windows
                    SET closed = 1
                    WHERE rule = ? AND orig_h = ? AND resp_h = ? AND resp_p = ? AND window_start = ?
                    """,
                    (rule, orig_h, resp_h, resp_p, win_start),
                )

                if rule == _RULE_FTP_530 and count >= self._ftp_530_threshold:
                    signature = "SOAR zeek-heuristic: repeated FTP 530 login failures"
                    log_file = "ftp.log"
                    sid_or_uid = f"heuristic:ftp_530:{first_uid}"
                elif rule == _RULE_FTP_CONN and count >= self._ftp_conn_threshold:
                    signature = "SOAR zeek-heuristic: many short FTP connections"
                    log_file = "conn.log"
                    sid_or_uid = f"heuristic:ftp_conn:{first_uid}"
                elif rule == _RULE_CONN_S0 and count >= self._s0_threshold:
                    signature = "SOAR zeek-heuristic: SYN flood (S0) single source"
                    log_file = "conn.log"
                    sid_or_uid = f"heuristic:conn_s0:{first_uid}"
                else:
                    continue

                excerpt = canonical_json(
                    {
                        "rule": rule,
                        "orig_h": orig_h,
                        "resp_h": resp_h,
                        "resp_p": resp_p,
                        "count": count,
                        "window_start": win_start,
                        "window_end": win_end,
                    }
                )
                try:
                    # model_validate: same pydantic validation as the constructor; IP fields arrive as str
                    alert = NormalizedAlert.model_validate(
                        {
                            "source": "zeek",
                            "original_ref": OriginalRef(sid_or_uid=sid_or_uid, index_or_file=log_file),
                            "event_time": datetime.fromtimestamp(first_ts, tz=UTC),
                            "src_ip": orig_h,
                            "dst_ip": resp_h,
                            "src_port": None,
                            "dst_port": resp_p,
                            "protocol": "tcp",
                            "signature": signature,
                            "severity_raw": None,
                            "related_logs": [f"{log_file}:{first_uid}"] if first_uid else [],
                            "raw_excerpt": excerpt[:4096],
                            "community_id": None,
                            "flow_id": None,
                            "attacker_ip": orig_h,
                            "victim_ip": resp_h,
                            "victim_port": resp_p,
                            "direction_basis": "zeek_conn_orig_h",
                        }
                    )
                except (ValidationError, ValueError) as exc:
                    if self._dlq is not None:
                        self._dlq.write(f"zeek:{log_file}", log_file, 0, f"heuristic invalid alert: {exc}", excerpt)
                    continue
                alerts.append(alert)
        return alerts

    def ingest(
        self,
        rec: dict[str, Any],
        now: datetime | float | None = None,
    ) -> list[NormalizedAlert]:
        """Convenience method to record one Zeek event and flush any newly closed windows."""
        self.add_record(rec)
        return self.flush_closed(now=now)

    def close(self) -> None:
        """Close the SQLite connection if owned by this heuristic engine."""
        if self._owns_conn:
            self._conn.close()
