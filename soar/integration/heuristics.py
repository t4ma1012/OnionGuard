"""Zeek-based windowed heuristics (UC02 FTP 530 burst and UC05 S0 SYN flood)."""

from __future__ import annotations

import math
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from soar.common.crypto import canonical_json
from soar.common.db import connect, transaction
from soar.common.models import NormalizedAlert, OriginalRef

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
_RULE_CONN_S0 = "conn_s0"


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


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
    ) -> None:
        if isinstance(db, sqlite3.Connection):
            self._conn = db
            self._owns_conn = False
        else:
            self._conn = connect(db)
            self._owns_conn = True
        self._ftp_window_seconds = ftp_window_seconds
        self._ftp_530_threshold = ftp_530_threshold
        self._s0_window_seconds = s0_window_seconds
        self._s0_threshold = s0_threshold
        self._late_window_seconds = late_window_seconds
        with transaction(self._conn):
            self._conn.execute(_STATE_SCHEMA_SQL)
            self._conn.execute(_WINDOWS_SCHEMA_SQL)

    def _update_watermark(self, ts: float) -> float:
        row = self._conn.execute(
            "SELECT value FROM heuristic_state WHERE name = 'watermark'"
        ).fetchone()
        current = float(row["value"]) if row is not None else ts
        new_wm = max(current, ts)
        self._conn.execute(
            """
            INSERT INTO heuristic_state (name, value)
            VALUES ('watermark', ?)
            ON CONFLICT(name) DO UPDATE SET value = MAX(heuristic_state.value, excluded.value)
            """,
            (new_wm,),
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

    def add_record(self, rec: dict[str, Any]) -> None:
        """Record a normalized Zeek event into heuristic windows and advance watermark."""
        ts = float(rec["ts"])
        log_name = str(rec.get("log", ""))
        orig_h = rec.get("id.orig_h")
        resp_h = rec.get("id.resp_h")
        resp_p = _as_int(rec.get("id.resp_p"))
        uid = str(rec.get("uid") or "")

        with transaction(self._conn):
            self._update_watermark(ts)
            if not orig_h or not resp_h or resp_p is None:
                return
            if log_name == "ftp" and _as_int(rec.get("reply_code")) == 530:
                self._increment_window(
                    _RULE_FTP_530,
                    str(orig_h),
                    str(resp_h),
                    resp_p,
                    ts,
                    uid,
                    self._ftp_window_seconds,
                )
            elif log_name == "conn" and rec.get("conn_state") == "S0":
                self._increment_window(
                    _RULE_CONN_S0,
                    str(orig_h),
                    str(resp_h),
                    resp_p,
                    ts,
                    uid,
                    self._s0_window_seconds,
                )

    def flush_closed(self) -> list[NormalizedAlert]:
        """Close windows whose watermark exceeded window_end + late_window_seconds and emit alerts."""
        alerts: list[NormalizedAlert] = []
        with transaction(self._conn):
            wm_row = self._conn.execute(
                "SELECT value FROM heuristic_state WHERE name = 'watermark'"
            ).fetchone()
            if wm_row is None:
                return []
            watermark = float(wm_row["value"])
            cutoff = watermark - self._late_window_seconds

            rows = self._conn.execute(
                """
                SELECT rule, orig_h, resp_h, resp_p, window_start, window_end,
                       count, first_uid, first_ts, last_ts
                FROM heuristic_windows
                WHERE closed = 0 AND window_end < ?
                ORDER BY window_start ASC, rule ASC, orig_h ASC, resp_h ASC, resp_p ASC
                """,
                (cutoff,),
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
                alerts.append(
                    NormalizedAlert(
                        source="zeek",
                        original_ref=OriginalRef(sid_or_uid=sid_or_uid, index_or_file=log_file),
                        event_time=datetime.fromtimestamp(first_ts, tz=UTC),
                        src_ip=orig_h,
                        dst_ip=resp_h,
                        src_port=None,
                        dst_port=resp_p,
                        protocol="tcp",
                        signature=signature,
                        severity_raw=None,
                        related_logs=[f"{log_file}:{first_uid}"] if first_uid else [],
                        raw_excerpt=excerpt[:4096],
                        community_id=None,
                        flow_id=None,
                    )
                )
        return alerts

    def ingest(self, rec: dict[str, Any]) -> list[NormalizedAlert]:
        """Convenience method to record one Zeek event and flush any newly closed windows."""
        self.add_record(rec)
        return self.flush_closed()

    def close(self) -> None:
        """Close the SQLite connection if owned by this heuristic engine."""
        if self._owns_conn:
            self._conn.close()
