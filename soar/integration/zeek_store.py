"""SQLite store for recent normalized Zeek records used by evidence collection."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from soar.common.compat import UTC
from soar.common.crypto import canonical_json
from soar.common.db import connect, transaction

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS zeek_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    log TEXT NOT NULL,
    uid TEXT,
    ts REAL NOT NULL,
    orig_h TEXT,
    resp_h TEXT,
    resp_p INTEGER,
    community_id TEXT,
    json TEXT NOT NULL
)
"""

_INDEX_QUERY_SQL = (
    "CREATE INDEX IF NOT EXISTS idx_zeek_records_query ON zeek_records (log, ts, orig_h, resp_h, resp_p)"
)
_INDEX_COMM_SQL = "CREATE INDEX IF NOT EXISTS idx_zeek_records_comm ON zeek_records (community_id)"


def _to_epoch(value: float | datetime) -> float:
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
        return dt.astimezone(UTC).timestamp()
    return float(value)


def _norm_log(log: str) -> str:
    return log[:-4] if log.endswith(".log") else log


class ZeekStore:
    """Persistent SQLite storage and query layer for normalized Zeek records."""

    def __init__(self, db: str | Path | sqlite3.Connection) -> None:
        if isinstance(db, sqlite3.Connection):
            self._conn = db
            self._owns_conn = False
        else:
            self._conn = connect(db)
            self._owns_conn = True
        with transaction(self._conn):
            self._conn.execute(_SCHEMA_SQL)
            self._conn.execute(_INDEX_QUERY_SQL)
            self._conn.execute(_INDEX_COMM_SQL)

    def add(self, record: dict[str, Any]) -> None:
        """Persist a single normalized Zeek record."""
        self.add_many([record])

    def add_many(self, records: Sequence[dict[str, Any]]) -> None:
        """Persist multiple normalized Zeek records inside a single transaction."""
        if not records:
            return
        rows: list[tuple[str, str | None, float, str | None, str | None, int | None, str | None, str]] = []
        for rec in records:
            clean = dict(rec)
            clean.pop("password", None)
            log_name = _norm_log(str(clean["log"]))
            uid_val = clean.get("uid")
            orig_h = clean.get("id.orig_h")
            resp_h = clean.get("id.resp_h")
            resp_p_raw = clean.get("id.resp_p")
            resp_p = int(resp_p_raw) if resp_p_raw is not None else None
            comm_id = clean.get("community_id")
            rows.append(
                (
                    log_name,
                    str(uid_val) if uid_val is not None else None,
                    float(clean["ts"]),
                    str(orig_h) if orig_h is not None else None,
                    str(resp_h) if resp_h is not None else None,
                    resp_p,
                    str(comm_id) if comm_id is not None else None,
                    canonical_json(clean),
                )
            )
        with transaction(self._conn):
            self._conn.executemany(
                """
                INSERT INTO zeek_records (log, uid, ts, orig_h, resp_h, resp_p, community_id, json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )

    def query(
        self,
        log: str,
        orig_h: str | None = None,
        resp_h: str | None = None,
        resp_p: int | None = None,
        t_from: float | datetime | None = None,
        t_to: float | datetime | None = None,
        limit: int = 50,
    ) -> tuple[list[dict[str, Any]], int]:
        """Query records by log type, endpoints, and time bounds; return (rows, count_total)."""
        clauses = ["log = ?"]
        params: list[Any] = [_norm_log(log)]
        if orig_h is not None:
            clauses.append("orig_h = ?")
            params.append(orig_h)
        if resp_h is not None:
            clauses.append("resp_h = ?")
            params.append(resp_h)
        if resp_p is not None:
            clauses.append("resp_p = ?")
            params.append(resp_p)
        if t_from is not None:
            clauses.append("ts >= ?")
            params.append(_to_epoch(t_from))
        if t_to is not None:
            clauses.append("ts <= ?")
            params.append(_to_epoch(t_to))

        where_sql = " AND ".join(clauses)
        count_row = self._conn.execute(
            f"SELECT COUNT(*) AS cnt FROM zeek_records WHERE {where_sql}",
            params,
        ).fetchone()
        count_total = int(count_row["cnt"]) if count_row is not None else 0

        if limit <= 0:
            return ([], count_total)

        data_rows = self._conn.execute(
            f"SELECT json FROM zeek_records WHERE {where_sql} ORDER BY ts ASC, id ASC LIMIT ?",
            [*params, limit],
        ).fetchall()
        items = [json.loads(str(row["json"])) for row in data_rows]
        return (items, count_total)

    def query_by_community_id(
        self,
        community_id: str,
        log: str | None = "conn",
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Query Zeek records matching *community_id*, optionally filtered by *log* type."""
        if limit <= 0:
            return []
        clauses = ["community_id = ?"]
        params: list[Any] = [community_id]
        if log is not None:
            clauses.append("log = ?")
            params.append(_norm_log(log))
        where_sql = " AND ".join(clauses)
        data_rows = self._conn.execute(
            f"SELECT json FROM zeek_records WHERE {where_sql} ORDER BY ts ASC, id ASC LIMIT ?",
            [*params, limit],
        ).fetchall()
        return [json.loads(str(row["json"])) for row in data_rows]

    def prune(self, older_than: float | datetime) -> int:
        """Delete Zeek records older than *older_than* and return the deleted row count."""
        cutoff = _to_epoch(older_than)
        with transaction(self._conn):
            cur = self._conn.execute("DELETE FROM zeek_records WHERE ts < ?", (cutoff,))
            return cur.rowcount

    def close(self) -> None:
        """Close the SQLite connection if owned by this store."""
        if self._owns_conn:
            self._conn.close()
