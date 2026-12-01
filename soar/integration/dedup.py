"""Event deduplication key builder and atomic SQLite DedupStore."""

from __future__ import annotations

import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path

from soar.common.crypto import canonical_json, sha256_hex
from soar.common.db import connect, transaction

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS seen (
    key TEXT PRIMARY KEY,
    seen_at REAL NOT NULL
)
"""

_INDEX_SQL = "CREATE INDEX IF NOT EXISTS idx_seen_at ON seen (seen_at)"


def _normalize_event_time(event_time: datetime | str | float | int) -> str:
    if isinstance(event_time, datetime):
        dt = event_time if event_time.tzinfo is not None else event_time.replace(tzinfo=UTC)
        return dt.astimezone(UTC).isoformat()
    if isinstance(event_time, int | float) and not isinstance(event_time, bool):
        return datetime.fromtimestamp(float(event_time), tz=UTC).isoformat()
    if isinstance(event_time, str):
        text = event_time.strip()
        try:
            dt = datetime.fromisoformat(text)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt.astimezone(UTC).isoformat()
        except ValueError:
            return text
    return str(event_time)


def dedup_key(
    source: str,
    sid_or_uid: str,
    event_time: datetime | str | float | int,
    flow_or_community_id: str | None,
) -> str:
    """Compute stable SHA-256 deduplication key from canonical JSON fields."""
    payload = [
        source,
        sid_or_uid,
        _normalize_event_time(event_time),
        flow_or_community_id if flow_or_community_id is not None else "",
    ]
    return sha256_hex(canonical_json(payload))


def _to_epoch(ts: float | datetime) -> float:
    if isinstance(ts, datetime):
        dt = ts if ts.tzinfo is not None else ts.replace(tzinfo=UTC)
        return dt.astimezone(UTC).timestamp()
    return float(ts)


class DedupStore:
    """Atomic SQLite store tracking seen deduplication keys."""

    def __init__(self, db: str | Path | sqlite3.Connection) -> None:
        if isinstance(db, sqlite3.Connection):
            self._conn = db
            self._owns_conn = False
        else:
            self._conn = connect(db)
            self._owns_conn = True
        with transaction(self._conn):
            self._conn.execute(_SCHEMA_SQL)
            self._conn.execute(_INDEX_SQL)

    def check_and_add(self, key: str, seen_at: float | datetime | None = None) -> bool:
        """Atomically record *key*; return True if new, False if already seen."""
        ts_val = time.time() if seen_at is None else _to_epoch(seen_at)
        with transaction(self._conn):
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO seen (key, seen_at) VALUES (?, ?)",
                (key, ts_val),
            )
            return cur.rowcount == 1

    def prune(self, older_than: float | datetime) -> int:
        """Delete seen entries with ``seen_at < older_than`` and return rows removed."""
        cutoff = _to_epoch(older_than)
        with transaction(self._conn):
            cur = self._conn.execute("DELETE FROM seen WHERE seen_at < ?", (cutoff,))
            return cur.rowcount

    def close(self) -> None:
        """Close the SQLite connection if owned by this store."""
        if self._owns_conn:
            self._conn.close()
