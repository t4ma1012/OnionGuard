"""SQLite-backed persistent checkpoint store for log stream positions."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from soar.common.db import connect, transaction

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS checkpoints (
    stream TEXT PRIMARY KEY,
    path TEXT NOT NULL,
    file_id TEXT NOT NULL,
    offset INTEGER NOT NULL CHECK (offset >= 0),
    last_ts REAL,
    tail_hash TEXT
)
"""


@contextmanager
def _maybe_transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    if conn.in_transaction:
        yield conn
    else:
        with transaction(conn):
            yield conn


@dataclass(frozen=True)
class Checkpoint:
    """Persisted stream cursor storing path, file_id, byte offset, last_ts, and tail_hash."""

    stream: str
    path: str
    file_id: str
    offset: int
    last_ts: float | None = None
    tail_hash: str | None = None


class CheckpointStore:
    """Transactional checkpoint storage on SQLite."""

    def __init__(self, db: str | Path | sqlite3.Connection) -> None:
        if isinstance(db, sqlite3.Connection):
            self._conn = db
            self._owns_conn = False
        else:
            self._conn = connect(db)
            self._owns_conn = True
        with _maybe_transaction(self._conn):
            self._conn.execute(_SCHEMA_SQL)
            cols = {
                str(row["name"])
                for row in self._conn.execute("PRAGMA table_info(checkpoints)").fetchall()
            }
            if "tail_hash" not in cols:
                self._conn.execute("ALTER TABLE checkpoints ADD COLUMN tail_hash TEXT")

    @property
    def conn(self) -> sqlite3.Connection:
        """Expose underlying SQLite connection for co-located stores."""
        return self._conn

    def get(self, stream: str) -> Checkpoint | None:
        """Fetch the saved Checkpoint for *stream* inside a transaction."""
        with _maybe_transaction(self._conn):
            row = self._conn.execute(
                "SELECT stream, path, file_id, offset, last_ts, tail_hash FROM checkpoints WHERE stream = ?",
                (stream,),
            ).fetchone()
        if row is None:
            return None
        last_ts = row["last_ts"]
        tail_hash_val = row["tail_hash"]
        return Checkpoint(
            stream=str(row["stream"]),
            path=str(row["path"]),
            file_id=str(row["file_id"]),
            offset=int(row["offset"]),
            last_ts=float(last_ts) if last_ts is not None else None,
            tail_hash=str(tail_hash_val) if tail_hash_val is not None else None,
        )

    def set(
        self,
        stream: str,
        path: str,
        file_id: str,
        offset: int,
        last_ts: float | None = None,
        tail_hash: str | None = None,
    ) -> Checkpoint:
        """Persist checkpoint for *stream* inside a transaction after records are processed."""
        if offset < 0:
            raise ValueError("checkpoint offset must be >= 0")
        with _maybe_transaction(self._conn):
            self._conn.execute(
                """
                INSERT INTO checkpoints (stream, path, file_id, offset, last_ts, tail_hash)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(stream) DO UPDATE SET
                    path = excluded.path,
                    file_id = excluded.file_id,
                    offset = excluded.offset,
                    last_ts = excluded.last_ts,
                    tail_hash = excluded.tail_hash
                """,
                (stream, path, file_id, offset, last_ts, tail_hash),
            )
        return Checkpoint(
            stream=stream,
            path=path,
            file_id=file_id,
            offset=offset,
            last_ts=last_ts,
            tail_hash=tail_hash,
        )

    def close(self) -> None:
        """Close the SQLite connection if owned by this store."""
        if self._owns_conn:
            self._conn.close()
