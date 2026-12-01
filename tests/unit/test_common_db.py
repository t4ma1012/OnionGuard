"""Unit tests for soar.common.db."""

from __future__ import annotations

from pathlib import Path

import pytest

from soar.common.db import connect, transaction


def test_connect_sets_wal_full_and_foreign_keys(tmp_path: Path) -> None:
    db_path = tmp_path / "nested" / "soar.db"
    conn = connect(db_path)
    try:
        journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        synchronous = conn.execute("PRAGMA synchronous;").fetchone()[0]
        foreign_keys = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        assert str(journal_mode).lower() == "wal"
        assert int(synchronous) == 2
        assert int(foreign_keys) == 1
    finally:
        conn.close()


def test_transaction_commit_and_rollback(tmp_path: Path) -> None:
    conn = connect(tmp_path / "tx.db")
    try:
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")

        with transaction(conn):
            conn.execute("INSERT INTO items (id, name) VALUES (1, 'committed')")

        with pytest.raises(RuntimeError, match="abort"), transaction(conn):
            conn.execute("INSERT INTO items (id, name) VALUES (2, 'rolled_back')")
            raise RuntimeError("abort")

        rows = conn.execute("SELECT id, name FROM items ORDER BY id").fetchall()
        assert [(int(r["id"]), str(r["name"])) for r in rows] == [(1, "committed")]
    finally:
        conn.close()
