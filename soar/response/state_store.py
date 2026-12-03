"""Durable Action State Store (spec §10.3b): SQLite, WAL + synchronous=FULL, guarded transitions."""

from __future__ import annotations

import secrets
import sqlite3
from collections.abc import Callable, Collection
from datetime import datetime, timedelta
from typing import Any

from soar.common.compat import UTC
from soar.common.db import transaction
from soar.common.models import ActionRecord, ActionState, UtcDatetime

# An attacker/target pair with an action in one of these states never gets a second one.
OPEN_STATES = (
    ActionState.PENDING,
    ActionState.APPROVED,
    ActionState.EXECUTING,
    ActionState.ACTIVE,
    ActionState.NEEDS_REVIEW,
)


class StoredAction(ActionRecord):
    """ActionRecord plus what approval, execution and reconciliation need to survive a restart."""

    policy_id: str
    approver_min_role: str
    duration_minutes: int
    nonce: str
    approval_expires_at: UtcDatetime
    created_at: UtcDatetime
    dry_run: bool = True
    rollback_attempts: int = 0
    next_retry_at: UtcDatetime | None = None


_COLUMNS = tuple(StoredAction.model_fields)
_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS actions ("
    + ", ".join(f"{c} TEXT PRIMARY KEY" if c == "action_id" else c for c in _COLUMNS)
    + ")"
)


def utcnow() -> datetime:
    return datetime.now(UTC)


class ActionStore:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        conn.execute(_SCHEMA)

    def get(self, action_id: str) -> StoredAction | None:
        row = self.conn.execute("SELECT * FROM actions WHERE action_id = ?", (action_id,)).fetchone()
        return None if row is None else StoredAction.model_validate({c: row[c] for c in _COLUMNS})

    def list(self, *states: ActionState) -> list[StoredAction]:
        marks = ",".join("?" * len(states))
        sql = f"SELECT action_id FROM actions WHERE state IN ({marks}) ORDER BY created_at, action_id"
        ids = [str(r[0]) for r in self.conn.execute(sql, [s.value for s in states]).fetchall()]
        return [a for a in map(self.get, ids) if a is not None]

    def create_pending(
        self,
        *,
        target_host_id: str,
        management_ip: str,
        lab_ip: str,
        block_src_ip: str,
        evidence_bundle_id: str,
        policy_id: str,
        approver_min_role: str,
        duration_minutes: int,
        approval_ttl: timedelta,
        now: datetime | None = None,
        dry_run: bool = True,
        link: Callable[[str], object] | None = None,
    ) -> tuple[StoredAction, bool]:
        """Return ``(action, created)``; an open action for the same target and attacker is reused.

        ``link(action_id)`` runs inside the same transaction, so a power cut keeps both writes or neither.
        """
        now = now or utcnow()
        action = StoredAction.model_validate(
            {
                "action_id": f"ACT-{now:%Y%m%d}-{secrets.token_hex(4)}",
                "target_host_id": target_host_id,
                "management_ip": management_ip,
                "lab_ip": lab_ip,
                "block_src_ip": block_src_ip,
                "evidence_bundle_id": evidence_bundle_id,
                "policy_id": policy_id,
                "approver_min_role": approver_min_role,
                "duration_minutes": duration_minutes,
                "nonce": secrets.token_hex(16),
                "approval_expires_at": now + approval_ttl,
                "created_at": now,
                "dry_run": dry_run,
            }
        )
        values = action.model_dump(mode="json")
        with transaction(self.conn):
            marks = ",".join("?" * len(OPEN_STATES))
            rows = self.conn.execute(
                f"SELECT action_id, state, approval_expires_at FROM actions "
                f"WHERE target_host_id = ? AND block_src_ip = ? AND state IN ({marks})",
                [target_host_id, str(action.block_src_ip), *(s.value for s in OPEN_STATES)],
            ).fetchall()
            for row in rows:
                existing = self.get(str(row["action_id"]))
                assert existing is not None
                if existing.state == ActionState.PENDING and now >= existing.approval_expires_at:
                    self._write(existing.action_id, {"state": ActionState.EXPIRED})
                    continue
                if link is not None:
                    link(existing.action_id)
                return existing, False
            self.conn.execute(
                f"INSERT INTO actions ({','.join(_COLUMNS)}) VALUES ({','.join('?' * len(_COLUMNS))})",
                [values[c] for c in _COLUMNS],
            )
            if link is not None:
                link(action.action_id)
        return action, True

    def _write(self, action_id: str, changes: dict[str, Any]) -> StoredAction:
        """Validate the whole record before writing. Caller holds the transaction."""
        current = self.get(action_id)
        if current is None:
            raise KeyError(action_id)
        updated = StoredAction.model_validate({**current.model_dump(), **changes})
        values = updated.model_dump(mode="json")
        sets = ",".join(f"{c} = ?" for c in changes)
        self.conn.execute(f"UPDATE actions SET {sets} WHERE action_id = ?", [*(values[c] for c in changes), action_id])
        return updated

    def transition_in_txn(
        self, action_id: str, from_states: Collection[ActionState], changes: dict[str, Any]
    ) -> StoredAction | None:
        """Apply *changes* only if the action is still in one of *from_states* (caller holds the transaction)."""
        current = self.get(action_id)
        if current is None or current.state not in from_states:
            return None
        return self._write(action_id, changes)

    def transition(self, action_id: str, *from_states: ActionState, **changes: Any) -> StoredAction | None:
        with transaction(self.conn):
            return self.transition_in_txn(action_id, from_states, changes)
