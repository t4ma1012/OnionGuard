"""Opaque callback tokens and the nine fail-closed checks of spec §9.3.

Check numbers: 1 user id, 2 private chat, 3 role, 4 action exists, 5 one-time nonce, 6 expiry,
7 action state, 8 replay, 9 idempotency. Identity (1-3) runs before replay/state so that a stranger
never learns anything about an action.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal

import yaml
from pydantic import Field

from soar.common.audit import AuditLog
from soar.common.crypto import sha256_hex
from soar.common.db import transaction
from soar.common.models import ActionState, StrictModel
from soar.response.state_store import ActionStore, StoredAction, utcnow

Role = Literal["viewer", "analyst", "senior_analyst"]
ROLE_RANK: dict[str, int] = {"viewer": 1, "analyst": 2, "senior_analyst": 3}
OPS = ("view_evidence", "view_ai", "approve", "reject", "more_context")
DECISION_OPS = frozenset({"approve", "reject"})
ROLLBACK_OP = "rollback"  # undo a mis-clicked approval: offered only while the action is active
ALL_OPS = (*OPS, ROLLBACK_OP)
# Close a needs_review: only on the alarm message that announces it, never in the alert thread.
RESOLVE_OP = "resolve_review"
RESOLVE_TTL = timedelta(hours=24)  # a review can wait for a night; an expired press gets a fresh button
# approve and rollback are not listed: their minimum role comes from the policy stored on the action.
_MIN_ROLE = {
    "view_evidence": "viewer", "view_ai": "viewer", "more_context": "analyst", "reject": "analyst",
    RESOLVE_OP: "senior_analyst",
}
_TOKEN_PREFIX = "cbk_"
_SCHEMA = """
CREATE TABLE IF NOT EXISTS callback_tokens (
    token TEXT PRIMARY KEY, action_id TEXT NOT NULL, nonce TEXT NOT NULL, op TEXT NOT NULL,
    chat_id INTEGER NOT NULL, issued_at TEXT NOT NULL, expires_at TEXT NOT NULL, state TEXT NOT NULL
)
"""
# A senior analyst's decision to close a needs_review, waiting for the act loop to check the victim.
_RESOLUTIONS = (
    "CREATE TABLE IF NOT EXISTS review_resolutions (action_id TEXT PRIMARY KEY, analyst INTEGER NOT NULL, "
    "requested_at TEXT NOT NULL)"
)


class Analyst(StrictModel):
    user_id: int = Field(gt=0)
    chat_id: int = Field(gt=0)  # private chats have positive ids; groups are negative and refused
    role: Role


class AnalystsFile(StrictModel):
    language: Literal["vi", "en"] = "vi"
    analysts: list[Analyst] = Field(default_factory=list)


def load_analysts(path: str | Path) -> AnalystsFile:
    """Approvers come only from configuration. An empty list means nobody can approve."""
    data = AnalystsFile.model_validate(yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {})
    if len({a.user_id for a in data.analysts}) != len(data.analysts):
        raise ValueError(f"duplicate user_id in {path}")
    return data


@dataclass(frozen=True)
class CallbackUpdate:
    token: str
    from_id: int
    chat_id: int
    chat_type: str


@dataclass(frozen=True)
class CallbackResult:
    accepted: bool
    code: str
    op: str | None = None
    action_id: str | None = None
    state: ActionState | None = None


class CallbackService:
    def __init__(
        self,
        store: ActionStore,
        analysts: Sequence[Analyst],
        audit: AuditLog,
        token_ttl: timedelta = timedelta(minutes=15),
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.store, self.audit, self.token_ttl, self.clock = store, audit, token_ttl, clock
        self.analysts: Mapping[int, Analyst] = {a.user_id: a for a in analysts}
        store.conn.execute(_SCHEMA)
        store.conn.execute(_RESOLUTIONS)

    def issue(self, action: StoredAction, chat_id: int, ops: Sequence[str] = OPS) -> dict[str, str]:
        """One CSPRNG token per button; the token itself carries no information."""
        now = self.clock()
        tokens: dict[str, str] = {}
        with transaction(self.store.conn):
            for op in ops:
                if op not in (*ALL_OPS, RESOLVE_OP):
                    raise ValueError(f"unknown op {op!r}")
                token = _TOKEN_PREFIX + secrets.token_urlsafe(16)
                expires = now + (RESOLVE_TTL if op == RESOLVE_OP else self.token_ttl)
                if op == ROLLBACK_OP:  # must outlive the latest possible approval plus the whole block
                    expires = action.approval_expires_at + timedelta(minutes=action.duration_minutes)
                self.store.conn.execute(
                    "INSERT INTO callback_tokens VALUES (?, ?, ?, ?, ?, ?, ?, 'unused')",
                    (token, action.action_id, action.nonce, op, chat_id, now.isoformat(), expires.isoformat()),
                )
                tokens[op] = token
        return tokens

    def handle(self, update: CallbackUpdate) -> CallbackResult:
        result = self._check_and_apply(update)
        self.audit.append(
            "callback_accepted" if result.accepted else "callback_rejected",
            {
                "code": result.code,
                "op": result.op,
                "action_id": result.action_id,
                "state": result.state.value if result.state else None,
                "from_id": update.from_id,
                "chat_id": update.chat_id,
                "token_sha256": sha256_hex(update.token)[:16],  # the token itself is never logged
            },
        )
        return result

    def _check_and_apply(self, u: CallbackUpdate) -> CallbackResult:
        row = self.store.conn.execute("SELECT * FROM callback_tokens WHERE token = ?", (u.token,)).fetchone()
        if row is None:
            return CallbackResult(False, "token_unknown")
        op, action_id = str(row["op"]), str(row["action_id"])

        def deny(code: str, action: StoredAction | None = None) -> CallbackResult:
            return CallbackResult(False, code, op, action_id, action.state if action else None)

        analyst = self.analysts.get(u.from_id)
        if analyst is None:  # 1
            return deny("user_not_allowed")
        if u.chat_type != "private" or u.chat_id != analyst.chat_id or u.chat_id != int(row["chat_id"]):  # 2
            return deny("chat_not_registered")
        action = self.store.get(action_id)
        if action is None:  # 4
            return deny("action_unknown")
        required = action.approver_min_role if op in ("approve", ROLLBACK_OP) else _MIN_ROLE.get(op)
        if ROLE_RANK[analyst.role] < ROLE_RANK.get(required or "", 99):  # 3 (unknown role name -> deny)
            return deny("role_forbidden")
        if row["state"] != "unused":  # 8, 9
            return deny("already_processed", action)
        if op in DECISION_OPS and action.state != ActionState.PENDING:  # 7, 9
            return deny("already_processed", action)
        if op == ROLLBACK_OP and action.state != ActionState.ACTIVE:  # 7
            return deny("already_processed", action)
        if op == RESOLVE_OP and action.state != ActionState.NEEDS_REVIEW:  # 7
            return deny("already_processed", action)
        now = self.clock()
        if now >= datetime.fromisoformat(str(row["expires_at"])) or (
            op in DECISION_OPS and now >= action.approval_expires_at
        ):  # 6
            if now >= action.approval_expires_at:
                action = self.store.transition(action_id, ActionState.PENDING, state=ActionState.EXPIRED) or action
            return deny("expired", action)
        if not secrets.compare_digest(str(row["nonce"]), action.nonce):  # 5
            return deny("nonce_mismatch", action)
        if op not in DECISION_OPS and op not in (ROLLBACK_OP, RESOLVE_OP):
            return CallbackResult(True, "view", op, action_id, action.state)

        # Atomic: consume the token and move the action in ONE transaction, re-checked under the write lock.
        with transaction(self.store.conn):
            used = self.store.conn.execute(
                "UPDATE callback_tokens SET state = 'used' WHERE token = ? AND state = 'unused'", (u.token,)
            ).rowcount
            new_state = ActionState.APPROVED if op == "approve" else ActionState.REJECTED
            current = self.store.get(action_id)
            updated = None
            if used == 1 and current is not None:
                if op == RESOLVE_OP:  # only record the decision: the act loop asks the victim first
                    if current.state == ActionState.NEEDS_REVIEW:
                        self.store.conn.execute(
                            "INSERT OR IGNORE INTO review_resolutions VALUES (?, ?, ?)",
                            (action_id, u.from_id, now.isoformat()),
                        )
                        updated = current
                elif op == ROLLBACK_OP:  # only bring the expiry forward: the reconciler removes and verifies
                    updated = self.store.transition_in_txn(
                        action_id, (ActionState.ACTIVE,), {"expires_at": self.clock()}
                    )
                elif self.clock() < current.approval_expires_at:
                    updated = self.store.transition_in_txn(
                        action_id, (ActionState.PENDING,), {"state": new_state, "approver": str(u.from_id)}
                    )
        if updated is None:
            return deny("already_processed", self.store.get(action_id))
        code = {ROLLBACK_OP: "rollback_requested", RESOLVE_OP: "resolve_requested"}.get(op, new_state.value)
        return CallbackResult(True, code, op, action_id, updated.state)
