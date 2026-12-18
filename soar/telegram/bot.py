"""Bot handler and notifier. A button press is only checked, recorded and queued for the Policy Engine."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable, Sequence
from uuid import uuid4

import structlog

from soar.common.models import ActionState, EvidenceBundle, Triage
from soar.response.state_store import StoredAction
from soar.telegram import render
from soar.telegram.api import Button, TelegramClient, TelegramError
from soar.telegram.callbacks import (
    ALL_OPS,
    DECISION_OPS,
    RESOLVE_OP,
    ROLLBACK_OP,
    CallbackResult,
    CallbackService,
    CallbackUpdate,
)

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS tg_context (action_id TEXT PRIMARY KEY, bundle TEXT NOT NULL, "
    "triage TEXT NOT NULL, citations TEXT NOT NULL)",
    # Outbox: one message per (thread, chat). message_id 0 = never sent; dirty = text not yet on Telegram.
    "CREATE TABLE IF NOT EXISTS tg_threads (action_id TEXT NOT NULL, chat_id INTEGER NOT NULL, "
    "message_id INTEGER NOT NULL, text TEXT NOT NULL, buttons TEXT NOT NULL, dirty INTEGER NOT NULL, "
    "PRIMARY KEY (action_id, chat_id))",
)
_LOGGER = structlog.get_logger(__name__)


def _shown(op: str, state: ActionState | None) -> bool:
    if op in DECISION_OPS:
        return state == ActionState.PENDING
    if op == ROLLBACK_OP:
        return state == ActionState.ACTIVE
    if op == RESOLVE_OP:
        return state == ActionState.NEEDS_REVIEW
    return True


class SocBot:
    """Every notification is stored before it is sent. With ``inline=False`` sending is left to ``flush``
    in a separate loop, so an unreachable Telegram never delays execution or rollback."""

    def __init__(
        self,
        client: TelegramClient,
        callbacks: CallbackService,
        on_approved: Callable[[str], Awaitable[None]],
        lang: str = "vi",
        inline: bool = True,
    ) -> None:
        self.client, self.callbacks, self.on_approved, self.lang = client, callbacks, on_approved, lang
        self.inline = inline
        self.store = callbacks.store
        self._flushing = asyncio.Lock()
        for sql in _SCHEMA:
            self.store.conn.execute(sql)

    async def notify(
        self,
        bundle: EvidenceBundle,
        triage: Triage | None,
        action: StoredAction | None,
        citations: Sequence[dict[str, str]] = (),
        reasons: Sequence[str] = (),
        note: str = "",
    ) -> None:
        """Send the alert to every configured analyst; buttons only when there is a pending action.
        Calling it again for the same action or bundle sends nothing new."""
        body = render.alert_message(bundle, triage, action, reasons, self.lang)
        if note:
            body = render.fit(f"{note}\n{body}")
        if action is not None and triage is not None:
            self.store.conn.execute(
                "INSERT OR REPLACE INTO tg_context VALUES (?, ?, ?, ?)",
                (action.action_id, bundle.model_dump_json(), triage.model_dump_json(), json.dumps(list(citations))),
            )
        key = action.action_id if action is not None else f"info:{bundle.bundle_id}"
        self._queue(key, body, action)
        await self._deliver()

    async def notice(self, key: str, body: str, review: StoredAction | None = None) -> None:
        """A new plain message (it rings the phone, unlike an edit), sent once per *key*.

        With *review*, it carries the senior analyst's button that closes that needs_review; *key* must
        then end with ``:<action_id>``.
        """
        self._queue(key, render.fit(body), review, (RESOLVE_OP,))
        await self._deliver()

    def _queue(self, key: str, body: str, action: StoredAction | None, ops: Sequence[str] = ALL_OPS) -> None:
        for analyst in self.callbacks.analysts.values():
            if self.store.conn.execute(
                "SELECT 1 FROM tg_threads WHERE action_id = ? AND chat_id = ?", (key, analyst.chat_id)
            ).fetchone():
                continue
            stored: list[list[str]] = []
            if action is not None:
                tokens = self.callbacks.issue(action, analyst.chat_id, ops)
                stored = [[op, render.text(op, self.lang), tokens[op]] for op in ops]
            self.store.conn.execute(
                "INSERT INTO tg_threads VALUES (?, ?, 0, ?, ?, 1)", (key, analyst.chat_id, body, json.dumps(stored))
            )

    async def _reply(self, chat_id: int, body: str) -> None:
        """A one-off answer to a button press. Stored first: an unreachable Telegram delays it, never loses it."""
        self.store.conn.execute(
            "INSERT INTO tg_threads VALUES (?, ?, 0, ?, '[]', 1)", (f"reply:{uuid4().hex}", chat_id, body)
        )
        await self._deliver()

    async def progress(self, action_id: str, line: str) -> None:
        """Append one lifecycle line to the same message in every analyst chat (spec §9.4)."""
        rows = self.store.conn.execute("SELECT * FROM tg_threads WHERE action_id = ?", (action_id,)).fetchall()
        for row in rows:
            if line in str(row["text"]).split("\n"):
                continue  # replay after a restart
            body = render.fit(f"{row['text']}\n{line}")
            self.store.conn.execute(
                "UPDATE tg_threads SET text = ?, dirty = 1 WHERE action_id = ? AND chat_id = ?",
                (body, action_id, row["chat_id"]),
            )
        await self._deliver()

    async def _deliver(self) -> None:
        if self.inline:
            await self.flush()

    async def flush(self) -> int:
        """Send or edit everything still undelivered; return how many failed (they stay queued).

        A crash between Telegram accepting a message and our recording it can repeat that message.
        """
        failed = 0
        async with self._flushing:
            rows = self.store.conn.execute("SELECT * FROM tg_threads WHERE dirty = 1 ORDER BY rowid").fetchall()
            for row in rows:
                key, chat_id, body = str(row["action_id"]), int(row["chat_id"]), str(row["text"])
                if chat_id not in {a.chat_id for a in self.callbacks.analysts.values()}:
                    continue  # no longer an analyst: nothing more is sent there
                action = self.store.get(key.rsplit(":", 1)[-1])  # "<action_id>" or "<kind>:...:<action_id>"
                state = None if action is None else action.state
                buttons = [Button(label, data) for op, label, data in json.loads(row["buttons"]) if _shown(op, state)]
                message_id = int(row["message_id"])
                try:
                    if message_id == 0:
                        message_id = await self.client.send_message(chat_id, body, buttons)
                        if not key.startswith("reply:"):  # first delivery: alert->Telegram latency (§14.2)
                            self.callbacks.audit.append("telegram_delivered", {"key": key, "chat_id": chat_id})
                    else:
                        await self.client.edit_message(chat_id, message_id, body, buttons)
                except TelegramError as exc:
                    failed += 1
                    _LOGGER.warning("telegram_delivery_failed", chat_id=chat_id, error=str(exc))
                    continue
                self.store.conn.execute(
                    "UPDATE tg_threads SET message_id = ?, dirty = (text != ?) WHERE action_id = ? AND chat_id = ?",
                    (message_id, body, key, chat_id),
                )
        return failed

    async def handle_callback(self, update: CallbackUpdate) -> CallbackResult:
        r = self.callbacks.handle(update)
        analyst = self.callbacks.analysts.get(update.from_id)
        if analyst is None:  # audited by the service; strangers never get a reply
            return r
        if not r.accepted:
            reply = render.text(r.code, self.lang)
            if r.state is not None:
                reply = f"{reply} (state={r.state.value})"
            # Always the analyst's registered private chat, never wherever the press came from.
            await self._reply(analyst.chat_id, reply)
            if r.code == "expired" and r.action_id:
                await self.progress(r.action_id, f"⌛ {reply}")
            action = self.store.get(r.action_id or "")
            # A used or expired close button of a review that is still open: a fresh one (identity already checked).
            if r.op == RESOLVE_OP and action is not None and action.state == ActionState.NEEDS_REVIEW:
                await self.notice(f"review:{uuid4().hex[:8]}:{action.action_id}",
                                  f"🆘 {action.action_id}: needs_review, cần người xử lý (nút mới).", review=action)
            return r
        assert r.action_id is not None
        if r.op == "approve":
            await self.progress(r.action_id, f"✅ {render.text('approved', self.lang)} ({update.from_id})")
            await self.on_approved(r.action_id)  # enqueue only; the Policy Engine decides what happens
        elif r.op == ROLLBACK_OP:
            await self.progress(r.action_id, f"↩️ {render.text('rollback_requested', self.lang)} ({update.from_id})")
            await self.on_approved(r.action_id)  # wakes the same loop, whose reconciler removes the rule
        elif r.op == RESOLVE_OP:
            await self.progress(r.action_id, f"🧹 {render.text('resolve_requested', self.lang)} ({update.from_id})")
            await self.on_approved(r.action_id)  # wakes the act loop, which checks the victim before closing
        elif r.op == "reject":
            await self.progress(r.action_id, f"⛔ {render.text('rejected', self.lang)} ({update.from_id})")
        else:
            await self._reply(analyst.chat_id, self._view(r.action_id, str(r.op)))
        return r

    def _view(self, action_id: str, op: str) -> str:
        row = self.store.conn.execute("SELECT * FROM tg_context WHERE action_id = ?", (action_id,)).fetchone()
        if row is None:
            return render.text("action_unknown", self.lang)
        bundle = EvidenceBundle.model_validate_json(row["bundle"])
        triage = Triage.model_validate_json(row["triage"])
        citations = json.loads(row["citations"])
        if op == "view_evidence":
            return render.evidence_message(bundle, self.lang)
        if op == "view_ai":
            return render.ai_message(triage, citations, self.lang)
        return "\n".join(render.context_lines(triage, citations, self.lang))[: render.MESSAGE_MAX]
