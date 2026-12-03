"""Bot handler and notifier. A button press is only checked, recorded and queued for the Policy Engine."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Sequence

from soar.common.models import ActionState, EvidenceBundle, Triage
from soar.response.state_store import StoredAction
from soar.telegram import render
from soar.telegram.api import Button, TelegramClient
from soar.telegram.callbacks import DECISION_OPS, OPS, CallbackResult, CallbackService, CallbackUpdate

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS tg_context (action_id TEXT PRIMARY KEY, bundle TEXT NOT NULL, "
    "triage TEXT NOT NULL, citations TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS tg_threads (action_id TEXT NOT NULL, chat_id INTEGER NOT NULL, "
    "message_id INTEGER NOT NULL, text TEXT NOT NULL, buttons TEXT NOT NULL, PRIMARY KEY (action_id, chat_id))",
)


class SocBot:
    def __init__(
        self,
        client: TelegramClient,
        callbacks: CallbackService,
        on_approved: Callable[[str], Awaitable[None]],
        lang: str = "vi",
    ) -> None:
        self.client, self.callbacks, self.on_approved, self.lang = client, callbacks, on_approved, lang
        self.store = callbacks.store
        for sql in _SCHEMA:
            self.store.conn.execute(sql)

    async def notify(
        self,
        bundle: EvidenceBundle,
        triage: Triage | None,
        action: StoredAction | None,
        citations: Sequence[dict[str, str]] = (),
        reasons: Sequence[str] = (),
    ) -> None:
        """Send the alert to every configured analyst; buttons only when there is a pending action."""
        body = render.alert_message(bundle, triage, action, reasons, self.lang)
        if action is not None and triage is not None:
            self.store.conn.execute(
                "INSERT OR REPLACE INTO tg_context VALUES (?, ?, ?, ?)",
                (action.action_id, bundle.model_dump_json(), triage.model_dump_json(), json.dumps(list(citations))),
            )
        for analyst in self.callbacks.analysts.values():
            buttons: list[Button] = []
            if action is not None:
                tokens = self.callbacks.issue(action, analyst.chat_id, OPS)
                buttons = [Button(render.text(op, self.lang), tokens[op]) for op in OPS]
            message_id = await self.client.send_message(analyst.chat_id, body, buttons)
            if action is not None:
                stored = json.dumps([[op, b.label, b.callback_data] for op, b in zip(OPS, buttons, strict=True)])
                self.store.conn.execute(
                    "INSERT OR REPLACE INTO tg_threads VALUES (?, ?, ?, ?, ?)",
                    (action.action_id, analyst.chat_id, message_id, body, stored),
                )

    async def progress(self, action_id: str, line: str) -> None:
        """Append one lifecycle line to the same message in every analyst chat (spec §9.4)."""
        action = self.store.get(action_id)
        decided = action is None or action.state != ActionState.PENDING
        rows = self.store.conn.execute("SELECT * FROM tg_threads WHERE action_id = ?", (action_id,)).fetchall()
        for row in rows:
            body = f"{row['text']}\n{line}"[-render.MESSAGE_MAX :]
            buttons = [
                Button(label, data)
                for op, label, data in json.loads(row["buttons"])
                if not (decided and op in DECISION_OPS)
            ]
            self.store.conn.execute(
                "UPDATE tg_threads SET text = ? WHERE action_id = ? AND chat_id = ?",
                (body, action_id, row["chat_id"]),
            )
            await self.client.edit_message(int(row["chat_id"]), int(row["message_id"]), body, buttons)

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
            await self.client.send_message(analyst.chat_id, reply)
            if r.code == "expired" and r.action_id:
                await self.progress(r.action_id, f"⌛ {reply}")
            return r
        assert r.action_id is not None
        if r.op == "approve":
            await self.progress(r.action_id, f"✅ {render.text('approved', self.lang)} ({update.from_id})")
            await self.on_approved(r.action_id)  # enqueue only; the Policy Engine decides what happens
        elif r.op == "reject":
            await self.progress(r.action_id, f"⛔ {render.text('rejected', self.lang)} ({update.from_id})")
        else:
            await self.client.send_message(analyst.chat_id, self._view(r.action_id, str(r.op)))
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
