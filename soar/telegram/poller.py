"""Long-polling loop body: only button presses by configured analysts reach the nine callback checks.

The offset is stored AFTER an update is handled, so a crash redelivers it; the one-time tokens make
the second delivery harmless.
"""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Callable
from typing import Any

from soar.common.audit import AuditLog
from soar.telegram.api import TelegramError
from soar.telegram.bot import SocBot
from soar.telegram.bot_api import BotApiClient
from soar.telegram.callbacks import CallbackUpdate

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS tg_offset "
    "(id INTEGER PRIMARY KEY CHECK (id = 1), next INTEGER NOT NULL, saved_at REAL NOT NULL)"
)
# After a week without updates Telegram restarts update_id at a random number: forget an old offset.
_OFFSET_MAX_AGE = 6 * 86400


def _int(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


class UpdatePoller:
    def __init__(
        self,
        api: BotApiClient,
        bot: SocBot,
        audit: AuditLog,
        clock: Callable[[], float] = time.time,
        on_question: Callable[[int, str], None] | None = None,
    ) -> None:
        self.on_question = on_question  # (chat_id, question); must only queue, approvals wait behind it
        self.api, self.bot, self.audit, self.clock = api, bot, audit, clock
        self.conn = bot.store.conn
        self.conn.execute(_SCHEMA)

    def offset(self) -> int:
        row = self.conn.execute("SELECT next, saved_at FROM tg_offset WHERE id = 1").fetchone()
        return 0 if row is None or self.clock() - float(row[1]) > _OFFSET_MAX_AGE else int(row[0])

    async def run_once(self, timeout: int = 25) -> int:
        updates = await self.api.get_updates(self.offset(), timeout, self.on_question is not None)
        for update in updates:
            update_id = update.get("update_id")
            if not isinstance(update_id, int):
                continue
            try:
                await self._handle(update)
            except sqlite3.OperationalError:
                raise  # locked or full database: keep the offset so Telegram delivers this press again
            except Exception as exc:  # one broken update must not block every later one
                self.audit.append("telegram_update_error", {"update_id": update_id, "error": type(exc).__name__})
            self.conn.execute("INSERT OR REPLACE INTO tg_offset VALUES (1, ?, ?)", (update_id + 1, self.clock()))
        return len(updates)

    async def _handle(self, update: dict[str, Any]) -> None:
        if self.on_question is not None and isinstance(update.get("message"), dict):
            self._question(update["message"])
            return
        query = update.get("callback_query")
        if not isinstance(query, dict):
            return
        sender, message = query.get("from"), query.get("message")
        from_id = _int(sender.get("id")) if isinstance(sender, dict) else 0
        if from_id not in self.bot.callbacks.analysts:  # strangers get no answer at all
            self.audit.append("telegram_ignored", {"from_id": from_id})
            return
        chat = message.get("chat") if isinstance(message, dict) else None
        chat = chat if isinstance(chat, dict) else {}
        try:
            await self.api.answer_callback(str(query.get("id", "")))  # stops the button spinner
        except TelegramError:
            pass  # cosmetic only
        await self.bot.handle_callback(
            CallbackUpdate(str(query.get("data", ""))[:64], from_id, _int(chat.get("id")), str(chat.get("type", "")))
        )

    def _question(self, message: dict[str, Any]) -> None:
        """Only ``/hoi ...`` typed by a registered analyst in their own private chat. Never an approval."""
        sender, chat, text = message.get("from"), message.get("chat"), message.get("text")
        from_id = _int(sender.get("id")) if isinstance(sender, dict) else 0
        analyst = self.bot.callbacks.analysts.get(from_id)
        if analyst is None:
            self.audit.append("telegram_ignored", {"from_id": from_id})
            return
        if not isinstance(chat, dict) or chat.get("type") != "private" or _int(chat.get("id")) != analyst.chat_id:
            return
        if self.on_question is not None and isinstance(text, str) and text.startswith(("/hoi ", "/hỏi ")):
            self.on_question(analyst.chat_id, text[5:].strip())
