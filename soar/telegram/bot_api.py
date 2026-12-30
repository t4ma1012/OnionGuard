"""Telegram Bot API over httpx: send, edit, answer button presses, long-poll updates.

The token is part of every request URL, so no URL, exception text from httpx or request log may ever
leave this module.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any

import httpx

from soar.telegram.api import Button, TelegramError

_BASE = "https://api.telegram.org"
_TOKEN_RE = re.compile(r"^[0-9]{3,}:[A-Za-z0-9_-]{10,}$")
_MAX_RETRY_WAIT = 30.0
BUTTONS_PER_ROW = 2

# httpx logs every request URL at INFO, and the URL contains the token.
for _name in ("httpx", "httpcore"):
    logging.getLogger(_name).setLevel(logging.WARNING)


def _keyboard(buttons: Sequence[Button]) -> dict[str, Any]:
    cells = [{"text": b.label, "callback_data": b.callback_data} for b in buttons]
    return {"inline_keyboard": [cells[i : i + BUTTONS_PER_ROW] for i in range(0, len(cells), BUTTONS_PER_ROW)]}


class BotApiClient:
    """Implements ``TelegramClient``. Messages are sent without parse_mode (plain text only)."""

    def __init__(
        self,
        token: str,
        timeout: float = 20.0,
        transport: httpx.AsyncBaseTransport | None = None,
        max_retries: int = 3,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if not _TOKEN_RE.match(token):
            raise TelegramError("TELEGRAM_BOT_TOKEN does not look like a bot token")
        self._token = token
        self._timeout, self._transport = timeout, transport
        self._max_retries, self._sleep = max_retries, sleep

    def __repr__(self) -> str:
        return "BotApiClient(token=***)"

    async def _call(self, method: str, payload: Mapping[str, Any], timeout: float | None = None) -> Any:
        """Return ``result``; retry only on 429, a bounded number of times."""
        for attempt in range(self._max_retries + 1):
            try:
                async with httpx.AsyncClient(timeout=timeout or self._timeout, transport=self._transport) as http:
                    resp = await http.post(f"{_BASE}/bot{self._token}/{method}", json=dict(payload))
                data = resp.json()
            except (httpx.HTTPError, ValueError) as exc:
                raise TelegramError(f"{method}: {type(exc).__name__}") from None
            if not isinstance(data, dict):
                raise TelegramError(f"{method}: unexpected response")
            if data.get("ok") is True:
                return data.get("result")
            code = data.get("error_code", resp.status_code)
            if code == 429 and attempt < self._max_retries:
                params = data.get("parameters")
                wait = params.get("retry_after") if isinstance(params, dict) else None
                seconds = float(wait) if isinstance(wait, (int, float)) else float(2**attempt)
                await self._sleep(min(max(seconds, 0.0), _MAX_RETRY_WAIT))
                continue
            description = str(data.get("description", "")).replace(self._token, "***")[:200]  # mask, then cut
            raise TelegramError(f"{method}: {code} {description}")
        raise TelegramError(f"{method}: no attempt made")

    async def get_me(self) -> None:
        """Raise ``TelegramError`` unless Telegram accepts the token."""
        await self._call("getMe", {})

    async def send_message(self, chat_id: int, text: str, buttons: Sequence[Button] = ()) -> int:
        payload: dict[str, Any] = {"chat_id": chat_id, "text": text, "link_preview_options": {"is_disabled": True}}
        if buttons:
            payload["reply_markup"] = _keyboard(buttons)
        result = await self._call("sendMessage", payload)
        if not isinstance(result, dict) or not isinstance(result.get("message_id"), int):
            raise TelegramError("sendMessage: response without message_id")
        return int(result["message_id"])

    async def edit_message(self, chat_id: int, message_id: int, text: str, buttons: Sequence[Button] = ()) -> None:
        payload = {
            "chat_id": chat_id,
            "message_id": message_id,
            "text": text,
            "link_preview_options": {"is_disabled": True},
            "reply_markup": _keyboard(buttons),  # an empty keyboard removes the old buttons
        }
        try:
            await self._call("editMessageText", payload)
        except TelegramError as exc:
            if "message is not modified" not in str(exc):  # a repeated edit after a restart is fine
                raise

    async def get_updates(self, offset: int, timeout: int = 25, messages: bool = False) -> list[dict[str, Any]]:
        """Long-poll for button presses; text messages are requested only when questions are enabled."""
        kinds = ["callback_query", "message"] if messages else ["callback_query"]
        payload = {"offset": offset, "timeout": timeout, "allowed_updates": kinds}
        result = await self._call("getUpdates", payload, timeout=timeout + self._timeout)
        if not isinstance(result, list):
            raise TelegramError("getUpdates: result is not a list")
        return [u for u in result if isinstance(u, dict)]

    async def answer_callback(self, callback_query_id: str) -> None:
        await self._call("answerCallbackQuery", {"callback_query_id": callback_query_id})
