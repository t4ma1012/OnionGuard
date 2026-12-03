"""Minimal Telegram client contract and the in-memory fake used by tests and demos.

Messages are plain text (no parse_mode): alert content is attacker-influenced and must not be markup.
The real Bot API client is ``soar.telegram.bot_api``.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

CALLBACK_DATA_MAX_BYTES = 64


class TelegramError(Exception):
    """A message could not be delivered or updates could not be read. Never carries the URL or token."""


@dataclass(frozen=True)
class Button:
    label: str
    callback_data: str

    def __post_init__(self) -> None:
        if not 1 <= len(self.callback_data.encode("utf-8")) <= CALLBACK_DATA_MAX_BYTES:
            raise ValueError("callback_data must be 1..64 bytes (Telegram Bot API limit)")


class TelegramClient(Protocol):
    async def send_message(self, chat_id: int, text: str, buttons: Sequence[Button] = ()) -> int: ...

    async def edit_message(self, chat_id: int, message_id: int, text: str, buttons: Sequence[Button] = ()) -> None: ...


@dataclass
class SentMessage:
    chat_id: int
    message_id: int
    text: str
    buttons: tuple[Button, ...]


class FakeTelegram:
    """Records every message; ``messages`` holds the current text of each, edits included."""

    def __init__(self) -> None:
        self.messages: dict[int, SentMessage] = {}
        self.edits: list[SentMessage] = []

    async def send_message(self, chat_id: int, text: str, buttons: Sequence[Button] = ()) -> int:
        message_id = len(self.messages) + 1
        self.messages[message_id] = SentMessage(chat_id, message_id, text, tuple(buttons))
        return message_id

    async def edit_message(self, chat_id: int, message_id: int, text: str, buttons: Sequence[Button] = ()) -> None:
        message = SentMessage(chat_id, message_id, text, tuple(buttons))
        self.messages[message_id] = message
        self.edits.append(message)

    def sent_to(self, chat_id: int) -> list[SentMessage]:
        return [m for m in self.messages.values() if m.chat_id == chat_id]
