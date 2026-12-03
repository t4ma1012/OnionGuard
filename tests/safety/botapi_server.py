"""An in-memory stand-in for api.telegram.org, plugged into the real client through httpx."""

from __future__ import annotations

import json
from typing import Any

import httpx

TOKEN = "123456:TEST-token_abcdefghij"


class BotServer:
    def __init__(self) -> None:
        self.messages: dict[int, dict[str, Any]] = {}
        self.updates: list[dict[str, Any]] = []
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.down = False
        self.errors: list[dict[str, Any]] = []  # queued error replies, used once each
        self.next_update = 100

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def handle(self, request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.telegram.org" and request.url.path.startswith(f"/bot{TOKEN}/")
        if self.down:
            raise httpx.ConnectError(f"cannot connect to {request.url}", request=request)
        method = request.url.path.rsplit("/", 1)[1]
        body: dict[str, Any] = json.loads(request.content)
        self.calls.append((method, body))
        if self.errors:
            error = self.errors.pop(0)
            return httpx.Response(error["error_code"], json={"ok": False, **error})
        result: Any = True
        if method == "sendMessage":
            message_id = len(self.messages) + 1
            self.messages[message_id] = body
            result = {"message_id": message_id}
        elif method == "editMessageText":
            self.messages[body["message_id"]] = body
        elif method == "getUpdates":
            result = [u for u in self.updates if u["update_id"] >= body["offset"]]
        return httpx.Response(200, json={"ok": True, "result": result})

    def press(self, data: str, from_id: int, chat_id: int | None = None, chat_type: str = "private") -> None:
        self.next_update += 1
        chat = {"id": from_id if chat_id is None else chat_id, "type": chat_type}
        self.updates.append(
            {
                "update_id": self.next_update,
                "callback_query": {"id": str(self.next_update), "data": data, "from": {"id": from_id},
                                   "message": {"chat": chat}},
            }
        )

    def sent(self, chat_id: int) -> list[str]:
        return [m["text"] for m in self.messages.values() if m["chat_id"] == chat_id]

    def button(self, message_id: int, op_index: int) -> str:
        cells = [c for row in self.messages[message_id]["reply_markup"]["inline_keyboard"] for c in row]
        return str(cells[op_index]["callback_data"])
