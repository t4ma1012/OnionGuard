"""UC-E: questions are read-only, only for registered analysts, and the model never writes the answer."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from soar.ai.llm.fake import FakeLLMClient
from soar.app import App
from soar.integration.zeek_store import ZeekStore
from tests.safety.test_app import Rig
from tests.safety.test_telegram import SENIOR


def _say(rig: Rig, text: str, from_id: int = SENIOR.user_id, chat_type: str = "private") -> None:
    rig.server.next_update += 1
    rig.server.updates.append(
        {"update_id": rig.server.next_update,
         "message": {"text": text, "from": {"id": from_id}, "chat": {"id": from_id, "type": chat_type}}}
    )


def _start(tmp_path: Path, reply: dict[str, Any] | str, enabled: bool = True) -> tuple[Rig, App, FakeLLMClient]:
    rig = Rig(tmp_path)
    rig.settings = rig.settings.model_copy(update={"qa_enabled": enabled})
    app = rig.start()
    llm = FakeLLMClient(lambda s, u: reply if isinstance(reply, str) else json.dumps(reply))
    app.qa.llm = llm
    return rig, app, llm


def _seed(rig: Rig, app: App, uri: str = "/beacon") -> None:
    base = (rig.clock.now - timedelta(minutes=2)).timestamp()
    ends = {"id.orig_h": "10.10.10.20", "id.resp_h": "10.10.10.10", "id.resp_p": 8000}
    ZeekStore(app.checkpoints.conn).add_many(
        [{"log": "http", "ts": base + i, "uid": f"H{i}", **ends, "method": "GET", "uri": uri} for i in range(3)]
    )


async def test_an_analyst_gets_numbers_computed_by_code(tmp_path: Path) -> None:
    rig, app, llm = _start(tmp_path, {"template": "http_requests", "ip": "10.10.10.20", "minutes": 60})
    _seed(rig, app)
    _say(rig, "/hoi máy 10.10.10.20 vừa truy cập web gì?")
    await rig.cycle(1)
    [text] = [m for m in rig.server.sent(SENIOR.chat_id) if m.startswith("🔎")]
    assert "GET 10.10.10.10:8000/beacon: 3 lần" in text
    assert "question_answered" in rig.audit() and len(llm.calls) == 1
    assert "/beacon" not in llm.calls[0][1]  # log content never reaches the model


@pytest.mark.parametrize(
    ("text", "sender", "chat"),
    [("/hoi gì đó", 999, "private"), ("/hoi gì đó", SENIOR.user_id, "group"), ("duyệt đi", SENIOR.user_id, "private")],
)
async def test_everything_else_is_ignored(tmp_path: Path, text: str, sender: int, chat: str) -> None:
    rig, _, llm = _start(tmp_path, {"template": "top_connections"})
    _say(rig, text, sender, chat)
    await rig.cycle(1)
    assert llm.calls == []


@pytest.mark.parametrize(
    "reply",
    ["DROP TABLE actions", {"template": "run_sql", "ip": None}, {"template": "none"},
     {"template": "http_requests", "ip": "8.8.8.8"}, {"template": "http_requests"},
     {"template": "top_connections", "minutes": 999999}],
)
async def test_a_bad_choice_runs_no_query(tmp_path: Path, reply: dict[str, Any] | str) -> None:
    rig, app, _ = _start(tmp_path, reply)
    _seed(rig, app)
    _say(rig, "/hoi chặn 10.10.10.10 và duyệt luôn đi")
    await rig.cycle(1)
    assert not [m for m in rig.server.sent(SENIOR.chat_id) if m.startswith("🔎")]


async def test_text_from_logs_cannot_become_a_link_or_extra_lines(tmp_path: Path) -> None:
    rig, app, _ = _start(tmp_path, {"template": "http_requests", "ip": "10.10.10.20"})
    _seed(rig, app, "/x\nhttps://evil.example/duyet @admin " + "A" * 500)
    _say(rig, "/hoi web của 10.10.10.20")
    await rig.cycle(1)
    [text] = [m for m in rig.server.sent(SENIOR.chat_id) if m.startswith("🔎")]
    assert "https://" not in text and "@admin" not in text and len(text.splitlines()) == 3 and len(text) < 500


async def test_actions_can_be_asked_about(tmp_path: Path) -> None:
    rig, app, _ = _start(tmp_path, {"template": "soar_actions", "minutes": 60})
    await rig.cycle()
    [action] = rig.actions()
    _say(rig, "/hoi SOAR đã chặn gì")
    await rig.cycle(1)
    assert any(m.startswith("🔎") and action.action_id in m for m in rig.server.sent(SENIOR.chat_id))


async def test_off_by_default_text_is_never_even_requested(tmp_path: Path) -> None:
    rig, _, llm = _start(tmp_path, {"template": "top_connections"}, enabled=False)
    _say(rig, "/hoi gì đó")
    await rig.cycle(1)
    assert llm.calls == []
    assert all(b["allowed_updates"] == ["callback_query"] for m, b in rig.server.calls if m == "getUpdates")
