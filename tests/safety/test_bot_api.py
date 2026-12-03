"""The real Bot API client and long-polling against an in-memory server: token safety and who is heard."""

from __future__ import annotations

import logging
import sqlite3
from pathlib import Path

import pytest

from soar.ai.fallback_rules import rule_based_triage
from soar.common.models import ActionState
from soar.telegram.api import Button, TelegramError
from soar.telegram.bot import SocBot
from soar.telegram.bot_api import BotApiClient
from soar.telegram.callbacks import OPS
from soar.telegram.poller import UpdatePoller
from tests.safety.botapi_server import TOKEN, BotServer
from tests.safety.test_telegram import JUNIOR, SENIOR, Env
from tests.safety.test_triage import _setup, _uc02

APPROVE = OPS.index("approve")


def client(server: BotServer, waits: list[float] | None = None) -> BotApiClient:
    async def sleep(seconds: float) -> None:
        if waits is not None:
            waits.append(seconds)

    return BotApiClient(TOKEN, transport=server.transport(), sleep=sleep)


async def setup(tmp_path: Path) -> tuple[Env, BotServer, SocBot, UpdatePoller, list[str], str]:
    settings, bundles, _ = await _setup(tmp_path)
    bundle = _uc02(bundles)
    env, server, queued = Env(tmp_path), BotServer(), []

    async def enqueue(action_id: str) -> None:
        queued.append(action_id)

    bot = SocBot(client(server), env.service, enqueue)
    action = env.action()
    await bot.notify(bundle, rule_based_triage(bundle, settings), action)
    poller = UpdatePoller(client(server), bot, env.audit)
    return env, server, bot, poller, queued, action.action_id


async def test_buttons_and_plain_text_reach_every_analyst(tmp_path: Path) -> None:
    _, server, _, _, _, _ = await setup(tmp_path)
    assert {m["chat_id"] for m in server.messages.values()} == {111, 222, 333}
    first = server.messages[1]
    assert "parse_mode" not in first
    assert sum(len(row) for row in first["reply_markup"]["inline_keyboard"]) == len(OPS)


async def test_strangers_are_ignored_without_any_answer(tmp_path: Path) -> None:
    env, server, _, poller, queued, action_id = await setup(tmp_path)
    token = server.button(1, APPROVE)
    server.press(token, from_id=999)
    server.press("cbk_guess", from_id=999)
    before = len(server.calls)
    assert await poller.run_once(0) == 2
    assert [m for m, _ in server.calls[before:]] == ["getUpdates"]
    assert env.store.get(action_id).state == ActionState.PENDING and queued == []  # type: ignore[union-attr]
    assert env.audit.path.read_text().count("telegram_ignored") == 2


async def test_analyst_approves_once_and_offset_survives_restart(tmp_path: Path) -> None:
    env, server, bot, poller, queued, action_id = await setup(tmp_path)
    server.press(server.button(1, APPROVE), SENIOR.user_id)
    await poller.run_once(0)
    assert env.store.get(action_id).state == ActionState.APPROVED and queued == [action_id]  # type: ignore[union-attr]
    restarted = UpdatePoller(client(server), bot, env.audit)
    assert await restarted.run_once(0) == 0  # confirmed offset: nothing is delivered again

    env.store.conn.execute("DELETE FROM tg_offset")  # as if the crash came before the offset was saved
    await restarted.run_once(0)
    assert queued == [action_id]
    assert "Yêu cầu này đã được xử lý" in server.sent(SENIOR.chat_id)[-1]


async def test_offset_is_forgotten_after_a_week_without_updates(tmp_path: Path) -> None:
    env, server, bot, _, queued, action_id = await setup(tmp_path)
    now = [1000.0]
    poller = UpdatePoller(client(server), bot, env.audit, clock=lambda: now[0])
    server.press("cbk_unknown", SENIOR.user_id)
    await poller.run_once(0)
    assert poller.offset() == server.next_update + 1
    now[0] += 7 * 86400
    server.updates.clear()
    server.next_update = 5  # Telegram picked a lower random id
    server.press(server.button(1, APPROVE), SENIOR.user_id)
    await poller.run_once(0)
    assert queued == [action_id] and poller.offset() == 7


async def test_press_from_a_group_is_denied_and_nothing_is_posted_there(tmp_path: Path) -> None:
    env, server, _, poller, queued, action_id = await setup(tmp_path)
    server.press(server.button(1, APPROVE), SENIOR.user_id, chat_id=-100200, chat_type="supergroup")
    server.press(server.button(2, APPROVE), JUNIOR.user_id)  # role too low
    await poller.run_once(0)
    assert env.store.get(action_id).state == ActionState.PENDING and queued == []  # type: ignore[union-attr]
    assert server.sent(-100200) == [] and len(server.sent(SENIOR.chat_id)) == 2


async def test_token_never_appears_in_errors_or_logs(caplog: pytest.LogCaptureFixture) -> None:
    server = BotServer()
    caplog.set_level(logging.DEBUG)
    await client(server).send_message(1, "x", [Button("a", "cbk_a")])
    server.down = True
    with pytest.raises(TelegramError) as down:
        await client(server).send_message(1, "x")
    server.down = False
    server.errors = [{"error_code": 401, "description": f"bad token {TOKEN}"}]
    with pytest.raises(TelegramError) as denied:
        await client(server).get_updates(0, 0)
    for text in (str(down.value), str(denied.value), caplog.text, repr(client(server))):
        assert TOKEN not in text
    assert down.value.__suppress_context__
    with pytest.raises(TelegramError) as bad:
        BotApiClient("not a token/../x")
    assert "not a token" not in str(bad.value)


async def test_a_token_straddling_the_cut_is_still_masked() -> None:
    server = BotServer()
    server.errors = [{"error_code": 400, "description": "x" * 190 + TOKEN}]
    with pytest.raises(TelegramError) as error:
        await client(server).send_message(1, "x")
    assert TOKEN[:8] not in str(error.value)


async def test_a_locked_database_does_not_confirm_the_press(tmp_path: Path) -> None:
    env, server, bot, poller, queued, action_id = await setup(tmp_path)
    server.press(server.button(1, APPROVE), SENIOR.user_id)
    real = bot.handle_callback

    async def locked(update: object) -> None:
        raise sqlite3.OperationalError("database is locked")

    bot.handle_callback = locked  # type: ignore[method-assign,assignment]
    with pytest.raises(sqlite3.OperationalError):
        await poller.run_once(0)
    assert poller.offset() == 0
    bot.handle_callback = real  # type: ignore[method-assign]
    await poller.run_once(0)
    assert queued == [action_id]


async def test_rate_limit_is_retried_a_bounded_number_of_times() -> None:
    server, waits = BotServer(), []
    limited = {"error_code": 429, "description": "slow down", "parameters": {"retry_after": 600}}
    server.errors = [limited, limited]
    assert await client(server, waits).send_message(1, "x") == 1
    assert waits == [30.0, 30.0]
    server.errors = [limited] * 10
    with pytest.raises(TelegramError, match="429"):
        await client(server, waits).send_message(1, "x")
    assert len(waits) == 5


async def test_unchanged_edit_is_not_an_error() -> None:
    server = BotServer()
    server.errors = [{"error_code": 400, "description": "Bad Request: message is not modified"}]
    await client(server).edit_message(1, 1, "x")
