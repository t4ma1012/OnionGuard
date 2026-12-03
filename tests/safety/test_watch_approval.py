"""The command that tells the operator to press "Duyệt", run against what the real workflow writes.

An ad-hoc watcher once looked for event names that do not exist and stayed silent; these tests use no
hand-written audit record, so a renamed event or table breaks them.
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Sequence
from pathlib import Path

import pytest

from soar.telegram.api import Button, TelegramError
from soar.watch_approval import LINE, main, wait_for_request
from tests.safety.test_response import lab


async def test_silent_until_the_request_is_really_on_telegram(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = await lab(tmp_path, live=False)
    files = ["--audit", str(env.audit.path), "--actions-db", str(env.tmp / "actions.db"), "--timeout", "0"]
    everything = [*files, "--after-seq", "0"]
    env.audit.append("app_start", {})
    assert main(everything) == 1  # no request at all

    deliver = env.tg.send_message

    async def unreachable(chat_id: int, text: str, buttons: Sequence[Button] = ()) -> int:
        raise TelegramError("network down")

    env.tg.send_message = unreachable  # type: ignore[method-assign]
    await env.propose()
    assert main(everything) == 1  # asked for in the audit log, but not on anybody's phone

    env.tg.send_message = deliver  # type: ignore[method-assign]
    await env.bot.flush()
    capsys.readouterr()
    assert main(everything) == 0
    assert capsys.readouterr().out == f"{LINE}\n" == "đã tới lúc bạn bấm nút Duyệt\n"
    assert main(files) == 1  # a request that was there before the watch started is not news


async def test_a_request_made_while_watching_is_reported(tmp_path: Path) -> None:
    env = await lab(tmp_path, live=False)
    env.audit.append("app_start", {})
    looking = threading.Event()

    def nap(seconds: float) -> None:
        looking.set()
        time.sleep(seconds)

    watch = asyncio.create_task(asyncio.to_thread(
        wait_for_request, env.audit.path, env.tmp / "actions.db", 10.0, 0.02, None, time.monotonic, nap
    ))
    assert await asyncio.to_thread(looking.wait, 10)
    action = await env.propose()
    assert await watch == action.action_id


def test_unreadable_input_is_not_reported_as_silence(tmp_path: Path) -> None:
    assert main(["--audit", str(tmp_path / "none.jsonl"), "--actions-db", str(tmp_path / "none.db")]) == 2
