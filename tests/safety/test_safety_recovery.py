"""Open items closed in the safety-recovery pass: thread clipping, orphan rules, closing needs_review,
Groq json_validate_failed repair, and the MITRE basis rule. FakeTelegram, FakeLLM and the fake VIC only."""

from __future__ import annotations

from pathlib import Path

from soar.ai.fallback_rules import rule_based_triage
from soar.telegram import render
from soar.telegram.api import FakeTelegram
from soar.telegram.bot import SocBot
from tests.safety.test_telegram import SENIOR, Env
from tests.safety.test_triage import _setup, _uc02

# --- item 4: a long thread keeps its head --------------------------------------------------------


def _units(s: str) -> int:
    return len(s.encode("utf-16-le")) // 2


def test_fit_keeps_head_and_newest_lines_with_a_marker() -> None:
    head = "🚨 [abc] ET FTP brute\nSrc 10.10.10.10 → Dst 10.10.10.20\nProposal ACT-20261201-0000abcd"
    body = head + "".join(f"\n➕ line {i} 🔁" + "x" * 80 for i in range(200)) + "\n⚙️ state=active"
    out = render.fit(body)
    assert out.startswith(head) and out.endswith("⚙️ state=active") and render.CLIP_MARK in out
    assert _units(out) <= render.MESSAGE_MAX <= 4096
    assert render.fit(out + "\n⚙️ state=rolled_back").startswith(head)  # clipping again keeps the head
    assert render.fit("short") == "short"
    wide = render.fit("😀" * 5000)  # every char is 2 UTF-16 units
    assert _units(wide) <= render.MESSAGE_MAX


async def test_many_same_source_lines_never_cut_the_rule_name_ip_or_action(tmp_path: Path) -> None:
    settings, bundles, _ = await _setup(tmp_path)
    bundle = _uc02(bundles)
    env = Env(tmp_path)
    tg = FakeTelegram()

    async def enqueue(action_id: str) -> None:
        return None

    bot = SocBot(tg, env.service, enqueue)
    action = env.action()
    await bot.notify(bundle, rule_based_triage(bundle, settings), action)
    first = tg.sent_to(SENIOR.chat_id)[0]
    title = first.text.split("\n", 1)[0]
    for i in range(120):
        await bot.progress(action.action_id, f"➕ alert-{i:04d} (cùng nguồn) · 🔁 25 cảnh báo giống nhau đã gộp")
    text = tg.messages[first.message_id].text
    assert text.startswith(title) and "10.10.10.10" in text and action.action_id in text
    assert render.CLIP_MARK in text and text.endswith("alert-0119 (cùng nguồn) · 🔁 25 cảnh báo giống nhau đã gộp")
    assert _units(text) <= render.MESSAGE_MAX
    assert len(tg.messages[first.message_id].buttons) == len(first.buttons)  # buttons untouched
