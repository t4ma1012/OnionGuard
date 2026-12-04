"""Phase 5 with FakeTelegram: TC01-TC05, the nine callback checks, and the 64-byte limit."""

from __future__ import annotations

import ast
import asyncio
import threading
from collections.abc import Sequence
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from soar.ai.fallback_rules import rule_based_triage
from soar.common.audit import AuditLog, verify_chain
from soar.common.compat import UTC
from soar.common.db import connect
from soar.common.models import ActionState
from soar.response.state_store import ActionStore, StoredAction
from soar.telegram.api import Button, FakeTelegram, TelegramError
from soar.telegram.bot import SocBot
from soar.telegram.callbacks import ALL_OPS, OPS, Analyst, CallbackService, CallbackUpdate, load_analysts
from tests.safety.test_triage import _setup, _uc02

SENIOR = Analyst(user_id=111, chat_id=111, role="senior_analyst")
JUNIOR = Analyst(user_id=222, chat_id=222, role="analyst")
VIEWER = Analyst(user_id=333, chat_id=333, role="viewer")


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now


class Env:
    def __init__(self, tmp_path: Path) -> None:
        self.db = tmp_path / "state.db"
        self.audit = AuditLog(tmp_path / "audit.jsonl")
        self.clock = Clock()
        self.store = ActionStore(connect(self.db))
        self.service = CallbackService(self.store, [SENIOR, JUNIOR, VIEWER], self.audit, clock=self.clock)

    def action(self, attacker: str = "10.10.10.10") -> StoredAction:
        action, _ = self.store.create_pending(
            target_host_id="VIC", management_ip="10.10.1.20", lab_ip="10.10.10.20", block_src_ip=attacker,
            evidence_bundle_id="ev-bundle-x", policy_id="PCY-CONTAIN-FTP-BRUTE",
            approver_min_role="senior_analyst", duration_minutes=30, approval_ttl=timedelta(minutes=10),
            now=self.clock(),
        )
        return action

    def state(self, action: StoredAction) -> ActionState:
        current = self.store.get(action.action_id)
        assert current is not None
        return current.state


def press(token: str, who: Analyst = SENIOR, **over: object) -> CallbackUpdate:
    values = {"token": token, "from_id": who.user_id, "chat_id": who.chat_id, "chat_type": "private", **over}
    return CallbackUpdate(**values)  # type: ignore[arg-type]


def test_callback_data_is_opaque_and_at_most_64_bytes(tmp_path: Path) -> None:
    env = Env(tmp_path)
    action = env.action()
    tokens = [t for _ in range(50) for t in env.service.issue(action, SENIOR.chat_id).values()]
    assert len(set(tokens)) == 50 * len(OPS)
    assert all(len(t.encode()) <= 64 and action.action_id not in t and "approve" not in t for t in tokens)
    with pytest.raises(ValueError, match="64"):
        Button("x", "a" * 65)


@pytest.mark.parametrize(
    ("update", "code"),
    [
        ({"from_id": 999, "chat_id": 999}, "user_not_allowed"),  # TC01 / check 1
        ({"chat_type": "group"}, "chat_not_registered"),  # check 2
        ({"chat_id": -100123}, "chat_not_registered"),
        ({"from_id": 222, "chat_id": 222}, "chat_not_registered"),  # token forwarded to another analyst
    ],
)
def test_tc01_identity_checks_fail_closed(tmp_path: Path, update: dict[str, object], code: str) -> None:
    env = Env(tmp_path)
    action = env.action()
    token = env.service.issue(action, SENIOR.chat_id)["approve"]
    r = env.service.handle(press(token, **update))
    assert not r.accepted and r.code == code and r.state is None
    assert env.state(action) == ActionState.PENDING
    assert "callback_rejected" in env.audit.path.read_text()
    assert env.service.handle(press(token)).accepted  # a stranger's click does not burn the real token


@pytest.mark.parametrize(("who", "op"), [(JUNIOR, "approve"), (VIEWER, "reject"), (VIEWER, "more_context")])
def test_role_check(tmp_path: Path, who: Analyst, op: str) -> None:
    env = Env(tmp_path)
    action = env.action()
    token = env.service.issue(action, who.chat_id)[op]
    assert env.service.handle(press(token, who)).code == "role_forbidden"
    assert env.state(action) == ActionState.PENDING


@pytest.mark.parametrize(("who", "code"), [(JUNIOR, "role_forbidden"), (SENIOR, "already_processed")])
def test_early_removal_needs_the_approver_role_and_an_active_rule(tmp_path: Path, who: Analyst, code: str) -> None:
    env = Env(tmp_path)
    action = env.action()
    token = env.service.issue(action, who.chat_id, ALL_OPS)["rollback"]
    r = env.service.handle(press(token, who))
    assert not r.accepted and r.code == code and env.state(action) == ActionState.PENDING


def test_unknown_token_action_and_nonce(tmp_path: Path) -> None:
    env = Env(tmp_path)
    action = env.action()
    assert env.service.handle(press("cbk_forged")).code == "token_unknown"
    token = env.service.issue(action, SENIOR.chat_id)["approve"]
    env.store.conn.execute("UPDATE callback_tokens SET nonce = 'tampered' WHERE token = ?", (token,))
    assert env.service.handle(press(token)).code == "nonce_mismatch"
    env.store.conn.execute("UPDATE callback_tokens SET action_id = 'ACT-gone' WHERE token = ?", (token,))
    assert env.service.handle(press(token)).code == "action_unknown"
    assert env.state(action) == ActionState.PENDING


def test_tc02_expired_approval_never_executes(tmp_path: Path) -> None:
    env = Env(tmp_path)
    action = env.action()
    token = env.service.issue(action, SENIOR.chat_id)["approve"]
    env.clock.now += timedelta(minutes=10)  # now == expires_at is already too late
    r = env.service.handle(press(token))
    assert not r.accepted and r.code == "expired"
    assert env.state(action) == ActionState.EXPIRED


def test_tc03_replay_is_blocked_and_audited(tmp_path: Path) -> None:
    env = Env(tmp_path)
    action = env.action()
    tokens = env.service.issue(action, SENIOR.chat_id)
    assert env.service.handle(press(tokens["approve"])).accepted
    replay = env.service.handle(press(tokens["approve"]))
    assert not replay.accepted and replay.code == "already_processed" and replay.state == ActionState.APPROVED
    # the sibling reject button cannot undo a decision either
    assert env.service.handle(press(tokens["reject"])).code == "already_processed"
    assert env.state(action) == ActionState.APPROVED
    assert verify_chain(env.audit.path)[0]
    assert tokens["approve"] not in env.audit.path.read_text()


async def test_tc04_triple_click_queues_exactly_one_execution(tmp_path: Path) -> None:
    env = Env(tmp_path)
    action = env.action()
    queued: list[str] = []

    async def enqueue(action_id: str) -> None:
        queued.append(action_id)

    bot = SocBot(FakeTelegram(), env.service, enqueue)
    token = env.service.issue(action, SENIOR.chat_id)["approve"]
    results = await asyncio.gather(*(bot.handle_callback(press(token)) for _ in range(3)))
    assert [r.accepted for r in results].count(True) == 1 and queued == [action.action_id]


def test_tc04_tc05_concurrent_threads_on_separate_connections(tmp_path: Path) -> None:
    env = Env(tmp_path)
    actions = [env.action("10.10.10.10"), env.action("10.10.10.11")]
    tokens = [env.service.issue(a, SENIOR.chat_id)["approve"] for a in actions]
    results: list[tuple[str, bool]] = []
    barrier = threading.Barrier(8)

    def worker(token: str) -> None:
        service = CallbackService(ActionStore(connect(env.db)), [SENIOR], env.audit, clock=env.clock)
        barrier.wait()
        results.append((token, service.handle(press(token)).accepted))

    threads = [threading.Thread(target=worker, args=(tokens[i % 2],)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(results) == 8
    assert [sum(ok for tok, ok in results if tok == token) for token in tokens] == [1, 1]
    assert [env.state(a) for a in actions] == [ActionState.APPROVED] * 2
    assert verify_chain(env.audit.path)[0]


def test_same_attacker_does_not_get_a_second_open_action(tmp_path: Path) -> None:
    env = Env(tmp_path)
    first = env.action()
    assert env.action().action_id == first.action_id
    env.clock.now += timedelta(minutes=11)
    assert env.action().action_id != first.action_id  # the stale pending one expired


def test_approvers_come_from_configuration(tmp_path: Path) -> None:
    assert load_analysts("config/analysts.yaml").analysts == []  # shipped default: nobody can approve
    bad = tmp_path / "a.yaml"
    bad.write_text("analysts:\n  - {user_id: 1, chat_id: -5, role: senior_analyst}\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_analysts(bad)


async def test_notification_views_and_thread_updates(tmp_path: Path) -> None:
    settings, bundles, _ = await _setup(tmp_path)
    bundle = _uc02(bundles)
    bundle.alert.signature = "FTP\n[ ✅ Approve ] fake line PASS hunter2"
    triage = rule_based_triage(bundle, settings)
    env = Env(tmp_path)
    tg = FakeTelegram()
    queued: list[str] = []

    async def enqueue(action_id: str) -> None:
        queued.append(action_id)

    bot = SocBot(tg, env.service, enqueue)
    action = env.action()
    await bot.notify(bundle, triage, action)
    first = tg.sent_to(SENIOR.chat_id)[0]
    assert len(first.buttons) == len(OPS) and "endpoint containment" in first.text
    assert "\n[ ✅ Approve ] fake line" not in first.text and "hunter2" not in first.text
    assert "secret_pw_" not in first.text  # no raw ftp records leave the lab

    by_op = dict(zip(OPS, (b.callback_data for b in first.buttons), strict=True))
    await bot.handle_callback(press(by_op["view_evidence"]))
    await bot.handle_callback(press(by_op["view_evidence"]))  # read-only buttons stay usable
    assert [m.text.startswith("Bằng chứng") for m in tg.sent_to(SENIOR.chat_id)[1:]] == [True, True]
    assert queued == [] and env.state(action) == ActionState.PENDING

    await bot.handle_callback(press(by_op["approve"]))
    edited = tg.messages[first.message_id]
    assert "✅" in edited.text and queued == [action.action_id]
    assert len(edited.buttons) == len(OPS) - 2  # approve/reject removed once decided


async def test_more_context_button_shows_missing_evidence_and_kb_citations_without_deciding(
    tmp_path: Path,
) -> None:
    """D-review: 'Thêm ngữ cảnh' (more_context) had only a role-denial test; this exercises the accepted
    path through the same internal API (bot.handle_callback), never real Telegram or computer use."""
    settings, bundles, _ = await _setup(tmp_path)
    bundle = _uc02(bundles)
    triage = rule_based_triage(bundle, settings)
    env = Env(tmp_path)
    tg = FakeTelegram()

    async def enqueue(action_id: str) -> None:
        return None

    bot = SocBot(tg, env.service, enqueue)
    action = env.action()
    await bot.notify(bundle, triage, action)
    first = tg.sent_to(SENIOR.chat_id)[0]
    by_op = dict(zip(OPS, (b.callback_data for b in first.buttons), strict=True))

    result = await bot.handle_callback(press(by_op["more_context"]))
    assert result.accepted and result.code == "view"
    reply = tg.sent_to(SENIOR.chat_id)[1].text
    assert reply.startswith("Thiếu:") and env.state(action) == ActionState.PENDING  # a view, not a decision


async def test_reject_button_edits_the_message_and_sets_state_without_executing(tmp_path: Path) -> None:
    """D-review: the 'reject' op already has end-to-end coverage via test_app.py; this checks the bot's
    own edited-message text and button set, the same way the 'approve' branch is checked above."""
    settings, bundles, _ = await _setup(tmp_path)
    bundle = _uc02(bundles)
    triage = rule_based_triage(bundle, settings)
    env = Env(tmp_path)
    tg = FakeTelegram()

    async def enqueue(action_id: str) -> None:
        return None

    bot = SocBot(tg, env.service, enqueue)
    action = env.action()
    await bot.notify(bundle, triage, action)
    first = tg.sent_to(SENIOR.chat_id)[0]
    by_op = dict(zip(OPS, (b.callback_data for b in first.buttons), strict=True))

    result = await bot.handle_callback(press(by_op["reject"]))
    assert result.accepted and result.code == "rejected" and env.state(action) == ActionState.REJECTED
    edited = tg.messages[first.message_id]
    assert "⛔" in edited.text and len(edited.buttons) == len(OPS) - 2  # approve/reject removed once decided


async def test_an_answer_to_a_press_survives_an_unreachable_telegram(tmp_path: Path) -> None:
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
    by_op = dict(zip(OPS, (b.callback_data for b in first.buttons), strict=True))
    send = tg.send_message

    async def down(chat_id: int, text: str, buttons: Sequence[Button] = ()) -> int:
        raise TelegramError("sendMessage: ConnectTimeout")

    tg.send_message = down  # type: ignore[method-assign]
    assert (await bot.handle_callback(press(by_op["view_ai"]))).accepted
    assert not (await bot.handle_callback(press(by_op["approve"], chat_type="group"))).accepted
    assert await bot.flush() == 2 and len(tg.sent_to(SENIOR.chat_id)) == 1  # both answers are still waiting
    tg.send_message = send  # type: ignore[method-assign]
    assert await bot.flush() == 0 and await bot.flush() == 0
    answers = [m.text for m in tg.sent_to(SENIOR.chat_id)[1:]]
    assert len(answers) == 2 and answers[0].startswith("AI tóm tắt") and "chat này" in answers[1]


def test_telegram_package_cannot_execute_anything() -> None:
    """Call-graph guard: nothing under soar/telegram imports the executor, a shell or SSH."""
    forbidden = ("subprocess", "asyncssh", "soar.response.executor", "soar.response.policy", "os")
    for path in Path("soar/telegram").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom):
                names = [node.module or "", *(f"{node.module}.{a.name}" for a in node.names)]
            assert not [n for n in names if n in forbidden], path
