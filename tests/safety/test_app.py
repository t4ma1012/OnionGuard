"""soar.app end to end on the lab-shaped fixture: real Bot API client against an in-memory server,
real soar_contain.sh on the fake VIC, and power cuts at every step (nothing lost, nothing twice)."""

from __future__ import annotations

import asyncio
import gzip
import json
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from fixtures.build import append_lines, build_lab_verified_tree
from fixtures.scenarios import BASE, KEY, settings_for
from soar.app import FAKE_NOTE, App
from soar.common.audit import verify_chain
from soar.common.config import Settings
from soar.common.models import ActionState, EvidenceBundle
from soar.integration.transport import LocalFileTransport
from soar.response.state_store import ActionStore, StoredAction
from soar.telegram.callbacks import OPS, AnalystsFile
from tests.safety.botapi_server import TOKEN, BotServer
from tests.safety.test_response import Killed
from tests.safety.test_telegram import SENIOR, Clock
from tests.safety.victim import FakeVictim

APPROVE, REJECT = OPS.index("approve"), OPS.index("reject")


class Rig:
    def __init__(self, tmp: Path, live: bool = False) -> None:
        build_lab_verified_tree(tmp / "nsm", BASE)
        work = tmp / "work"
        work.mkdir()
        self.settings: Settings = settings_for(tmp / "nsm", work).model_copy(
            update={"actions_db": str(work / "actions.db"), "poll_interval_seconds": 0.05}
        )
        self.tmp = tmp
        self.clock = Clock()
        self.clock.now = BASE + timedelta(minutes=5)
        self.server = BotServer()
        self.victim = FakeVictim(tmp / "vic") if live else None
        self.env = {"TELEGRAM_BOT_TOKEN": TOKEN}
        self.app: App | None = None

    def start(self) -> App:
        self.app = App(
            self.settings, KEY, AnalystsFile(analysts=[SENIOR]), LocalFileTransport(), env=self.env,
            telegram_http=self.server.transport(), shell=self.victim, clock=self.clock,
        )
        return self.app

    async def power_cut(self) -> App:
        assert self.app is not None
        await self.app.close()
        return self.start()

    async def cycle(self, times: int = 2) -> None:
        assert self.app is not None
        for _ in range(times):
            await self.app.run_once()

    def actions(self) -> list[StoredAction]:
        assert self.app is not None
        return ActionStore(self.app.actions).list(*ActionState)

    def approvals_asked(self) -> list[int]:
        # the approval thread only, not a needs_review alarm with its close button
        threads = self.server.messages.items()
        return [i for i, m in threads if "reply_markup" in m and "Bằng chứng" in str(m["reply_markup"])]

    def press(self, op: int = APPROVE) -> None:
        [message_id] = self.approvals_asked()
        self.server.press(self.server.button(message_id, op), SENIOR.user_id)

    def audit(self) -> str:
        assert verify_chain(self.settings.audit_path)[0]
        return Path(self.settings.audit_path).read_text(encoding="utf-8")


def dying(real: Callable[..., Any], after: bool) -> Callable[..., Any]:
    def run(*args: Any, **kwargs: Any) -> Any:
        if after:
            real(*args, **kwargs)
        raise Killed

    return run


def one_action_one_request(rig: Rig) -> StoredAction:
    [action] = rig.actions()
    assert len(rig.approvals_asked()) == 1
    return action


async def test_whole_service_dry_run_by_default(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    app = rig.start()
    assert not app.executor.live and not app.llm.real
    await rig.cycle()
    action = one_action_one_request(rig)
    text = rig.server.sent(SENIOR.chat_id)[0]
    assert text.startswith(FAKE_NOTE) and "[DRY-RUN]" in text and action.state == ActionState.PENDING
    rig.press()
    await rig.cycle()
    assert one_action_one_request(rig).state == ActionState.ACTIVE
    rig.clock.now += timedelta(minutes=31)
    await rig.cycle()
    assert one_action_one_request(rig).state == ActionState.ROLLED_BACK
    assert "state=rolled_back" in rig.server.messages[1]["text"] and TOKEN not in rig.audit()


@pytest.mark.parametrize("point", ["eve_read", "before_link", "before_message", "before_mark"])
async def test_power_cut_while_ingesting_loses_and_repeats_nothing(tmp_path: Path, point: str) -> None:
    rig = Rig(tmp_path)
    app = rig.start()
    if point == "eve_read":  # alerts are marked read, the poll has not returned them yet
        app.adapter._poll_single_zeek_log = dying(lambda *a: None, False)  # type: ignore[method-assign]
    elif point == "before_link":
        store = app.flow.store
        store.create_pending = dying(store.create_pending, True)  # type: ignore[method-assign]
    elif point == "before_message":
        app.bot.notify = dying(lambda *a, **k: None, False)  # type: ignore[method-assign]
    else:
        app.service.mark_forwarded = dying(app.service.mark_forwarded, False)  # type: ignore[method-assign]
    with pytest.raises(Killed):
        await app.run_once()
    await rig.power_cut()
    await rig.cycle(3)
    assert one_action_one_request(rig).state == ActionState.PENDING


async def test_reprocessing_after_a_decision_never_asks_again(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    app = rig.start()
    await rig.cycle()
    rig.press(REJECT)
    await rig.cycle()
    app.checkpoints.conn.execute("UPDATE bundles SET forwarded = 0")  # as if "forwarded" was never saved
    await rig.power_cut()
    await rig.cycle()
    assert one_action_one_request(rig).state == ActionState.REJECTED


async def test_approval_survives_a_power_cut_and_runs_exactly_once(tmp_path: Path) -> None:
    rig = Rig(tmp_path, live=True)
    app = rig.start()
    await rig.cycle()
    rig.press()
    await app.telegram_once()  # approval recorded, then the power goes
    assert rig.victim is not None and writes(rig.victim) == []
    await rig.power_cut()
    await rig.cycle(3)
    assert one_action_one_request(rig).state == ActionState.ACTIVE
    assert [c[0] for c in rig.victim.calls].count("add") == 1 and len(rig.victim.rules()) == 1


async def test_power_cut_right_after_the_rule_was_added(tmp_path: Path) -> None:
    rig = Rig(tmp_path, live=True)
    app = rig.start()
    await rig.cycle()
    rig.press()
    await app.telegram_once()
    victim = rig.victim
    assert victim is not None
    real_run = victim.run

    async def die_after_add(ip: str, args: Any) -> tuple[int, str]:
        result = await real_run(ip, args)
        if args[0] == "add":
            raise Killed
        return result

    victim.run = die_after_add  # type: ignore[method-assign]
    with pytest.raises(Killed):
        await app.act_once()
    victim.run = real_run  # type: ignore[method-assign]
    await rig.power_cut()
    await rig.cycle(3)
    assert one_action_one_request(rig).state == ActionState.NEEDS_REVIEW and len(victim.rules()) == 1
    assert len(alarms(rig, "ĐÃ bị chặn", "cần xác nhận")) == 1 and not alarms(rig, "CHƯA bị chặn")
    assert [c[0] for c in victim.calls].count("add") == 1
    rig.clock.now += timedelta(minutes=31)
    await rig.cycle(3)
    assert one_action_one_request(rig).state == ActionState.ROLLED_BACK and victim.rules() == []


def writes(victim: FakeVictim) -> list[list[str]]:
    """Every call but the read-only orphan scan ("list")."""
    return [c for c in victim.calls if c[0] != "list"]


def alarms(rig: Rig, *words: str) -> list[str]:
    return [t for t in rig.server.sent(SENIOR.chat_id) if all(w in t for w in words)]


async def interrupted_before_add(rig: Rig) -> FakeVictim:
    app = rig.start()
    await rig.cycle()
    rig.press()
    await app.telegram_once()
    victim = rig.victim
    assert victim is not None
    real_run = victim.run

    async def die_at_add(ip: str, args: Any) -> tuple[int, str]:
        if args[0] == "add":
            raise Killed
        return await real_run(ip, args)

    victim.run = die_at_add  # type: ignore[method-assign]
    with pytest.raises(Killed):
        await app.act_once()
    victim.run = real_run  # type: ignore[method-assign]
    return victim


async def test_restart_with_no_rule_on_the_victim_says_not_blocked_after_asking(tmp_path: Path) -> None:
    rig = Rig(tmp_path, live=True)
    victim = await interrupted_before_add(rig)
    await rig.power_cut()
    calls = len(victim.calls)
    await rig.cycle()
    assert not alarms(rig, "CHƯA bị chặn")  # the lost "add" could still land
    rig.clock.now += timedelta(seconds=121)
    await rig.cycle(3)
    assert one_action_one_request(rig).state == ActionState.FAILED
    assert len(alarms(rig, "Đã hỏi VIC", "CHƯA bị chặn")) == 1
    assert {c[0] for c in victim.calls[calls:]} - {"list"} == {"check"} and victim.rules() == []


async def test_restart_with_an_unreachable_victim_never_claims_not_blocked(tmp_path: Path) -> None:
    rig = Rig(tmp_path, live=True)
    victim = await interrupted_before_add(rig)
    victim.unreachable = True
    await rig.power_cut()
    await rig.cycle(3)
    rig.clock.now += timedelta(hours=2)
    await rig.cycle(3)
    assert one_action_one_request(rig).state == ActionState.EXECUTING
    assert len(alarms(rig, "KHÔNG XÁC ĐỊNH")) == 1
    everything = " ".join(m["text"] for m in rig.server.messages.values())
    assert "CHƯA bị chặn" not in everything and "chưa bị chặn" not in everything.lower()
    victim.unreachable = False
    await rig.cycle(3)
    assert one_action_one_request(rig).state == ActionState.FAILED
    assert len(alarms(rig, "Đã hỏi VIC", "CHƯA bị chặn")) == 1


async def test_unannounced_state_change_is_reported_after_restart(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    app = rig.start()
    await rig.cycle()
    rig.press()
    await app.telegram_once()
    app.flow.sync_reports = dying(lambda: None, False)  # type: ignore[method-assign]
    app.flow._report = lambda ids: asyncio.sleep(0)  # type: ignore[method-assign,assignment]
    with pytest.raises(Killed):
        await app.act_once()
    await rig.power_cut()
    await rig.cycle()
    assert "state=active" in rig.server.messages[1]["text"]


async def test_telegram_outage_delays_messages_but_not_rollback(tmp_path: Path) -> None:
    rig = Rig(tmp_path, live=True)
    rig.start()
    rig.server.down = True
    await rig.cycle()
    assert rig.server.messages == {} and rig.actions()[0].state == ActionState.PENDING
    rig.server.down = False
    await rig.cycle()
    rig.press()
    await rig.cycle()
    rig.server.down = True
    rig.clock.now += timedelta(minutes=31)
    await rig.cycle()
    assert one_action_one_request(rig).state == ActionState.ROLLED_BACK
    assert rig.victim is not None and rig.victim.rules() == []
    rig.server.down = False
    await rig.cycle()
    assert "state=rolled_back" in rig.server.messages[1]["text"]


async def test_needs_review_sends_a_new_message_once(tmp_path: Path) -> None:
    rig = Rig(tmp_path, live=True)
    rig.start()
    await rig.cycle()
    rig.press()
    await rig.cycle()
    assert rig.victim is not None
    rig.victim.state.write_text("", encoding="utf-8")  # someone removed the rule by hand
    await rig.cycle(3)
    assert len([m for m in rig.server.sent(SENIOR.chat_id) if m.startswith("🆘")]) == 1


async def test_without_a_token_nothing_is_lost(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.env = {}
    app = rig.start()
    assert app.api is None
    await rig.cycle()
    rig.env = {"TELEGRAM_BOT_TOKEN": TOKEN}
    await rig.power_cut()
    await rig.cycle()
    assert one_action_one_request(rig).state == ActionState.PENDING


async def test_a_malformed_token_disables_telegram_but_not_the_service(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.env = {"TELEGRAM_BOT_TOKEN": "pasted wrong"}
    app = rig.start()
    assert app.api is None
    await rig.cycle()
    assert rig.actions()[0].state == ActionState.PENDING


async def test_a_failing_execution_does_not_hold_up_rollbacks(tmp_path: Path) -> None:
    rig = Rig(tmp_path, live=True)
    app = rig.start()
    await rig.cycle()
    rig.press()
    await rig.cycle()
    rig.clock.now += timedelta(minutes=31)

    async def broken() -> None:
        raise RuntimeError("bad approval")

    app.flow.process_approved = broken  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        await app.act_once()
    assert rig.actions()[0].state == ActionState.ROLLED_BACK


async def test_old_alerts_are_audited_not_proposed(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.clock.now = BASE + timedelta(hours=12)
    rig.start()
    await rig.cycle()
    assert rig.actions() == [] and rig.server.messages == {} and "alert_stale" in rig.audit()


async def test_alert_rotated_away_during_downtime_is_still_found(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    for eve in (tmp_path / "nsm" / "suricata").glob("eve-*.json"):
        Path(f"{eve}.gz").write_bytes(gzip.compress(eve.read_bytes()))
        eve.unlink()
    rig.start()
    await rig.cycle(3)
    one_action_one_request(rig)


async def test_torn_audit_line_does_not_stop_the_service(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.start()
    await rig.cycle()
    with open(rig.settings.audit_path, "a", encoding="utf-8") as fh:
        fh.write('{"seq": 99, "event": "half')
    await rig.power_cut()
    assert "audit_torn_tail" in rig.audit()
    assert "half" in Path(f"{rig.settings.audit_path}.torn").read_text(encoding="utf-8")


async def test_only_one_instance_per_database(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    first = rig.start()
    with pytest.raises(RuntimeError, match="another soar.app"):
        rig.start()
    await first.close()


@pytest.mark.parametrize("flag", [None, "0", "true"])
async def test_service_stays_dry_run_without_the_exact_flag(tmp_path: Path, flag: str | None) -> None:
    rig = Rig(tmp_path)
    if flag is not None:
        rig.env["SOAR_EXECUTOR_LIVE"] = flag
    assert not rig.start().executor.live


async def test_running_loops_handle_an_approval_and_stop_cleanly(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    app = rig.start()
    stop = asyncio.Event()
    task = asyncio.create_task(app.run(stop))

    async def until(condition: Callable[[], bool]) -> None:
        for _ in range(400):
            if condition():
                return
            assert not task.done(), task.exception()
            await asyncio.sleep(0.05)
        raise AssertionError("timeout")

    await until(lambda: bool(rig.approvals_asked()))
    rig.press()
    await until(lambda: "state=active" in rig.server.messages[1]["text"])
    stop.set()
    await asyncio.wait_for(task, 5)
    one_action_one_request(rig)
    await app.close()


async def test_a_cut_between_the_action_and_its_link_keeps_neither(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    app = rig.start()
    real = app.flow.store.create_pending

    def cut_inside(*args: Any, **kwargs: Any) -> Any:
        def die(_action_id: str) -> None:
            raise Killed

        return real(*args, **{**kwargs, "link": die})

    app.flow.store.create_pending = cut_inside  # type: ignore[method-assign]
    with pytest.raises(Killed):
        await app.run_once()
    assert rig.actions() == []
    await rig.power_cut()
    await rig.cycle(3)
    assert one_action_one_request(rig).state == ActionState.PENDING


async def test_a_failed_action_rings_the_phone_once(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    app = rig.start()
    await rig.cycle()
    action = one_action_one_request(rig)
    app.flow.store.conn.execute("UPDATE actions SET state = ? WHERE action_id = ?", ("failed", action.action_id))
    await rig.cycle(3)
    assert len(alarms(rig, "THẤT BẠI", "Không lệnh chặn nào được gửi")) == 1 and not alarms(rig, "CHƯA bị chặn")


async def test_a_burst_of_the_same_warning_asks_the_llm_once_and_says_how_many(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    [eve] = (tmp_path / "nsm" / "suricata").glob("eve-*.json")
    first = json.loads(eve.read_text(encoding="utf-8").splitlines()[0])
    stamp = datetime.fromisoformat(first["timestamp"].replace("+0000", "+00:00"))
    for n in range(1, 8):  # seven more flows of the same brute force, a few seconds apart
        copy = {**first, "timestamp": (stamp + timedelta(seconds=4 * n)).isoformat(),
                "dest_port": first["dest_port"] + n, "flow_id": n, "community_id": f"1:burst{n}="}
        append_lines(eve, [json.dumps(copy)])
    app = rig.start()
    asked: list[str] = []
    real = app.triage.triage

    async def counting(bundle: EvidenceBundle, *args: Any) -> Any:
        asked.append(bundle.alert.original_ref.sid_or_uid)
        return await real(bundle, *args)

    app.triage.triage = counting  # type: ignore[method-assign]
    await rig.cycle()
    assert asked.count("2002383") == 1
    one_action_one_request(rig)
    assert "8 cảnh báo giống nhau đã gộp" in "\n".join(rig.server.sent(SENIOR.chat_id))
