"""Phase 6: policy, executor, reconciler (TC06-TC13) and the VIC wrapper against a mock iptables."""

from __future__ import annotations

import ast
import dataclasses
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import asyncssh
import pytest

from fixtures.scenarios import KEY, uc02_bundle, uc05_bundle
from soar.ai.fallback_rules import rule_based_triage
from soar.ai.llm.fake import FakeLLMClient
from soar.ai.triage import TriageService
from soar.common.audit import AuditLog, verify_chain
from soar.common.config import Settings, load_settings
from soar.common.crypto import canonical_json, hmac_sha256_hex, sha256_hex
from soar.common.db import connect
from soar.common.models import (
    ActionState,
    EvidenceBundle,
    EvidenceItem,
    Integrity,
    Predicate,
    Provenance,
    RecommendedResponse,
)
from soar.response.executor import Executor, SshVictimShell, VictimUnreachable, executor_from_env
from soar.response.policy import ApprovedAction, ContainRequest, PolicyEngine, evaluate_predicate, load_policies
from soar.response.state_store import ActionStore, StoredAction
from soar.response.workflow import RULE_NOTE, ResponseWorkflow
from soar.telegram.api import FakeTelegram
from soar.telegram.bot import SocBot
from soar.telegram.callbacks import OPS, CallbackService, CallbackUpdate
from tests.safety.test_telegram import SENIOR, Clock
from tests.safety.victim import FakeVictim

FTP = "PCY-CONTAIN-FTP-BRUTE"
GOOD = ContainRequest("brute-force-ftp", "VIC", "10.10.1.20", "10.10.10.20", "10.10.10.10", 30)


class Lab:
    """Whole response chain with FakeLLM, FakeTelegram and (optionally) the fake VIC."""

    def __init__(self, tmp: Path, settings: Settings, bundle: EvidenceBundle, victim: FakeVictim | None) -> None:
        self.tmp, self.settings, self.bundle, self.victim = tmp, settings, bundle, victim
        self.clock = Clock()
        self.clock.now = bundle.alert.event_time + timedelta(minutes=10)
        self.approvals: list[str] = []
        self.tg = FakeTelegram()
        self.boot()

    def boot(self) -> None:
        """Everything a restarted process would rebuild from disk."""
        self.audit = AuditLog(self.tmp / "response_audit.jsonl")
        self.store = ActionStore(connect(self.tmp / "actions.db"))
        self.executor = Executor(self.settings, self.store, self.audit, self.victim, clock=self.clock)
        self.engine = PolicyEngine(self.settings, load_policies("config/policies"), KEY, self.audit, clock=self.clock)
        self.callbacks = CallbackService(self.store, [SENIOR], self.audit, clock=self.clock)

        async def enqueue(action_id: str) -> None:
            self.approvals.append(action_id)

        self.bot = SocBot(self.tg, self.callbacks, enqueue)
        self.flow = ResponseWorkflow(self.engine, self.executor, self.bot)

    async def propose(self) -> StoredAction:
        llm = FakeLLMClient([rule_based_triage(self.bundle, self.settings).model_dump_json()])
        outcome = await TriageService(llm, self.settings, self.audit, KEY).triage(self.bundle)
        action, reasons = await self.flow.propose(self.bundle, outcome)
        assert action is not None, reasons
        return action

    def token(self, op: str = "approve") -> str:
        buttons = next(m for m in self.tg.messages.values() if m.buttons).buttons
        return dict(zip(OPS, (b.callback_data for b in buttons), strict=False))[op]

    async def approve(self) -> StoredAction:
        action = await self.propose()
        r = await self.bot.handle_callback(CallbackUpdate(self.token(), SENIOR.user_id, SENIOR.chat_id, "private"))
        assert r.accepted and self.approvals == [action.action_id]
        return action

    async def activate(self) -> StoredAction:
        action = await self.approve()
        result = await self.flow.on_approved(action.action_id)
        assert result is not None and result.state == ActionState.ACTIVE, result
        return result

    def get(self, action: StoredAction) -> StoredAction:
        current = self.store.get(action.action_id)
        assert current is not None
        return current

    def audit_text(self) -> str:
        assert verify_chain(self.audit.path)[0]
        return self.audit.path.read_text(encoding="utf-8")


async def lab(tmp_path: Path, live: bool = True) -> Lab:
    settings, bundle = await uc02_bundle(tmp_path)
    return Lab(tmp_path, settings, bundle, FakeVictim(tmp_path / "vic") if live else None)


def resign(bundle: EvidenceBundle) -> EvidenceBundle:
    payload = canonical_json(bundle.model_dump(mode="json", exclude={"integrity"}))
    bundle.integrity = Integrity(sha256_bundle=sha256_hex(payload), hmac_sha256=hmac_sha256_hex(KEY, payload))
    return bundle


# --- full chain ---------------------------------------------------------------------------------


async def test_full_chain_apply_verify_expire_rollback(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.activate()
    [rule] = env.victim.rules()
    assert rule == f"INPUT -i ens34 -s 10.10.10.10 -m comment --comment SOAR-{action.action_id} -j DROP"
    assert await env.flow.reconcile() == []  # healthy: nothing changes
    env.clock.now += timedelta(minutes=30)
    [done] = await env.flow.reconcile()
    assert done.state == ActionState.ROLLED_BACK and env.victim.rules() == []
    log = env.audit_text()
    for event in (
        "action_pending",
        "callback_accepted",
        "policy_allowed",
        "action_executing",
        "action_active",
        "action_rolled_back",
    ):
        assert event in log
    thread = next(m for m in env.tg.messages.values() if m.buttons).text
    assert "Policy: PASSED" in thread and "rolled_back" in thread
    assert all(call[0] in ("add", "remove", "check") for call in env.victim.calls)
    assert all(call[3:] == (["30"] if call[0] == "add" else []) for call in env.victim.calls)


UNDO = "↩️ Gỡ chặn"


def buttons(env: Lab) -> dict[str, str]:
    return {b.label: b.callback_data for b in next(m for m in env.tg.messages.values() if m.buttons).buttons}


@pytest.mark.parametrize("live", [True, False])
async def test_a_misclicked_approval_can_be_undone_early(tmp_path: Path, live: bool) -> None:
    env = await lab(tmp_path, live)
    await env.propose()
    assert UNDO not in buttons(env)  # nothing to undo before a decision
    action = await env.activate()
    env.clock.now += timedelta(minutes=20)  # long after the 15-minute life of the other buttons
    update = CallbackUpdate(buttons(env)[UNDO], SENIOR.user_id, SENIOR.chat_id, "private")
    assert (await env.bot.handle_callback(update)).accepted
    [done] = await env.flow.reconcile()  # 10 minutes before the rule would have expired
    assert done.action_id == action.action_id and done.state == ActionState.ROLLED_BACK
    if env.victim is not None:
        assert env.victim.rules() == [] and env.victim.timers() == []
    assert UNDO not in buttons(env)
    assert (await env.bot.handle_callback(update)).code == "already_processed"
    assert '"op":"rollback"' in env.audit_text().replace(" ", "")


async def test_default_is_dry_run_and_says_so(tmp_path: Path) -> None:
    env = await lab(tmp_path, live=False)
    action = await env.activate()
    assert action.dry_run and not env.executor.live
    assert "DRY-RUN" in next(m for m in env.tg.messages.values() if m.buttons).text
    env.clock.now += timedelta(minutes=30)
    [done] = await env.flow.reconcile()
    assert done.state == ActionState.ROLLED_BACK
    assert "victim_command" not in env.audit_text()


@pytest.mark.parametrize("flag", [{}, {"SOAR_EXECUTOR_LIVE": "0"}, {"SOAR_EXECUTOR_LIVE": "true"}])
async def test_live_mode_needs_the_exact_flag(tmp_path: Path, flag: dict[str, str]) -> None:
    env = await lab(tmp_path, live=False)
    assert not executor_from_env(env.settings, env.store, env.audit, flag).live
    with pytest.raises(FileNotFoundError):  # the flag alone is not enough without key and known_hosts
        executor_from_env(
            env.settings.model_copy(update={"exec_ssh_key_path": str(tmp_path / "nokey")}),
            env.store,
            env.audit,
            {"SOAR_EXECUTOR_LIVE": "1"},
        )


async def test_nothing_runs_without_human_approval(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.propose()
    assert await env.flow.on_approved(action.action_id) is not None
    await env.flow.process_approved()
    assert env.victim.calls == [] and env.get(action).state == ActionState.PENDING
    with pytest.raises(PermissionError):
        ApprovedAction(action.action_id, "VIC", "10.10.1.20", "10.10.10.10", 30)
    with pytest.raises(PermissionError):
        await env.executor.execute(action)  # type: ignore[arg-type]


async def test_many_alerts_one_action(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    first = await env.propose()
    assert (await env.propose()).action_id == first.action_id
    assert len(env.store.list(ActionState.PENDING)) == 1


async def test_uc05_flood_is_allowed_by_its_own_policy(tmp_path: Path) -> None:
    settings, bundle = await uc05_bundle(tmp_path)
    env = Lab(tmp_path, settings, bundle, None)
    action = await env.propose()
    assert action.policy_id == "PCY-CONTAIN-DOS" and action.duration_minutes == 15


# --- policy: TC09, TC11, TC12, TC13 --------------------------------------------------------------


async def test_policy_allows_the_real_attack_shape(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    assert env.bundle.alert.src_ip.compressed == "10.10.10.20"  # response rule: src is the victim
    assert env.engine.evaluate(FTP, env.bundle, GOOD) == []


async def test_naive_src_ip_choice_would_block_the_victim_and_is_denied(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    naive = dataclasses.replace(GOOD, block_src_ip=str(env.bundle.alert.src_ip))
    reasons = " ".join(env.engine.evaluate(FTP, env.bundle, naive))
    assert "protected asset" in reasons or "equals the victim" in reasons


@pytest.mark.parametrize(
    "ip",
    [
        "10.10.1.30",
        "10.10.1.2",
        "192.168.94.133",
        "192.168.94.2",
        "10.10.1.1",
        "192.168.17.130",
        "192.168.17.131",
        "192.168.17.132",
        "192.168.17.2",
    ],
)
async def test_tc11_protected_networks_are_never_blocked(tmp_path: Path, ip: str) -> None:
    env = await lab(tmp_path)
    assert "protected network" in " ".join(
        env.engine.evaluate(FTP, env.bundle, dataclasses.replace(GOOD, block_src_ip=ip))
    )


@pytest.mark.parametrize(
    "ip",
    [
        "10.10.10.20",
        "10.10.10.30",
        "10.10.10.1",
        "127.0.0.1",
        "255.255.255.255",
        "224.0.0.1",
        "10.10.10.255",
        "8.8.8.8",
        "not-an-ip",
    ],
)
async def test_other_forbidden_block_targets(tmp_path: Path, ip: str) -> None:
    env = await lab(tmp_path)
    assert env.engine.evaluate(FTP, env.bundle, dataclasses.replace(GOOD, block_src_ip=ip))


async def test_tc12_management_ip_in_block_position_is_denied(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    reasons = env.engine.evaluate(FTP, env.bundle, dataclasses.replace(GOOD, block_src_ip="10.10.1.20"))
    assert any("management or lab address" in r for r in reasons)


@pytest.mark.parametrize("name", ["target_host_id", "management_ip", "lab_ip", "block_src_ip"])
async def test_tc13_missing_target_information_is_denied(tmp_path: Path, name: str) -> None:
    env = await lab(tmp_path)
    reasons = env.engine.evaluate(FTP, env.bundle, dataclasses.replace(GOOD, **{name: None}))  # type: ignore[arg-type]
    assert reasons == [f"missing required action parameters: {name}"]


async def test_tc09_missing_evidence_is_denied(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    # the lab has no ftp.log: a policy that needs 530 replies is simply false
    ftp530 = Predicate(
        field="reply_code",
        operator="count_eq_ge",
        value=20,
        match_value=530,
        time_window_seconds=60,
        evidence_source="ev_bundle.evidence_items[zeek_ftp_log]",
    )
    assert not evaluate_predicate(ftp530, env.bundle)
    stripped = env.bundle.model_copy(deep=True)
    stripped.evidence_items = [i for i in stripped.evidence_items if i.type != "zeek_conn_summary"]
    assert any("predicate false" in r for r in env.engine.evaluate(FTP, resign(stripped), GOOD))
    triage = rule_based_triage(env.bundle, env.settings)
    assert any("zeek_ftp_log" in m for m in triage.missing_information)


async def test_zeek_heuristic_alone_cannot_authorise_ftp_containment(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    only_zeek = env.bundle.model_copy(deep=True)
    only_zeek.evidence_items = [i for i in only_zeek.evidence_items if i.type != "suricata_alert"]
    assert any("suricata_alert" in r for r in env.engine.evaluate(FTP, resign(only_zeek), GOOD))


async def test_tampered_evidence_and_llm_opinion_do_not_help(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    tampered = env.bundle.model_copy(deep=True)
    tampered.alert.signature = "changed after signing"
    assert env.engine.evaluate(FTP, tampered, GOOD) == ["evidence bundle integrity/HMAC check failed"]
    few = env.bundle.model_copy(deep=True)
    summary = next(i for i in few.evidence_items if i.type == "zeek_conn_summary")
    assert isinstance(summary.data, dict)
    summary.data["sessions"] = 9  # one below the policy threshold
    assert any("sessions ge" in r for r in env.engine.evaluate(FTP, resign(few), GOOD))


async def test_evidence_swapped_after_approval_is_refused(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.approve()
    forged = env.bundle.model_copy(deep=True)
    forged.alert.signature = "forged"
    env.store.conn.execute("UPDATE action_bundles SET bundle = ?", (forged.model_dump_json(),))
    result = await env.flow.on_approved(action.action_id)
    assert result is not None and result.state == ActionState.FAILED and env.victim.calls == []


# --- executor and reconciler: TC06, TC07, TC08 ---------------------------------------------------


class Killed(BaseException):
    """Stands for the process dying: nothing after this line runs."""


@pytest.mark.parametrize(
    ("when", "expected"), [("before_add", ActionState.FAILED), ("after_add", ActionState.NEEDS_REVIEW)]
)
async def test_tc06_kill_mid_execution_then_restart(tmp_path: Path, when: str, expected: ActionState) -> None:
    env = await lab(tmp_path)
    victim = env.victim
    assert victim is not None
    action = await env.approve()
    real_run = victim.run

    async def dying_run(ip: str, args: Any) -> tuple[int, str]:
        if args[0] == "add":
            if when == "after_add":
                await real_run(ip, args)
            raise Killed
        return await real_run(ip, args)

    victim.run = dying_run  # type: ignore[method-assign]
    with pytest.raises(Killed):
        await env.flow.on_approved(action.action_id)
    victim.run = real_run  # type: ignore[method-assign]
    env.boot()  # VM5 restart
    assert env.get(action).state == ActionState.EXECUTING and env.get(action).expires_at is not None
    await env.flow.reconcile()
    if when == "before_add":  # the lost "add" could still land: not "failed" until the grace period is over
        assert env.get(action).state == ActionState.EXECUTING
        env.clock.now += timedelta(seconds=121)
        await env.flow.reconcile()
    assert env.get(action).state == expected
    assert len(victim.rules()) == (1 if when == "after_add" else 0)
    assert [c[0] for c in victim.calls].count("add") == (1 if when == "after_add" else 0)  # never re-applied
    if when == "after_add":  # the schedule survived the restart: the unconfirmed rule still expires
        env.clock.now += timedelta(minutes=31)
        env.boot()
        await env.flow.reconcile()
        assert env.get(action).state == ActionState.ROLLED_BACK and victim.rules() == []


async def test_lost_connection_after_add_is_resolved_by_asking_the_victim(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.approve()
    env.victim.drop_reply_for = {"add"}
    result = await env.flow.on_approved(action.action_id)
    assert result is not None and result.state == ActionState.EXECUTING
    env.victim.drop_reply_for = set()
    await env.flow.reconcile()
    assert env.get(action).state == ActionState.NEEDS_REVIEW and len(env.victim.rules()) == 1


@pytest.mark.parametrize("mode", ["remove_fails", "unreachable"])
async def test_tc07_failed_rollback_ends_in_needs_review(tmp_path: Path, mode: str) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.activate()
    if mode == "remove_fails":
        env.victim.fail_verbs = {"remove"}
    else:
        env.victim.unreachable = True
    env.clock.now += timedelta(minutes=31)
    for _ in range(40):
        await env.flow.reconcile()
        env.clock.now += timedelta(minutes=20)  # past any back-off
        if env.get(action).state != ActionState.ACTIVE:
            break
    final = env.get(action)
    assert final.state == ActionState.NEEDS_REVIEW
    assert final.rollback_attempts == env.settings.rollback_max_attempts
    assert len(env.victim.rules()) == 1  # still recorded and still there: a human must act
    assert "needs_review" in next(m for m in env.tg.messages.values() if m.buttons).text


async def test_rollback_backoff_is_respected(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.activate()
    env.victim.fail_verbs = {"remove"}
    env.clock.now += timedelta(minutes=31)
    await env.flow.reconcile()
    await env.flow.reconcile()  # immediately again: too early to retry
    assert env.get(action).rollback_attempts == 1
    env.victim.fail_verbs = set()
    env.clock.now += timedelta(seconds=31)
    await env.flow.reconcile()
    assert env.get(action).state == ActionState.ROLLED_BACK


async def test_remove_reply_lost_still_ends_rolled_back(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.activate()
    env.victim.drop_reply_for = {"remove"}
    env.clock.now += timedelta(minutes=31)
    await env.flow.reconcile()
    env.victim.drop_reply_for = set()
    env.clock.now += timedelta(minutes=5)
    await env.flow.reconcile()
    assert env.get(action).state == ActionState.ROLLED_BACK


@pytest.mark.parametrize("change", ["deleted", "duplicated"])
async def test_tc08_manual_rule_change_is_detected_not_repaired(tmp_path: Path, change: str) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.activate()
    [rule] = env.victim.rules()
    env.victim.state.write_text("" if change == "deleted" else f"{rule}\n{rule}\n", encoding="utf-8")
    calls = len(env.victim.calls)
    await env.flow.reconcile()
    assert env.get(action).state == ActionState.NEEDS_REVIEW
    assert [c[0] for c in env.victim.calls[calls:]] == ["check"]  # no add, no remove


async def test_duplicate_delivery_applies_once(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.activate()
    await env.flow.on_approved(action.action_id)
    assert [c[0] for c in env.victim.calls].count("add") == 1 and len(env.victim.rules()) == 1


async def test_stale_approval_is_not_executed_after_downtime(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.approve()
    env.clock.now += timedelta(hours=2)
    env.boot()
    await env.flow.reconcile()
    await env.flow.process_approved()
    assert env.get(action).state == ActionState.EXPIRED and env.victim.calls == []


async def test_real_action_is_not_marked_removed_by_a_dry_run_process(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.activate()
    env.victim = None
    env.boot()  # restarted without the live flag
    env.clock.now += timedelta(minutes=31)
    await env.flow.reconcile()
    assert env.get(action).state == ActionState.NEEDS_REVIEW
    env.victim = FakeVictim(tmp_path / "vic")  # live again: the rule must still get removed
    env.boot()
    await env.flow.reconcile()
    assert env.get(action).state == ActionState.ROLLED_BACK and env.victim.rules() == []


# --- regressions from the Codex review -----------------------------------------------------------


async def test_add_cannot_be_sent_outside_an_approved_execution(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.propose()
    assert not action.dry_run  # the approver is told this one is real
    with pytest.raises(PermissionError):
        await env.executor.call(action, "add")
    assert env.victim.calls == []


async def test_approval_given_for_a_dry_run_never_becomes_a_real_block(tmp_path: Path) -> None:
    env = await lab(tmp_path, live=False)
    action = await env.approve()
    env.victim = FakeVictim(tmp_path / "vic")
    env.boot()
    result = await env.flow.on_approved(action.action_id)
    assert result is not None and result.state == ActionState.FAILED and env.victim.calls == []


@pytest.mark.parametrize("change", ["ttl", "role"])
async def test_late_or_outdated_approval_is_not_executed(tmp_path: Path, change: str) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.approve()
    if change == "role":
        env.store.conn.execute("UPDATE actions SET approver_min_role = 'analyst'")
        result = await env.flow.on_approved(action.action_id)
        assert result is not None and result.state == ActionState.FAILED
    else:
        approved = env.engine.authorize(env.store, action.action_id, env.bundle)
        assert approved is not None
        env.clock.now += timedelta(hours=1)  # delayed between the policy check and the apply
        assert (await env.executor.execute(approved)).state == ActionState.EXPIRED
    assert env.victim.calls == []


async def test_two_workers_apply_one_rule(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.approve()
    approved = env.engine.authorize(env.store, action.action_id, env.bundle)
    assert approved is not None
    stale = env.get(action)
    first = env.executor
    await first.execute(approved)
    other = Executor(env.settings, env.store, env.audit, env.victim, clock=env.clock)
    real_get, reads = other.store.get, [stale]
    other.store.get = lambda i: reads.pop() if reads else real_get(i)  # type: ignore[method-assign]
    await other.execute(approved)  # it read "approved" before the winner claimed the action
    assert [c[0] for c in env.victim.calls].count("add") == 1


async def test_rollback_survives_a_grown_protected_list(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.activate()
    env.settings = env.settings.model_copy(update={"protected_assets": [*env.settings.protected_assets, "10.10.10.10"]})
    env.boot()
    env.clock.now += timedelta(minutes=31)
    await env.flow.reconcile()
    assert env.get(action).state == ActionState.ROLLED_BACK and env.victim.rules() == []


async def test_one_failed_remove_counts_once(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.activate()
    env.victim.fail_verbs = {"remove"}
    env.clock.now += timedelta(minutes=31)
    await env.flow.reconcile()
    env.victim.fail_verbs, env.victim.drop_reply_for = set(), {"remove"}
    env.clock.now += timedelta(minutes=5)
    await env.flow.reconcile()
    assert env.get(action).rollback_attempts == 2


def test_wrapper_check_error_is_not_reported_as_tampering(tmp_path: Path) -> None:
    victim = FakeVictim(tmp_path)
    assert victim.sh("add", AID, "10.10.10.10", "30")[0] == 0
    Path(f"{victim.state}.check_broken").touch()
    assert victim.sh("check", AID, "10.10.10.10")[0] == 1


# --- wrapper script on the fake VIC --------------------------------------------------------------

AID = "ACT-20261201-0badc0de"


@pytest.mark.parametrize(
    "args",
    [
        *(
            ["add", AID, ip, "30"]
            for ip in (
                "10.10.1.30",
                "10.10.1.20",
                "192.168.94.133",
                "10.10.10.20",
                "10.10.10.30",
                "10.10.10.1",
                "10.10.10.0",
                "10.10.10.255",
                "10.10.10.0/24",
                "10.10.10.010",
                "10.10.10.10 -j ACCEPT",
                "10.10.10.10;id",
            )
        ),
        *(["add", AID, "10.10.10.10", ttl] for ttl in ("0", "121", "030", "-5", "abc", "30;id", "")),
        ["add", "ACT-x", "10.10.10.10", "30"],
        ["add", f"{AID};id", "10.10.10.10", "30"],
        ["flush", AID, "10.10.10.10"],
        ["-F", AID, "10.10.10.10"],
        ["add", AID],
        ["add", AID, "10.10.10.10"],
        ["add", AID, "10.10.10.10", "30", "extra"],
        ["remove", AID, "10.10.10.10", "30"],
        ["list", "x"],
        [],
    ],
)
def test_wrapper_rejects_bad_arguments(tmp_path: Path, args: list[str]) -> None:
    victim = FakeVictim(tmp_path)
    assert victim.sh(*args)[0] == 2 and victim.rules() == []


def test_wrapper_refuses_unconfigured_or_management_interface(tmp_path: Path) -> None:
    for name, kwargs in (("a", {"iface": "CHANGE_ME"}), ("b", {"addr": "10.10.1.20"}), ("c", {"iface": "lo"})):
        victim = FakeVictim(tmp_path / name, **kwargs)
        assert victim.sh("add", AID, "10.10.10.10", "30")[0] == 2 and victim.rules() == []


def test_wrapper_protected_list_covers_the_configured_lab_assets() -> None:
    script = Path("scripts/soar_contain.sh").read_text(encoding="utf-8")
    listed = set(script.split('PROTECTED="', 1)[1].split('"', 1)[0].split())
    configured = {str(a) for a in load_settings("config/settings.yaml").protected_assets}
    assert {a for a in configured if a.startswith("10.10.10.") and "/" not in a} <= listed


def test_wrapper_only_touches_its_own_rule(tmp_path: Path) -> None:
    victim = FakeVictim(tmp_path)
    victim.state.write_text("INPUT -p tcp --dport 22 -j ACCEPT\n", encoding="utf-8")
    assert victim.sh("check", AID, "10.10.10.10")[0] == 3
    assert victim.sh("add", AID, "10.10.10.10", "30")[0] == 0
    assert victim.sh("add", AID, "10.10.10.10", "30")[0] == 0 and len(victim.rules()) == 2  # idempotent
    assert victim.sh("add", AID, "10.10.10.11", "30")[0] == 4  # same tag, other address
    assert victim.sh("list") == (0, f"SOAR-{AID}\n")
    assert victim.sh("remove", AID, "10.10.10.11")[0] == 4 and len(victim.rules()) == 2
    assert victim.sh("remove", AID, "10.10.10.10")[0] == 0
    assert victim.rules() == ["INPUT -p tcp --dport 22 -j ACCEPT"]
    assert victim.sh("remove", AID, "10.10.10.10")[0] == 3


def test_wrapper_blocks_both_directions_and_can_finish_a_half_removed_rule(tmp_path: Path) -> None:
    """Inbound alone would let DNS or UDP carry data out."""
    victim = FakeVictim(tmp_path)
    assert victim.sh("add", AID, "10.10.10.10", "30")[0] == 0
    out = f"OUTPUT -o ens34 -d 10.10.10.10 -m comment --comment SOAR-{AID} -j DROP"
    assert sorted(victim.all_rules()) == [f"INPUT -i ens34 -s 10.10.10.10 -m comment --comment SOAR-{AID} -j DROP", out]
    victim.state.write_text("\n".join(victim.rules()) + "\n", encoding="utf-8")  # the outbound half is lost
    assert victim.sh("check", AID, "10.10.10.10")[0] == 4  # half a block is never reported as a block
    assert victim.sh("add", AID, "10.10.10.10", "30")[0] == 4
    assert victim.sh("remove", AID, "10.10.10.10")[0] == 0 and victim.all_rules() == [] and victim.timers() == []


def test_wrapper_never_reports_absent_when_iptables_fails(tmp_path: Path) -> None:
    victim = FakeVictim(tmp_path)
    Path(f"{victim.state}.broken").touch()
    for args in (["check"], ["add", "30"], ["remove"]):
        assert victim.sh(args[0], AID, "10.10.10.10", *args[1:])[0] == 1
    assert victim.sh("list")[0] == 1


# --- expiry on the victim itself ------------------------------------------------------------------


def test_every_rule_gets_its_own_expiry_before_it_exists(tmp_path: Path) -> None:
    victim = FakeVictim(tmp_path)
    assert victim.sh("add", AID, "10.10.10.10", "30")[0] == 0
    [[unit, delay, _script, *command]] = victim.timers()
    assert (unit, delay, command) == (f"soar-ttl-{AID}", "32min", ["remove", AID, "10.10.10.10"])
    assert victim.sh("add", AID, "10.10.10.10", "120")[0] == 0  # asking again never pushes the expiry back
    assert victim.timers()[0][1] == "32min"
    assert victim.fire_timers() == [0] and victim.rules() == [] and victim.timers() == []


def test_no_expiry_means_no_rule_and_removal_cancels_the_timer(tmp_path: Path) -> None:
    victim = FakeVictim(tmp_path)
    Path(f"{victim.timer_file}.broken").touch()
    assert victim.sh("add", AID, "10.10.10.10", "30")[0] == 1 and victim.rules() == []
    Path(f"{victim.timer_file}.broken").unlink()
    assert victim.sh("add", AID, "10.10.10.10", "30")[0] == 0
    assert victim.sh("remove", AID, "10.10.10.10")[0] == 0 and victim.timers() == []
    assert victim.sh("add", AID, "10.10.10.10", "30")[0] == 0
    victim.state.write_text("", encoding="utf-8")  # rule gone some other way: the timer must not linger
    assert victim.sh("remove", AID, "10.10.10.10")[0] == 3 and victim.timers() == []


def test_remove_racing_an_add_never_leaves_a_rule_without_expiry(tmp_path: Path) -> None:
    victim = FakeVictim(tmp_path)
    systemd_run = tmp_path / "systemd-run"
    racer = f'(bash "{victim.script}" remove {AID} 10.10.10.10; touch "{tmp_path}/raced") 9>&- >/dev/null 2>&1 &'
    systemd_run.write_text(systemd_run.read_text() + f"{racer}\nsleep 1\n", encoding="utf-8")
    victim.sh("add", AID, "10.10.10.10", "30")
    for _ in range(100):
        if (tmp_path / "raced").exists():
            break
        time.sleep(0.1)
    assert (tmp_path / "raced").exists()
    assert not victim.rules() or victim.timers()  # a DROP without a timer would never expire on the victim


def test_the_lock_directory_is_private(tmp_path: Path) -> None:
    victim = FakeVictim(tmp_path)
    assert victim.sh("add", AID, "10.10.10.10", "30")[0] == 0
    assert (tmp_path / "lockdir").stat().st_mode & 0o077 == 0


async def test_stuck_reviews_are_asked_one_per_run(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    first = await env.activate()
    store = env.flow.executor.store
    second, _ = store.create_pending(
        target_host_id=first.target_host_id,
        management_ip=str(first.management_ip),
        lab_ip=str(first.lab_ip),
        block_src_ip="10.10.10.11",
        evidence_bundle_id=first.evidence_bundle_id,
        policy_id=first.policy_id,
        approver_min_role=first.approver_min_role,
        duration_minutes=30,
        approval_ttl=timedelta(minutes=5),
        now=env.clock.now,
        dry_run=False,
    )
    for action_id, state in ((first.action_id, ActionState.ACTIVE), (second.action_id, ActionState.PENDING)):
        store.transition(action_id, state, state=ActionState.NEEDS_REVIEW, last_error="rollback failed 5 times: x")
    env.victim.unreachable = True
    calls = len(env.victim.calls)
    await env.flow.reconcile()
    assert len(env.victim.calls) == calls + 1
    await env.flow.reconcile()  # the other one has its turn; the first waits ten minutes
    assert len(env.victim.calls) == calls + 2
    assert {c[1] for c in env.victim.calls[calls:]} == {first.action_id, second.action_id}


def test_add_schedules_the_expiry_again_when_a_reboot_lost_it(tmp_path: Path) -> None:
    victim = FakeVictim(tmp_path)
    assert victim.sh("add", AID, "10.10.10.10", "30")[0] == 0
    victim.timer_file.write_text("", encoding="utf-8")
    assert victim.sh("add", AID, "10.10.10.10", "30")[0] == 0
    assert len(victim.rules()) == 1 and len(victim.timers()) == 1


async def test_failed_rollback_closes_only_once_the_victim_says_the_rule_is_gone(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.activate()
    env.victim.unreachable = True
    env.clock.now += timedelta(minutes=31)
    for _ in range(40):
        await env.flow.reconcile()
        env.clock.now += timedelta(minutes=20)
        if env.get(action).state != ActionState.ACTIVE:
            break
    env.victim.unreachable = False
    calls = len(env.victim.calls)
    await env.flow.reconcile()
    await env.flow.reconcile()  # at once again: asked sparingly
    assert env.get(action).state == ActionState.NEEDS_REVIEW
    assert [c[0] for c in env.victim.calls[calls:]] == ["check"]  # never another remove on its own
    assert env.victim.fire_timers() == [0]
    env.clock.now += timedelta(minutes=11)
    await env.flow.reconcile()
    assert env.get(action).state == ActionState.ROLLED_BACK


@pytest.mark.parametrize(("minutes", "expected"), [(30, ActionState.NEEDS_REVIEW), (33, ActionState.ROLLED_BACK)])
async def test_rule_gone_by_victim_expiry_is_normal_only_after_the_deadline(
    tmp_path: Path, minutes: int, expected: ActionState
) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action = await env.activate()
    assert env.victim.fire_timers() == [0]  # at 30 min sharp the victim has not fired yet: someone else did
    env.clock.now += timedelta(minutes=minutes)
    await env.flow.reconcile()
    assert env.get(action).state == expected


# --- SSH transport and call graph ----------------------------------------------------------------


async def test_ssh_shell_sends_only_the_wrapper_with_strict_host_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = await lab(tmp_path, live=False)
    key, hosts = tmp_path / "soar_exec", tmp_path / "known_hosts"
    key.write_text("fake", encoding="utf-8")
    hosts.write_text("fake", encoding="utf-8")
    settings = env.settings.model_copy(update={"exec_ssh_key_path": str(key), "exec_known_hosts_path": str(hosts)})
    seen: dict[str, Any] = {}

    class Conn:
        async def __aenter__(self) -> Conn:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def run(self, command: str, check: bool) -> Any:
            seen["command"] = command
            return type("R", (), {"exit_status": 3, "stdout": ""})()

    def connect_ok(host: str, **kwargs: Any) -> Conn:
        seen.update(kwargs, host=host)
        return Conn()

    monkeypatch.setattr(asyncssh, "connect", connect_ok)
    assert await SshVictimShell(settings).run("10.10.1.20", ["check", AID, "10.10.10.10"]) == (3, "")
    assert seen["command"] == f"sudo -n /usr/local/sbin/soar_contain.sh check {AID} 10.10.10.10"
    assert seen["username"] == "soar-exec" and seen["known_hosts"] == str(hosts) and seen["host"] == "10.10.1.20"

    def connect_fail(host: str, **kwargs: Any) -> Conn:
        raise OSError("no route")

    monkeypatch.setattr(asyncssh, "connect", connect_fail)
    with pytest.raises(VictimUnreachable):
        await SshVictimShell(settings).run("10.10.1.20", ["check", AID, "10.10.10.10"])


def test_only_the_policy_engine_mints_approvals_and_ai_never_reaches_the_executor() -> None:
    for path in Path("soar").rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        if path != Path("soar/response/policy.py"):
            calls = [n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Call)]
            assert not [c for c in calls if getattr(c.func, "id", "") == "ApprovedAction"], path
        if path.parts[1] in ("ai", "rag", "integration", "telegram"):
            assert "soar.response.executor" not in source and "soar.response.policy" not in source, path


async def test_a_later_merged_group_adds_its_count_to_the_open_request(tmp_path: Path) -> None:
    env = await lab(tmp_path, live=False)
    await env.propose()
    later = env.bundle.model_copy(deep=True, update={"bundle_id": "ev-bundle-later"})
    later.evidence_items.append(
        EvidenceItem(
            item_id="ev-bundle-later#group",
            type="alert_group",
            count_total=3,
            data={"first_event_time": "2026-12-03T15:36:00+00:00", "last_event_time": "2026-12-03T15:36:20+00:00"},
            provenance=Provenance(source="integration", adapter="A"),
        )
    )
    env.bundle = resign(later)
    await env.propose()
    thread = next(m for m in env.tg.messages.values() if m.buttons).text
    assert "(cùng nguồn) · 🔁 3 cảnh báo giống nhau đã gộp (15:36:00 → 15:36:20 UTC)" in thread
    assert len(env.tg.messages) == 1


# --- the rules back up an LLM that declines ---------------------------------------------------------


async def _propose_declined(env: Lab, action: str = "none") -> tuple[StoredAction | None, list[str]]:
    """The LLM answers with a valid triage that calls the attack harmless."""
    declined = rule_based_triage(env.bundle, env.settings)
    if action == "none":  # a simulated isolation keeps its attack label
        declined.attack_hypothesis.label = "unknown"
    declined.recommended_response = RecommendedResponse.model_validate({"action": action})
    llm = FakeLLMClient([declined.model_dump_json()])
    outcome = await TriageService(llm, env.settings, env.audit, KEY).triage(env.bundle)
    assert outcome.triage is not None and outcome.triage.recommended_response.action == action
    return await env.flow.propose(env.bundle, outcome)


@pytest.mark.parametrize("ai_action", ["none", "isolate_sim"])
async def test_llm_that_misses_an_attack_does_not_hide_it_from_the_approver(tmp_path: Path, ai_action: str) -> None:
    env = await lab(tmp_path)
    assert env.victim is not None
    action, _ = await _propose_declined(env, ai_action)
    assert action is not None and action.policy_id == FTP and str(action.block_src_ip) == "10.10.10.10"
    assert action.state == ActionState.PENDING and env.victim.rules() == []  # still only a question to a human
    message = next(m for m in env.tg.messages.values() if m.buttons)
    assert message.text.startswith(RULE_NOTE)
    assert "rule_proposal" in env.audit_text()


async def test_rules_stay_silent_when_the_policy_would_refuse(tmp_path: Path) -> None:
    env = await lab(tmp_path)
    env.engine.policies.clear()
    action, reasons = await _propose_declined(env)
    assert action is None and reasons == []
    assert not any(m.buttons for m in env.tg.messages.values()) and "rule_proposal" not in env.audit_text()
