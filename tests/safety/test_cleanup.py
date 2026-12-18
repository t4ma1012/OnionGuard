"""Cleanup mode (secrets missing or broken): expired SOAR-* rules are removed, nothing can be applied."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest
import yaml

from soar.app import CleanupApp, RemoveOnlyShell, main, secrets_problem
from soar.common.audit import verify_chain
from soar.common.config import Settings, load_settings
from soar.common.models import ActionState
from soar.response.policy import ApprovedAction
from tests.safety.botapi_server import TOKEN
from tests.safety.test_app import Rig, one_action_one_request
from tests.safety.victim import FakeVictim

KEY_NAME = "GROQ_API_KEY"


def gemini() -> Settings:
    return load_settings("config/settings.yaml")


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({}, "thiếu TELEGRAM_BOT_TOKEN"),
        ({KEY_NAME: "k"}, "thiếu TELEGRAM_BOT_TOKEN"),
        ({"TELEGRAM_BOT_TOKEN": "garbage\r", KEY_NAME: "k"}, "TELEGRAM_BOT_TOKEN sai dạng"),
        ({"TELEGRAM_BOT_TOKEN": TOKEN}, "thiếu GROQ_API_KEY"),
        ({"TELEGRAM_BOT_TOKEN": TOKEN, KEY_NAME: "two words"}, "GROQ_API_KEY sai dạng"),
        ({"TELEGRAM_BOT_TOKEN": TOKEN, KEY_NAME: "good-key_123"}, None),
    ],
)
def test_what_counts_as_missing_or_broken(env: dict[str, str], expected: str | None) -> None:
    assert secrets_problem(gemini(), env) == expected


async def cleanup_after(rig: Rig, victim: FakeVictim) -> CleanupApp:
    """The service restarts, this time without usable secrets."""
    assert rig.app is not None
    await rig.app.close()
    return CleanupApp(rig.settings, "thiếu TELEGRAM_BOT_TOKEN", env={}, shell=victim, clock=rig.clock)


async def test_approved_but_not_yet_applied_is_never_applied(tmp_path: Path) -> None:
    rig = Rig(tmp_path, live=True)
    app = rig.start()
    await rig.cycle()
    rig.press()
    await app.telegram_once()  # approval recorded, power cut before execution
    victim = rig.victim
    assert victim is not None
    sent = len(rig.server.calls)
    cleanup = await cleanup_after(rig, victim)
    for _ in range(3):
        await cleanup.run_once()
        rig.clock.now += timedelta(hours=1)
    action = cleanup.executor.store.list(*ActionState)[0]
    assert action.state == ActionState.APPROVED and victim.rules() == []
    assert [c for c in victim.calls if c[0] != "list"] == []  # the app before the cut only listed rules
    assert len(rig.server.calls) == sent  # no Telegram at all

    # even someone calling the executor directly cannot get a rule onto the victim
    approved = ApprovedAction.__new__(ApprovedAction)
    for name in ("action_id", "block_src_ip", "management_ip"):
        object.__setattr__(approved, name, str(getattr(action, name)))
    rig.clock.now = action.created_at
    with pytest.raises(PermissionError, match="never applies"):
        await cleanup.executor.execute(approved)
    assert victim.rules() == [] and "add" not in [c[0] for c in victim.calls]
    await cleanup.close()


async def test_only_expired_rules_are_removed_and_it_is_audited(tmp_path: Path) -> None:
    rig = Rig(tmp_path, live=True)
    rig.start()
    await rig.cycle()
    rig.press()
    await rig.cycle()
    victim = rig.victim
    assert victim is not None and len(victim.rules()) == 1
    victim.state.write_text(victim.state.read_text() + "INPUT -p tcp --dport 22 -j ACCEPT\n", encoding="utf-8")
    cleanup = await cleanup_after(rig, victim)
    calls = len(victim.calls)
    await cleanup.run_once()
    assert victim.calls[calls:] == [] and len(victim.rules()) == 2  # not expired: not even looked at
    rig.clock.now += timedelta(minutes=31)
    await cleanup.run_once()
    assert victim.rules() == ["INPUT -p tcp --dport 22 -j ACCEPT"]
    assert {c[0] for c in victim.calls[calls:]} == {"check", "remove"}
    assert cleanup.executor.store.list(*ActionState)[0].state == ActionState.ROLLED_BACK
    assert verify_chain(rig.settings.audit_path)[0]
    log = Path(rig.settings.audit_path).read_text(encoding="utf-8")
    events = [json.loads(line)["event"] for line in log.splitlines()]
    for wanted in ("cleanup_mode_start", "rollback_attempt", "victim_command", "action_rolled_back"):
        assert wanted in events
    await cleanup.close()


async def test_an_unconfirmed_rule_is_removed_once_expired(tmp_path: Path) -> None:
    rig = Rig(tmp_path, live=True)
    app = rig.start()
    await rig.cycle()
    rig.press()
    await app.telegram_once()
    victim = rig.victim
    assert victim is not None
    victim.drop_reply_for = {"add"}
    await app.act_once()
    victim.drop_reply_for = set()
    await app.act_once()
    assert one_action_one_request(rig).state == ActionState.NEEDS_REVIEW and len(victim.rules()) == 1
    cleanup = await cleanup_after(rig, victim)
    rig.clock.now += timedelta(minutes=31)
    await cleanup.run_once()
    assert victim.rules() == []
    await cleanup.close()


async def test_remove_only_shell_refuses_everything_else(tmp_path: Path) -> None:
    victim = FakeVictim(tmp_path)
    shell = RemoveOnlyShell(victim)
    for args in (["add", "ACT-20261203-00000001", "10.10.10.10", "30"], ["list"], []):
        with pytest.raises(PermissionError):
            await shell.run("10.10.1.20", args)
    assert victim.calls == []


def test_service_without_secrets_starts_in_cleanup_mode_even_without_other_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for name in ("TELEGRAM_BOT_TOKEN", KEY_NAME, "SOAR_EXECUTOR_LIVE", "SOAR_HMAC_KEY_FILE"):
        monkeypatch.delenv(name, raising=False)
    data = yaml.safe_load(Path("config/settings.yaml").read_text(encoding="utf-8"))
    data.update(actions_db=str(tmp_path / "actions.db"), audit_path=str(tmp_path / "audit.jsonl"),
                analysts_path=str(tmp_path / "missing.yaml"))
    config = tmp_path / "settings.yaml"
    config.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
    assert main(["--config", str(config), "--once"]) == 0
    assert "CHẾ ĐỘ DỌN DẸP (thiếu TELEGRAM_BOT_TOKEN)" in capsys.readouterr().err
    assert "cleanup_mode_start" in (tmp_path / "audit.jsonl").read_text(encoding="utf-8")


async def test_restart_rotates_a_large_audit_and_keeps_one_chain(tmp_path: Path) -> None:
    """D49: rotation runs at start-up; the restarted service keeps writing the same chain."""
    rig = Rig(tmp_path, live=True)
    rig.start()
    await rig.cycle()
    victim = rig.victim
    assert victim is not None
    rig.settings = rig.settings.model_copy(update={"audit_rotate_bytes": 1})
    cleanup = await cleanup_after(rig, victim)
    await cleanup.run_once()
    audit = Path(rig.settings.audit_path)
    parts = list(audit.parent.glob(audit.name + ".0*"))
    assert len(parts) == 1
    first_live = json.loads(audit.read_text(encoding="utf-8").splitlines()[0])
    assert first_live["event"] == "audit_rotated"
    assert verify_chain(audit)[0]
