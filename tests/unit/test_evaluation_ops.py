"""`python -m soar.evaluation ops`: §14.2 latency / approval / safety metrics read from a service audit log."""

from __future__ import annotations

from pathlib import Path

from soar.common.audit import AuditLog
from soar.evaluation import cli
from soar.evaluation.ops import ops_metrics
from tests.safety.test_app import Rig


def _by_name(audit: Path) -> dict[str, object]:
    return {m.metric: m.value for m in ops_metrics(audit)}


async def test_whole_service_run_gives_latency_and_a_clean_approval_record(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.start()
    await rig.cycle()
    rig.press()
    await rig.cycle()
    m = _by_name(Path(rig.settings.audit_path))
    assert m["approval_requests"] == 1 and m["analyst_approval_rate"] == 1.0
    assert m["actions_executed_without_approval"] == 0 and m["audit_chain_valid"] == 1
    assert isinstance(m["bundle_to_telegram_median_s"], float) and m["bundle_to_telegram_median_s"] >= 0
    assert m["e2e_alert_to_telegram_median_s"] is not None  # fixture alert time is fixed, so only "present"


def test_execution_without_approval_is_counted(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p)
    log.append("action_pending", {"alert_id": "evt-1", "action_id": "ACT-20260101-00000001"})
    log.append("action_executing", {"action_id": "ACT-20260101-00000001", "dry_run": True})
    m = _by_name(p)
    assert m["actions_executed_without_approval"] == 1
    assert m["e2e_alert_to_telegram"] is None  # nothing delivered: PENDING, never a made-up number


def test_cli_prints_a_markdown_table(tmp_path: Path, capsys: object) -> None:
    p = tmp_path / "audit.jsonl"
    AuditLog(p).append("app_start", {})
    assert cli.main(["ops", "--audit", str(p)]) == 0
    out = capsys.readouterr().out  # type: ignore[attr-defined]
    assert "| audit_chain_valid | 1 |" in out and "PENDING" in out
