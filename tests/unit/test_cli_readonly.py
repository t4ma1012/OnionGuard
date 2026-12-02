"""The read-only CLI: real adapter + evidence + validator, FakeLLM, prints but never executes."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest
import yaml

from fixtures.build import build_lab_verified_tree
from soar.cli_readonly import main
from soar.common.audit import verify_chain
from soar.common.compat import UTC


def test_readonly_cli_proposes_but_never_executes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    paths = build_lab_verified_tree(tmp_path / "nsm", datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC))
    cfg = yaml.safe_load(Path("config/settings.yaml").read_text(encoding="utf-8"))
    nsm = tmp_path / "nsm"
    cfg.update(
        eve_dir=str(nsm / "suricata"),
        zeek_dir=str(nsm / "zeek" / "logs" / "current"),
        zeek_archive_dir=str(nsm / "zeek" / "logs"),
        checkpoint_db=str(tmp_path / "data" / "soar.db"),
        audit_path=str(tmp_path / "data" / "audit.jsonl"),
        dlq_path=str(tmp_path / "data" / "dlq.jsonl"),
    )
    cfg_path = tmp_path / "settings.yaml"
    cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    monkeypatch.setenv("SOAR_HMAC_KEY", "test-key-material")
    assert paths  # fixture tree exists

    assert main(["--config", str(cfg_path), "--once", "--no-delay", "--local"]) == 0
    lines = [json.loads(x) for x in capsys.readouterr().out.splitlines() if x.startswith("{")]
    assert lines, "no triage output"
    uc02 = next(x for x in lines if x["label"] == "brute-force-ftp")
    assert uc02["status"] == "ok" and uc02["executed"] is False
    assert uc02["block_src_ip"] == "10.10.10.10" and uc02["victim_ip"] == "10.10.10.20"
    assert all(x["executed"] is False for x in lines)
    uc02 = next(x for x in lines if x["sid"] == "2002383")  # the Suricata alert, not the Zeek heuristic
    assert uc02["community_id"].startswith("1:") and uc02["block_src_ip"] == "10.10.10.10"
    assert uc02["zeek_conns"], "alert not joined to conn.log by community_id"
    assert all(c["id.orig_h"] == "10.10.10.10" and c["id.resp_p"] == 21 for c in uc02["zeek_conns"])
    assert verify_chain(tmp_path / "data" / "audit.jsonl")[0]


def test_readonly_cli_fails_closed_without_hmac_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SOAR_HMAC_KEY", raising=False)
    monkeypatch.delenv("SOAR_HMAC_KEY_FILE", raising=False)
    with pytest.raises(Exception):  # noqa: B017 - any failure is fine, silent success is not
        main(["--config", "config/settings.yaml", "--once", "--local"])
