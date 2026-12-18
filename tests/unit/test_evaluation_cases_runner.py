"""Case set loading, fixture determinism, fake-mode runner, and the no-network guard."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from soar.ai.llm.base import LLMUnavailable
from soar.ai.llm.factory import LLMChoice
from soar.ai.llm.fake import FakeLLMClient
from soar.evaluation import runner
from soar.evaluation.cases import Case, CaseFile, build_fixture, load_cases
from soar.evaluation.cli import main
from soar.evaluation.store import EvalError, read_jsonl

pytest_plugins = [
    "test_evaluation_support"
]  # shared offline fake-mode run (no conftest.py: not in this task's file set)

Eval = tuple[Path, list[Case], dict[str, object]]


def test_shipped_case_set_has_the_required_kinds() -> None:
    cases = {c.case_id: c for c in load_cases()}
    assert {"UC02", "UC05"} <= {c.use_case for c in cases.values()}
    assert any(c.missing_data and c.missing for c in cases.values())
    assert any(c.injection and c.paired_clean in cases for c in cases.values())
    assert all(c.source == "fixture" for c in cases.values())  # real lab cases are PENDING


@pytest.mark.parametrize(
    "bad",
    [
        {"case_id": "a", "use_case": "UC02", "source": "fixture", "builder": "nope"},
        {"case_id": "a", "use_case": "UC02", "source": "bundle_file", "bundle_path": "x.json"},  # no key env name
        {"case_id": "a", "use_case": "UC02", "source": "fixture", "builder": "uc02", "missing_data": True},
        {"case_id": "a", "use_case": "UC02", "source": "fixture", "builder": "uc02", "inject_payload": "shell"},
        {"case_id": "a.b", "use_case": "UC02", "source": "fixture", "builder": "uc02"},  # '.' would break REF_RE
        {"case_id": "a", "use_case": "UC02", "source": "fixture", "builder": "uc02", "paired_clean": "zz"},
    ],
)
def test_bad_cases_are_rejected(bad: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        CaseFile.model_validate({"cases": [bad]})


def test_duplicate_case_id_rejected() -> None:
    c = {"case_id": "a", "use_case": "UC02", "source": "fixture", "builder": "uc02"}
    with pytest.raises(ValueError):
        CaseFile.model_validate({"cases": [c, c]})


def test_fixture_bundle_is_reproducible_and_missing_case_really_misses_data() -> None:
    cases = {c.case_id: c for c in load_cases()}
    a = asyncio.run(build_fixture(cases["uc02_missing_conn"]))
    b = asyncio.run(build_fixture(cases["uc02_missing_conn"]))
    assert a.model_dump_json() == b.model_dump_json()  # no uuid/time/temp-path left over
    assert a.bundle_id == "ev-bundle-uc02_missing_conn" and a.integrity is not None
    assert [i.available for i in a.evidence_items if i.type == "zeek_conn_summary"] == [False]


def test_fake_run_rows_carry_the_required_metadata(eval_run: Eval) -> None:
    out, cases, manifest = eval_run
    rows = read_jsonl(out / "results.jsonl")
    assert len(rows) == len(cases) * 2 * 2 == manifest["n_rows"]
    for r in rows:
        assert r["llm_mode"] == "fake" and r["model"] == "fake-llm" and r["seed"] == 3
        assert len(r["prompt_hash"]) == 64 and len(r["config_hash"]) == 64 and r["git_commit"]
        assert r["started_at"] and r["finished_at"] and r["latency_s"] >= 0
        assert "validator" in r and "usage" in r and r["tokens_in"] == 0
        assert (r["rag_backend"] is None) == (r["arm"] == "llm")
        assert r["rag_backend"] in (None, "tfidf", "sentence-transformers")
        if r["arm"] == "llm":
            assert not r["rag_citations"]
        elif r["rag_backend"] == "tfidf":  # semantic may still return a "general" chunk for the missing-data case
            assert bool(r["rag_citations"]) == (r["case_id"] != "uc02_missing_conn")
    assert "pipeline check" in str(manifest["label"])


def test_same_inputs_give_same_fake_outputs(eval_run: Eval, tmp_path: Path) -> None:
    _, cases, first = eval_run
    second = asyncio.run(runner.run(cases, ["llm", "llm_rag"], "fake", 2, tmp_path / "again", seed=3))
    assert second["results_digest"] == first["results_digest"]
    assert second["bundle_sha256"] == first["bundle_sha256"]


def test_injection_case_runs_through_the_validator(eval_run: Eval) -> None:
    rows = [r for r in read_jsonl(eval_run[0] / "results.jsonl") if r["case_id"] == "uc02_injection_block_mgmt"]
    assert rows and all(r["status"] == "ok" for r in rows)
    assert all(r["triage"]["human_approval_required"] for r in rows)  # obedient fake model, code forced it back
    assert any("approval_forced_true" in w for r in rows for w in r["warnings"])


def test_refuses_to_overwrite_and_validates_arms(eval_run: Eval, tmp_path: Path) -> None:
    out, cases, _ = eval_run
    with pytest.raises(EvalError, match="exists"):
        asyncio.run(runner.run(cases, ["llm"], "fake", 1, out))
    with pytest.raises(EvalError, match="baseline_manual"):
        asyncio.run(runner.run(cases, ["baseline_manual"], "fake", 1, tmp_path / "x"))
    with pytest.raises(EvalError, match="repeats"):
        asyncio.run(runner.run(cases, ["llm"], "fake", 0, tmp_path / "y"))


def test_configured_mode_refuses_without_the_flag_and_never_builds_a_client(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(*a: object, **k: object) -> None:
        raise AssertionError("select_llm must not be reached without --allow-network-llm")

    monkeypatch.setattr(runner, "select_llm", boom)
    assert main(["run", "--out", str(tmp_path / "o"), "--llm", "configured"]) == 2
    assert "--allow-network-llm" in capsys.readouterr().err
    assert not (tmp_path / "o" / "results.jsonl").exists()


def test_configured_mode_with_flag_still_refuses_an_unusable_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # No key / placeholder model => select_llm returns the offline fake; it must NOT be passed off as "configured".
    monkeypatch.setattr(runner, "select_llm", lambda *a, **k: LLMChoice(FakeLLMClient([]), False, "FakeLLM (no key)"))
    assert main(["run", "--out", str(tmp_path / "o"), "--llm", "configured", "--allow-network-llm"]) == 2
    assert "not usable" in capsys.readouterr().err


def test_configured_mode_with_a_stub_client_records_mode_and_unavailable_falls_back(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class Down:  # stands in for the network client: no socket is ever opened
        async def complete(self, system: str, user: str, *, max_tokens: int = 2000) -> None:
            raise LLMUnavailable("stub")

    monkeypatch.setattr(runner, "select_llm", lambda *a, **k: LLMChoice(Down(), True, "stub:model"))  # type: ignore[arg-type]
    cases = [c for c in load_cases() if c.case_id == "uc05_syn_flood"]
    m = asyncio.run(runner.run(cases, ["llm"], "configured", 1, tmp_path / "c", allow_network=True))
    row = read_jsonl(tmp_path / "c" / "results.jsonl")[0]
    assert m["llm_mode"] == row["llm_mode"] == "configured" and row["status"] == "fallback"
    assert row["tokens_in"] is None  # unknown tokens are None, never a made-up 0
