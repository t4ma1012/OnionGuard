"""llm_prompt_budget_chars: thin record samples in the PROMPT only; the signed bundle stays whole."""

from __future__ import annotations

from pathlib import Path

import pytest

from fixtures.scenarios import uc05_bundle
from soar.ai.prompt import build_prompt
from soar.common.config import load_settings
from soar.common.crypto import canonical_json
from soar.evaluation.store import git_state

BUDGET = 14000


async def test_budget_thins_samples_not_the_bundle(tmp_path: Path) -> None:
    _, bundle = await uc05_bundle(tmp_path)
    before = canonical_json(bundle.model_dump(mode="json"))
    full = build_prompt(bundle, None)
    s = load_settings("config/settings.yaml", overrides=False).model_copy(update={"llm_prompt_budget_chars": BUDGET})
    cut = build_prompt(bundle, None, s)

    assert canonical_json(bundle.model_dump(mode="json")) == before  # bundle (and so its HMAC) untouched
    assert len(full.system) + len(full.user) > BUDGET >= len(cut.system) + len(cut.user)
    assert full.trimmed == () and full.kb_dropped == 0
    (t,) = cut.trimmed
    assert t["total"] == 50 and 10 <= t["shown"] < 50
    assert cut.allowed_refs == full.allowed_refs  # same ids may be cited
    assert "prompt_trimmed" in cut.user and "zeek_conn_summary" in cut.user  # aggregate item kept in full


async def test_small_prompt_and_budget_off_are_unchanged(tmp_path: Path) -> None:
    _, bundle = await uc05_bundle(tmp_path)
    s = load_settings("config/settings.yaml", overrides=False)
    off = build_prompt(bundle, None, s.model_copy(update={"llm_prompt_budget_chars": 0}))
    huge = build_prompt(bundle, None, s.model_copy(update={"llm_prompt_budget_chars": 400000}))
    assert off.trimmed == huge.trimmed == ()
    assert len(off.user) == len(huge.user)


async def test_kb_passages_go_last_and_one_stays(tmp_path: Path) -> None:
    _, bundle = await uc05_bundle(tmp_path)
    chunks = [{"doc_id": f"d{i}", "text": "x" * 3000} for i in range(3)]
    s = load_settings("config/settings.yaml", overrides=False).model_copy(update={"llm_prompt_budget_chars": 1000})
    p = build_prompt(bundle, chunks, s)
    assert p.kb_dropped == 2 and p.user.count("kb_reference") >= 1 and "d0" in p.user
    assert p.trimmed[0]["shown"] == 10  # records thin to the floor first, only then KB passages go


def test_git_state_takes_the_commit_from_env_without_a_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOAR_GIT_COMMIT", "abc1234")
    assert git_state(tmp_path)["commit"] == "abc1234"
