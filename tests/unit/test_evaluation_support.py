"""Shared offline fixture for the evaluation tests: ONE fake-mode run (FakeLLM only, no network, no paid call)."""

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path

import pytest

from soar.evaluation.cases import Case, load_cases
from soar.evaluation.runner import run


@pytest.fixture(scope="session")
def eval_run(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, list[Case], dict[str, object]]:
    out = tmp_path_factory.mktemp("eval") / "run"
    cases = load_cases()
    manifest = asyncio.run(run(cases, ["llm", "llm_rag"], "fake", 2, out, seed=3))
    return out, cases, manifest


@pytest.fixture
def workdir(eval_run: tuple[Path, list[Case], dict[str, object]], tmp_path: Path) -> Path:
    """A private copy of the shared run so a test may import sheets/labels without polluting the others."""
    dest = tmp_path / "run"
    shutil.copytree(eval_run[0], dest)
    return dest
