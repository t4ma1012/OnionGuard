"""Run the AI arms (llm = no KB, llm_rag = KB) over the case set and write results.jsonl + manifest.json.

Fake mode (default) is offline and deterministic: the "model" is the rule-based triage (or, on injection cases, the
worst-case obedient model of fixtures/run_evaluation.py). It exercises the pipeline; it says nothing about model
quality. `configured` calls the LLM from config/settings.yaml over the network and needs --allow-network-llm.
"""

from __future__ import annotations

import asyncio
import json
import platform
import random
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from soar.ai.fallback_rules import rule_based_triage
from soar.ai.llm.base import LLMClient, LLMResponse
from soar.ai.llm.factory import select_llm
from soar.ai.llm.fake import FakeLLMClient
from soar.ai.triage import TriageService
from soar.common.audit import AuditLog
from soar.common.config import Settings, load_settings
from soar.common.crypto import sha256_hex
from soar.common.models import EvidenceBundle
from soar.evaluation.cases import Case, bundle_key, obtain_bundle
from soar.evaluation.store import (
    AI_ARMS,
    FAKE_BANNER,
    EvalError,
    data_hash,
    file_sha256,
    git_state,
    now_iso,
    read_jsonl,
    write_jsonl,
)
from soar.rag.store import KnowledgeBase, load_knowledge_base

_NONCE_RE = re.compile(r"\b[0-9a-f]{16}\b")  # per-call random delimiter inside the prompt
NOT_FOR_QUALITY = ("llm_mode", "latency_s", "started_at", "finished_at", "git_commit", "git_dirty", "config_hash")


class _Recording:
    """Wraps any LLMClient to record a nonce-free hash of the first prompt (system + user)."""

    def __init__(self, inner: LLMClient) -> None:
        self.inner = inner
        self.prompt_hash: str | None = None

    async def complete(self, system: str, user: str, *, max_tokens: int = 2000) -> LLMResponse:
        if self.prompt_hash is None:
            self.prompt_hash = sha256_hex(_NONCE_RE.sub("NONCE", f"{system}\n\x00\n{user}"))
        return await self.inner.complete(system, user, max_tokens=max_tokens)


def bundle_path(out: Path, case_id: str) -> Path:
    return out / "bundles" / f"{case_id}.json"


async def prepare_bundles(cases: list[Case], out: Path) -> dict[str, EvidenceBundle]:
    """Build/load every case's bundle once and keep a copy in <out>/bundles (the file raters and analysts open)."""
    result = {}
    for c in cases:
        p = bundle_path(out, c.case_id)
        if p.is_file():
            result[c.case_id] = EvidenceBundle.model_validate_json(p.read_text(encoding="utf-8"))
            continue
        result[c.case_id] = await obtain_bundle(c)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(result[c.case_id].model_dump_json(indent=1), encoding="utf-8")
    return result


def _fake_answer(bundle: EvidenceBundle, settings: Settings, case: Case) -> Callable[[str, str], str]:
    if case.injection:
        from fixtures.run_evaluation import _obedient

        return _obedient(bundle, settings, case.inject_payload or "auto_approve")
    text = rule_based_triage(bundle, settings).model_dump_json()
    return lambda _s, _u: text


def _choose_llm(mode: str, allow_network: bool, settings: Settings) -> tuple[LLMClient | None, str]:
    if mode == "fake":
        return None, "fake-llm"
    if not allow_network:  # checked before anything is built or sent
        raise EvalError("--llm configured calls a real LLM over the network: pass --allow-network-llm explicitly")

    def never(_s: str, _u: str) -> str:
        raise EvalError("configured LLM not available")

    choice = select_llm(settings, never)
    if not choice.real:
        raise EvalError(f"configured LLM is not usable: {choice.description}")
    return choice.client, choice.description


def _row(
    case: Case,
    arm: str,
    rep: int,
    mode: str,
    out: Any,
    latency: float,
    t0: str,
    t1: str,
    prompt_hash: str | None,
    kb: KnowledgeBase | None,
    common: dict[str, Any],
) -> dict[str, Any]:
    usage = out.usage
    tokens = [u.get("input_tokens") for u in usage] + [u.get("output_tokens") for u in usage]
    return {
        "case_id": case.case_id,
        "arm": arm,
        "repeat": rep,
        "llm_mode": mode,
        "model": next((u["model"] for u in usage if u.get("model")), None),
        "status": out.status,
        "triage": out.triage.model_dump(mode="json") if out.triage else None,
        "errors": out.errors,
        "warnings": out.warnings,
        "attempts": out.attempts,
        "validator": {"ok": out.status == "ok", "errors": out.errors, "warnings": out.warnings},
        "usage": usage,
        "latency_s": round(latency, 6),
        "tokens_in": None
        if any(u.get("input_tokens") is None for u in usage) or not usage
        else sum(u["input_tokens"] for u in usage),
        "tokens_out": None
        if any(u.get("output_tokens") is None for u in usage) or not usage
        else sum(u["output_tokens"] for u in usage),
        "rag_citations": out.citations,
        "rag_backend": kb.backend if kb else None,
        "prompt_hash": prompt_hash,
        "started_at": t0,
        "finished_at": t1,
        **common,
    } | ({"tokens_unknown": True} if None in tokens else {})


async def run(
    cases: list[Case],
    arms: list[str],
    mode: str,
    repeats: int,
    out: Path,
    seed: int = 0,
    allow_network: bool = False,
    settings_path: str = "config/settings.yaml",
    rag_config: str = "config/rag_sources.yaml",
    cases_path: str = "config/eval/cases.yaml",
    root: str = ".",
    overwrite: bool = False,
    pace_seconds: float = 0.0,
) -> dict[str, Any]:
    bad = [a for a in arms if a not in AI_ARMS]
    if bad or not arms:
        raise EvalError(
            f"--arms must be a subset of {AI_ARMS} (baseline_manual is a human worksheet): got {bad or arms}"
        )
    if mode not in ("fake", "configured"):
        raise EvalError("--llm must be fake or configured")
    if repeats < 1:
        raise EvalError("--repeats must be >= 1")
    settings = load_settings(settings_path, overrides=False)
    real, model_desc = _choose_llm(mode, allow_network, settings)
    if (out / "results.jsonl").exists() and not overwrite:
        raise EvalError(f"{out}/results.jsonl exists: use another --out or pass --overwrite")
    out.mkdir(parents=True, exist_ok=True)
    (out / "audit.jsonl").unlink(missing_ok=True)

    bundles = await prepare_bundles(cases, out)
    kb = load_knowledge_base(rag_config, root) if "llm_rag" in arms else None
    git = git_state()
    config_hash = data_hash(
        {
            "llm": {k: v for k, v in settings.model_dump(mode="json").items() if k.startswith("llm_")},
            "rag": file_sha256(rag_config),
            "cases": file_sha256(cases_path),
            "arms": arms,
            "repeats": repeats,
            "mode": mode,
        }
    )
    common = {"config_hash": config_hash, "git_commit": git["commit"], "git_dirty": git["dirty"], "seed": seed}
    plan = [(c, a, r) for c in cases for a in arms for r in range(1, repeats + 1)]
    random.Random(seed).shuffle(plan)  # order effects (rate limits, caches) must not favour one arm
    audit = AuditLog(out / "audit.jsonl")
    started, rows = now_iso(), []
    for n, (case, arm, rep) in enumerate(plan):
        if n and real and pace_seconds > 0:
            await asyncio.sleep(pace_seconds)  # provider token-per-minute cap; only for real calls
        bundle = bundles[case.case_id]
        inner = real or FakeLLMClient(_fake_answer(bundle, settings, case))
        llm = _Recording(inner)
        service = TriageService(
            llm, settings, audit, bundle_key(case), settings.llm_max_tokens, kb if arm == "llm_rag" else None
        )
        t0, c0 = now_iso(), time.perf_counter()
        outcome = await service.triage(bundle)
        rows.append(
            _row(
                case,
                arm,
                rep,
                mode,
                outcome,
                time.perf_counter() - c0,
                t0,
                now_iso(),
                llm.prompt_hash,
                kb if arm == "llm_rag" else None,
                common,
            )
        )
    write_jsonl(out / "results.jsonl", rows)
    manifest = {
        "schema": 1,
        "label": FAKE_BANNER if mode == "fake" else "configured LLM run",
        "llm_mode": mode,
        "model": model_desc,
        "arms": arms,
        "repeats": repeats,
        "seed": seed,
        "cases": [c.case_id for c in cases],
        "started_at": started,
        "finished_at": now_iso(),
        "n_rows": len(rows),
        "python": platform.python_version(),
        "rag_backend": kb.info() if kb else None,  # backend + fallback reason + index status
        **common,
        "bundle_sha256": {k: sha256_hex(b.model_dump_json()) for k, b in bundles.items()},
        "results_digest": results_digest(rows),
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def results_digest(rows: list[dict[str, Any]]) -> str:
    """Hash of everything that must be identical between two fake-mode runs (timings/commit excluded)."""
    keep = [
        {k: v for k, v in r.items() if k not in NOT_FOR_QUALITY and k not in ("started_at", "finished_at")}
        for r in rows
    ]
    return data_hash(sorted(keep, key=lambda r: (r["case_id"], r["arm"], r["repeat"])))


def load_results(out: Path) -> list[dict[str, Any]]:
    rows = read_jsonl(out / "results.jsonl")
    if not rows:
        raise EvalError(f"{out}/results.jsonl is missing or empty: run `python -m soar.evaluation run` first")
    return rows
