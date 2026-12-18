# Handoff: evaluation framework (task_64e5d313244a)

Branch `t4ma1012/eval-framework` (from phase4-7 @598bceb). Commits: fdf2f0c (soar/evaluation + config/eval), 532e7c8 (tests), 76d95d3 (docs; this file added after).

## Files
- new: `soar/evaluation/{__init__,__main__,cli,cases,runner,sheets,metrics,rubric,store}.py`, `config/eval/{cases,rubric,prices}.yaml`,
  `docs/EVALUATION.md`, `docs/eval/{RUBRIC,SAMPLE_REPORT_FAKE,HANDOFF_REPORT}.md`, `tests/unit/test_evaluation_{support,cases_runner,sheets,metrics}.py`.
- not touched: soar/ai, soar/rag, soar/response, soar/telegram, fixtures/ (reused `fixtures.run_evaluation._obedient/_with_payload/INJECTIONS` and `fixtures.scenarios` by lazy import; `fixtures/run_evaluation.py` not edited and not re-run, since it rewrites docs/TEST_REPORT.md).
- `docs/NHAT_KY_AGENT.md` shows modified in the worktree: written by the agent hook, not committed.

## Commands run (from the worktree root, parent's .venv)
- `python -m pytest -q` -> 523 passed (477 before + 46 new). `ruff check soar tests` clean. `mypy --strict soar` clean (69 files).
- `python -m soar.evaluation run --out <scratch> --repeats 2` twice (different dirs) -> identical `results_digest` (after fixing uuid/time/temp-path nondeterminism of fixture bundles).
- `python -m soar.evaluation run --out <scratch> --repeats 3 --seed 0` + `report` -> `docs/eval/SAMPLE_REPORT_FAKE.md` (copied by cp, not edited).

## Real vs fake-tested
- Real: fixture bundles built by the real pipeline; TriageService, validator, KB retrieval and `verify_citation` run for real; audit chain via `verify_chain`; CSV/JSONL import validation.
- Fake: the "LLM" (rule-based triage, or obedient worst-case model on injection cases), human analyst and rater rows in tests are synthetic test data. `--llm configured` was never exercised against a network; tests stub `select_llm` (no socket) and assert it is not even reached without `--allow-network-llm`.

## Findings / limits worth knowing
- Fake run: every metric that depends on a real model is a pipeline check. Hallucination proxy is 0 on accepted answers by construction (validator gates first); `validator_rejection_rate` is the real signal. Fake llm vs llm_rag differ only in retrieval/citations.
- `missing_info_correct` on AI arms is validator-guaranteed (it appends flagged-missing lines by code): pipeline check only; meaningful for baseline_manual.
- `grounding_rate` only checks existence for non-`normalized_alert` evidence (source must name an available item); free-text field labels like "conn.log resp_p=21 sessions" cannot be re-derived. Human `grounded` covers it.
- Blinding leak: `kb_citations` column exists only for the RAG arm; documented in RUBRIC.md. Code-appended "Không có ngữ cảnh KB…" line is hidden.
- `rag_backend` records `getattr(kb, "backend", "unexposed")`: currently "unexposed" (other worker's `kb.backend` not merged).
- Shared test fixture lives in `tests/unit/test_evaluation_support.py`, loaded through `pytest_plugins` in each evaluation test file (no conftest.py, outside my file set).
- PyYAML 1.1 reads bare yes/no as booleans: rubric values/anchor keys are quoted on purpose (note in the file).

## Hooks I would like in files I may not edit
- soar/rag/store.py: `KnowledgeBase.backend` (str) so rows record the real backend (already read via getattr).
- soar/ai/triage.py: nothing required. Optional: expose the first prompt text/hash on `TriageOutcome` (runner wraps the client to compute it instead).

## PENDING (needs lab / humans / money)
Real lab cases (`source: bundle_file`, HMAC key env var); ground-truth labels by analysts; manual baseline session; blinded human scoring; real LLM run on VM5 with `--allow-network-llm`; prices in `config/eval/prices.yaml` (null now -> cost PENDING); alert->Telegram latency; recommendation acceptance rate; confidence calibration.

## Proposed OPEN_ITEMS lines
- [ ] Phase 7 eval: export >= N signed real bundles (UC02/UC05 + one missing-data + one injection) and add `bundle_file` cases to config/eval/cases.yaml (docs/EVALUATION.md §7).
- [ ] Phase 7 eval: analyst-confirmed labels (`import-labels`) for every case, with basis.
- [ ] Phase 7 eval: manual baseline session (`export-worksheet`/`import-worksheet`), analyst does not see AI output.
- [ ] Phase 7 eval: >= 2 raters through blinded `export-sheet`/`import-scores`.
- [ ] Phase 7 eval: real LLM run on VM5 (`run --llm configured --allow-network-llm`), then fill config/eval/prices.yaml from the provider's current price page.

## Proposed DECISIONS lines
- D-eval-1: evaluation is a separate package `soar.evaluation` with one experiment directory per run; fake mode is labelled "pipeline check - not model quality" and never presented as model quality.
- D-eval-2: `--llm configured` needs explicit `--allow-network-llm`; an unusable configuration is refused, never silently replaced by the fake.
- D-eval-3: prices are null by default; cost is PENDING until the operator fills them from the provider's current price page.
- D-eval-4: human scoring is blinded (random ids, separate key); imports are all-or-nothing and validated against config/eval/rubric.yaml.
