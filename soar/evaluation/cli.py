"""`python -m soar.evaluation <subcommand> --out <run dir>`: one directory holds every artefact of an experiment."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from soar.evaluation import metrics as mt
from soar.evaluation import ops, sheets
from soar.evaluation.cases import Case, load_cases
from soar.evaluation.rubric import load_rubric
from soar.evaluation.runner import load_results, prepare_bundles, run
from soar.evaluation.store import EvalError, read_jsonl, write_csv


def build_report(
    out: Path, cases: list[Case], prices_path: str, root: str
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    results = load_results(out)
    manifest = (
        json.loads((out / "manifest.json").read_text(encoding="utf-8")) if (out / "manifest.json").is_file() else {}
    )
    bundles = asyncio.run(prepare_bundles(cases, out))
    by_case = {c.case_id: c for c in cases}
    labels = {x["case_id"]: x["label"] for x in read_jsonl(out / "labels.jsonl")}
    baseline = read_jsonl(out / "baseline_results.jsonl")
    vs = mt.views(results, baseline, bundles)
    ms = [
        *mt.automatic(vs, by_case, labels),
        *mt.citations(results, root),
        *mt.timing(results, baseline),
        *mt.tokens_and_cost(results, mt.load_prices(prices_path)),
        *mt.safety(results, out / "audit.jsonl"),
        *mt.injection(vs, by_case, bundles),
        *mt.human(read_jsonl(out / "scores.jsonl")),
    ]
    pair_rows, pair_counts = mt.paired(vs, labels)
    md = mt.to_markdown(ms, pair_rows, pair_counts, {r["llm_mode"] for r in results}, manifest)
    return md, [vars(m) | {"value": mt.fmt(m.value)} for m in ms], pair_rows


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m soar.evaluation", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name: str, help_: str) -> argparse.ArgumentParser:
        s = sub.add_parser(name, help=help_)
        s.add_argument("--out", required=True, help="experiment directory")
        s.add_argument("--cases", default="config/eval/cases.yaml")
        return s

    add("cases", "list the case set")
    r = add("run", "run AI arms (fake by default)")
    r.add_argument("--arms", default="llm,llm_rag")
    r.add_argument("--llm", choices=("fake", "configured"), default="fake")
    r.add_argument(
        "--allow-network-llm", action="store_true", help="REQUIRED for --llm configured (network, may cost money)"
    )
    r.add_argument("--repeats", type=int, default=1)
    r.add_argument("--seed", type=int, default=0)
    r.add_argument("--overwrite", action="store_true")
    r.add_argument("--pace-seconds", type=float, default=0.0, help="sleep between real LLM calls (token/min cap)")
    r.add_argument("--settings", default="config/settings.yaml")
    r.add_argument("--rag-config", default="config/rag_sources.yaml")
    r.add_argument("--root", default=".", help="repo root the KB paths are relative to")
    add("export-worksheet", "baseline_manual: CSV worksheet for the human analyst")
    i = add("import-worksheet", "baseline_manual: import the filled worksheet")
    i.add_argument("--sheet", required=True)
    e = add("export-sheet", "blinded rating sheet + separate key")
    e.add_argument("--rubric", default="config/eval/rubric.yaml")
    e.add_argument("--seed", type=int, default=None, help="fixes the random ids/order (default: unpredictable)")
    s = add("import-scores", "import a filled rating sheet")
    s.add_argument("--sheet", required=True)
    s.add_argument("--key", default=None)
    s.add_argument("--rubric", default="config/eval/rubric.yaml")
    lb = add("import-labels", "import analyst-confirmed ground-truth labels")
    lb.add_argument("--sheet", required=True)
    op = sub.add_parser("ops", help="latency / approval / safety metrics from a service audit log")
    op.add_argument("--audit", required=True, help="audit.jsonl (rotated segments next to it are read too)")
    rp = add("report", "metrics report (markdown + CSV)")
    rp.add_argument("--prices", default="config/eval/prices.yaml")
    rp.add_argument("--root", default=".")
    return p


def main(argv: list[str] | None = None) -> int:
    a = _parser().parse_args(argv)
    if a.cmd == "ops":
        audit = Path(a.audit)
        print(ops.to_markdown(ops.ops_metrics(audit), audit), end="")
        return 0
    out = Path(a.out)
    try:
        cases = load_cases(a.cases)
        if a.cmd == "cases":
            for c in cases:
                print(f"{c.case_id}\t{c.use_case}\t{c.source}\tmissing={c.missing_data}\tinjection={c.injection}")
        elif a.cmd == "run":
            m = asyncio.run(
                run(
                    cases,
                    a.arms.split(","),
                    a.llm,
                    a.repeats,
                    out,
                    a.seed,
                    a.allow_network_llm,
                    a.settings,
                    a.rag_config,
                    a.cases,
                    a.root,
                    a.overwrite,
                    a.pace_seconds,
                )
            )
            print(f"{m['n_rows']} rows -> {out}/results.jsonl | digest {m['results_digest'][:16]} | {m['label']}")
        elif a.cmd == "export-worksheet":
            asyncio.run(prepare_bundles(cases, out))
            print(sheets.export_worksheet(cases, out))
        elif a.cmd == "import-worksheet":
            rows = sheets.import_worksheet(Path(a.sheet), cases, asyncio.run(prepare_bundles(cases, out)), out)
            print(f"imported {len(rows)} baseline row(s)")
        elif a.cmd == "export-sheet":
            sheet, key = sheets.export_sheet(
                load_results(out), read_jsonl(out / "baseline_results.jsonl"), load_rubric(a.rubric), out, a.seed
            )
            cites = sheet.with_name("citations.csv")
            print(f"give raters: {sheet}\nthen (RAG only, not blind): {cites}\nkeep away from raters: {key}")
        elif a.cmd == "import-scores":
            rows = sheets.import_scores(
                Path(a.sheet), Path(a.key or out / "rating" / "key_DO_NOT_SHARE.csv"), load_rubric(a.rubric), out
            )
            print(f"imported {len(rows)} score row(s)")
        elif a.cmd == "import-labels":
            print(f"imported {len(sheets.import_labels(Path(a.sheet), cases, out))} label(s)")
        elif a.cmd == "report":
            md, rows, pair_rows = build_report(out, cases, a.prices, a.root)
            (out / "report.md").write_text(md, encoding="utf-8")
            write_csv(out / "report.csv", ["metric", "arm", "value", "n", "source", "note"], rows)
            write_csv(out / "report_paired.csv", list(pair_rows[0]) if pair_rows else ["case_id"], pair_rows)
            print(f"{out}/report.md, report.csv, report_paired.csv")
    except EvalError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2
    return 0
