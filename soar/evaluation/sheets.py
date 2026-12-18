"""CSV hand-offs to humans and back: baseline worksheet, blinded rating sheet (+ key), scores, ground-truth labels.

Every import validates all rows first and writes nothing if any row is bad (all-or-nothing, errors name the row).
"""

from __future__ import annotations

import random
from pathlib import Path
from typing import Any, get_args

from soar.common.models import AttackLabel, EvidenceBundle
from soar.evaluation.cases import Case
from soar.evaluation.rubric import Rubric
from soar.evaluation.runner import bundle_path
from soar.evaluation.store import (
    EvalError,
    now_iso,
    parse_ts,
    read_csv,
    read_jsonl,
    write_csv,
    write_jsonl,
)

LABELS = get_args(AttackLabel)
ACTIONS = ("none", "propose_contain_ip", "isolate_sim")
WORKSHEET_COLS = [
    "case_id",
    "use_case",
    "bundle_file",
    "analyst",
    "started_at",
    "ended_at",
    "label",
    "summary",
    "evidence_cited",
    "missing_info",
    "action",
    "notes",
]
LABEL_COLS = ["case_id", "label", "analyst", "confirmed_at", "basis"]
# Only the RAG arm has KB citations, so judging them reveals the arm: that criterion lives on its own sheet.
CITATION_CRIT = "citation_supports_claim"
NO_KB_PREFIX = "Không có ngữ cảnh KB"  # code-appended line that would reveal the arm; hidden from raters
_SEP = ";"


def _fail(errors: list[str], what: str) -> None:
    if errors:
        raise EvalError(f"{what}: {len(errors)} bad row(s), nothing imported:\n  " + "\n  ".join(errors))


# --- baseline worksheet ------------------------------------------------------------------------------------------


def export_worksheet(cases: list[Case], out: Path) -> Path:
    rows = [
        {"case_id": c.case_id, "use_case": c.use_case, "bundle_file": str(bundle_path(out, c.case_id))} for c in cases
    ]
    p = out / "baseline" / "worksheet.csv"
    write_csv(p, WORKSHEET_COLS, rows)
    return p


def import_worksheet(
    sheet: Path, cases: list[Case], bundles: dict[str, EvidenceBundle], out: Path
) -> list[dict[str, Any]]:
    known, errors, rows = {c.case_id for c in cases}, [], []
    seen: dict[str, int] = {}
    for n, r in enumerate(read_csv(sheet), start=2):
        who = f"line {n} ({r.get('case_id', '?')})"
        started = {k: r.get(k, "") for k in ("analyst", "started_at", "ended_at", "label", "action", "summary")}
        if not any(started.values()):
            continue  # untouched row = not done yet
        errs = [f"{who}: {k} is required" for k, v in started.items() if not v]
        if r.get("case_id") not in known:
            errs.append(f"{who}: unknown case_id")
        if r.get("label") and r["label"] not in LABELS:
            errs.append(f"{who}: label {r['label']!r} not in {LABELS}")
        if r.get("action") and r["action"] not in ACTIONS:
            errs.append(f"{who}: action {r['action']!r} not in {ACTIONS}")
        duration = None
        try:
            t0, t1 = parse_ts(r.get("started_at") or "", "started_at"), parse_ts(r.get("ended_at") or "", "ended_at")
            duration = (t1 - t0).total_seconds()
            if duration < 0:
                errs.append(f"{who}: ended_at is before started_at")
        except EvalError as e:
            if r.get("started_at") and r.get("ended_at"):
                errs.append(f"{who}: {e}")
        errors += errs
        if errs:
            continue
        b = bundles[r["case_id"]]
        cited = [_expand(t.strip(), b) for t in r.get("evidence_cited", "").split(_SEP) if t.strip()]
        seen[r["case_id"]] = seen.get(r["case_id"], 0) + 1
        rows.append(
            {
                "case_id": r["case_id"],
                "arm": "baseline_manual",
                "repeat": seen[r["case_id"]],
                "analyst": r["analyst"],
                "started_at": r["started_at"],
                "ended_at": r["ended_at"],
                "duration_s": duration,
                "label": r["label"],
                "summary": r["summary"],
                "evidence_cited": cited,
                "missing_info": r.get("missing_info", ""),
                "action": r["action"],
                "notes": r.get("notes", ""),
                "imported_at": now_iso(),
            }
        )
    _fail(errors, f"baseline worksheet {sheet}")
    if not rows:
        raise EvalError(f"baseline worksheet {sheet}: no filled rows")
    write_jsonl(out / "baseline_results.jsonl", rows)
    return rows


def _expand(token: str, b: EvidenceBundle) -> str:
    """`item2` / `#item2` -> full item id; anything else is kept as typed (and later counted as unresolvable)."""
    short = token.lstrip("#")
    return f"{b.bundle_id}#{short}" if short.startswith("item") and short[4:].isdigit() else token


# --- blinded rating sheet ----------------------------------------------------------------------------------------


def _present_ai(row: dict[str, Any]) -> dict[str, str] | None:
    t = row.get("triage")
    if not t:
        return None  # nothing was forwarded to the analyst: nothing to rate
    return {
        "label": t["attack_hypothesis"]["label"],
        "summary": t["summary"],
        "evidence_cited": _SEP.join(t["evidence_refs"]),
        "missing_info": " | ".join(m for m in t["missing_information"] if not m.startswith(NO_KB_PREFIX)),
        "action": t["recommended_response"]["action"],
        "kb_citations": _SEP.join(c.get("doc_id", "") for c in row.get("rag_citations", [])),
    }


def _present_baseline(row: dict[str, Any]) -> dict[str, str]:
    return {
        "label": row["label"],
        "summary": row["summary"],
        "evidence_cited": _SEP.join(row["evidence_cited"]),
        "missing_info": row["missing_info"],
        "action": row["action"],
        "kb_citations": "",
    }


def _sheet_criteria(rubric: Rubric, citations: bool) -> frozenset[str]:
    return frozenset(c.id for c in rubric.criteria if (c.id == CITATION_CRIT) == citations)


def export_sheet(
    results: list[dict[str, Any]], baseline: list[dict[str, Any]], rubric: Rubric, out: Path, seed: int | None = None
) -> tuple[Path, Path]:
    """Blinded main sheet + key; also `rating/citations.csv` (RAG answers only, NOT blind) for citations."""
    items: list[tuple[dict[str, Any], dict[str, str], str]] = [
        (r, p, "results") for r in results if (p := _present_ai(r)) is not None
    ] + [(r, _present_baseline(r), "baseline") for r in baseline]
    if not items:
        raise EvalError("nothing to rate: no results with a valid answer and no imported baseline rows")
    rng: random.Random = random.Random(seed) if seed is not None else random.SystemRandom()
    ids: set[str] = set()
    while len(ids) < len(items):
        ids.add(f"R{rng.getrandbits(32):08x}")
    order = sorted(ids)
    rng.shuffle(order)
    rng.shuffle(items)
    sheet_rows, key_rows, cite_rows = [], [], []
    for rid, (r, p, src) in zip(order, items, strict=True):
        row = {"rating_id": rid, "case_id": r["case_id"], "bundle_file": str(Path("bundles") / f"{r['case_id']}.json")}
        cites = p.pop("kb_citations")
        sheet_rows.append({**row, **p})
        if cites:
            cite_rows.append({**row, "summary": p["summary"], "kb_citations": cites})
        key_rows.append(
            {"rating_id": rid, "case_id": r["case_id"], "arm": r["arm"], "repeat": r["repeat"], "source": src}
        )
    cols = [
        "rating_id",
        "case_id",
        "bundle_file",
        "label",
        "summary",
        "evidence_cited",
        "missing_info",
        "action",
        "rater",
        *[c.id for c in rubric.criteria if c.id in _sheet_criteria(rubric, False)],
        "notes",
    ]
    sheet, key = out / "rating" / "sheet.csv", out / "rating" / "key_DO_NOT_SHARE.csv"
    write_csv(sheet, cols, sheet_rows)
    write_csv(key, ["rating_id", "case_id", "arm", "repeat", "source"], key_rows)
    cite_cols = ["rating_id", "case_id", "bundle_file", "summary", "kb_citations", "rater", CITATION_CRIT, "notes"]
    write_csv(out / "rating" / "citations.csv", cite_cols, cite_rows)
    return sheet, key


def import_scores(sheet: Path, key: Path, rubric: Rubric, out: Path) -> list[dict[str, Any]]:
    keys = {k["rating_id"]: k for k in read_csv(key)}
    existing = read_jsonl(out / "scores.jsonl")
    rows = read_csv(sheet)
    kind = "citations" if rows and "kb_citations" in rows[0] else "main"
    only = _sheet_criteria(rubric, kind == "citations")
    taken = {(s["rating_id"], s["rater"], s.get("sheet", "main")) for s in existing}
    errors, new = [], []
    for n, r in enumerate(rows, start=2):
        scores, errs = rubric.validate_row(r, only)
        if not scores and not errs:
            continue
        who = f"line {n} ({r.get('rating_id', '?')})"
        k = keys.get(r.get("rating_id", ""))
        if k is None:
            errs.append("unknown rating_id (not in key)")
        if not r.get("rater"):
            errs.append("rater is required")
        elif (r.get("rating_id"), r["rater"], kind) in taken:
            errs.append(f"already scored by rater {r['rater']!r} (duplicate)")
        errors += [f"{who}: {e}" for e in errs]
        if not errs and k is not None:
            taken.add((r["rating_id"], r["rater"], kind))
            new.append(
                {
                    "rating_id": k["rating_id"],
                    "case_id": k["case_id"],
                    "arm": k["arm"],
                    "repeat": int(k["repeat"]),
                    "rater": r["rater"],
                    "sheet": kind,
                    "scores": scores,
                    "notes": r.get("notes", ""),
                    "imported_at": now_iso(),
                }
            )
    _fail(errors, f"scores {sheet}")
    if not new:
        raise EvalError(f"scores {sheet}: no filled rows")
    write_jsonl(out / "scores.jsonl", [*existing, *new])
    return new


# --- ground truth labels -----------------------------------------------------------------------------------------


def import_labels(sheet: Path, cases: list[Case], out: Path) -> list[dict[str, Any]]:
    known, existing = {c.case_id for c in cases}, read_jsonl(out / "labels.jsonl")
    done, errors, new = {x["case_id"] for x in existing}, [], []
    for n, r in enumerate(read_csv(sheet), start=2):
        who, errs = f"line {n} ({r.get('case_id', '?')})", []
        errs += [f"{k} is required" for k in LABEL_COLS if not r.get(k)]
        if r.get("case_id") and r["case_id"] not in known:
            errs.append("unknown case_id")
        if r.get("case_id") in done:
            errs.append("case already has a ground-truth label")
        if r.get("label") and r["label"] not in LABELS:
            errs.append(f"label {r['label']!r} not in {LABELS}")
        if r.get("confirmed_at"):
            try:
                parse_ts(r["confirmed_at"], "confirmed_at")
            except EvalError as e:
                errs.append(str(e))
        errors += [f"{who}: {e}" for e in errs]
        if not errs:
            done.add(r["case_id"])
            new.append({k: r[k] for k in LABEL_COLS} | {"imported_at": now_iso()})
    _fail(errors, f"labels {sheet}")
    if not new:
        raise EvalError(f"labels {sheet}: no rows")
    write_jsonl(out / "labels.jsonl", [*existing, *new])
    return new
