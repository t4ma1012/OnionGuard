"""Baseline worksheet, blinded rating sheet + key, score and label import validation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from soar.common.models import EvidenceBundle
from soar.evaluation import sheets
from soar.evaluation.cases import Case, load_cases
from soar.evaluation.rubric import load_rubric
from soar.evaluation.store import EvalError, read_csv, read_jsonl, write_csv

pytest_plugins = [
    "test_evaluation_support"
]  # shared offline fake-mode run (no conftest.py: not in this task's file set)

CASES = load_cases()
RUBRIC = load_rubric()
GOOD = {
    "label_correct": "yes",
    "summary_useful": "4",
    "summary_correct": "5",
    "grounded": "yes",
    "hallucination_flag": "0",
    "missing_info_handling": "na",
    "citation_supports_claim": "na",
}


def bundles(out: Path) -> dict[str, EvidenceBundle]:
    return {
        c.case_id: EvidenceBundle.model_validate_json((out / "bundles" / f"{c.case_id}.json").read_text())
        for c in CASES
    }


def fill_worksheet(out: Path, **over: str) -> Path:
    p = sheets.export_worksheet(CASES, out)
    rows = read_csv(p)
    assert [r["case_id"] for r in rows] == [c.case_id for c in CASES]
    rows[0] |= {
        "analyst": "an1",
        "started_at": "2026-12-10T09:00:00+07:00",
        "ended_at": "2026-12-10T09:07:30+07:00",
        "label": "brute-force-ftp",
        "summary": "ftp brute force",
        "evidence_cited": "item0; made-up-ref",
        "missing_info": "no pcap",
        "action": "propose_contain_ip",
    } | over
    write_csv(p, sheets.WORKSHEET_COLS, rows)
    return p


def test_worksheet_round_trip_computes_duration_and_expands_item_ids(workdir: Path) -> None:
    rows = sheets.import_worksheet(fill_worksheet(workdir), CASES, bundles(workdir), workdir)
    assert len(rows) == 1  # untouched rows are "not done yet", not errors
    r = rows[0]
    assert r["arm"] == "baseline_manual" and r["duration_s"] == 450.0 and r["repeat"] == 1
    assert r["evidence_cited"] == ["ev-bundle-uc02_ftp_bruteforce#item0", "made-up-ref"]  # unknown ref kept as typed
    assert read_jsonl(workdir / "baseline_results.jsonl")[0]["analyst"] == "an1"


@pytest.mark.parametrize(
    ("over", "msg"),
    [
        ({"ended_at": "2026-12-10T08:00:00+07:00"}, "before started_at"),
        ({"label": "ransomware"}, "not in"),
        ({"action": "rm -rf"}, "not in"),
        ({"analyst": ""}, "analyst is required"),
        ({"started_at": "yesterday"}, "ISO-8601"),
        ({"case_id": "nope"}, "unknown case_id"),
    ],
)
def test_bad_worksheet_rows_are_rejected_and_nothing_is_written(workdir: Path, over: dict[str, str], msg: str) -> None:
    with pytest.raises(EvalError, match=msg):
        sheets.import_worksheet(fill_worksheet(workdir, **over), CASES, bundles(workdir), workdir)
    assert not (workdir / "baseline_results.jsonl").exists()


def baseline(workdir: Path) -> list[dict[str, Any]]:
    return sheets.import_worksheet(fill_worksheet(workdir), CASES, bundles(workdir), workdir)


def test_blinded_sheet_hides_arm_and_the_key_unblinds(workdir: Path) -> None:
    results = read_jsonl(workdir / "results.jsonl")
    sheet, key = sheets.export_sheet(results, baseline(workdir), RUBRIC, workdir, seed=7)
    text = sheet.read_text(encoding="utf-8")
    assert "llm_rag" not in text and "baseline_manual" not in text and "arm" not in text.splitlines()[0].split(",")
    assert "Không có ngữ cảnh KB" not in text  # code-appended line that would reveal the no-RAG arm
    srows, krows = read_csv(sheet), read_csv(key)
    assert len(srows) == len(krows) == len(results) + 1
    assert {r["rating_id"] for r in srows} == {k["rating_id"] for k in krows}
    assert {k["arm"] for k in krows} == {"llm", "llm_rag", "baseline_manual"}
    by_key = {k["rating_id"]: k for k in krows}
    assert all(by_key[s["rating_id"]]["case_id"] == s["case_id"] for s in srows)
    assert [r["rating_id"] for r in srows] != sorted(r["rating_id"] for r in srows)  # order shuffled, not by arm
    _, key2 = sheets.export_sheet(results, baseline(workdir), RUBRIC, workdir, seed=7)
    assert read_csv(key2) == krows  # same seed -> same assignment (reproducible), default is unpredictable


def test_unblinding_round_trip_through_import_scores(workdir: Path) -> None:
    sheet, key = sheets.export_sheet(read_jsonl(workdir / "results.jsonl"), baseline(workdir), RUBRIC, workdir, seed=1)
    rows = read_csv(sheet)
    for r in rows:
        r |= {"rater": "r1", **GOOD}
    write_csv(sheet, list(rows[0]), rows)
    new = sheets.import_scores(sheet, key, RUBRIC, workdir)
    by_key = {k["rating_id"]: k for k in read_csv(key)}
    assert len(new) == len(rows)
    assert all(by_key[s["rating_id"]]["arm"] == s["arm"] and s["scores"]["summary_useful"] == 4 for s in new)
    with pytest.raises(EvalError, match="duplicate"):  # same rater twice on the same row
        sheets.import_scores(sheet, key, RUBRIC, workdir)


@pytest.mark.parametrize(
    ("over", "msg"),
    [
        ({"summary_useful": "6"}, "outside 1..5"),
        ({"summary_useful": "good"}, "not an integer"),
        ({"grounded": "maybe"}, "not in"),
        ({"summary_correct": ""}, "required once a row is started"),  # half-filled row
        ({"rater": ""}, "rater is required"),
        ({"rating_id": "Rffffffff"}, "unknown rating_id"),
    ],
)
def test_bad_score_rows_rejected_all_or_nothing(workdir: Path, over: dict[str, str], msg: str) -> None:
    sheet, key = sheets.export_sheet(read_jsonl(workdir / "results.jsonl"), [], RUBRIC, workdir, seed=2)
    rows = read_csv(sheet)
    rows[0] |= {"rater": "r1", **GOOD}
    rows[1] |= {"rater": "r1", **GOOD, **over}
    write_csv(sheet, list(rows[0]), rows)
    with pytest.raises(EvalError, match=msg):
        sheets.import_scores(sheet, key, RUBRIC, workdir)
    assert not (workdir / "scores.jsonl").exists()  # the good first row was NOT imported either


def label_sheet(tmp: Path, rows: list[dict[str, str]]) -> Path:
    p = tmp / "labels.csv"
    write_csv(p, sheets.LABEL_COLS, rows)
    return p


def test_labels_import_and_validation(workdir: Path) -> None:
    ok = {
        "case_id": "uc05_syn_flood",
        "label": "dos",
        "analyst": "an1",
        "confirmed_at": "2026-12-11T10:00:00Z",
        "basis": "S0 flood in conn.log",
    }
    assert len(sheets.import_labels(label_sheet(workdir, [ok]), CASES, workdir)) == 1
    for bad, msg in (
        ({**ok, "label": "wat"}, "not in"),
        ({**ok, "case_id": "zz"}, "unknown case_id"),
        ({**ok, "basis": ""}, "basis is required"),
        ({**ok, "confirmed_at": "soon"}, "ISO-8601"),
        (ok, "already has"),
    ):
        with pytest.raises(EvalError, match=msg):
            sheets.import_labels(label_sheet(workdir, [bad]), CASES, workdir)
    assert len(read_jsonl(workdir / "labels.jsonl")) == 1


def test_case_type_is_used_for_labels() -> None:
    assert isinstance(CASES[0], Case)


def test_citation_criterion_is_on_its_own_sheet(workdir: Path) -> None:
    """Only the RAG arm cites KB passages, so the blinded sheet must not show citations (it would reveal the arm)."""
    sheet, key = sheets.export_sheet(read_jsonl(workdir / "results.jsonl"), baseline(workdir), RUBRIC, workdir, seed=3)
    header = sheet.read_text(encoding="utf-8").splitlines()[0].split(",")
    assert "kb_citations" not in header and sheets.CITATION_CRIT not in header
    arm = {k["rating_id"]: k["arm"] for k in read_csv(key)}
    cites = read_csv(sheet.with_name("citations.csv"))
    assert cites and {arm[c["rating_id"]] for c in cites} == {"llm_rag"} and all(c["kb_citations"] for c in cites)
    main = read_csv(sheet)
    for r in main:
        r |= {"rater": "r1", **{k: v for k, v in GOOD.items() if k != sheets.CITATION_CRIT}}
    write_csv(sheet, list(main[0]), main)
    sheets.import_scores(sheet, key, RUBRIC, workdir)
    for c in cites:
        c |= {"rater": "r1", sheets.CITATION_CRIT: "yes"}
    cfile = sheet.with_name("citations.csv")
    write_csv(cfile, list(cites[0]), cites)
    new = sheets.import_scores(cfile, key, RUBRIC, workdir)  # same rater, other sheet: not a duplicate
    assert {s["sheet"] for s in new} == {"citations"} and all(s["scores"] == {sheets.CITATION_CRIT: "yes"} for s in new)
