"""Retrieval metrics (spec §8.4) measured on a labelled query file. Numbers come only from this run.

``python -m soar.rag.eval`` compares TF-IDF with one or more local embedding models on the same queries;
``--write docs/RAG_EVAL.md`` replaces only the generated block of that file, so no number is ever typed by hand.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from pydantic import Field

from soar.common.models import StrictModel
from soar.rag.store import KnowledgeBase, load_knowledge_base, verify_citation

BEGIN, END = "<!-- BEGIN GENERATED (python -m soar.rag.eval) -->", "<!-- END GENERATED -->"


class EvalQuery(StrictModel):
    query: str
    label: str = "unknown"
    relevant: list[str] = Field(default_factory=list)  # heading prefixes; empty = expect no result
    group: str = "keyword"  # keyword: shares words with the KB; paraphrase: same meaning, different words


class EvalFile(StrictModel):
    queries: list[EvalQuery]


@dataclass
class EvalResult:
    precision_at_k: float
    recall_at_k: float
    retrieval_failure_rate: float
    citation_resolves_rate: float | None
    no_match_correct: str
    k: int
    rows: list[dict[str, str]] = field(default_factory=list)
    by_group: dict[str, tuple[float, float, int]] = field(default_factory=dict)  # group -> (P@K, R@K, n)
    min_top_relevant: float | None = None  # lowest score of the best relevant hit over answerable queries
    max_out_of_scope: float | None = None  # highest score (before threshold) over out-of-scope queries
    backend: str = "tfidf"
    note: str = ""


def evaluate(kb: KnowledgeBase, queries: list[EvalQuery], root: str | Path = ".") -> EvalResult:
    k = kb.config.top_k
    precisions: list[float] = []
    recalls: list[float] = []
    groups: dict[str, list[tuple[float, float]]] = {}
    top_rel: list[float] = []
    oos: list[float] = []
    rows: list[dict[str, str]] = []
    cited = resolved = empty_expected = empty_ok = 0
    for q in queries:
        hits = kb.retrieve(q.query, q.label)
        ranked = kb.scored(q.query, q.label)
        for h in hits:
            cited += 1
            resolved += verify_citation(root, h.chunk.citation())
        found = [h for h in hits if any(h.chunk.heading.startswith(r) for r in q.relevant)]
        if q.relevant:
            p = len(found) / len(hits) if hits else 0.0
            covered = {r for r in q.relevant if any(h.chunk.heading.startswith(r) for h in hits)}
            r_ = len(covered) / len(q.relevant)
            precisions.append(p)
            recalls.append(r_)
            groups.setdefault(q.group, []).append((p, r_))
            best = next((h.score for h in ranked if any(h.chunk.heading.startswith(x) for x in q.relevant)), None)
            if best is not None:
                top_rel.append(best)
        else:
            empty_expected += 1
            empty_ok += not hits
            if ranked:
                oos.append(ranked[0].score)
        got = "; ".join(f"{h.chunk.heading[:30]} ({h.score:.2f})" for h in hits)
        if not hits:
            got = f"(rỗng; điểm cao nhất {ranked[0].score:.2f})" if ranked else "(rỗng)"
        rows.append(
            {
                "query": q.query,
                "group": q.group if q.relevant else "ngoài phạm vi",
                "expected": ", ".join(q.relevant) or "(rỗng)",
                "got": got,
            }
        )
    n = len(precisions)
    return EvalResult(
        precision_at_k=sum(precisions) / n if n else 0.0,
        recall_at_k=sum(recalls) / n if n else 0.0,
        retrieval_failure_rate=sum(p == 0 for p in precisions) / n if n else 0.0,
        citation_resolves_rate=resolved / cited if cited else None,
        no_match_correct=f"{empty_ok}/{empty_expected}",
        k=k,
        rows=rows,
        by_group={g: (sum(p for p, _ in v) / len(v), sum(r for _, r in v) / len(v), len(v)) for g, v in groups.items()},
        min_top_relevant=min(top_rel) if top_rel else None,
        max_out_of_scope=max(oos) if oos else None,
        backend=kb.backend,
    )


def _fmt(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.2f}"


def _summary(r: EvalResult) -> list[tuple[str, str]]:
    resolves = "(không có trích dẫn)" if r.citation_resolves_rate is None else f"{r.citation_resolves_rate:.2f}"
    out = [
        (f"Precision@{r.k} (trung bình, truy vấn có đáp án)", f"{r.precision_at_k:.2f}"),
        (f"Recall@{r.k} (theo mục)", f"{r.recall_at_k:.2f}"),
        ("Tỷ lệ truy hồi thất bại", f"{r.retrieval_failure_rate:.2f}"),
        ("Trích dẫn truy được về đúng dòng nguồn", resolves),
        ("Truy vấn ngoài phạm vi trả rỗng", r.no_match_correct),
    ]
    out += [
        (f"— nhóm `{g}` (n={n}): Precision@{r.k} / Recall@{r.k}", f"{p:.2f} / {rc:.2f}")
        for g, (p, rc, n) in sorted(r.by_group.items())
    ]
    out += [
        ("Điểm thấp nhất của đoạn đúng đầu bảng (truy vấn có đáp án)", _fmt(r.min_top_relevant)),
        ("Điểm cao nhất của truy vấn ngoài phạm vi (trước ngưỡng)", _fmt(r.max_out_of_scope)),
    ]
    return out


def to_markdown(r: EvalResult) -> str:
    lines = ["| Chỉ số | Giá trị |", "|---|---|", *(f"| {a} | {b} |" for a, b in _summary(r))]
    lines += [
        "",
        "| Truy vấn | Mong đợi | Trả về (điểm) |",
        "|---|---|---|",
        *(f"| {row['query']} | {row['expected']} | {row['got']} |" for row in r.rows),
    ]
    return "\n".join(lines) + "\n"


def compare_markdown(runs: list[tuple[str, EvalResult]]) -> str:
    """One table column per backend/model; the per-query table has the same columns."""
    names = [n for n, _ in runs]
    head = "| Chỉ số | " + " | ".join(names) + " |\n|---|" + "---|" * len(names)
    summaries = [dict(_summary(r)) for _, r in runs]
    body = [f"| {key} | " + " | ".join(s.get(key, "") for s in summaries) + " |" for key in summaries[0]]
    detail = [
        "| Truy vấn | Nhóm | Mong đợi | " + " | ".join(names) + " |",
        "|---|---|---|" + "---|" * len(names),
    ]
    for i, row in enumerate(runs[0][1].rows):
        cells = " | ".join(r.rows[i]["got"].replace("|", "/") for _, r in runs)
        detail.append(f"| {row['query']} | {row['group']} | {row['expected']} | {cells} |")
    notes = [f"- **{n}**: {r.note}" for n, r in runs if r.note]
    return "\n".join([head, *body, "", *detail, "", *notes]) + "\n"


def run(
    config: str = "config/rag_sources.yaml",
    queries: str = "config/rag_eval_queries.yaml",
    backend: str | None = None,
    model_path: str | None = None,
    min_score: float | None = None,
) -> EvalResult:
    data = EvalFile.model_validate(yaml.safe_load(Path(queries).read_text(encoding="utf-8")))
    kb = load_knowledge_base(config, backend=backend, model_path=model_path)
    if min_score is not None and kb.backend == "sentence-transformers":
        kb.min_score = min_score
    res = evaluate(kb, data.queries)
    info = kb.info()
    res.note = ", ".join(f"{k}={v}" for k, v in info.items() if v is not None) + f", min_score={kb.min_score}"
    if kb.model_id:
        res.note = f"model={kb.model_id}, {res.note}"
    return res


def _split_model(spec: str) -> tuple[str, float | None]:
    path, _, tail = spec.rpartition("@")
    try:
        return (path, float(tail)) if path else (spec, None)
    except ValueError:
        return spec, None


def write_block(path: Path, block: str) -> None:
    text = path.read_text(encoding="utf-8")
    a, b = text.index(BEGIN), text.index(END)
    path.write_text(f"{text[: a + len(BEGIN)]}\n\n{block}\n{text[b:]}", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Đánh giá retrieval trên bộ truy vấn mẫu: TF-IDF so với embedding cục bộ")
    ap.add_argument("--config", default="config/rag_sources.yaml")
    ap.add_argument("--queries", default="config/rag_eval_queries.yaml")
    ap.add_argument(
        "--semantic",
        action="append",
        default=[],
        metavar="MODEL_DIR[@MIN_SCORE]",
        help="thư mục model cục bộ (lặp lại để so nhiều model); không có thì dùng embedding.model_path của config",
    )
    ap.add_argument("--write", metavar="MD_FILE", help="thay khối sinh tự động trong file này")
    args = ap.parse_args(argv)
    runs = [("tfidf", run(args.config, args.queries, backend="tfidf"))]
    for spec in args.semantic or [""]:
        path, ms = _split_model(spec) if spec else (None, None)
        r = run(args.config, args.queries, backend="sentence-transformers", model_path=path, min_score=ms)
        runs.append((f"semantic:{Path(path).name if path else 'config'}", r))
    md = compare_markdown(runs)
    if args.write:
        write_block(Path(args.write), md)
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
