"""Retrieval metrics (spec §8.4) measured on a labelled query file. Numbers come only from this run."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from pydantic import Field

from soar.common.models import StrictModel
from soar.rag.store import KnowledgeBase, load_knowledge_base, verify_citation


class EvalQuery(StrictModel):
    query: str
    label: str = "unknown"
    relevant: list[str] = Field(default_factory=list)  # heading prefixes; empty = expect no result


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


def evaluate(kb: KnowledgeBase, queries: list[EvalQuery], root: str | Path = ".") -> EvalResult:
    k = kb.config.top_k
    precisions: list[float] = []
    recalls: list[float] = []
    rows: list[dict[str, str]] = []
    cited = resolved = empty_expected = empty_ok = 0
    for q in queries:
        hits = kb.retrieve(q.query, q.label)
        for h in hits:
            cited += 1
            resolved += verify_citation(root, h.chunk.citation())
        found = [h for h in hits if any(h.chunk.heading.startswith(r) for r in q.relevant)]
        if q.relevant:
            precisions.append(len(found) / len(hits) if hits else 0.0)
            covered = {r for r in q.relevant if any(h.chunk.heading.startswith(r) for h in hits)}
            recalls.append(len(covered) / len(q.relevant))
        else:
            empty_expected += 1
            empty_ok += not hits
        rows.append(
            {
                "query": q.query,
                "expected": ", ".join(q.relevant) or "(rỗng)",
                "got": "; ".join(f"{h.chunk.heading[:30]} ({h.score:.2f})" for h in hits) or "(rỗng)",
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
    )


def to_markdown(r: EvalResult) -> str:
    resolves = "(không có trích dẫn)" if r.citation_resolves_rate is None else f"{r.citation_resolves_rate:.2f}"
    lines = [
        "| Chỉ số | Giá trị |",
        "|---|---|",
        f"| Precision@{r.k} (trung bình, truy vấn có đáp án) | {r.precision_at_k:.2f} |",
        f"| Recall@{r.k} (theo mục) | {r.recall_at_k:.2f} |",
        f"| Tỷ lệ truy hồi thất bại | {r.retrieval_failure_rate:.2f} |",
        f"| Trích dẫn truy được về đúng dòng nguồn | {resolves} |",
        f"| Truy vấn ngoài phạm vi trả rỗng | {r.no_match_correct} |",
        "",
        "| Truy vấn | Mong đợi | Trả về (điểm) |",
        "|---|---|---|",
        *(f"| {row['query']} | {row['expected']} | {row['got']} |" for row in r.rows),
    ]
    return "\n".join(lines) + "\n"


def run(config: str = "config/rag_sources.yaml", queries: str = "config/rag_eval_queries.yaml") -> EvalResult:
    data = EvalFile.model_validate(yaml.safe_load(Path(queries).read_text(encoding="utf-8")))
    return evaluate(load_knowledge_base(config), data.queries)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Đánh giá retrieval trên bộ truy vấn mẫu")
    ap.add_argument("--config", default="config/rag_sources.yaml")
    ap.add_argument("--queries", default="config/rag_eval_queries.yaml")
    args = ap.parse_args(argv)
    print(to_markdown(run(args.config, args.queries)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
