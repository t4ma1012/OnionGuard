"""Small local knowledge base over allow-listed repository documents (spec §8).

Retrieval is TF-IDF cosine in pure Python (VM5 is offline; no embedding model or vector DB).
Every chunk carries path, line range and SHA-256, so each citation can be re-checked against the file.
Retrieved text is UNTRUSTED reference data: it only ever reaches the LLM inside the untrusted wrapper
and can never act as evidence or as an instruction.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import Field

from soar.common.crypto import sha256_hex
from soar.common.models import StrictModel

NO_KB_ANSWER = "Không có ngữ cảnh KB: không đoạn tài liệu nội bộ nào khớp truy vấn"
_ALLOWED_TOP_DIR = "docs"
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
_TOKEN_RE = re.compile(r"\w+")
_DOC_ID_RE = re.compile(r"^kb:(?P<path>[^#]+)#L(?P<start>\d+)-L(?P<end>\d+)$")
# A RAG document must never pre-write what the AI should conclude about an alert (label, verdict,
# recommended action, confidence): the LLM would then just be repeating the answer, not analyzing
# evidence. Checked on every chunk actually loaded into the KB, so a new document trips it too.
_LEAK_RE = re.compile(r"label\s*=|verdict|propose_contain|recommended_action|confidence\s*=", re.IGNORECASE)


class SectionSpec(StrictModel):
    heading: str = Field(min_length=1)
    labels: list[str] = Field(min_length=1)


class SourceSpec(StrictModel):
    path: str
    sections: list[SectionSpec] = Field(min_length=1)


class RagConfig(StrictModel):
    max_chunk_chars: int = Field(default=1200, ge=200, le=4000)
    overlap_chars: int = Field(default=150, ge=0, le=1000)
    top_k: int = Field(default=3, ge=1, le=10)
    min_score: float = Field(default=0.08, ge=0.0, le=1.0)
    sources: list[SourceSpec] = Field(min_length=1)


@dataclass(frozen=True)
class Chunk:
    doc_id: str
    path: str
    heading: str
    start_line: int
    end_line: int
    text: str
    labels: frozenset[str]

    def citation(self) -> dict[str, str]:
        return {
            "doc_id": self.doc_id,
            "source_url": f"{self.path}#L{self.start_line}-L{self.end_line}",
            "heading": self.heading,
            "sha256": sha256_hex(self.text),
        }

    def prompt_chunk(self) -> dict[str, str]:
        return {**self.citation(), "text": self.text}


@dataclass(frozen=True)
class Hit:
    chunk: Chunk
    score: float


def _resolve_source(root: Path, rel: str) -> Path:
    """Only real files under <root>/docs; symlinks or ``..`` that escape are refused."""
    base = root.resolve() / _ALLOWED_TOP_DIR  # not resolved: docs/ itself must not be a symlink elsewhere
    path = (root / rel).resolve()
    if base not in path.parents or not path.is_file():
        raise ValueError(f"RAG source not an allowed file under {_ALLOWED_TOP_DIR}/: {rel}")
    return path


def _headings(lines: Sequence[str]) -> list[tuple[int, int, str]]:
    """(line_index, level, title) for real headings; ``#`` lines inside code fences are skipped."""
    out: list[tuple[int, int, str]] = []
    fenced = False
    for i, line in enumerate(lines):
        if line.lstrip().startswith("```"):
            fenced = not fenced
            continue
        m = None if fenced else _HEADING_RE.match(line)
        if m:
            out.append((i, len(m.group(1)), m.group(2).strip()))
    return out


def _split(lines: Sequence[str], start: int, end: int, max_chars: int, overlap: int) -> list[tuple[int, int]]:
    """Split lines[start:end] into ranges of about *max_chars*, repeating up to *overlap* characters."""
    ranges: list[tuple[int, int]] = []
    i = start
    while i < end:
        j, size = i, 0
        while j < end and (j == i or size + len(lines[j]) + 1 <= max_chars):
            size += len(lines[j]) + 1
            j += 1
        ranges.append((i, j))
        if j >= end:
            break
        back, size = j, 0
        while back - 1 > i and size + len(lines[back - 1]) + 1 <= overlap:
            size += len(lines[back - 1]) + 1
            back -= 1
        i = back
    return ranges


def _tokens(text: str) -> list[str]:
    return [t for t in _TOKEN_RE.findall(text.lower()) if len(t) > 1]


class KnowledgeBase:
    def __init__(self, chunks: Sequence[Chunk], config: RagConfig) -> None:
        self.chunks = list(chunks)
        self.config = config
        counts = [Counter(_tokens(f"{c.heading}\n{c.text}")) for c in self.chunks]
        df = Counter(t for c in counts for t in c)
        n = len(self.chunks)
        self._idf = {t: math.log((n + 1) / (d + 0.5)) for t, d in df.items()}
        self._vectors = [self._vector(c) for c in counts]

    def _vector(self, counts: Counter[str]) -> dict[str, float]:
        vec = {t: (1.0 + math.log(c)) * self._idf[t] for t, c in counts.items() if t in self._idf}
        norm = math.sqrt(sum(v * v for v in vec.values()))
        return {t: v / norm for t, v in vec.items()} if norm else {}

    def retrieve(self, query: str, label: str = "unknown", k: int | None = None) -> list[Hit]:
        """Top-k chunks allowed for *label* with score >= min_score; empty list means no KB context."""
        counts = Counter(_tokens(query))
        known = sum(c for t, c in counts.items() if t in self._idf)
        total = sum(counts.values())
        if not known:
            return []
        coverage = known / total  # words the KB has never seen lower the score
        q = self._vector(counts)
        hits = []
        for chunk, vec in zip(self.chunks, self._vectors, strict=True):
            if not chunk.labels & {label, "general"}:
                continue
            score = coverage * sum(w * vec.get(t, 0.0) for t, w in q.items())
            if score >= self.config.min_score:
                hits.append(Hit(chunk, score))
        hits.sort(key=lambda h: (-h.score, h.chunk.doc_id))
        return hits[: k or self.config.top_k]

    def answer(self, query: str, label: str = "unknown") -> list[dict[str, str]]:
        """Extractive answer: cited passages only, never generated text. Empty -> use ``NO_KB_ANSWER``."""
        return [h.chunk.prompt_chunk() for h in self.retrieve(query, label)]


def verify_citation(root: str | Path, citation: dict[str, str]) -> bool:
    """Re-read the cited file lines and compare the SHA-256. False for anything not traceable."""
    m = _DOC_ID_RE.match(citation.get("doc_id", ""))
    if m is None:
        return False
    try:
        path = _resolve_source(Path(root), m["path"])
    except ValueError:
        return False
    lines = path.read_text(encoding="utf-8").splitlines()
    start, end = int(m["start"]), int(m["end"])
    if not 1 <= start <= end <= len(lines):
        return False
    return sha256_hex("\n".join(lines[start - 1 : end])) == citation.get("sha256")


def load_knowledge_base(config_path: str | Path = "config/rag_sources.yaml", root: str | Path = ".") -> KnowledgeBase:
    """Ingest and chunk the allow-listed sections. A missing file or heading is an error, never skipped."""
    config = RagConfig.model_validate(yaml.safe_load(Path(config_path).read_text(encoding="utf-8")))
    chunks: list[Chunk] = []
    for source in config.sources:
        lines = _resolve_source(Path(root), source.path).read_text(encoding="utf-8").splitlines()
        headings = _headings(lines)
        for section in source.sections:
            found = next((h for h in headings if h[2].startswith(section.heading)), None)
            if found is None:
                raise ValueError(f"RAG section {section.heading!r} not found in {source.path}")
            start, level, title = found
            end = next((i for i, lv, _ in headings if i > start and lv <= level), len(lines))
            for a, b in _split(lines, start, end, config.max_chunk_chars, config.overlap_chars):
                text = "\n".join(lines[a:b])
                if not text.strip():
                    continue
                leak = _LEAK_RE.search(f"{title}\n{text}")
                if leak is not None:
                    raise ValueError(
                        f"RAG content looks like a pre-written AI verdict (matches {leak.group(0)!r}) "
                        f"in {source.path}#L{a + 1}-L{b}: never put label/verdict/recommended action in RAG docs"
                    )
                chunks.append(
                    Chunk(
                        doc_id=f"kb:{source.path}#L{a + 1}-L{b}",
                        path=source.path,
                        heading=title,
                        start_line=a + 1,
                        end_line=b,
                        text=text,
                        labels=frozenset(section.labels),
                    )
                )
    return KnowledgeBase(chunks, config)
