"""Small local knowledge base over allow-listed repository documents (spec §8).

Retrieval: chunk -> embedding -> vector index -> top-k cosine filtered by attack label -> citations.
Two backends, always reported in ``kb.backend`` / ``kb.fallback_reason`` (never silent): "sentence-transformers"
(local model, persisted index; ``soar/rag/semantic.py``) and "tfidf" (pure stdlib, the offline fallback; D13).
``require_semantic`` makes an unavailable semantic backend fail closed (empty retrieval) instead of using TF-IDF.
Every chunk carries path, line range and SHA-256, so each citation can be re-checked against the file.
Retrieved text is UNTRUSTED reference data: it only ever reaches the LLM inside the untrusted wrapper
and can never act as evidence or as an instruction.
"""

from __future__ import annotations

import math
import os
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import structlog
import yaml
from pydantic import Field

from soar.common.crypto import sha256_hex
from soar.common.models import StrictModel
from soar.rag.semantic import Embedder, SemanticUnavailable, VectorIndex, load_embedder

_LOGGER = structlog.get_logger(__name__)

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


class EmbeddingConfig(StrictModel):
    """``backend`` auto = semantic when deps + local model exist, else TF-IDF (reason recorded)."""

    backend: Literal["auto", "sentence-transformers", "tfidf"] = "auto"
    model_path: str | None = None  # local model dir or HF hub cache folder; never downloaded at runtime
    index_dir: str = "data/rag_index"  # relative to the repo root; must be writable (else index is not persisted)
    vector_store: Literal["auto", "faiss", "python"] = "auto"
    # True (or backend=sentence-transformers) and semantic unavailable -> retrieval returns [] (fail closed).
    require_semantic: bool = False
    min_score: float = Field(default=0.30, ge=-1.0, le=1.0)  # cosine scale; the TF-IDF min_score is separate
    # Keep only hits within this distance of the best hit (drops the tail of weakly related chunks); None = off.
    margin: float | None = Field(default=None, ge=0.0, le=2.0)


class RagConfig(StrictModel):
    max_chunk_chars: int = Field(default=1200, ge=200, le=4000)
    overlap_chars: int = Field(default=150, ge=0, le=1000)
    top_k: int = Field(default=3, ge=1, le=10)
    min_score: float = Field(default=0.08, ge=0.0, le=1.0)  # TF-IDF backend only
    embedding: EmbeddingConfig = Field(default_factory=EmbeddingConfig)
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
    """``backend`` is "sentence-transformers", "tfidf" or "unavailable" (fail closed: retrieval is always empty)."""

    def __init__(
        self,
        chunks: Sequence[Chunk],
        config: RagConfig,
        *,
        root: str | Path = ".",
        embedder: Embedder | None = None,
        backend: str | None = None,
        model_path: str | None = None,
    ) -> None:
        self.chunks = list(chunks)
        self.config = config
        self.min_score = config.min_score
        self.margin: float | None = None
        self.backend = "tfidf"
        self.fallback_reason: str | None = None
        self.index_status: str | None = None
        self.search_backend: str | None = None
        self.model_id: str | None = None
        self._index: VectorIndex | None = None
        self._embedder: Embedder | None = None
        mode, emb = backend or config.embedding.backend, config.embedding
        if mode == "tfidf":
            self.fallback_reason = "configured backend=tfidf"
        else:
            try:
                self._init_semantic(Path(root), embedder, model_path or emb.model_path)
            except Exception as exc:  # noqa: BLE001 - whatever stops semantic (deps, model, embedding) is "unavailable"
                self._index = self._embedder = None
                self.fallback_reason = f"semantic unavailable: {type(exc).__name__}: {exc}"[:300]
                if emb.require_semantic or mode == "sentence-transformers":
                    self.backend = "unavailable"  # fail closed: never TF-IDF silently
                _LOGGER.warning("rag_semantic_unavailable", backend=self.backend, reason=self.fallback_reason)
        if self.backend == "tfidf":
            self._init_tfidf()

    def _init_semantic(self, root: Path, embedder: Embedder | None, model_path: str | None) -> None:
        emb = self.config.embedding
        if embedder is None:
            if not model_path:
                raise SemanticUnavailable("embedding.model_path not configured")
            embedder = load_embedder(model_path)
        items = [(c.doc_id, f"{c.heading}\n{c.text}") for c in self.chunks]
        index_dir = Path(emb.index_dir).expanduser()
        # one sub-directory per model, so evaluating several models does not overwrite the live index
        where = (index_dir if index_dir.is_absolute() else root / index_dir) / embedder.model_hash[:16]
        index = VectorIndex.open(where, embedder, items, emb.vector_store != "python")
        if emb.vector_store == "faiss" and index.search_backend != "faiss":
            raise SemanticUnavailable("vector_store=faiss requested but faiss/numpy not installed")
        self._embedder, self._index = embedder, index
        self.backend, self.min_score, self.margin = "sentence-transformers", emb.min_score, emb.margin
        self.index_status, self.search_backend, self.model_id = index.status, index.search_backend, embedder.model_id

    def _init_tfidf(self) -> None:
        counts = [Counter(_tokens(f"{c.heading}\n{c.text}")) for c in self.chunks]
        df = Counter(t for c in counts for t in c)
        n = len(self.chunks)
        self._idf = {t: math.log((n + 1) / (d + 0.5)) for t, d in df.items()}
        self._vectors = [self._vector(c) for c in counts]

    def _vector(self, counts: Counter[str]) -> dict[str, float]:
        vec = {t: (1.0 + math.log(c)) * self._idf[t] for t, c in counts.items() if t in self._idf}
        norm = math.sqrt(sum(v * v for v in vec.values()))
        return {t: v / norm for t, v in vec.items()} if norm else {}

    def info(self) -> dict[str, Any]:
        """Which backend served retrieval and why; recorded in the triage audit event."""
        return {
            "backend": self.backend,
            "model_id": self.model_id,
            "fallback_reason": self.fallback_reason,
            "index_status": self.index_status,
            "search": self.search_backend,
        }

    def _scores(self, query: str) -> list[float]:
        """One raw score per chunk (cosine for semantic; coverage-weighted TF-IDF cosine otherwise)."""
        if self._index is not None and self._embedder is not None:
            return self._index.scores(self._embedder.encode([query])[0])
        counts = Counter(_tokens(query))
        known = sum(c for t, c in counts.items() if t in self._idf)
        if not known:
            return [0.0] * len(self.chunks)
        coverage = known / sum(counts.values())  # words the KB has never seen lower the score
        q = self._vector(counts)
        return [coverage * sum(w * vec.get(t, 0.0) for t, w in q.items()) for vec in self._vectors]

    def scored(self, query: str, label: str = "unknown") -> list[Hit]:
        """Every chunk allowed for *label* with its score, best first, BEFORE the min_score threshold."""
        if self.backend == "unavailable":
            return []
        try:
            scores = self._scores(query)
        except Exception as exc:  # noqa: BLE001 - fail closed: a broken embedder must never yield context
            _LOGGER.warning("rag_query_failed", backend=self.backend, error=f"{type(exc).__name__}: {exc}"[:200])
            return []
        hits = [Hit(c, s) for c, s in zip(self.chunks, scores, strict=True) if c.labels & {label, "general"}]
        hits.sort(key=lambda h: (-h.score, h.chunk.doc_id))
        return hits

    def retrieve(self, query: str, label: str = "unknown", k: int | None = None) -> list[Hit]:
        """Top-k chunks allowed for *label* with score >= min_score; empty list means no KB context."""
        hits = [h for h in self.scored(query, label) if h.score > 0 and h.score >= self.min_score]
        if self.margin is not None and hits:
            hits = [h for h in hits if h.score >= hits[0].score - self.margin]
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


def load_knowledge_base(
    config_path: str | Path = "config/rag_sources.yaml",
    root: str | Path = ".",
    *,
    embedder: Embedder | None = None,
    backend: str | None = None,
    model_path: str | None = None,
) -> KnowledgeBase:
    """Ingest and chunk the allow-listed sections. A missing file or heading is an error, never skipped.

    ``embedder``/``backend``/``model_path`` override the ``embedding:`` config (tests, eval); semantic problems are
    never raised here: they show up as ``kb.backend`` / ``kb.fallback_reason``.
    """
    config = RagConfig.model_validate(yaml.safe_load(Path(config_path).read_text(encoding="utf-8")))
    # Deploy override: /opt/soar/app is read-only, so VM5 points these at /var/lib/soar via a systemd drop-in.
    config.embedding.index_dir = os.environ.get("SOAR_RAG_INDEX_DIR") or config.embedding.index_dir
    model_path = model_path or os.environ.get("SOAR_RAG_MODEL_PATH") or None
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
    return KnowledgeBase(chunks, config, root=root, embedder=embedder, backend=backend, model_path=model_path)
