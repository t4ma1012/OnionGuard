"""Semantic RAG without heavy deps: a deterministic fake embedder exercises index persistence, integrity checks,
backend selection, fail-closed behaviour and label filtering. (The real model is tested in test_rag_real_model.py.)"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Sequence
from pathlib import Path

import pytest
import yaml

from soar.rag.semantic import SemanticUnavailable, VectorIndex, kb_fingerprint
from soar.rag.store import load_knowledge_base, verify_citation

DIM = 64


class FakeEmbedder:
    """Hashed bag-of-words, L2-normalised: texts sharing words get a high cosine. Counts encode() calls."""

    model_id, dim = "fake/bow", DIM

    def __init__(self, model_hash: str = "h1", fail: bool = False) -> None:
        self.model_hash, self.fail, self.calls = model_hash, fail, 0

    def encode(self, texts: Sequence[str]) -> list[list[float]]:
        self.calls += 1
        if self.fail:
            raise RuntimeError("boom")
        out = []
        for t in texts:
            v = [0.0] * DIM
            for w in re.findall(r"\w+", t.lower()):
                v[int(hashlib.sha256(w.encode()).hexdigest(), 16) % DIM] += 1.0
            n = math.sqrt(sum(x * x for x in v)) or 1.0
            out.append([x / n for x in v])
        return out


DOC = """# KB-FTP đoạn một
brute force ftp password guessing reply_code 530 from one source
# KB-SQLI đoạn hai
sql injection payload union select quote in http uri
# KB-GEN chung
general reference about evidence and alerts
"""


def _kb(tmp_path: Path, embedding: dict | None = None, **kw):  # type: ignore[no-untyped-def]
    (tmp_path / "docs").mkdir(parents=True, exist_ok=True)
    (tmp_path / "docs" / "kb.md").write_text(DOC, encoding="utf-8")
    emb = {"index_dir": str(tmp_path / "idx"), "min_score": 0.3, **(embedding or {})}
    sections = [
        {"heading": "KB-FTP", "labels": ["brute-force-ftp"]},
        {"heading": "KB-SQLI", "labels": ["sqli"]},
        {"heading": "KB-GEN", "labels": ["general"]},
    ]
    cfg = tmp_path / "rag.yaml"
    cfg.write_text(
        yaml.safe_dump({"embedding": emb, "sources": [{"path": "docs/kb.md", "sections": sections}]}), encoding="utf-8"
    )
    return load_knowledge_base(cfg, tmp_path, **kw)


def _items() -> list[tuple[str, str]]:
    return [("a", "brute force ftp"), ("b", "sql injection"), ("c", "evidence alerts")]


def test_index_is_persisted_then_loaded_without_re_embedding(tmp_path: Path) -> None:
    emb = FakeEmbedder()
    first = VectorIndex.open(tmp_path, emb, _items())
    assert first.status == "built" and emb.calls == 1
    again = VectorIndex.open(tmp_path, emb, _items())
    assert again.status == "loaded" and emb.calls == 1  # served from disk, verified, not recomputed
    assert [list(v) for v in again.vectors] == [list(v) for v in first.vectors]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["manifest.json", "vectors.f32"]  # no temp files left


def test_manifest_records_what_is_needed_to_verify_the_index(tmp_path: Path) -> None:
    VectorIndex.open(tmp_path, FakeEmbedder(), _items())
    man = yaml.safe_load((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    assert man["backend"] == "sentence-transformers" and man["model_id"] == "fake/bow" and man["dim"] == DIM
    assert man["kb_fingerprint"] == kb_fingerprint(_items()) and man["model_hash"] == "h1" and man["count"] == 3
    assert len(man["index_sha256"]) == 64 and man["created_at"]
    assert man["index_sha256"] == hashlib.sha256((tmp_path / "vectors.f32").read_bytes()).hexdigest()


@pytest.mark.parametrize(
    ("change", "expect"),
    [("kb", "kb_fingerprint"), ("model", "model_hash")],
)
def test_changed_kb_or_model_rebuilds_not_stale(tmp_path: Path, change: str, expect: str) -> None:
    VectorIndex.open(tmp_path, FakeEmbedder(), _items())
    emb = FakeEmbedder(model_hash="h2" if change == "model" else "h1")
    items = _items() if change == "model" else [*_items()[:2], ("c", "changed text")]
    idx = VectorIndex.open(tmp_path, emb, items)
    assert idx.status.startswith("rebuilt") and expect in idx.status and emb.calls == 1
    assert VectorIndex.open(tmp_path, emb, items).status == "loaded"  # the rebuilt index was persisted


@pytest.mark.parametrize("damage", ["flip", "truncate", "manifest_garbage", "manifest_deleted", "vectors_deleted"])
def test_tampered_or_corrupt_index_is_never_served(tmp_path: Path, damage: str) -> None:
    good = VectorIndex.open(tmp_path, FakeEmbedder(), _items())
    vec, man = tmp_path / "vectors.f32", tmp_path / "manifest.json"
    raw = vec.read_bytes()
    if damage == "flip":
        vec.write_bytes(bytes([raw[0] ^ 0xFF]) + raw[1:])
    elif damage == "truncate":
        vec.write_bytes(raw[:-4])
    elif damage == "manifest_garbage":
        man.write_text("{not json", encoding="utf-8")
    elif damage == "manifest_deleted":
        man.unlink()
    else:
        vec.unlink()
    emb = FakeEmbedder()
    idx = VectorIndex.open(tmp_path, emb, _items())
    assert idx.status != "loaded" and emb.calls == 1  # recomputed from the KB text
    assert [list(v) for v in idx.vectors] == [list(v) for v in good.vectors]  # correct vectors, not the damaged ones
    assert VectorIndex.open(tmp_path, FakeEmbedder(), _items()).status == "loaded"


def test_unwritable_index_dir_still_serves_fresh_vectors_and_says_so(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    idx = VectorIndex.open(blocker / "idx", FakeEmbedder(), _items())  # cannot mkdir under a file
    assert "not persisted" in idx.status and len(idx.vectors) == 3


def test_python_scan_and_faiss_give_the_same_scores(tmp_path: Path) -> None:
    pytest.importorskip("faiss")
    q = FakeEmbedder().encode(["brute force ftp login"])[0]
    py = VectorIndex.open(tmp_path / "a", FakeEmbedder(), _items(), use_faiss=False)
    fa = VectorIndex.open(tmp_path / "b", FakeEmbedder(), _items(), use_faiss=True)
    assert (py.search_backend, fa.search_backend) == ("python", "faiss")
    assert fa.scores(q) == pytest.approx(py.scores(q), abs=1e-5)


def test_semantic_kb_filters_by_label_and_keeps_citations_verifiable(tmp_path: Path) -> None:
    kb = _kb(tmp_path, embedder=FakeEmbedder())
    assert (kb.backend, kb.fallback_reason) == ("sentence-transformers", None)
    assert kb.search_backend in {"faiss", "python"}
    hits = kb.retrieve("brute force ftp password guessing", "brute-force-ftp")
    assert hits and hits[0].chunk.heading.startswith("KB-FTP") and hits[0].score >= 0.3
    # the SQLi passage is invisible to a different label even for a query that matches it exactly
    sqli_q = "sql injection payload union select"
    assert not any("SQLI" in h.chunk.heading for h in kb.retrieve(sqli_q, "brute-force-ftp"))
    assert any("SQLI" in h.chunk.heading for h in kb.retrieve(sqli_q, "sqli"))
    assert any("GEN" in h.chunk.heading for h in kb.retrieve("general reference evidence alerts", "dos"))  # "general"
    assert all(verify_citation(tmp_path, c) for c in kb.answer("brute force ftp password guessing", "brute-force-ftp"))
    assert kb.answer("zzz qqq www", "unknown") == []  # nothing above min_score -> no context


def test_margin_drops_the_weak_tail(tmp_path: Path) -> None:
    q = "brute force ftp password guessing evidence"
    loose = _kb(tmp_path / "a", {"min_score": 0.05}, embedder=FakeEmbedder())
    tight = _kb(tmp_path / "b", {"min_score": 0.05, "margin": 0.01}, embedder=FakeEmbedder())
    assert len(loose.retrieve(q, "brute-force-ftp")) == 2 and len(tight.retrieve(q, "brute-force-ftp")) == 1


def test_auto_without_a_model_falls_back_to_tfidf_and_says_why(tmp_path: Path) -> None:
    kb = _kb(tmp_path)  # no model_path, no embedder
    assert kb.backend == "tfidf" and kb.fallback_reason and "model_path" in kb.fallback_reason
    assert kb.retrieve("brute force ftp password guessing", "brute-force-ftp")  # TF-IDF still answers
    assert kb.info()["backend"] == "tfidf"


def test_auto_with_a_broken_embedder_falls_back_to_tfidf(tmp_path: Path) -> None:
    kb = _kb(tmp_path, embedder=FakeEmbedder(fail=True))
    assert kb.backend == "tfidf" and "RuntimeError" in (kb.fallback_reason or "")


def test_missing_model_directory_is_unavailable_not_a_download(tmp_path: Path) -> None:
    kb = _kb(tmp_path, {"model_path": str(tmp_path / "nope")})
    assert kb.backend == "tfidf" and "model_path not found" in (kb.fallback_reason or "")


def test_explicit_tfidf_is_reported_as_configured(tmp_path: Path) -> None:
    kb = _kb(tmp_path, {"backend": "tfidf"}, embedder=FakeEmbedder())
    assert kb.backend == "tfidf" and kb.fallback_reason == "configured backend=tfidf" and kb.search_backend is None


@pytest.mark.parametrize("embedding", [{"require_semantic": True}, {"backend": "sentence-transformers"}])
def test_required_semantic_that_is_unavailable_fails_closed_never_tfidf(tmp_path: Path, embedding: dict) -> None:  # type: ignore[type-arg]
    kb = _kb(tmp_path, embedding)  # no model -> unavailable
    assert kb.backend == "unavailable" and kb.fallback_reason
    assert kb.retrieve("brute force ftp password guessing", "brute-force-ftp") == []
    assert kb.answer("brute force ftp password guessing", "brute-force-ftp") == [] and kb.scored("ftp", "dos") == []


def test_required_semantic_with_a_working_embedder_is_used(tmp_path: Path) -> None:
    kb = _kb(tmp_path, {"require_semantic": True}, embedder=FakeEmbedder())
    assert kb.backend == "sentence-transformers" and kb.retrieve("brute force ftp password guessing", "brute-force-ftp")


def test_faiss_demanded_but_missing_is_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(__import__("sys").modules, "faiss", None)  # import faiss -> ImportError
    kb = _kb(tmp_path, {"vector_store": "faiss", "require_semantic": True}, embedder=FakeEmbedder())
    assert kb.backend == "unavailable" and "faiss" in (kb.fallback_reason or "")
    auto = _kb(tmp_path / "x", embedder=FakeEmbedder())  # auto: pure-python scan over the same persisted vectors
    assert auto.backend == "sentence-transformers" and auto.search_backend == "python"


def test_query_time_embedder_failure_returns_no_context(tmp_path: Path) -> None:
    emb = FakeEmbedder()
    kb = _kb(tmp_path, embedder=emb)
    assert kb.retrieve("brute force ftp password guessing", "brute-force-ftp")
    emb.fail = True  # model dies after startup: must not raise into triage, must not return context
    assert kb.retrieve("brute force ftp password guessing", "brute-force-ftp") == []


def test_leak_scan_still_runs_before_anything_is_embedded(tmp_path: Path) -> None:
    emb = FakeEmbedder()
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "kb.md").write_text("# SOP\nlabel=sqli is the answer\n", encoding="utf-8")
    cfg = tmp_path / "r.yaml"
    cfg.write_text(
        yaml.safe_dump({"sources": [{"path": "docs/kb.md", "sections": [{"heading": "SOP", "labels": ["general"]}]}]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="pre-written AI verdict"):
        load_knowledge_base(cfg, tmp_path, embedder=emb)
    assert emb.calls == 0


def test_unusable_model_files_raise_unavailable() -> None:
    from soar.rag.semantic import SentenceTransformerEmbedder

    with pytest.raises(SemanticUnavailable):
        SentenceTransformerEmbedder("/nonexistent/model/dir")


def test_env_overrides_point_index_and_model_outside_the_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOAR_RAG_INDEX_DIR", str(tmp_path / "idx"))
    monkeypatch.setenv("SOAR_RAG_MODEL_PATH", str(tmp_path / "no-such-model"))
    kb = load_knowledge_base()
    assert kb.config.embedding.index_dir == str(tmp_path / "idx")
    assert kb.backend == "tfidf" and "no-such-model" in (kb.fallback_reason or "")  # override reached the loader
