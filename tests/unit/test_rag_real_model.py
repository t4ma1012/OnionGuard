"""Real sentence-transformers model (local files only). Skips with a reason when deps or the model are missing."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml

pytest.importorskip("sentence_transformers", reason="optional dep: pip install -r requirements-rag.txt")
pytest.importorskip("faiss", reason="optional dep faiss-cpu not installed")

from soar.rag.store import load_knowledge_base, verify_citation  # noqa: E402

_CFG = yaml.safe_load(Path("config/rag_sources.yaml").read_text(encoding="utf-8"))["embedding"]
_MODEL = Path(_CFG["model_path"]).expanduser()
pytestmark = pytest.mark.skipif(not _MODEL.is_dir(), reason=f"local embedding model not found at {_MODEL}")


def _cfg(tmp_path: Path) -> Path:
    full = yaml.safe_load(Path("config/rag_sources.yaml").read_text(encoding="utf-8"))
    full["embedding"] = {**_CFG, "backend": "sentence-transformers", "index_dir": str(tmp_path / "idx")}
    out = tmp_path / "rag.yaml"
    out.write_text(yaml.safe_dump(full, allow_unicode=True), encoding="utf-8")
    return out


def test_real_model_builds_persists_and_reloads_an_index(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    kb = load_knowledge_base(cfg)
    assert kb.backend == "sentence-transformers" and kb.search_backend == "faiss" and kb.index_status == "built"
    assert os.environ["HF_HUB_OFFLINE"] == "1"  # the runtime never talks to the hub
    again = load_knowledge_base(cfg)
    assert again.index_status == "loaded" and again.info()["model_id"] == kb.info()["model_id"]


def test_real_model_paraphrase_hits_the_right_section_with_verifiable_citation(tmp_path: Path) -> None:
    kb = load_knowledge_base(_cfg(tmp_path))
    q = "máy trong mạng gửi lượng lớn dữ liệu ra ngoài qua giao thức không mã hoá"  # shares few words with KB-EXFIL
    hits = kb.retrieve(q, "exfil")
    assert hits and hits[0].chunk.heading.startswith("KB-EXFIL")
    assert all(verify_citation(".", h.chunk.citation()) for h in hits)


def test_real_model_out_of_scope_queries_return_nothing(tmp_path: Path) -> None:
    kb = load_knowledge_base(_cfg(tmp_path))
    assert kb.answer("how to bake sourdough bread", "unknown") == []
    assert kb.answer("công thức nấu phở bò Nam Định", "unknown") == []


def test_real_model_cannot_be_downloaded_at_runtime(tmp_path: Path) -> None:
    kb = load_knowledge_base(_cfg(tmp_path), model_path=str(tmp_path / "not-a-model"))
    assert kb.backend == "unavailable" and "model_path not found" in (kb.fallback_reason or "")
