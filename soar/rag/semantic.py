"""Semantic retrieval parts (spec §4.5, §8): local embedder + persisted vector index + cosine search.

Offline by construction: the embedder only loads a model directory that already exists on disk
(``local_files_only``, ``HF_HUB_OFFLINE``); nothing is ever downloaded at runtime.
The persisted index is one raw float32 file plus a JSON manifest; it is hashed and checked on every load,
so a stale or tampered index is rebuilt (from the verified KB text) and never served as is.
FAISS (inner product on L2-normalised vectors == cosine) is used when installed; otherwise a pure-python
dot product over the same persisted vectors.
"""

from __future__ import annotations

import functools
import os
import sys
from array import array
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

import structlog

from soar.common.compat import UTC
from soar.common.crypto import canonical_json, sha256_hex

_LOGGER = structlog.get_logger(__name__)
_MANIFEST = "manifest.json"
_VECTORS = "vectors.f32"


class SemanticUnavailable(Exception):
    """Dependencies, model or index missing/unusable. The message becomes ``kb.fallback_reason``."""


class Embedder(Protocol):
    model_id: str
    model_hash: str  # identity of the exact model files; any change forces an index rebuild
    dim: int

    def encode(self, texts: Sequence[str]) -> list[list[float]]:
        """L2-normalised vectors, one per text."""
        ...


def _resolve_model_dir(path: str | Path) -> tuple[Path, str]:
    """(directory holding config.json, model id). Accepts a plain model dir or an HF hub cache folder."""
    root = Path(path).expanduser()
    if not root.is_dir():
        raise SemanticUnavailable(f"model_path not found: {root}")
    snaps = root / "snapshots"
    if snaps.is_dir():  # models--org--name/snapshots/<revision>
        ref = root / "refs" / "main"
        rev = ref.read_text(encoding="utf-8").strip() if ref.is_file() else ""
        cand = snaps / rev if rev and (snaps / rev).is_dir() else next(iter(sorted(snaps.iterdir())), None)
        if cand is None:
            raise SemanticUnavailable(f"empty HF cache folder: {root}")
        name = root.name.removeprefix("models--").replace("--", "/")
        return cand, f"{name}@{cand.name}"
    return root, root.name


def _dir_hash(model_dir: Path) -> str:
    """sha256 over (relative name, sha256 of content) of every file in the model dir."""
    entries = [
        (str(p.relative_to(model_dir)), sha256_hex(p.read_bytes())) for p in sorted(model_dir.rglob("*")) if p.is_file()
    ]
    return sha256_hex(canonical_json(entries))


class SentenceTransformerEmbedder:
    """Local-only sentence-transformers model (https://sbert.net/docs/package_reference/sentence_transformer/SentenceTransformer.html)."""

    def __init__(self, model_path: str | Path) -> None:
        model_dir, self.model_id = _resolve_model_dir(model_path)
        os.environ["HF_HUB_OFFLINE"] = "1"  # before the import below; belt and braces with local_files_only
        os.environ["TRANSFORMERS_OFFLINE"] = "1"
        try:
            from sentence_transformers import SentenceTransformer
        except ImportError as exc:
            raise SemanticUnavailable(f"sentence-transformers not installed ({exc.name or exc})") from exc
        try:
            self._model = SentenceTransformer(str(model_dir), device="cpu", local_files_only=True)
        except Exception as exc:  # noqa: BLE001 - any load failure (bad files, missing deps) means "unavailable"
            raise SemanticUnavailable(f"cannot load model from {model_dir}: {type(exc).__name__}: {exc}"[:300]) from exc
        self.model_hash = _dir_hash(model_dir)
        self.dim = len(self.encode(["dim"])[0])  # probe: the dim getter was renamed between versions

    def encode(self, texts: Sequence[str]) -> list[list[float]]:
        out = self._model.encode(list(texts), normalize_embeddings=True, show_progress_bar=False)
        return [[float(x) for x in row] for row in out]


@functools.lru_cache(maxsize=4)
def load_embedder(model_path: str) -> SentenceTransformerEmbedder:
    """Load each local model once per process (loading + hashing the files takes seconds)."""
    return SentenceTransformerEmbedder(model_path)


def kb_fingerprint(doc_ids_and_texts: Sequence[tuple[str, str]]) -> str:
    return sha256_hex(canonical_json(list(doc_ids_and_texts)))


def _pack(vectors: Sequence[Sequence[float]]) -> bytes:
    arr = array("f", (x for v in vectors for x in v))
    if sys.byteorder != "little":
        arr.byteswap()
    return arr.tobytes()


def _unpack(data: bytes, dim: int) -> list[array[float]]:
    arr: array[float] = array("f")
    arr.frombytes(data)
    if sys.byteorder != "little":
        arr.byteswap()
    return [arr[i : i + dim] for i in range(0, len(arr), dim)]


def _write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.tmp{os.getpid()}")
    with tmp.open("wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _faiss_search(vectors: list[array[float]], dim: int) -> Any | None:
    try:
        import faiss
        import numpy as np
    except ImportError:
        return None
    index = faiss.IndexFlatIP(dim)  # exact inner product; flat index has no training state to persist
    index.add(np.asarray(vectors, dtype="float32").reshape(len(vectors), dim))
    return index


class VectorIndex:
    """Persisted vectors for the KB chunks, in KB order. ``status`` says how they were obtained."""

    def __init__(
        self, vectors: list[array[float]], dim: int, search: str, status: str, faiss_index: Any = None
    ) -> None:
        self.vectors, self.dim, self.search_backend, self.status = vectors, dim, search, status
        self._faiss = faiss_index

    def scores(self, query_vec: Sequence[float]) -> list[float]:
        """Cosine (vectors are unit length) of the query against every chunk, in KB order."""
        if self._faiss is not None:
            import numpy as np

            sims, ids = self._faiss.search(np.asarray([query_vec], dtype="float32"), len(self.vectors))
            out = [0.0] * len(self.vectors)
            for s, i in zip(sims[0], ids[0], strict=True):
                if i >= 0:
                    out[int(i)] = float(s)
            return out
        # shortcut: full scan in pure python, fine for a few thousand chunks; use IVF/HNSW beyond that.
        return [sum(a * b for a, b in zip(query_vec, v, strict=True)) for v in self.vectors]

    @classmethod
    def open(
        cls,
        index_dir: Path,
        embedder: Embedder,
        items: Sequence[tuple[str, str]],
        use_faiss: bool = True,
    ) -> VectorIndex:
        """Load + verify the index at *index_dir*; (re)build from *items* (doc_id, embedded text) if unusable."""
        fp = kb_fingerprint(items)
        want = {
            "backend": "sentence-transformers",
            "model_id": embedder.model_id,
            "model_hash": embedder.model_hash,
            "dim": embedder.dim,
            "kb_fingerprint": fp,
            "count": len(items),
        }
        status, data = "built", None
        try:
            man = _read_json(index_dir / _MANIFEST)
            raw = (index_dir / _VECTORS).read_bytes()
            stale = [k for k, v in want.items() if man.get(k) != v]
            if stale:
                status = f"rebuilt: manifest differs ({', '.join(stale)})"
            elif sha256_hex(raw) != man.get("index_sha256") or len(raw) != len(items) * embedder.dim * 4:
                status = "rebuilt: index file failed integrity check (hash/size mismatch)"
            else:
                status, data = "loaded", raw
        except FileNotFoundError:
            pass
        except (ValueError, OSError):  # unreadable or malformed manifest: treated as corrupt
            status = "rebuilt: manifest unreadable"
        if data is None:
            vecs = embedder.encode([t for _, t in items])
            if len(vecs) != len(items) or any(len(v) != embedder.dim for v in vecs):
                raise SemanticUnavailable("embedder returned vectors of unexpected shape")
            data = _pack(vecs)
            try:
                index_dir.mkdir(parents=True, exist_ok=True)
                _write_atomic(index_dir / _VECTORS, data)  # manifest last: it is the commit point
                man = {**want, "index_sha256": sha256_hex(data), "created_at": datetime.now(UTC).isoformat()}
                _write_atomic(index_dir / _MANIFEST, canonical_json(man).encode("utf-8"))
            except OSError as exc:  # fresh vectors are still correct; just not persisted
                status += f"; not persisted ({type(exc).__name__})"
                _LOGGER.warning("rag_index_not_persisted", dir=str(index_dir), error=str(exc)[:200])
        vectors = _unpack(data, embedder.dim)
        fa = _faiss_search(vectors, embedder.dim) if use_faiss and vectors else None
        return cls(vectors, embedder.dim, "faiss" if fa is not None else "python", status, fa)


def _read_json(path: Path) -> dict[str, Any]:
    import json

    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("manifest is not an object")
    return obj
