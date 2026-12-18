# RAG ngữ nghĩa (embedding thật + chỉ mục vector lưu bền) và fallback TF-IDF tường minh

Đáp ứng spec §4.5, §8.1–8.4, Phase 4 (§11A), §14.2 (các dòng RAG). Mã: `soar/rag/store.py` (chunk, nhãn, citation, chọn backend),
`soar/rag/semantic.py` (embedder cục bộ, chỉ mục lưu bền, tìm cosine), `soar/rag/eval.py` (so backend). Đo đạc: `docs/RAG_EVAL.md`.

## 1. Luồng

```
docs allowlist -> chunk theo mục (+overlap) -> kiểm _LEAK_RE -> embed("heading\ntext") -> chỉ mục vector (đĩa)
query (label + từ khoá) -> embed -> cosine với mọi đoạn -> lọc nhãn (+ "general") -> min_score -> margin -> top-k -> citation
```

Không đổi so với bản TF-IDF: `load_knowledge_base(config_path, root)`, `KnowledgeBase.retrieve/answer`, `verify_citation`,
`NO_KB_ANSWER`, quét rò rỉ `_LEAK_RE` (chạy trên từng chunk **trước** khi embed), lọc nhãn + `general`, citation
(path, dòng, sha256) và `verify_citation`. Đoạn truy hồi vẫn chỉ là dữ liệu không tin cậy trong prompt.

## 2. Cấu hình (`config/rag_sources.yaml`, khối `embedding:`)

| Khoá | Ý nghĩa |
|---|---|
| `backend` | `auto` (mặc định, đã commit): ngữ nghĩa nếu có `sentence-transformers` + model cục bộ, không thì TF-IDF; `sentence-transformers`: bắt buộc ngữ nghĩa (tương đương `require_semantic: true`); `tfidf`: ép TF-IDF |
| `model_path` | Thư mục model cục bộ (có `config.json`) **hoặc** thư mục cache HF `models--org--name` (đọc `refs/main` → `snapshots/<rev>`). `~` được mở rộng. **Không bao giờ tải về lúc chạy** |
| `index_dir` | Nơi lưu chỉ mục, tương đối theo root repo (mặc định `data/rag_index`, đã gitignore); mỗi model một thư mục con theo `model_hash`. Phải ghi được: nếu không, vector vẫn đúng nhưng chỉ nằm trong RAM (`index_status` ghi `not persisted`) |
| `vector_store` | `auto` (FAISS nếu cài, không thì python thuần) · `faiss` (thiếu FAISS = unavailable) · `python` |
| `require_semantic` | `true`: thiếu ngữ nghĩa → KB **trả rỗng** (`Không có ngữ cảnh KB`), không dùng TF-IDF |
| `min_score`, `margin` | Ngưỡng cosine và khoảng cách tối đa so với hit tốt nhất (chỉ semantic). `min_score` ở cấp trên là của TF-IDF (thang điểm khác) |

Trạng thái luôn đọc được: `kb.backend` (`sentence-transformers` \| `tfidf` \| `unavailable`), `kb.fallback_reason`, `kb.index_status`
(`built` / `loaded` / `rebuilt: <lý do>` / `...; not persisted`), `kb.search_backend` (`faiss`/`python`), `kb.model_id`; gộp trong `kb.info()`.
`soar/ai/triage.py` ghi `kb_backend: kb.info()` vào sự kiện audit `triage_*` (1 dòng, chuỗi hash vẫn verify); `soar/app.py` log `rag_backend` lúc khởi động.

| Tình huống | Kết quả |
|---|---|
| auto, đủ dep + model | semantic; `fallback_reason=None` |
| auto, thiếu dep / model / lỗi nạp / lỗi embed | TF-IDF; `fallback_reason="semantic unavailable: <lý do>"`; cảnh báo log `rag_semantic_unavailable` |
| `backend: tfidf` | TF-IDF; `fallback_reason="configured backend=tfidf"` |
| `require_semantic` (hoặc `backend: sentence-transformers`) mà thiếu ngữ nghĩa | `backend="unavailable"`, mọi truy hồi trả `[]` |
| lỗi embed lúc truy vấn (model chết sau khi khởi động) | trả `[]` (fail closed), log `rag_query_failed` |

## 3. Chỉ mục lưu bền và kiểm toàn vẹn

Hai file: `vectors.f32` (float32 little-endian, đã chuẩn hoá L2, theo thứ tự chunk) và `manifest.json` (ghi **sau cùng**, là điểm commit):
`backend`, `model_id`, `model_hash` (sha256 trên tên + nội dung mọi file của model), `dim`, `count`, `kb_fingerprint`
(sha256 trên `doc_id` + văn bản đã embed), `index_sha256`, `created_at`. Ghi nguyên tử (file tạm cùng thư mục + `fsync` + `os.replace`).

Khi nạp: so manifest với model/KB hiện tại, tính lại sha256 file vector và kiểm kích thước. Lệch fingerprint/model/dim/count, hash không khớp,
file cụt/thiếu, manifest hỏng → **dựng lại từ văn bản KB đã kiểm** (không bao giờ phục vụ vector cũ/bị sửa) và ghi lý do vào `index_status`.
FAISS: chỉ mục `IndexFlatIP` (tích vô hướng trên vector đã chuẩn hoá = cosine) được dựng trong RAM từ chính file vector đã xác minh
(flat index không có trạng thái huấn luyện, nên không cần file FAISS riêng; cùng một file phục vụ cả nhánh python thuần).
Nhánh python thuần dùng `array('f')` + tích vô hướng, không cần numpy (embed truy vấn vẫn cần sentence-transformers/torch).

## 4. Lệnh

```bash
# dev: venv riêng (không đụng .venv của repo). Python 3.10 để khớp VM5
uv venv .venv-rag --python 3.10
uv pip install --python .venv-rag/bin/python torch --index-url https://download.pytorch.org/whl/cpu   # CPU-only
uv pip install --python .venv-rag/bin/python -r requirements-rag.txt pytest pytest-asyncio pydantic pyyaml structlog asyncssh httpx ruff mypy
HF_HUB_OFFLINE=1 .venv-rag/bin/python -m pytest -q                # suite đầy đủ, nhánh ngữ nghĩa chạy với model thật
.venv/bin/python -m pytest -q                                     # không có dep: nhánh ngữ nghĩa skip có lý do, TF-IDF chạy
HF_HUB_OFFLINE=1 .venv-rag/bin/python -m soar.rag.eval --semantic <model_dir>[@min_score] [--semantic ...] [--write docs/RAG_EVAL.md]
```
Tải model một lần trên máy có mạng (chỉ khi dev; runtime không bao giờ làm việc này):
`huggingface_hub.snapshot_download("sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2", allow_patterns=[...])`.
Extra: `pip install ".[rag]"` (torch CPU cài trước theo `requirements-rag.txt`).

## 5. Triển khai offline trên VM5 — **PENDING (chưa thực hiện, cần bước lab)**

VM5 không có Internet và không có torch, nên mặc định `auto` sẽ chạy TF-IDF (`fallback_reason` ghi rõ). Để bật ngữ nghĩa:
1. Trên máy có mạng, cùng OS/Python (Ubuntu 22.04, Python 3.10): `pip download -r requirements-rag.txt -d wheels/ --index-url https://download.pytorch.org/whl/cpu --extra-index-url https://pypi.org/simple`.
2. Chép `wheels/` và thư mục model (`models--sentence-transformers--paraphrase-multilingual-MiniLM-L12-v2`, ~0.5 GB) sang VM5 (scp, host trong danh sách §2).
3. Trên VM5: `pip install --no-index --find-links wheels/ -r requirements-rag.txt` trong venv của SOAR; đặt `embedding.model_path` tới thư mục model và `embedding.index_dir` tới nơi `soar` **ghi được** (ví dụ `/var/lib/soar/rag_index`; `/opt/soar/app` là `root:soar` chỉ đọc theo D44).
4. Chạy lại `python -m soar.rag.eval` trên VM5 và kiểm `kb.info()` trong log `rag_backend`. Muốn chắc chắn không rơi về TF-IDF: `require_semantic: true`.
Cũng PENDING: đo RAM/độ trễ nạp model trên VM5 (8 GB RAM, spec §5.8b), kiểm CPU không có AVX2, và mở `/var/lib/soar` cho user `soar` (cần root, ngoài phạm vi worker này).

## 6. Hạn chế (đọc cùng `docs/RAG_EVAL.md`)

- **Đa ngữ**: `all-MiniLM-L6-v2` (model có sẵn trong cache) huấn luyện chủ yếu tiếng Anh; KB và truy vấn chủ yếu tiếng Việt nên điểm cosine dồn cao
  cho mọi văn bản tiếng Việt (truy vấn "công thức nấu phở" vẫn đạt điểm ~0.6 với đoạn spec), không tách được ngoài phạm vi. Model mặc định đã commit là
  `paraphrase-multilingual-MiniLM-L12-v2` (tải thêm lúc dev). Cả hai cắt đầu vào ở 128–256 token, trong khi chunk tới 1200 ký tự: phần đuôi chunk dài không được embed.
- **Kết quả đo**: trên bộ 22 truy vấn nhỏ này, ngữ nghĩa đa ngữ **xấp xỉ** TF-IDF (không thắng rõ; xem bảng sinh tự động). Đừng suy ra "ngữ nghĩa tốt hơn"; lợi thế dự kiến (paraphrase) chưa thấy trong số đo.
- **Ngưỡng**: chọn trên chính bộ truy vấn; điểm cao nhất của truy vấn ngoài phạm vi và điểm thấp nhất của đoạn đúng gần/chồng nhau (xem hai dòng cuối bảng), nên ngưỡng mong manh. Đổi model hoặc KB phải đo và chọn lại.
- Các đoạn `general` (spec) luôn là ứng viên và hay chen vào top-k của model ngữ nghĩa; `margin` giảm nhưng không loại bỏ.
- Quét toàn bộ (`k = số chunk`) và FAISS flat: đủ cho vài trăm chunk; KB lớn cần IVF/HNSW (ghi `shortcut:` trong code).
- Model chỉ nạp từ file `safetensors`/thư mục cục bộ đã băm; `model_hash` đổi → chỉ mục dựng lại, nhưng **không** có chữ ký/pin hash cho model: ai ghi được vào thư mục model có thể đổi hành vi truy hồi (RAG vẫn chỉ là ngữ cảnh có trích dẫn, không phải bằng chứng).
- Chroma không dùng (spec cho phép FAISS hoặc Chroma).

## 7. Tài liệu chính thức đã tham chiếu

API được kiểm bằng `inspect.signature` trên bản cài thật (sentence-transformers 6.3.0, faiss-cpu 1.16.1, Python 3.10) và đối chiếu trang tài liệu:
- SentenceTransformer (`local_files_only`, `device`, `encode(normalize_embeddings=...)`): https://sbert.net/docs/package_reference/sentence_transformer/SentenceTransformer.html
- FAISS `IndexFlatIP` (exact inner product; cosine khi vector đã chuẩn hoá): https://github.com/facebookresearch/faiss/wiki/Faiss-indexes
- Hugging Face Hub `HF_HUB_OFFLINE`: https://huggingface.co/docs/huggingface_hub/package_reference/environment_variables
- PyTorch CPU wheel index: https://pytorch.org/get-started/locally/
