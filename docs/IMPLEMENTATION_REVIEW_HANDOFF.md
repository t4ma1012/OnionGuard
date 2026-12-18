# Bàn giao để review độc lập — RAG ngữ nghĩa, khung đánh giá, an toàn/phục hồi (2026-12-18)

Nhánh `phase4-7`, base `598bceb`. Diff cần review: `git diff 598bceb..HEAD -- . ':!docs/NHAT_KY_AGENT.md'`
(50 file, +4598/−103; riêng code+config: `git diff --stat 598bceb..HEAD -- soar config pyproject.toml requirements-rag.txt .gitignore`, 30 file, +2422/−62).
Chưa push, chưa triển khai, chưa đụng VM. `docs/UC01_SCRIPT_PHU_DE.md` và `scripts/demo/` là file của người dùng: chưa track, không stage.

## Ai làm gì (model thật đã chạy)

| Phần | Worker Orca | Model | Nhánh | Commit |
|---|---|---|---|---|
| RAG ngữ nghĩa | `ctx_23f8ca62392e` | `claude-sonnet-5-5` | `t4ma1012/rag-semantic` | `eeff7e4`, `76078f9` → gộp `9439bc2` |
| Khung đánh giá | `ctx_1d6097604c02` | `claude-sonnet-5-5` | `t4ma1012/eval-framework` | `fdf2f0c`, `532e7c8`, `76d95d3`, `63123db` → gộp `33345d2` |
| An toàn / phục hồi | `ctx_4b305198a083` | `claude-opus-5-5` | `t4ma1012/safety-recovery` | `46b92b2`, `f6b5e7b`, `3094b51`, `9514239`, `2a16ba8` → gộp `32027ce` |
| Điều phối, review diff, tích hợp, docs | (coordinator) | `claude-opus-5-5` | `phase4-7` | `c6c0ae2` (sửa tích hợp), `555efcf` (docs) |

Không có fallback model. Chưa có review khác hãng: phần đó dành cho Codex desktop (bạn).

## Phạm vi theo phần (đọc theo thứ tự rủi ro)

1. **An toàn (rủi ro cao nhất)**: `soar/response/{reconciler,executor,workflow}.py`, `soar/telegram/{callbacks,bot,render}.py`,
   `soar/ai/{triage.py,llm/openai_compat.py}`, `soar/app.py` (2 dòng: `scan_orphans`, `process_resolutions` trong vòng act).
   Tài liệu: `docs/SAFETY_RECOVERY.md`. Quyết định: D46, D47.
2. **RAG**: `soar/rag/{semantic,store,eval}.py`, `config/rag_sources.yaml` (`embedding:`), `config/rag_eval_queries.yaml`,
   `pyproject.toml` (extra `rag`), `requirements-rag.txt`. Tài liệu: `docs/RAG_SEMANTIC.md`, `docs/RAG_EVAL.md`. Quyết định: D45.
3. **Đánh giá**: `soar/evaluation/*`, `config/eval/*`. Tài liệu: `docs/EVALUATION.md`, `docs/eval/{RUBRIC,SAMPLE_REPORT_FAKE,HANDOFF_REPORT}.md`. Quyết định: D48.
4. Docs chung: `docs/DECISIONS.md` (D45–D48), `docs/OPEN_ITEMS.md`, `docs/SPEC_MATRIX.md`.

## Bằng chứng test (coordinator chạy lại sau khi gộp, máy WSL)

| Lệnh | Kết quả |
|---|---|
| `.venv/bin/python -m pytest -q` (Python 3.14, không torch) | 571 passed, 2 skipped (2 test model thật skip có lý do); trước đợt này: 477 |
| `HF_HUB_OFFLINE=1 <rag-worktree>/.venv-rag/bin/python -m pytest -q` (Python 3.10, torch CPU, FAISS, model thật) | lần đầu 575 passed, 1 failed (lỗi tích hợp, sửa ở `c6c0ae2`); chạy lại toàn bộ sau sửa: **576 passed**, 0 skipped (5 warning của thư viện) |
| `.venv/bin/ruff check soar tests` | sạch |
| `.venv/bin/mypy --strict soar` | sạch (70 file) |
| `python -m soar.evaluation run --repeats 2` + `report` (fake) | 20 dòng, `rag_backend=tfidf` kèm `fallback_reason`; mọi chỉ số chất lượng PENDING |
| Cùng lệnh trong `.venv-rag` | `rag_backend` = sentence-transformers, `paraphrase-multilingual-MiniLM-L12-v2@e8f8c21…`, `index_status=loaded`, `search=faiss` |

Mức bằng chứng: mọi hành vi an toàn chỉ có **test giả lập** (FakeTelegram, FakeLLM, httpx MockTransport, `soar_contain.sh` thật chạy trên iptables giả).
RAG ngữ nghĩa được chạy thật trên máy dev với model cục bộ. Chưa có gì chạy trên VM5, VIC, Telegram thật hay LLM thật trong đợt này.

## Lỗi tích hợp đã sửa (`c6c0ae2`)

- Runner đánh giá ghi `getattr(kb, "backend", "unexposed")`, nên test chờ `"unexposed"`. Sau khi gộp RAG, giá trị là `tfidf`. Đã đổi sang `kb.backend` và manifest ghi `kb.info()`.
- Test giả định ca `uc02_missing_conn` không có citation. Đúng với TF-IDF, nhưng backend ngữ nghĩa vẫn trả đoạn `general` §15.2. Test chỉ còn khẳng định điều này khi backend là `tfidf`.

## Điểm cần review kỹ / còn lo ngại

1. **D46: action `failed` → `active` khi rule tới muộn** (`Reconciler._ended_with_rule`). IP bị chặn tiếp tới `expires_at` đã duyệt, không gỡ ngay. Coordinator đã đọc code: `expires_at` được đặt khi vào `executing` (`executor.py:184`, bằng giờ bắt đầu + thời hạn đã duyệt). Action `failed` mà chưa từng gửi `add` có `expires_at=None`, khi đó code dùng `now`, tức gỡ ngay. Gỡ là hướng an toàn.
2. **`resolve_review` khi rule còn**: chuyển `active` với `expires_at=now`, để rollback thường gỡ. Không có đường `add`. `move()` dùng `store.transition(action_id, old, ...)`, tức chỉ đổi khi state vẫn là `old` (compare-and-set), nên hai luồng chạy đồng thời không ghi đè nhau.
3. **Bảng `orphan_rules`, `review_resolutions`** tạo bằng `CREATE TABLE IF NOT EXISTS` trong constructor, không có migration. `process_resolutions` xóa dòng sau khi xử lý; nếu crash giữa chừng thì chạy lại sẽ an toàn vì state không còn `needs_review`.
4. **Groq 400**: `failed_generation` đã che khóa, `redact_text`, bỏ ký tự điều khiển, cắt 4096 và đưa vào prompt sửa. Đây là dữ liệu do provider trả về, chưa từng qua validator. Cần soát việc bọc dữ liệu không tin cậy trong `build_repair_prompt`.
5. **RAG ngữ nghĩa không hơn TF-IDF** trên 22 truy vấn: P@3 0.78 so với 0.79, R@3 0.88 so với 0.85. Ngưỡng chỉnh trên chính bộ truy vấn này, và khoảng cách giữa đoạn đúng với truy vấn ngoài phạm vi gần 0 (0.27 so với 0.28), nên ngưỡng mong manh. Đoạn `general` hay chen vào top-k. Đề xuất: giữ TF-IDF trên VM5 tới khi có bộ truy vấn do analyst gán nhãn (CAU_HOI 36).
6. `SentenceTransformerEmbedder` đặt `HF_HUB_OFFLINE`/`TRANSFORMERS_OFFLINE` cho toàn tiến trình. Model không có chữ ký: ai ghi được thư mục model thì đổi được kết quả truy hồi. RAG vẫn chỉ là ngữ cảnh có trích dẫn, không phải bằng chứng.
7. Đánh giá: chỉ số grounding/hallucination tự động ở chế độ fake bằng 0 **do validator chặn trước**, nên không đo chất lượng model. Cột `kb_citations` chỉ có ở nhánh RAG, nên người chấm đoán được nhánh. Điểm này đã ghi trong RUBRIC.md.
8. `docs/RAG_EVAL.md` sinh ở `76078f9`. Sau đó D45–D48 được thêm vào `docs/DECISIONS.md`, file này nằm trong KB nên số có thể lệch nhẹ nếu chạy lại.
9. Xoay vòng file audit: chưa làm, có thiết kế trong `docs/SAFETY_RECOVERY.md` mục 6.

## Còn PENDING (không làm trong đợt này, theo yêu cầu)

Chạy lab và quay usecase. Bật LIVE. Các việc trên lab: `soar_contain.sh list` thật trên VIC, rule mồ côi làm tay, senior bấm "Đã xử lý", xem tin Telegram dài, đếm `provider_rejected` và `mitre_downgraded` trên Groq. Cài RAG offline lên VM5 (`docs/RAG_SEMANTIC.md` §5). Cho đánh giá Phase 7: bundle thật, nhãn analyst, phiên baseline thủ công, ≥ 2 người chấm che nhánh, chạy LLM thật, giá token (`config/eval/prices.yaml` đang null). Mọi con số chất lượng ở §14.2 vẫn là PENDING.

## Kết quả xử lý 9 điểm (vòng cuối 2026-12-18, coordinator Opus 5.5, không thêm worker)

| # | Kết quả | Bằng chứng |
|---|---|---|
| 1 | Đã đọc code, đúng: `expires_at` đặt khi vào `executing`; thiếu thì gỡ ngay (hướng an toàn) | `soar/response/executor.py:184`, `reconciler.py` `_ended_with_rule` |
| 2 | Đã đọc code, đúng: `move()` là compare-and-set theo state cũ, không đường nào `add` | `executor.py` `move` → `store.transition(action_id, old, ...)` |
| 3 | Chấp nhận: `CREATE TABLE IF NOT EXISTS` idempotent; xử lý lại sau crash là vô hại | `workflow.process_resolutions`, `resolve_review` trả "không còn ở needs_review" |
| 4 | Đã đọc code, đúng: `failed_generation` bị che khóa (khóa luôn khác rỗng), `redact_text`, cắt 4096 rồi `wrap_untrusted` kèm nonce, các token phân cách bị thoát | `openai_compat._error`, `prompt.build_repair_prompt`, `sanitize.wrap_untrusted` |
| 5 | Theo quyết định người dùng: VM5 giữ TF-IDF, không đụng VM5; ngữ nghĩa chỉ có sẵn cục bộ | CAU_HOI 36 đã chốt; `docs/RAG_EVAL.md`, `SPEC_MATRIX.md` |
| 6 | Chấp nhận, đã ghi giới hạn (biến offline toàn tiến trình là chủ ý; model không ký) | `docs/RAG_SEMANTIC.md` §6 |
| 7 | **Đã sửa**: bảng ẩn nhánh không còn cột trích dẫn KB; `citation_supports_claim` chấm ở `rating/citations.csv` riêng (ghi rõ là không ẩn được). `import-scores` nhận cả hai bảng, không coi là trùng | `soar/evaluation/{sheets,rubric,cli}.py`, `test_citation_criterion_is_on_its_own_sheet`, `docs/eval/RUBRIC.md` |
| 8 | **Đã sinh lại** `docs/RAG_EVAL.md` bằng `.venv-rag` (TF-IDF P@3 0.80 / R@3 0.85; đa ngữ 0.78 / 0.88); kết luận không đổi | lệnh ở đầu `docs/RAG_EVAL.md` |
| 9 | **Đã làm** xoay vòng audit có chuỗi hash liên tục (D49) | `soar/common/audit.py` `rotate_if_large`/`segments`, `tests/unit/test_audit_rotation.py` (7 test), `tests/safety/test_cleanup.py::test_restart_rotates_a_large_audit_and_keeps_one_chain` |

Thêm theo spec §14.2: `python -m soar.evaluation ops --audit <audit.jsonl>` tính độ trễ alert→Telegram (từ `event_time` và từ `bundle_built`), tỷ lệ analyst duyệt, số lần thực thi không qua duyệt (phải = 0) và độ hợp lệ của chuỗi audit. Service ghi thêm sự kiện `telegram_delivered` (lần gửi đầu, không ghi các tin trả lời nút); `bundle_built` có thêm `event_time`. Test: `tests/unit/test_evaluation_ops.py`. Số thật vẫn PENDING, cần audit từ lab.
