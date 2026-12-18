# RAG ngữ nghĩa, khung đánh giá, an toàn/phục hồi — 2026-12-18

## Tóm tắt (3 dòng)
- Đã làm: thêm 3 phần còn thiếu so với spec. RAG có embedding và chỉ mục vector thật. Khung đánh giá so sánh analyst tự làm / LLM / LLM+RAG. Sửa 5 mục an toàn trong OPEN_ITEMS.
- Kết quả: đạt trên máy dev, với 571 test pass + 2 skip, ruff và mypy sạch. RAG ngữ nghĩa **không** hơn TF-IDF trên bộ 22 truy vấn (`docs/RAG_EVAL.md`). Chưa có số chất lượng AI nào, tất cả vẫn PENDING.
- Bạn cần làm: trả lời CAU_HOI 36–37. Review độc lập theo `docs/IMPLEMENTATION_REVIEW_HANDOFF.md`. Phần lab để sau.

## Đã làm gì, từng bước
1. Đọc spec §8, §14, Phase 4/7 và OPEN_ITEMS, rồi chia 3 phần việc không đụng file của nhau. Việc này do Claude Opus 5.5 làm.
2. Ba worker Orca chạy song song, mỗi worker trong một worktree riêng:
   - Sonnet 5.5 làm RAG.
   - Sonnet 5.5 làm khung đánh giá.
   - Opus 5.5 làm phần an toàn.
3. Opus đọc diff từng nhánh, gộp vào `phase4-7` và chạy lại toàn bộ test. Có 2 lỗi chỉ lộ ra khi ghép:
   - Khung đánh giá chờ RAG báo tên backend là `"unexposed"`, nhưng sau khi gộp thì RAG báo `tfidf`.
   - Backend ngữ nghĩa vẫn trả một đoạn "general" cho ca thiếu dữ liệu.

   Đã sửa cả hai ở commit `c6c0ae2`.
4. Viết DECISIONS D45–D48, cập nhật OPEN_ITEMS, ma trận `docs/SPEC_MATRIX.md` và file bàn giao review.

## Vì sao làm vậy
- **RAG**: spec yêu cầu embedding + vector DB (FAISS/Chroma). VM5 không có Internet, cũng không có torch. Vì vậy mặc định là `auto`:
  - có model trên máy thì dùng ngữ nghĩa;
  - không có thì dùng TF-IDF và ghi rõ lý do vào log/audit.

  Muốn bắt buộc dùng ngữ nghĩa thì đặt `require_semantic: true`; khi đó thiếu model sẽ trả rỗng, không lặng lẽ lùi về TF-IDF. Chọn FAISS thay Chroma vì nhẹ hơn.
- **Đánh giá**: spec cấm số giả. Vì vậy chế độ giả lập luôn in "pipeline check — not model quality", giá token để trống, và gọi LLM thật phải có cờ riêng.
- **Rule mồ côi**: rule do SOAR đặt mà tới muộn thì đưa về `active`. Khi đó đường rollback đã được kiểm chứng sẽ tự gỡ đúng hạn, không phải viết thêm đường gỡ thứ hai. Rule lạ thì không đụng, chỉ báo.

## File thay đổi
| File | Thay đổi gì | Khi nào bạn cần đọc |
|---|---|---|
| `soar/rag/semantic.py`, `store.py` | embedding cục bộ, chỉ mục FAISS lưu bền, cơ chế lùi về TF-IDF | khi cài RAG lên VM5 |
| `soar/evaluation/*`, `config/eval/*` | khung đánh giá Phase 7 | khi làm thực nghiệm §14 |
| `soar/response/reconciler.py`, `soar/telegram/*` | rule mồ côi, nút đóng `needs_review`, cắt giữa tin | trước khi bật LIVE |
| `soar/ai/triage.py`, `llm/openai_compat.py` | lượt sửa sau lỗi Groq 400 | khi xem audit Groq |
| `docs/SPEC_MATRIX.md` | bảng yêu cầu ↔ code ↔ bằng chứng | viết báo cáo đồ án |

## Tự kiểm tra lại
```bash
.venv/bin/python -m pytest -q && .venv/bin/ruff check soar tests && .venv/bin/mypy --strict soar
.venv/bin/python -m soar.evaluation run --out /tmp/eval1 --repeats 2 && .venv/bin/python -m soar.evaluation report --out /tmp/eval1
```
Kết quả mong đợi:
- 571 passed, 2 skipped; ruff và mypy sạch.
- File `report.md` có nhiều dòng PENDING và dòng chữ "pipeline check".

## Thuật ngữ
- Embedding: biến một đoạn văn thành vector số, sao cho hai đoạn cùng ý có vector gần nhau.
- FAISS: thư viện tìm nhanh các vector gần nhất.
- Phiếu chấm che nhánh: người chấm không biết câu trả lời đến từ nhánh nào (analyst, LLM hay LLM+RAG), để chấm không thiên vị.

## Còn thiếu / rủi ro
- Mọi hành vi an toàn mới chỉ được thử bằng giả lập.
- RAG ngữ nghĩa chưa chứng minh được là tốt hơn TF-IDF.
- Chưa có review khác hãng; phần này để Codex desktop làm.
- Chưa xoay vòng file audit.

## Câu hỏi cho bạn
- CAU_HOI 36 (cài RAG ngữ nghĩa lên VM5?), 37 (xoay vòng audit).
