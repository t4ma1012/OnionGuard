# Review diff `7904ac9..HEAD` (9 commit, đợt sửa rò rỉ RAG + Đợt 9) — 2026-12-04

**CHƯA CÓ REVIEW ĐỘC LẬP TỪ MÔ HÌNH KHÁC cho đợt diff này.** Đã thử theo đúng thứ tự người dùng yêu cầu:

1. Codex: đã mất đăng nhập (`token_revoked`, câu 34 `docs/CAU_HOI.md`) — không chạy.
2. Gemini `agy --model gemini-4-hydrogen-xhigh --mode plan` (chỉ có dòng Hydrogen lúc này, không có Carbon/Neon):
   lỗi `no output produced — a tool required the "command" permission that headless mode cannot prompt for`.
   Không tự thêm allow-rule hay dùng `--dangerously-skip-permissions` (đúng yêu cầu người dùng: không tự mở quyền nguy hiểm).
3. `opencode run -m opencode/deepseek-v4-pro`: lỗi "Insufficient balance" (hết credit trả phí).
4. `opencode run -m opencode/deepseek-v4.1-flash-free`: bị bộ phân loại an toàn của Claude Code tự chặn
   ("Sensitive Information Leakage") vì gửi diff code nội bộ ra model free bên ngoài — không thử lách.

Vì cả 2 đường đều không chạy được, tự viết review này theo đúng phương án dự phòng người dùng đã chỉ định.

## Phạm vi diff

`git diff --stat 7904ac9..HEAD` (bỏ `docs/NHAT_KY_AGENT.md` — hook tự ghi, không phải thay đổi logic;
bỏ `docs/GIAI_THICH/*`, `docs/BAO_CAO_VM5_THAT.md`, `docs/CAU_HOI.md`, `docs/OPEN_ITEMS.md`, `docs/PROGRESS.md`
— văn bản tường trình, không có logic để đối chiếu an toàn):

| File | Thay đổi |
|---|---|
| `config/rag_sources.yaml`, `config/rag_eval_queries.yaml` | bỏ UC01–UC07, thêm `docs/kb/attack_indicators.md` |
| `docs/kb/attack_indicators.md` | file mới — ghi chú chỉ dấu hiệu/kiểm tra/MITRE |
| `soar/rag/store.py` | thêm `_LEAK_RE`, chặn nạp đoạn RAG trông như verdict viết sẵn |
| `soar/ai/prompt.py`, `soar/common/models.py` | rule 4 + mô tả field `basis` nói rõ phải chép đúng `item_id` |
| `scripts/vm5_verify.py` | tách 1 dòng `print` quá dài (ruff) — không đổi hành vi |
| `tests/safety/test_rag.py`, `tests/safety/test_telegram.py`, `tests/unit/test_ai_prompt.py` | test mới |

## Đối chiếu 8 ràng buộc an toàn cứng

(4 ràng buộc nêu rõ trong spec §3.3 + 4 ràng buộc cứng khác đang được code thực thi mà dự án vẫn coi là bất biến:
9 kiểm tra fail-closed của callback, các field an toàn do code ép buộc, không đọc/in bí mật, mọi thay đổi có test thật.)

| # | Ràng buộc | Đối chiếu với diff |
|---|---|---|
| 1 | LLM không tự thực thi shell | Không đổi gì liên quan thực thi; `docs/kb/attack_indicators.md` không chứa lệnh shell nào (đã đọc toàn file, chỉ có log field / MITRE link). Đạt. |
| 2 | Không tự chặn IP chỉ theo điểm severity LLM; cần policy + người duyệt | Không đổi `soar/response/`, `soar/telegram/callbacks.py` logic quyết định; chỉ thêm 2 test đọc lại hành vi cũ (reject, more_context) — không test nào yếu đi điều kiện duyệt. Đạt. |
| 3 | RAG chỉ là ngữ cảnh tham khảo, không chứa sẵn verdict | Đây là mục tiêu chính của diff — bỏ UC01–07, thêm `_LEAK_RE` chặn nạp. Đã kiểm bằng `test_the_repo_rag_sources_contain_no_pre_written_verdict` (chạy thật `load_knowledge_base()` trên `config/rag_sources.yaml` thật — không mock). Đạt, có kiểm chứng tự động, không chỉ sửa 1 lần rồi thôi. |
| 4 | Mọi nhận định AI phải gắn bằng chứng | Sửa thêm — trước đó MITRE hầu như luôn bị hạ vì model không chép đúng `item_id` vào `basis` (validator đòi hỏi đúng nhưng prompt không nói rõ format); sửa prompt + schema description để model biết chính xác phải chép gì. Đây là SIẾT chặt ràng buộc (trước: model có thể viết basis mơ hồ và bị hạ âm thầm; sau: model biết rõ cần item_id thật, nếu không có thì không đưa MITRE vào — logic hạ vẫn giữ nguyên, không nới). Đạt. |
| 5 | 9 kiểm tra fail-closed của callback không yếu đi | Không sửa `soar/telegram/callbacks.py`. 2 test mới (`test_more_context_button_shows_missing_evidence_and_kb_citations_without_deciding`, `test_reject_button_edits_the_message_and_sets_state_without_executing`) chỉ gọi `bot.handle_callback` — API nội bộ, không qua Telegram thật — xác nhận hành vi cũ đúng, không đổi code callback. Đạt. |
| 6 | Field an toàn do code ép buộc (`human_approval_required`, `confidence.calibrated=false`) | Không đổi dòng nào trong khối "code-enforced safety fields" của `validator.py`. Đạt. |
| 7 | Không đọc/in bí mật | `scripts/vm5_verify.py` chỉ định dạng lại 1 câu `print` thống kê số dòng — không có biến bí mật nào trong đó (đọc lại toàn hàm: `so_conns`, `db_uids`, `bad_lines` là số liệu conn.log/DB, không phải khóa). Đạt. |
| 8 | Mọi thay đổi có test thật, không sửa test cho qua | `_LEAK_RE`: 6 test (5 câu "độc" + 1 test trên kho RAG thật). Prompt/schema: 2 test regression (kiểm chuỗi ví dụ có trong `SYSTEM_PROMPT` và trong mô tả JSON schema). Callback: 2 test mới. Không xoá hay sửa test cũ để pass; `git diff --stat` không có dòng xoá nào trong `tests/` (chỉ cộng thêm). Đạt. |

## Phát hiện / rủi ro còn lại (không chặn, chỉ lưu ý)

1. **`_LEAK_RE` chỉ bắt đúng các từ khóa liệt kê** (`label=`, `verdict`, `propose_contain`, `recommended_action`,
   `confidence=`). Một tài liệu RAG tương lai dùng từ đồng nghĩa khác hoặc ký tự lạ (ví dụ chữ Cyrillic giống chữ
   Latin) để né sẽ không bị bắt. Rủi ro thấp vì nguồn RAG hiện tại là allow-list cố định do chính người phát triển
   viết (`config/rag_sources.yaml`, không nhận tài liệu ngoài), không phải input không tin cậy — nhưng nên nhắc lại
   quy tắc này nếu sau này có ai định cho người dùng tự thêm tài liệu RAG.
2. **Dấu hiệu nhận biết là theo cú pháp tiếng Anh** (`label=`, `verdict`...); nếu RAG tương lai thêm tài liệu dùng
   tiếng Việt để viết sẵn kết luận theo kiểu khác ("kết luận là...", "nên chặn...") sẽ không bị `_LEAK_RE` bắt. Đây
   đúng là giới hạn của cách quét theo từ khóa cố định; chấp nhận được vì đúng yêu cầu người dùng ("quét các từ khóa
   giống format output của AI"), không phải lỗi logic.
3. Chưa xác minh trên lab thật: nút "Thêm ngữ cảnh"/"Từ chối" bản mới thật qua Telegram thực (chỉ có test gọi API
   nội bộ — đúng như người dùng yêu cầu, không qua computer use hay Telegram thật).

## Kết luận
Không tìm thấy chỗ VI PHẠM 8 ràng buộc an toàn cứng trong diff này. Thay đổi siết chặt thêm 2 ràng buộc (3 và 4),
không nới điều kiện nào. Rủi ro còn lại chỉ ở mức giới hạn đã biết của cách quét từ khóa, không phải lỗi.
