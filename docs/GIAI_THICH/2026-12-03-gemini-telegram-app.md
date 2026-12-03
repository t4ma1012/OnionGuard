# Gemini, Telegram thật, dịch vụ chạy liên tục — 2026-12-03

## Tóm tắt (3 dòng)
- Đã làm: chọn LLM theo cấu hình, client Telegram thật, `soar/app.py`, script buổi sáng, unit systemd, checklist.
- Kết quả: 334 test đạt, ruff + mypy sạch (Python 3.10.22). Tất cả chạy với máy chủ giả; **chưa gọi Gemini/Telegram thật, chưa chạm VM**.
- Bạn cần làm: theo `docs/CHECKLIST_SANG_MAI.md`; trả lời câu 21–24 trong `docs/CAU_HOI.md`.

## Đã làm gì, từng bước
1. Chọn LLM (Claude): có đủ model + key thì gọi Gemini, thiếu thì dùng LLM giả. Gặp 429 (gọi quá nhiều) thì đợi rồi thử lại tối đa 3 lần.
2. Telegram (Claude): gửi/sửa tin, hỏi nút bấm bằng long-polling. Người không có trong danh sách bị lờ đi.
3. `soar/app.py` (Claude): bốn vòng chạy song song: đọc log, thực thi/gỡ rule, gửi tin, nghe nút bấm.
4. `morning_vm5.sh` (Claude): kiểm tra file bí mật mà không in giá trị, thêm 2 tên miền vào egress, thử kết nối.
5. Unit systemd và hướng dẫn cài/gỡ (Claude).
6. Checklist (Claude).

Định giao client Telegram cho Codex nhưng lệnh bị từ chối quyền, nên không có Codex hay Gemini tham gia đợt này.

## Vì sao làm vậy
- Mọi việc dở dang được ghi xuống đĩa trước khi làm, để tắt máy rồi bật lại thì làm tiếp được.
- Tìm thấy lỗi có thật: tắt máy giữa lúc đọc log làm **mất alert**. Đã sửa; test thất bại khi bỏ bản sửa.
- Telegram mất kết nối không được làm chậm việc gỡ rule, nên gửi tin nằm ở vòng riêng.

## File thay đổi
| File | Thay đổi gì | Khi nào bạn cần đọc |
|---|---|---|
| `soar/ai/llm/factory.py`, `openai_compat.py` | chọn LLM, thử lại 429 | đổi model/provider |
| `soar/telegram/bot_api.py`, `poller.py`, `bot.py` | Telegram thật, hộp thư bền | lỗi gửi/nhận tin |
| `soar/app.py` | dịch vụ chạy liên tục | hiểu toàn bộ luồng |
| `soar/integration/adapter_a_file.py`, `service.py` | vá mất alert | |
| `soar/response/workflow.py` | xử lý lại không tạo yêu cầu trùng | |
| `scripts/morning_vm5.sh`, `soar-app.service`, `install_soar_app.md` | cài trên VM5 | sáng mai |

## Tự kiểm tra lại
```bash
.venv310/bin/python -m pytest -q
.venv310/bin/ruff check soar tests fixtures
.venv310/bin/python -m mypy --strict soar
```
Kết quả mong đợi: 334 test đạt, ruff và mypy sạch.

## Thuật ngữ
- Long-polling: chương trình hỏi Telegram và Telegram giữ câu hỏi tới khi có tin mới; không cần mở cổng vào VM5.
- Idempotent: làm lại nhiều lần vẫn cho một kết quả.
- Egress: lưu lượng đi ra Internet; ở đây chỉ cho tới vài địa chỉ.

## Còn thiếu / rủi ro
- Chưa có review của model khác hãng cho đợt này.
- Chưa biết định dạng `egress.conf`; chưa thử unit và script trên VM5.
- Tắt máy đúng lúc đang gửi có thể làm lặp một tin (không lặp hành động).
- Tắt máy giữa lúc áp rule thật: hệ thống hỏi VIC; nếu rule chưa vào thì action thành `failed`, không tự áp lại.

## Câu hỏi cho bạn
- `docs/CAU_HOI.md` câu 21–24.
