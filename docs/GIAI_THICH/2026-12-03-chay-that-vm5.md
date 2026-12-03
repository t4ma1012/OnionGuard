# Chạy thật trên VM5: Gemini, Telegram, review — 2026-12-03

## Tóm tắt (3 dòng)
- Đã làm: cài code mới lên VM5, thử Gemini và Telegram thật, nhờ Codex review rồi sửa.
- Kết quả: 361 test đạt trên Python 3.10.12 của VM5; `gemini-3.5-flash-lite` trả lời hợp lệ; Telegram gửi/nhận được.
- Bạn cần làm: chạy lệnh root cài dịch vụ (`docs/CHECKLIST_SANG_MAI.md`), trả lời câu 26–27.

## Đã làm gì, từng bước
1. Claude chép code bằng `sudo -u soar`, chạy test trên VM5.
2. Claude viết `soar/smoke_live.py` để thử Gemini/Telegram; công cụ tự đọc đúng 2 biến, không in giá trị.
3. Gemini `3.8-flash` bị 503; Google trả lời là model đang quá tải. `3.5-flash-lite` chạy được, bạn chốt model này.
4. Telegram: bạn bấm nút trong tin thử, VM5 nhận được.
5. Codex (`gpt-6.2-astra`) review, nêu 12 điểm; Claude kiểm chứng rồi sửa.

## Vì sao làm vậy
- 503 (máy chủ bận) thì chờ rồi thử lại; 429 (hết hạn mức) mà thử liên tục chỉ làm mất thêm hạn mức.
- Lỗi đáng chú ý nhất Codex bắt được: script chạy bằng root vẫn khởi động lại firewall dù file cấu hình sai quyền.
- Không tự chặn lại IP sau khi mất điện: thay vào đó bot báo rõ "CHƯA bị chặn" để người quyết.

## File thay đổi
| File | Thay đổi gì | Khi nào bạn cần đọc |
|---|---|---|
| `soar/ai/llm/openai_compat.py` | tách 429/503, in lỗi đã che key | Gemini lỗi |
| `soar/smoke_live.py` | công cụ thử thật | muốn kiểm tra lại key/model |
| `scripts/morning_vm5.sh`, `soar-app.service`, `install_soar_app.md` | sửa theo review | cài đặt |
| `soar/telegram/`, `soar/response/` | không mất lượt bấm, báo khi thất bại | |

## Tự kiểm tra lại
```bash
.venv310/bin/python -m pytest -q
.venv310/bin/ruff check soar tests fixtures
.venv310/bin/python -m mypy --strict soar
```
Kết quả mong đợi: 361 test đạt, ruff và mypy sạch.

## Thuật ngữ
- HTTP 503 / 429: máy chủ đang quá tải / bạn đã gọi quá hạn mức.
- Smoke test: phép thử ngắn xem các kết nối chính có chạy không.
- Validator: bộ kiểm tra bắt câu trả lời của AI đúng khuôn và có căn cứ mới cho đi tiếp.

## Còn thiếu / rủi ro
- Dịch vụ chưa cài; chưa thử với log SO thật.
- Bản sửa sau review chưa được review lại; không có review Gemini.
- Sau khi chuyển code sang `root`, mỗi lần cập nhật cần bạn chạy lệnh root.

## Câu hỏi cho bạn
- `docs/CAU_HOI.md` câu 26, 27.
