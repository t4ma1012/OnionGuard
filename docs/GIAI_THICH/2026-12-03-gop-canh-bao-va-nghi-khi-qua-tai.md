# Gộp cảnh báo lặp, nghỉ khi Gemini quá tải, lệnh nhắc bấm Duyệt — 2026-12-03

## Tóm tắt (3 dòng)
- Đã làm: đổi model sang `gemini-3.5-flash-lite`, gộp cảnh báo giống nhau, thêm thời gian nghỉ sau 503, viết lại lệnh nhắc bấm Duyệt.
- Kết quả: 456 test đạt trên VM5 và WSL; model mới đạt 9/10 với cảnh báo giả (nguồn: `docs/BAO_CAO_VM5_THAT.md` đợt 6).
- Bạn cần làm: chạy lại `sudo bash ~/soar-deploy/new/scripts/user_run_vm5.sh` (thử `--dry-run` trước).

## Đã làm gì, từng bước
1. Đo model mới 10 lần trên VM5 — Claude — 9 đạt, 1 lỗi 503.
2. Gộp cảnh báo: viết test trước, rồi sửa — Claude — một đợt 8 cảnh báo giờ thành 1 gói bằng chứng, AI được hỏi 1 lần.
3. Nghỉ khi quá tải — Claude — một lần gọi thất bại vì 503/quá hạn thì 45 giây sau mới hỏi lại, hỏi đúng 1 lần.
4. Lệnh nhắc — Claude — lần trước tìm tên sự kiện không tồn tại; giờ dùng chung hằng số với code ghi audit và kiểm thêm tin đã tới Telegram.
5. Chép sang VM5, chạy test, thử lệnh nhắc trên dữ liệu thật (chỉ đọc) — Claude.

## Vì sao làm vậy
- Gói gộp chỉ được dựng khi cảnh báo **cuối** của nhóm cũng đã chờ đủ 5 phút cho Zeek, để bằng chứng không thiếu. Đổi lại tin trễ thêm tối đa 2 phút.
- Gộp thêm theo cổng nạn nhân: bằng chứng và luật duyệt đều hỏi theo cổng, gộp khác cổng sẽ làm mất bằng chứng.
- Trong lúc nghỉ, cảnh báo mới dùng luật cố định ngay. Phương án bỏ: bắt cảnh báo đứng chờ hết giờ nghỉ, vì vẫn tốn thời gian.
- Tính cả quá hạn (không chỉ 503) vì mỗi lần quá hạn cũng mất 30 giây.

## File thay đổi
| File | Thay đổi gì | Khi nào bạn cần đọc |
|---|---|---|
| `soar/integration/service.py`, `evidence.py` | chia nhóm cảnh báo, thêm mục bằng chứng `alert_group` | khi bị hỏi cách gộp |
| `soar/telegram/render.py`, `soar/response/workflow.py` | dòng `🔁 N cảnh báo giống nhau đã gộp` | khi sửa tin nhắn |
| `soar/ai/llm/openai_compat.py` | thời gian nghỉ | khi chỉnh hành vi gọi AI |
| `soar/watch_approval.py` | lệnh nhắc bấm Duyệt | trước khi tấn công thử |
| `config/settings.yaml` | model, `alert_merge_window_seconds: 120`, `llm_overload_cooldown_seconds: 45` | khi muốn đổi số |

## Tự kiểm tra lại
```bash
.venv310/bin/python -m pytest -q tests/unit/test_alert_merge.py tests/unit/test_ai_llm.py tests/safety/test_watch_approval.py
```
Kết quả mong đợi: tất cả `passed`.

## Thuật ngữ
- `community_id`: mã tính từ địa chỉ và cổng hai đầu, nhận ra cùng một kết nối giữa Suricata và Zeek.
- Cooldown (thời gian nghỉ): khoảng tạm không gọi dịch vụ đang lỗi.
- Outbox: bảng lưu tin cần gửi; có `message_id` nghĩa là Telegram đã nhận.

## Còn thiếu / rủi ro
- Gộp và nghỉ chưa thử với tấn công thật; model mới chưa đo với bằng chứng thật.
- Cảnh báo tới VM5 quá muộn (sau khi gói đã dựng) vẫn tạo gói mới và hỏi AI thêm một lần.
- Chưa có model khác review commit này.

## Câu hỏi cho bạn
- Không có câu mới.
