# Chạy đầu-cuối DRY-RUN thật và nút Gỡ chặn — 2026-12-03

## Tóm tắt (3 dòng)
- Đã làm: tấn công thử FTP từ Kali, đối chiếu audit trên VM5, thêm nút ↩️ Gỡ chặn.
- Kết quả: luồng chạy đủ từ alert tới ghi nhận dry-run, đúng kẻ tấn công; Gemini chỉ trả lời 1/8 lần (nguồn: audit VM5, `BAO_CAO_VM5_THAT.md` đợt 5).
- Bạn cần làm: chạy lại `user_run_vm5.sh` để có nút mới; quyết câu 31, 32.

## Đã làm gì, từng bước
1. Thử một kết nối FTP từ Kali, chờ SO ghi log — Claude — SO có ghi.
2. Chạy `hydra` 40 mật khẩu giả vào `10.10.10.20` — Claude (bạn cho phép) — không đoán trúng mật khẩu nào.
3. Chờ 5 phút cho Zeek, dịch vụ gửi tin Telegram — bạn xem bằng chứng, phân tích, rồi Duyệt.
4. Đọc audit: chỉ ghi nhận "sẽ chặn 10.10.10.10", không áp rule — Claude.
5. Thêm nút Gỡ chặn theo đề xuất của bạn, viết test trước, chép sang VM5 — Claude.

## Vì sao làm vậy
- Nút gỡ chỉ đưa "giờ hết hạn" về hiện tại, nên dùng lại đúng đường gỡ đã được thử nhiều: kiểm rule, gỡ, kiểm lại, thử lại.
- Bỏ phương án thêm bước "Bạn chắc chưa?" sau Duyệt: không giúp khi phát hiện chặn nhầm vài phút sau đó.

## File thay đổi
| File | Thay đổi gì | Khi nào bạn cần đọc |
|---|---|---|
| `soar/telegram/callbacks.py` | thao tác `rollback`: cùng vai trò với Duyệt, dùng một lần, chỉ khi `active` | khi bị hỏi về bảo mật nút bấm |
| `soar/telegram/bot.py`, `render.py` | hiện nút khi `active`, ẩn khi xong | khi sửa tin nhắn |
| `tests/safety/test_telegram.py`, `test_response.py` | 4 test mới | |
| `docs/BAO_CAO_VM5_THAT.md` | đợt 5: bảng từng mắt xích | khi viết báo cáo đồ án |

## Tự kiểm tra lại
```bash
.venv310/bin/python -m pytest -q
```
Kết quả mong đợi: `446 passed`.

## Thuật ngữ
- Dry-run: chạy thử, chỉ ghi lại việc sẽ làm, không đổi gì trên máy nạn nhân.
- Rollback: gỡ rule chặn đã áp.

## Còn thiếu / rủi ro
- Nút Gỡ chặn chưa thử trên lab thật, chưa review chéo.
- Bấm nhầm Từ chối thì không hoàn tác được; alert mới của kẻ tấn công đó sẽ tạo yêu cầu duyệt mới.
- Việc action tự hết hạn lúc 16:09:53 UTC chưa kiểm.

## Câu hỏi cho bạn
- `docs/CAU_HOI.md` câu 31 (đổi model Gemini), 32 (gọi LLM cho alert trùng).
