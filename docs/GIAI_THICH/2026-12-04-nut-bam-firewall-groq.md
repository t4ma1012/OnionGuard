# Nút bấm không phản hồi và chuyển sang Groq — 2026-12-04

## Tóm tắt (3 dòng)
- Đã làm: sửa chỗ làm mất câu trả lời cho nút bấm, viết script sửa firewall VM5, chuyển LLM sang Groq `openai/gpt-oss-20b`, review chéo và sửa 3 lỗi.
- Kết quả: 467 test đạt trên WSL và VM5. Groq đạt 4/5 với bằng chứng giả nhỏ, 2/2 với bằng chứng giả cỡ lớn (nguồn: `docs/BAO_CAO_VM5_THAT.md`, Đợt 7). **Chưa thử với cảnh báo thật.**
- Bạn cần làm: chụp snapshot VM5, chạy hai script ở mục "Tự kiểm tra lại", `! codex login`.

## Đã làm gì, từng bước
1. Tìm vì sao bấm nút không có gì xảy ra — Claude — VM5 lúc đó không nối được Telegram, nên câu trả lời gửi lỗi và bị mất. Nút "Duyệt" nằm chờ và được xử lý khi mạng thông.
2. Sửa chương trình: câu trả lời được cất vào hàng chờ trước, gửi lại tới khi được — Claude.
3. Viết `scripts/user_fix_egress.sh` cho lỗi gốc ở firewall — Claude. Bạn chạy, vì cần `sudo`.
4. Đổi sang Groq — Claude. Bản bạn sửa tay có dấu `` ` `` thừa trong địa chỉ và dùng model Groq đã ngừng; bạn chọn `openai/gpt-oss-20b`.
5. Thử Groq trên VM5 bằng bằng chứng giả, 8 lần gọi — Claude.
6. Review phần thay đổi — Gemini `gemini-4-hydrogen-high` (`agy` lúc này chỉ có Hydrogen). Codex không chạy được vì bị đăng xuất.
7. Sửa 3 lỗi thật từ review — Claude. Nặng nhất: khi câu trả lời đầu của AI hỏng và lượt gọi sửa bị từ chối vì hết hạn mức, cảnh báo bị bỏ im lặng.

## Vì sao làm vậy
- Cất câu trả lời vào hàng chờ: dùng lại cơ chế đang có cho tin cảnh báo, không viết cơ chế mới.
- Firewall: giữ IP của lần phân giải trước khi lần này lỗi. Bỏ phương án mở hẳn cổng 443 ra mọi nơi vì mất tác dụng chặn. Đổi lại: IP cũ vẫn được phép trong lúc DNS còn lỗi.
- Lượt sửa không gọi được thì dùng luật có sẵn: bạn vẫn nhận được tin và vẫn phải bấm Duyệt. Câu trả lời hỏng của AI vẫn không được dùng.

## File thay đổi
| File | Thay đổi gì | Khi nào bạn cần đọc |
|---|---|---|
| `soar/telegram/bot.py` | trả lời nút bấm qua hàng chờ | khi nút bấm lại im lặng |
| `soar/ai/triage.py` | lượt sửa không gọi được thì dùng luật | khi thấy tin ghi "phân tích theo luật" |
| `soar/smoke_live.py` | chỉ gửi đúng khóa LLM mà cấu hình nêu tên | khi đổi nhà cung cấp |
| `config/settings.yaml` | Groq `openai/gpt-oss-20b` | khi đổi model |
| `scripts/user_fix_egress.sh` | sửa vòng lặp phân giải tên của firewall | trước khi chạy bằng `sudo` |

## Tự kiểm tra lại
Trên VM5, sau khi chụp snapshot:
```bash
sudo bash ~/soar-deploy/new/scripts/user_fix_egress.sh --dry-run   # xem trước, không ghi gì
sudo bash ~/soar-deploy/new/scripts/user_fix_egress.sh
sudo bash ~/soar-deploy/new/scripts/user_run_vm5.sh --dry-run
sudo bash ~/soar-deploy/new/scripts/user_run_vm5.sh                # khởi động lại dịch vụ với Groq
```
Kết quả mong đợi: script đầu liệt kê IP đã lưu cho từng đích (có `api.telegram.org` và `api.groq.com`); script sau báo đạt, dòng khởi động có `openai_compat:openai/gpt-oss-20b` và `executor=DRY-RUN`.

Trên WSL: `.venv310/bin/python -m pytest -q` → 467 passed.

## Thuật ngữ
- outbox (hàng chờ gửi): bảng lưu tin chưa gửi được để gửi lại.
- DNS / phân giải tên: đổi tên miền như `api.groq.com` thành địa chỉ IP.
- hạn mức token/phút: lượng chữ tối đa được gửi cho AI trong một phút; Groq gói free là 8000.
- phân tích theo luật: chương trình tự phân loại bằng ngưỡng cố định, không gọi AI.

## Còn thiếu / rủi ro
- Chưa thử trên máy thật: nút bấm mới, script firewall, Groq với cảnh báo thật, nút "Gỡ chặn".
- Nguyên nhân firewall là suy ra từ script và giờ khôi phục; chưa xem bộ luật nftables đúng lúc lỗi.
- Groq gói free: một đợt cỡ thật dùng gần hết hạn mức một phút; đợt thứ hai trong cùng phút có thể phải dùng luật.
- Bằng chứng (đã che bí mật) giờ gửi sang Groq, một dịch vụ bên ngoài.

## Câu hỏi cho bạn
- Câu 30, 33, 34 trong `docs/CAU_HOI.md`.
