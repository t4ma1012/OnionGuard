# Chuẩn bị chạy đầu-cuối trên VM5 — 2026-12-03

## Tóm tắt (3 dòng)
- Đã làm: đưa bản mới lên VM5, chọn model Gemini, thử Telegram thật, viết hai script và checklist cho bạn.
- Kết quả: 421 test đạt trên Python 3.10.12 (`BAO_CAO_VM5_THAT.md` đợt 3). Codex review không chạy được.
- Bạn cần làm: `CHECKLIST_CUOI.md` phần A, B; trả lời câu 29–31.

## Đã làm gì, từng bước (Claude làm toàn bộ)
1. Chép code vào `/opt/soar/app` bằng `sudo -u soar` (bạn đã đổi chủ thư mục thành `soar`).
2. Thử Gemini: hai model 2.5 đã ngừng cho tài khoản mới; `gemini-3.1-flash-lite` đạt sau 3 lần quá tải.
3. Thử Telegram: dịch vụ đang chạy giữ quyền đọc tin, nên thêm `--service-audit` để xem nó ghi nhận nút bấm.
4. Viết `user_run_vm5.sh`, `user_run_vic.sh`, `CHECKLIST_CUOI.md`; thêm cổng kiểm tra lệnh cho SSH key trên VIC.
5. Định gửi Codex review: bước quét bí mật bị từ chối quyền nên dừng phần này.

## Vì sao làm vậy
- Script chạy bằng root lấy file unit từ thư mục của bạn, không lấy từ `/opt/soar/app`: nơi đó user `soar` sửa
  được, nếu lấy ở đó thì ai chiếm được `soar` sẽ leo lên root.
- Cổng SSH nằm ngay trong `soar_contain.sh`: VIC chỉ phải tin một file.
- Không tự restart dịch vụ bằng cách giết tiến trình: restart là việc của script bạn chạy.

## File thay đổi
| File | Thay đổi gì | Khi nào bạn cần đọc |
|---|---|---|
| `scripts/user_run_vm5.sh` | cài lại dịch vụ và tự kiểm | trước khi chạy |
| `scripts/user_run_vic.sh` | cài, thử, gỡ trên VIC | trước khi chạy |
| `scripts/soar_contain.sh` | thêm `gate` | |
| `soar/smoke_live.py` | `--service-audit` | |
| `config/settings.yaml` | model Gemini | |
| `docs/CHECKLIST_CUOI.md` | lệnh theo thứ tự | ngay bây giờ |

## Tự kiểm tra lại
```bash
.venv310/bin/python -m pytest -q
bash -n scripts/user_run_vm5.sh scripts/user_run_vic.sh
```
Kết quả mong đợi: 421 test đạt.

## Thuật ngữ
- `command=`: dòng trong `authorized_keys` ép mọi phiên dùng key đó chỉ chạy một chương trình.
- Sandbox: giới hạn systemd đặt quanh dịch vụ, ví dụ chỉ được ghi vài thư mục.
- `getUpdates`: cách bot hỏi Telegram có gì mới; mỗi lúc chỉ một chương trình được hỏi.

## Còn thiếu / rủi ro
- Hai script chưa chạy trên máy thật và chưa có người/model thứ hai review.
- Model đã chọn hay quá tải; khi đó tin cảnh báo dùng phân tích theo luật.
- Chưa thử đầu-cuối với tấn công thật.

## Câu hỏi cho bạn
- `docs/CAU_HOI.md` câu 29 (Codex), 30 (chủ quyền trước khi bật chặn thật), 31 (model).
