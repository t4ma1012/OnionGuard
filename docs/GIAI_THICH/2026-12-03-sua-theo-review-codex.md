# Sửa theo review Codex và xem lỗi API — 2026-12-03

## Tóm tắt (3 dòng)
- Đã làm: cho Codex soát hai script chạy bằng root và phần liên quan (2 vòng), sửa, chép bản mới lên VM5.
- Kết quả: 442 test đạt trên VM5 (Python 3.10.12) và WSL; hai khóa API đều được chấp nhận. Chưa chạy hai script trên máy thật.
- Bạn cần làm: `docs/CHECKLIST_CUOI.md` phần A, rồi B.

## Đã làm gì, từng bước
1. Đóng bản chép code, quét bí mật — Claude — chỉ khớp chuỗi giả trong test.
2. Review vòng 1 — Codex `gpt-6.2-astra` — 13 phát hiện. Nặng nhất: `remove` chen giữa `add` có thể để lại rule không
   bao giờ tự gỡ; user `soar-exec` có thể thay thư mục `.ssh` để bỏ khóa `command=`.
3. Sửa và viết test — Claude.
4. Review vòng 2 trên phần sửa — Codex — thêm 9 phát hiện (ví dụ gỡ cài đặt có thể đua với một lệnh `add` đang chạy).
5. Sửa, test, chép lên VM5 bằng `sudo -u soar`, test lại, kiểm khóa API — Claude.
6. Xem log dịch vụ khi bạn hỏi "API nào lỗi" — Claude — chỉ có lỗi mạng tới Telegram.

## Vì sao làm vậy
- Script chạy bằng root nên chọn cách "từ chối khi không chắc": tài khoản lạ, drop-in lạ, quyền sudo thừa đều làm dừng.
- Không chặn việc cài chỉ vì Telegram chập chờn: khóa chưa xác minh được thì báo rõ ở dòng `KẾT QUẢ`.
- Bỏ: dịch vụ khởi động dọn rule khi VIC reboot (chỉ cần khi bạn tự lưu iptables); thay bằng cảnh báo.

## File thay đổi
| File | Thay đổi gì | Khi nào bạn cần đọc |
|---|---|---|
| `scripts/soar_contain.sh` | khóa `flock`, hẹn lại timer đã mất, cấm `add` khi đang gỡ | trước khi cài VIC |
| `scripts/user_run_vic.sh` | dấu cài đặt, home thuộc root, kiểm quyền sudo, gỡ an toàn | trước khi cài VIC |
| `scripts/user_run_vm5.sh` | từ chối drop-in/quyền lạ, kiểm khóa API | trước bước A |
| `soar/response/reconciler.py` | rollback thất bại vẫn hỏi lại VIC | khi có action `needs_review` |
| `soar/smoke_live.py`, `soar/telegram/bot_api.py`, `soar/common/config.py` | `--check-keys` | khi nghi khóa hỏng |
| `docs/critiques/review-user-scripts-codex.md` | từng phát hiện và quyết định | khi bị hỏi về review |

## Tự kiểm tra lại
```bash
.venv310/bin/python -m pytest -q
```
Kết quả mong đợi: `442 passed`.

## Thuật ngữ
- `flock`: khóa bằng file, để hai lệnh không chạy xen nhau.
- Drop-in: file nhỏ ghi đè một phần cấu hình dịch vụ systemd.
- ACL: danh sách quyền bổ sung trên file, ngoài chủ/nhóm/người khác.

## Còn thiếu / rủi ro
- Hai script mới thử với lệnh hệ thống giả; chưa chạy `shellcheck`; bản sửa vòng 2 chưa review lại; không có review Gemini.
- Đường mạng VM5 → Telegram chập chờn, chưa biết nguyên nhân.

## Câu hỏi cho bạn
- `docs/CAU_HOI.md` câu 30 (quyền `/opt/soar/app` trước khi chặn thật) và 31 (giữ model Gemini nào).
