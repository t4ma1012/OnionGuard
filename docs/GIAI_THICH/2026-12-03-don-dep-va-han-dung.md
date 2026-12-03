# Sau mất điện, chế độ dọn dẹp, hạn dùng trên VIC — 2026-12-03

## Tóm tắt (3 dòng)
- Đã làm: ba lớp an toàn theo trả lời câu 26 và 27 của bạn.
- Kết quả: 387 test đạt, ruff + mypy sạch (Python 3.10.22, trên WSL). Chưa chép lên VM5, chưa thử trên VIC. `SOAR_EXECUTOR_LIVE` không bật.
- Bạn cần làm: chép bản mới lên VM5 và cài dịch vụ (`CHECKLIST_SANG_MAI.md`); trả lời câu 28.

## Đã làm gì, từng bước (Claude làm toàn bộ)
1. Mất điện giữa lúc áp rule: khởi động lại thì **hỏi VIC**, không tự chặn lại, rồi nhắn đúng điều đã kiểm.
2. Chế độ dọn dẹp: mất file bí mật thì dịch vụ chỉ còn biết gỡ rule quá hạn.
3. Hạn dùng trên VIC: mỗi rule tự hẹn giờ gỡ, để VM5 chết cũng không chặn mãi.

| Sau khi khởi động lại | Tin nhắn | Trạng thái |
|---|---|---|
| VIC có rule | "ĐÃ bị chặn, cần xác nhận" | `needs_review`, vẫn gỡ khi hết hạn |
| VIC không có rule (đợi 2 phút phòng lệnh đến muộn) | "CHƯA bị chặn" | `failed` |
| Không hỏi được VIC | "KHÔNG XÁC ĐỊNH" | `executing`, hỏi lại |

## Vì sao làm vậy
- Chỉ khẳng định điều đã kiểm tra; "không biết" khác "không có".
- Chế độ dọn dẹp đi qua một lớp chặn chỉ cho lệnh xem và gỡ, nên dù code khác gọi nhầm cũng không áp được rule.
- Hẹn giờ gỡ đặt trước khi chặn: mất điện giữa hai bước chỉ để lại một timer thừa, không để lại rule vĩnh viễn.

## File thay đổi
| File | Thay đổi gì | Khi nào bạn cần đọc |
|---|---|---|
| `scripts/soar_contain.sh`, `setup_vic_soar_exec.md` | timer hết hạn; `add` cần số phút | cài trên VIC |
| `soar/response/reconciler.py`, `executor.py`, `workflow.py` | hỏi VIC và ba loại tin | |
| `soar/app.py`, `scripts/soar-app.service` | chế độ dọn dẹp | file bí mật lỗi |
| `tests/safety/test_cleanup.py`, `test_app.py`, `test_response.py` | test mới; đổi 3 test theo hành vi mới | |

## Tự kiểm tra lại
```bash
.venv310/bin/python -m pytest -q
.venv310/bin/ruff check soar tests fixtures
.venv310/bin/python -m mypy --strict soar
```
Kết quả mong đợi: 387 test đạt, ruff và mypy sạch.

## Thuật ngữ
- TTL: thời hạn sống của rule; hết hạn thì tự gỡ.
- Timer tạm của systemd: lời hẹn chạy một lệnh sau một khoảng thời gian, mất khi khởi động lại.
- Reconciler: phần so sổ ghi trên VM5 với thực tế trên VIC.

## Còn thiếu / rủi ro
- Timer trên VIC mới thử bằng mock và timer user trên WSL.
- Chế độ dọn dẹp không nhắn được ai.
- Chưa có lệnh đóng một action `needs_review` bằng tay; loại "đã bị chặn" tự đóng khi hết hạn.
- Chưa có review của model khác.

## Câu hỏi cho bạn
- `docs/CAU_HOI.md` câu 28.
