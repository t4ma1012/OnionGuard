# Chạy thật trên VM5 với Security Onion — 2026-12-03

## Tóm tắt (3 dòng)
- Đã làm: cài offline lên VM5, đọc log SO thật (chỉ đọc), thêm đọc bù file nén, sửa lỗi mất alert, chạy qua mốc Zeek xoay giờ.
- Kết quả: 12/12 alert sid 2002383 (mục tiêu ghi 3), kẻ tấn công đều là 10.10.10.10, không mất/trùng, audit hợp lệ (số liệu: `docs/BAO_CAO_CHAY_THAT.md`).
- Bạn cần làm: trả lời câu 2 và 10–14 trong `docs/CAU_HOI.md`.

## Đã làm gì, từng bước
1. Khảo sát SO tìm 3 community_id — Claude — alert nằm trong file EVE chưa nén, conn.log tương ứng đã nén `.gz`.
2. Viết chế độ đọc bù `--backfill-since` và test — Claude — 157 test pass trên Python 3.10.12.
3. Cài vào `/opt/soar/app` bằng wheel offline, chạy với FakeLLM — Claude — 12 alert.
4. Cho chạy 30 giây/lần qua mốc 19:00 UTC, đối chiếu với file trên SO, chạy đọc bù lần nữa — Claude — không mất, không trùng.

## Vì sao làm vậy
- Đọc bù là tùy chọn bật tay, không tự động: đọc lại file nén mỗi chu kỳ tốn băng thông và phức tạp hơn mức cần.
- Đối chiếu bằng script riêng (`zcat`/`grep`) thay vì dùng lại code đọc log, để lỗi trong code đọc không tự che mình.
- Không chỉnh ngưỡng heuristic dù thấy nó không báo: chỉnh theo đúng 2 đợt tấn công này dễ thành "học tủ".

## File thay đổi
| File | Thay đổi gì | Khi nào bạn cần đọc |
|---|---|---|
| `soar/integration/adapter_a_file.py` | đọc bù `.gz`; không làm rơi alert khi lỗi giữa chừng | khi alert bị thiếu |
| `soar/cli_readonly.py` | thêm `--backfill-since`; in `sid`, `community_id`, `zeek_conns` | khi đọc output |
| `soar/integration/heuristics.py`, `transport.py` | sửa kiểu cho mypy | không cần |
| `tests/unit/test_backfill.py` | test đọc bù và mất alert | khi sửa adapter |
| `scripts/vm5_run.sh`, `vm5_verify.py`, `so_survey.sh`, `deploy_vm5.md` | chạy, đối chiếu, khảo sát, hướng dẫn | khi chạy lại trên VM5 |
| `docs/BAO_CAO_CHAY_THAT.md` | kết quả thật | đọc đầu tiên |

## Tự kiểm tra lại
```bash
ssh lab-vm5-ai-soar 'sudo -n -u soar /opt/soar/app/.venv/bin/python /opt/soar/app/vm5_verify.py 2026-12-01'
```
Kết quả mong đợi: alert SO = DB, các danh sách mất/thừa/trùng rỗng, `audit: (True, None, 'ok')`. Số dòng conn.log tăng theo thời gian; nếu vòng lặp đang tắt thì sẽ báo thiếu các dòng mới sinh (chạy `vm5_run.sh --once --backfill-since 2026-12-01` trước).

## Thuật ngữ
- community_id: mã băm của một kết nối mạng, Suricata và Zeek tính giống nhau nên dùng để ghép log.
- Xoay log (rotation): mỗi giờ Zeek đóng file đang ghi, nén thành `.gz` và mở file mới.
- Đọc bù (backfill): đọc lại các file đã nén để lấy sự kiện cũ.
- Cửa sổ cố định: đếm sự kiện theo từng ô thời gian (đúng phút), nên một đợt vắt qua hai phút bị chia đôi.

## Còn thiếu / rủi ro
- Chưa có review khác hãng (gửi diff cho Codex bị từ chối quyền).
- Chưa thử alert đến đúng lúc xoay giờ; heuristic UC02 chưa bắt được tấn công thật.
- Các giới hạn khác: mục 7 của `docs/BAO_CAO_CHAY_THAT.md`.

## Câu hỏi cho bạn
- `docs/CAU_HOI.md` câu 2 (cập nhật số liệu), 10, 11, 12, 13, 14.
