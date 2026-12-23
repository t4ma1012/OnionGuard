# Sẵn sàng quay UC01–UC07 — 2026-12-24

## Tóm tắt (3 dòng)
- Đã làm: rà phần còn hở trước khi quay, sửa 3 lỗi/thiếu, deploy VM5 (DRY-RUN), viết hướng dẫn quay.
- Kết quả: READY quay DRY-RUN có điều kiện; 612 test đạt; hạn mức token/ngày của Groq không rõ (`docs/FINAL_RECORDING_READINESS.md`).
- Bạn cần làm: preflight §2, rồi quay theo §3–4; tự bấm nút Telegram.

## Đã làm gì, từng bước
1. Chặn nhiễu: phát hiện nó không hề có tác dụng khi chạy thật, sửa, thử bằng 2 curl lành tính — Claude — 4 alert bị chặn, không gọi AI.
2. UC07: bằng chứng chỉ thấy 60 giây đầu, và một lần tải file lệch nhịp làm mất cả chuỗi beacon; sửa — Claude — test tổng hợp.
3. Thêm `files.log` (hash file) vào bằng chứng — Claude — VM5 đọc được, chưa thấy trong alert thật.
4. Chạy thử biến thể lành tính của lệnh UC03/04/06, viết hướng dẫn — Claude.

## Vì sao làm vậy
- Test cũ của chặn nhiễu dùng nguồn alert giả nên không đi qua đường ghi của adapter. Test mới dùng adapter thật.
- Beacon: xét đoạn đuôi đều nhịp. Không nới ngưỡng CV vì sẽ tăng báo nhầm.
- Không chạy lại 7 UC: để dành hạn mức cho lúc quay.

## File thay đổi
| File | Thay đổi gì | Khi nào bạn cần đọc |
|---|---|---|
| `soar/integration/service.py` | lọc nhiễu trước khi ghi hàng đợi | khi hỏi "alert đi đâu" |
| `soar/integration/heuristics.py` | beacon xét đoạn đuôi | khi giải thích UC07 |
| `soar/integration/evidence.py` | cửa sổ beacon, `files.log` | khi giải thích bundle |
| `config/settings.yaml` | thêm `files.log` | — |
| `docs/FINAL_RECORDING_READINESS.md` | hướng dẫn quay | trước khi quay |

## Tự kiểm tra lại
```bash
.venv/bin/python -m pytest -q && .venv/bin/ruff check soar tests && .venv/bin/mypy --strict soar
```
Kết quả mong đợi: 612 passed, 2 skipped; không lỗi.

## Thuật ngữ
- beacon: máy nạn nhân gọi về đều đặn theo nhịp.
- CV: độ lệch chuẩn chia trung bình của khoảng cách giữa các lần gọi; càng nhỏ càng đều.
- TPD: số token mỗi ngày.

## Còn thiếu / rủi ro
- Các bản sửa UC07/`files.log` chưa chạy trên alert thật.
- Host log, rule trên SO, LIVE UC05, số đánh giá của người: chưa có.
