# Python 3.10, gói offline và chạy chỉ đọc trên VM5 — 2026-12-02

## Tóm tắt (3 dòng)
- Đã làm: bổ sung `protected_assets` theo trả lời của bạn (2 lớp); hạ yêu cầu xuống Python 3.10; gói wheel offline; CLI chạy chỉ đọc với SO thật; `scripts/deploy_vm5.md`.
- Kết quả: 148 test pass trên Python 3.10.22 và 3.14; ruff sạch; mypy --strict sạch trên `soar/common`, `soar/ai`. Gói offline cài thử trong venv 3.10 sạch (không có pytest/ruff/mypy) và import được.
- Bạn cần làm: chạy theo `scripts/deploy_vm5.md` trên PowerShell; cho biết `<USER>` trên VM5 và IP host trên VMnet10 (nếu có).

## Đã làm gì, từng bước
1. Danh sách bảo vệ — thêm 192.168.94.133/.131/.2, 10.10.1.20; thêm lớp 2 `protected_networks` (10.10.1.0/24, 192.168.94.0/24) và chặn địa chỉ đặc biệt (loopback, multicast, broadcast, mạng lab). Chỉ IP trong 10.10.10.0/24 mà không bị liệt kê mới chặn được; IP bị sót trong dải được bảo vệ vẫn bị từ chối. Có test cho từng nhóm.
2. Python 3.10 — thay các tính năng chỉ có từ 3.11: `datetime.UTC`, `enum.StrEnum`, `typing.Self`, `logging.getLevelNamesMapping`, `datetime.fromisoformat` (3.10 không nhận `+0000` của Suricata và `Z`), và `asyncio.TimeoutError` (trên 3.10 khác `TimeoutError`). Gom vào `soar/common/compat.py`. Cách làm: chạy test trên 3.10 thật rồi sửa đúng chỗ lỗi (10 test lỗi lần đầu, giờ 0).
3. Gói offline — `pip download` đúng lệnh bạn đưa: đủ 18 gói + `pip` dự phòng, không thiếu wheel nào; `requirements.lock` + `scripts/wheels.sha256`.
4. `soar/cli_readonly.py` — adapter thật qua SFTP chỉ đọc → bundle → prompt/validator thật → FakeLLM → in JSON; `executed` luôn `false`, không import code thực thi.
5. `scripts/deploy_vm5.md` — scp từ PowerShell, venv, cài offline, tạo khóa HMAC, known_hosts (so vân tay), lệnh chạy, lỗi thường gặp.

## Vì sao làm vậy
- Hai lớp bảo vệ: danh sách IP có thể sót, dải mạng thì không; chặn nhầm SO/VM5/host là mất giám sát hoặc mất điều khiển.
- Phát hiện lỗi 3.10 bằng cách chạy thật chứ không đoán. Ví dụ `fromisoformat` còn làm khóa dedup đổi giá trị âm thầm trên 3.10.

## Tự kiểm tra lại
```bash
.venv310/bin/python -m pytest -q    # Python 3.10
.venv/bin/python -m pytest -q       # Python 3.14
make lint
```

## Còn thiếu / rủi ro
- Chưa chạy trên VM5 thật hay SO thật.
- Kiểm chứng lại 2026-12-03 trên đúng Python 3.10.12: checksum wheel OK, cài `--no-index` vào venv sạch + `pip check` OK, 148 test pass, ruff sạch, `mypy --strict` sạch trên `soar/common`, `soar/ai`.
- `mypy soar` (cả gói, không strict) còn 23 lỗi kiểu: `adapter_a_file.py` (17, mypy không suy ra được kiểu lambda), `heuristics.py` (4, truyền chuỗi vào trường IP), `transport.py` (2, `bytes(data)`; mở `"rb"` nên lúc chạy là bytes). Câu "lint+mypy sạch" trước đây chỉ đúng cho phạm vi `make lint`.
- `SshSftpTransport` mới có test phần khởi tạo, chưa từng chạy với máy chủ SFTP nào. Lần chạy đầu trên VM5 là lần thử thật.
- Wheel tải bằng `--platform manylinux2014_x86_64`; cần glibc >= 2.17 (Ubuntu 22.04 có 2.35).
- `wheels/` không nằm trong git; nếu mất, chạy lại lệnh trong `scripts/deploy_vm5.md` mục 1.
