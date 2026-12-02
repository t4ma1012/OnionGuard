# Triển khai Phase 0-3 lên VM5 (offline, chỉ đọc)

Mục tiêu: trên VM5 (Ubuntu 22.04, Python 3.10.12, **không Internet**) chạy chuỗi
`đọc log SO → Evidence Bundle → triage (FakeLLM) → in kết quả`.
Không cần token nào. **Không thực thi hay chặn gì**: CLI này không import code thực thi,
`soar-reader` chỉ đọc, và SFTP transport không có hàm ghi/xóa.

Bố trí trên VM5 (đã xác minh 2026-12-03):

| Đường dẫn | Chủ | Dùng để |
|---|---|---|
| `/opt/soar/app` | `soar` | code, wheel, venv |
| `/var/lib/soar/readonly` | `soar` | database, audit, DLQ, khóa HMAC |
| `/etc/soar/keys/soar_reader` | `soar`, 0600 | key SSH đọc SO (không sửa) |
| `/opt/soar/.ssh/known_hosts` | `soar` | host key của SO (đã có sẵn) |

Cần: `t4ma` chạy được `sudo -u soar ...` và hai thư mục đầu đã được tạo với chủ `soar`.
Không cần sudo root. Không ghi gì vào `/etc`.

## 1. Chuẩn bị gói trên máy dev

```bash
# trong WSL, thư mục dự án; cần Internet, chỉ làm trên máy dev
uv venv --seed -p 3.10 .venv310
.venv310/bin/python -m pip download -d wheels/ --only-binary=:all: \
    --python-version 3.10 --platform manylinux2014_x86_64 -r requirements.txt
.venv310/bin/python -m pip download -d wheels/ --only-binary=:all: \
    --python-version 3.10 --platform manylinux2014_x86_64 --no-deps pip   # cần cho bước 3
```

`wheels/` có 18 gói runtime + `pip` (không có pytest/ruff/mypy, không có chromadb/telegram).
`scripts/wheels.sha256` là checksum. `wheels/` không nằm trong git.

## 2. Chép code vào /opt/soar/app

Từ WSL (alias `lab-vm5-ai-soar`):

```bash
tar --exclude=__pycache__ -cf - soar config wheels requirements.lock -C scripts wheels.sha256 vm5_run.sh vm5_verify.py \
  | ssh lab-vm5-ai-soar 'sudo -n -u soar tar -xf - -C /opt/soar/app && sudo -n -u soar chmod -R go-w /opt/soar/app'
```

Nếu WSL không vào được VM5 thì chạy từ **PowerShell trên Windows**: `scp -r` các mục trên vào `~/soar-deploy`
trên VM5, rồi trên VM5: `tar -C ~/soar-deploy -cf - . | sudo -n -u soar tar -xf - -C /opt/soar/app`.

## 3. Cài trên VM5 (offline)

VM5 không có `ensurepip`, nên nạp pip từ file wheel:

```bash
ssh lab-vm5-ai-soar 'sudo -n -u soar bash -s' <<'EOF'
set -e
cd /opt/soar/app
(cd wheels && sha256sum -c --quiet ../wheels.sha256) && echo SHA_OK
python3 -m venv --without-pip .venv
PYTHONPATH=$(ls $PWD/wheels/pip-*.whl) .venv/bin/python -m pip install -q --no-cache-dir --no-index --find-links wheels pip
.venv/bin/python -m pip install -q --no-cache-dir --no-index --find-links wheels -r requirements.lock
.venv/bin/python -m pip check
EOF
```

Cập nhật code về sau: làm lại bước 2 (venv giữ nguyên).

## 4. Chạy chỉ đọc với SO thật

Trên VM5. `vm5_run.sh` tự tạo khóa HMAC (0600, một lần) và trỏ database, audit, `known_hosts` đúng chỗ.

```bash
# đọc một lần, kèm log đã nén (.gz) từ một ngày UTC
sudo -n -u soar bash /opt/soar/app/vm5_run.sh --once --backfill-since 2026-12-01

# chạy liên tục, 30 giây đọc một lần (Ctrl-C để dừng)
sudo -n -u soar bash /opt/soar/app/vm5_run.sh --interval 30
```

Mỗi alert một dòng JSON: `sid`, `community_id`, `zeek_conns` (dòng conn.log cùng `community_id`),
`attacker_ip`, `victim_ip`, `proposed_action`, `block_src_ip`, `executed` (luôn `false`: chỉ là đề xuất).

Khi nào cần `--backfill-since`:
- Lần chạy đầu, nếu sự kiện đã cũ: Zeek nén log mỗi giờ, đọc bình thường chỉ thấy `current/`.
- Sau khi chương trình tắt lâu: file EVE đã nén trong lúc tắt sẽ không được đọc bù tự động.
- Chạy lại nhiều lần không sinh alert trùng. Giới hạn 90 ngày.

Lưu ý: alert mới chỉ được xử lý sau `zeek_delay_seconds` (300 giây) vì Zeek ghi log theo lô.

## 5. Kiểm tra

```bash
# đối chiếu độc lập với file trên SO (mất / trùng alert và conn.log), kèm kiểm tra audit
sudo -n -u soar /opt/soar/app/.venv/bin/python /opt/soar/app/vm5_verify.py 2026-12-01
```

## 6. Lỗi thường gặp

| Triệu chứng | Nguyên nhân / cách xử lý |
|---|---|
| báo quyền file khóa HMAC | khóa phải 0600, chủ `soar`, trong `/var/lib/soar/readonly` |
| `Host key is not trusted` | so `sudo -n -u soar ssh-keygen -l -F 10.10.1.2 -f /opt/soar/.ssh/known_hosts` với vân tay chạy trên SO |
| `Permission denied (publickey)` | `soar_reader.pub` chưa có trong `authorized_keys` của `soar-reader` trên SO |
| Có alert nhưng `zeek_conns` rỗng | dòng conn.log đã nén: chạy lại trên database mới kèm `--backfill-since` (bundle đã tạo không được dựng lại) |
| Không ra alert nào | chờ `zeek_delay_seconds`; log cũ thì thêm `--backfill-since`; xem `dlq.jsonl` |

Đường dẫn log SO đã xác minh trên lab; các mục còn lại cần xác nhận nằm trong `docs/OPEN_ITEMS.md`.
Kết quả chạy thật: `docs/BAO_CAO_CHAY_THAT.md`.
