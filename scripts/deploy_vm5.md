# Triển khai Phase 0-3 lên VM5 (offline, chỉ đọc)

Mục tiêu: trên VM5 (Ubuntu 22.04, Python 3.10, **không Internet**) chạy chuỗi
`đọc log SO → Evidence Bundle → triage (FakeLLM) → in kết quả`.
Không cần token nào. **Không thực thi hay chặn gì**: CLI này không import code thực thi,
`soar-reader` chỉ có quyền đọc, và SFTP transport không có hàm ghi/xóa.

Giá trị tự điền: `<USER>` = tài khoản SSH của bạn trên VM5. VM5 chỉ nhận SSH từ 10.10.1.1
(host Windows), nên mọi lệnh `scp`/`ssh` dưới đây chạy từ **PowerShell trên Windows**.

## 1. Chuẩn bị gói trên máy dev (đã làm sẵn, chỉ để tham khảo)

```bash
# trong WSL, thư mục dự án; cần Internet, chỉ làm trên máy dev
uv venv --seed -p 3.10 .venv310
.venv310/bin/python -m pip download -d wheels/ --only-binary=:all: \
    --python-version 3.10 --platform manylinux2014_x86_64 -r requirements.txt
.venv310/bin/python -m pip download -d wheels/ --only-binary=:all: \
    --python-version 3.10 --platform manylinux2014_x86_64 --no-deps pip   # dự phòng bước 3
```

`wheels/` hiện có 18 gói runtime + `pip` (không có pytest/ruff/mypy, không có chromadb/telegram).
Không thiếu wheel nào. `scripts/wheels.sha256` là checksum của từng file.
`wheels/` không nằm trong git (chạy lại các lệnh trên để tạo lại).

## 2. Chép sang VM5 (PowerShell trên Windows, không dùng WSL)

```powershell
cd "D:\HK3\NT534 An toàn mạng máy tính nâng cao\Đồ án\LT"
$VM5 = "<USER>@10.10.1.30"

ssh $VM5 "mkdir -p ~/soar-deploy"
scp -r soar config wheels requirements.txt requirements.lock scripts/wheels.sha256 "${VM5}:~/soar-deploy/"
```

Không cần chép `tests/`, `fixtures/`, `docs/`, `.venv*`.

## 3. Cài trên VM5 (offline)

```bash
ssh <USER>@10.10.1.30
cd ~/soar-deploy

# 3.1 kiểm tra file không bị hỏng khi chép
(cd wheels && sha256sum -c --quiet ../wheels.sha256) && echo SHA_OK

# 3.2 tạo venv
python3 --version                       # kỳ vọng 3.10.x
python3 -m venv .venv                   # cần gói python3.10-venv (Ubuntu thường có sẵn)
```

Nếu `python3 -m venv` báo thiếu `ensurepip` (không có Internet để `apt install python3.10-venv`):

```bash
python3 -m venv --without-pip .venv
PYTHONPATH=$(ls $PWD/wheels/pip-*.whl) .venv/bin/python -m pip install --no-index --find-links wheels pip   # nạp pip từ file wheel
```

```bash
# 3.3 cài phụ thuộc, không cần Internet
.venv/bin/python -m pip install --no-index --find-links wheels -r requirements.lock

# 3.4 thử nhanh
.venv/bin/python -m soar.cli_readonly --help
```

## 4. Khóa và tin cậy (một lần)

```bash
sudo mkdir -p /etc/soar/keys && sudo chown -R $USER: /etc/soar

# 4.1 khóa HMAC ký Evidence Bundle (quyền bắt buộc 0600, nếu sai chương trình từ chối chạy)
head -c 32 /dev/urandom | base64 > /etc/soar/hmac.key && chmod 0600 /etc/soar/hmac.key

# 4.2 khóa SSH đọc SO: /etc/soar/keys/soar_reader (đã có theo lab). Nếu chưa có:
#   ssh-keygen -t ed25519 -f /etc/soar/keys/soar_reader -N ""
#   rồi thêm soar_reader.pub vào ~soar-reader/.ssh/authorized_keys trên SO (10.10.1.2).
chmod 0600 /etc/soar/keys/soar_reader

# 4.3 known_hosts của SO. Chương trình BẮT BUỘC kiểm tra host key, không có chế độ tắt.
ssh-keyscan -t ed25519 10.10.1.2 > /etc/soar/known_hosts
ssh-keygen -lf /etc/soar/known_hosts
#   So vân tay ở trên với vân tay thật, chạy TRÊN SO:  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
#   Chỉ tiếp tục nếu hai vân tay giống nhau.
```

Kiểm tra quyền đọc từ VM5 (chỉ đọc):

```bash
ssh -i /etc/soar/keys/soar_reader -o UserKnownHostsFile=/etc/soar/known_hosts soar-reader@10.10.1.2 \
    'ls -l /nsm/suricata | tail -3; ls /nsm/zeek/logs/current/'
```

## 5. Chạy Integration chỉ đọc với SO thật

```bash
cd ~/soar-deploy
export SOAR_HMAC_KEY_FILE=/etc/soar/hmac.key

# chạy liên tục (Ctrl-C để dừng), mỗi 15 giây đọc log mới
.venv/bin/python -m soar.cli_readonly --config config/settings.yaml

# hoặc đọc một lần rồi thoát
.venv/bin/python -m soar.cli_readonly --config config/settings.yaml --once
```

Mỗi alert cho một dòng JSON, ví dụ:
`{"status": "ok", "label": "brute-force-ftp", "attacker_ip": "10.10.10.10", "victim_ip": "10.10.10.20",
"proposed_action": "propose_contain_ip", "block_src_ip": "10.10.10.10", "executed": false, ...}`.
`executed` luôn là `false`: đây chỉ là **đề xuất**, không có gì được áp dụng.

Lưu ý khi thử UC02:
- Bundle chỉ được đóng sau `zeek_delay_seconds` (mặc định 300 giây) vì Zeek ghi log theo lô, nên với
  `--once` ngay sau khi tấn công sẽ chưa thấy gì. Hoặc chạy chế độ liên tục và đợi ~5 phút, hoặc thêm
  `--no-delay` cho buổi demo (bằng chứng có thể chưa đủ, `direction` có thể chưa được Zeek xác nhận).
- `start_from: oldest` làm lần chạy đầu đọc toàn bộ log hiện có; đổi thành `live_end` trong
  `config/settings.yaml` nếu chỉ muốn đọc từ bây giờ.
- Dữ liệu sinh ra nằm trong `~/soar-deploy/data/` (`soar.db`, `audit.jsonl`, `dlq.jsonl`).

Kiểm tra audit log không bị sửa:

```bash
.venv/bin/python -m soar.common.audit verify data/audit.jsonl    # in OK hoặc FAIL
```

## 6. Lỗi thường gặp

| Triệu chứng | Nguyên nhân / cách xử lý |
|---|---|
| `could not load HMAC key` hoặc báo quyền file | `chmod 0600 /etc/soar/hmac.key` và đặt `SOAR_HMAC_KEY_FILE` |
| `Host key is not trusted` / lỗi known_hosts | Làm lại bước 4.3, kiểm tra IP SO là 10.10.1.2 |
| `Permission denied (publickey)` | Chưa thêm `soar_reader.pub` vào `authorized_keys` của `soar-reader` trên SO |
| Không ra alert nào | Chờ `zeek_delay_seconds`; kiểm tra `ls /nsm/suricata` có `eve-*.json` mới; xem `data/dlq.jsonl` |
| `ModuleNotFoundError` | Chạy từ thư mục `~/soar-deploy` bằng `.venv/bin/python -m ...` |

## 7. Ghi chú phiên bản

Test trên dev chạy với Python 3.10.22 (và 3.14); VM5 có 3.10.12. Cùng nhánh 3.10, chỉ khác bản vá.
Đường dẫn log SO đã xác minh trên lab (xem `.orca/drops/BUILD_PROMPT_AI_SOAR copy.md`);
các mục còn lại cần xác nhận nằm trong `docs/OPEN_ITEMS.md`.
