# Cài, cập nhật và gỡ dịch vụ `soar-app` trên VM5

Lệnh gõ theo thứ tự cho lần cài hiện tại: `docs/CHECKLIST_CUOI.md`.

Dịch vụ chạy `python -m soar.app`: đọc log SO → triage → Telegram → policy → executor → reconciler.
**Executor mặc định DRY-RUN**: không rule nào được áp trên VIC.

## Chủ và quyền (từ 2026-12-04, D44 — đổi từ `soar:soar`)

| Nơi | Chủ:nhóm | Quyền |
|---|---|---|
| `/opt/soar/app` | `root:soar` | thư mục 750, file `u=rwX,g=rX,o=` — **`soar` chỉ đọc, không ghi** |
| `/etc/soar`, `/var/lib/soar`, `/var/log/soar` | giữ nguyên | không script nào đổi |

**Chủ ý (CAU_HOI 30):** trước 2026-12-04 `/opt/soar/app` là `soar:soar` nên bất kỳ ai chạy được lệnh bằng
`sudo -u soar` (kể cả Claude) đều sửa được code, policy và danh sách người duyệt của dịch vụ. Đổi `soar`
sang chỉ còn ở **nhóm** (không còn là chủ) để: (1) dịch vụ chạy bằng `soar` không bao giờ tự sửa được code
của chính nó — không chỉ nhờ `ProtectSystem=strict` như trước mà cả quyền file cũng chặn; (2) cập nhật code
**luôn cần root**, không còn cách nào qua `sudo -u soar` nữa. `scripts/user_run_vm5.sh` tự áp lại
`root:soar` mỗi lần chạy và kiểm ở bước 12 (`ls -ld /opt/soar/app`, dừng với mã lỗi khác 0 nếu sai).
`ProtectSystem=strict` và `ReadWritePaths=/var/lib/soar /var/log/soar` (đừng thêm `/opt/soar/app`) vẫn giữ
như lớp chặn thứ hai.

## 1. Chép code mới sang VM5 (trong WSL, thư mục dự án)

Chỉ gửi những gì đã commit; không có bí mật nào trong gói.

```bash
git archive --format=tar HEAD soar config scripts docs/spec docs/kb docs/DECISIONS.md requirements.lock \
  | ssh lab-vm5-ai-soar 'rm -rf ~/soar-deploy/new && mkdir -p ~/soar-deploy/new && tar -xf - -C ~/soar-deploy/new'
```

Không cần wheel mới: dùng lại `/opt/soar/app/.venv`.

## 2. Đưa vào /opt/soar/app (trên VM5, **cần root** — từ D44)

`config/analysts.yaml` trên VM5 (danh sách người duyệt) được giữ nguyên. Trước D44 bước này chạy bằng
`sudo -u soar`; từ nay `soar` không còn quyền ghi vào `/opt/soar/app` nên phải chạy bằng root.

```bash
stage=$(mktemp -d /tmp/soar-stage.XXXXXX) && cp -r ~/soar-deploy/new/. "$stage"/ && chmod -R u=rwX,go=rX "$stage"
cd /
opts="-a --delete --chown=root:soar --chmod=u=rwX,g=rX,o= --exclude=__pycache__"
for d in soar scripts docs; do sudo rsync $opts "$stage/$d/" "/opt/soar/app/$d/"; done
sudo rsync $opts --exclude=analysts.yaml "$stage/config/" /opt/soar/app/config/
sudo install -o root -g soar -m 640 "$stage/requirements.lock" /opt/soar/app/requirements.lock
rm -rf "$stage"
```

`scripts/user_run_vm5.sh` sẽ áp lại đúng chủ/quyền này ở bước 3 mỗi lần chạy, nên chạy bước 4 ngay sau đây
cũng tự sửa nếu bước trên có sai sót.

## 3. Cấu hình

`settings.yaml`: sửa trong repo rồi làm lại mục 1–2 (sửa trên VM5 sẽ bị ghi đè).
Người duyệt: `sudo -u soar nano /opt/soar/app/config/analysts.yaml` (`user_id`, `chat_id`, `role: senior_analyst`).
Mỗi người duyệt phải bấm **Start** với bot một lần.

## 4. Cài unit và chạy (cần root, một lệnh)

```bash
sudo bash ~/soar-deploy/new/scripts/user_run_vm5.sh --dry-run
sudo bash ~/soar-deploy/new/scripts/user_run_vm5.sh
```

Mỗi lần chạy, script áp lại chủ/quyền ở bảng trên, kiểm file unit, cài, `daemon-reload`, in
`systemctl show soar-app -p ProtectSystem -p ReadWritePaths`, **báo lỗi nếu `/opt/soar/app` nằm trong
`ReadWritePaths`**, rồi `enable`, `restart`, kiểm dòng khởi động, audit và log. Nó chạy từ `~/soar-deploy/new`
(từ chối chạy bản nằm trong `/opt/soar/app`) và từ chối nếu code đã cài khác bản đó.

| Thấy trong log | Nghĩa là |
|---|---|
| `LLM=FakeLLM (llm_model chưa được điền)` | chưa điền `llm_model` |
| `CHẾ ĐỘ DỌN DẸP (thiếu ... / ... sai dạng)` | file bí mật thiếu hoặc hỏng, xem "Chế độ dọn dẹp" bên dưới |
| `telegram_delivery_failed ... chat not found` | người duyệt chưa bấm Start, hoặc `chat_id` sai |
| `loop_error loop=telegram ... ConnectError` | firewall chưa cho IP mới của Telegram (làm mới mỗi 10 phút) |
| `loop_error loop=ingest` | không đọc được SO (mạng, key, known_hosts) |

Alert cũ hơn 6 giờ chỉ ghi audit. Muốn thấy tin duyệt: tấn công thử **sau** khi dịch vụ đã chạy;
alert được xử lý sau khoảng 5 phút (`zeek_delay_seconds`).

Kiểm tra audit (trên VM5):

```bash
sudo -u soar sh -c 'cd /opt/soar/app && .venv/bin/python -B -m soar.common.audit verify /var/log/soar/audit.jsonl'
```

Đang chạy dịch vụ mà muốn thử Telegram: `soar.smoke_live --telegram --service-audit /var/log/soar/audit.jsonl`
(không có `--service-audit` thì hai bên giành `getUpdates` và lỗi).

### Chế độ dọn dẹp

Khi thiếu hoặc hỏng `TELEGRAM_BOT_TOKEN` / `GEMINI_API_KEY` (kể cả mất cả file), dịch vụ vẫn khởi động nhưng:

- **Làm:** gỡ rule `SOAR-*` đã quá hạn (cần `SOAR_EXECUTOR_LIVE=1` như bình thường); mọi việc ghi vào audit.
- **Không:** đọc log, triage, Telegram, thực thi yêu cầu đã duyệt, áp hay gia hạn rule.
- Không có Telegram nên **không ai được báo**: xem `journalctl -u soar-app` và audit (`cleanup_mode_start`).
- Ở DRY-RUN, rule thật quá hạn được đánh dấu `needs_review` thay vì coi là đã gỡ.

Sửa file bí mật xong: `sudo systemctl restart soar-app`.

## 5. Bật chế độ chặn thật (chỉ khi bạn quyết)

Điều kiện: đã chạy `user_run_vic.sh` đạt trên VIC; đã chạy dry-run ổn trên lab. `user_run_vm5.sh` **từ chối** khi
có drop-in bật LIVE: muốn cài lại thì tắt LIVE trước.

```bash
sudo systemctl edit soar-app
```

Nội dung:

```ini
[Service]
UnsetEnvironment=
UnsetEnvironment=SOAR_LLM_PROVIDER SOAR_LLM_BASE_URL SOAR_LLM_API_KEY_ENV SOAR_SO_HOST SOAR_ANALYSTS_PATH
Environment=SOAR_EXECUTOR_LIVE=1
```

```bash
sudo systemctl restart soar-app && sudo journalctl -u soar-app -n 5 --no-pager   # phải thấy executor=LIVE
```

Tin duyệt gửi trước khi bật (ghi `[DRY-RUN]`) sẽ không thành chặn thật: duyệt chúng bị từ chối.

Quay về dry-run: trước hết chờ mọi rule hết hạn (hoặc gỡ theo `setup_vic_soar_exec.md` mục 8), rồi
`sudo systemctl revert soar-app && sudo systemctl restart soar-app`.

## 6. Gỡ

```bash
# 1) trên VIC: chắc chắn không còn rule SOAR (setup_vic_soar_exec.md mục 8)
# 2) trên VM5:
sudo systemctl disable --now soar-app
sudo rm -rf /etc/systemd/system/soar-app.service /etc/systemd/system/soar-app.service.d
sudo systemctl daemon-reload
```

Dữ liệu và audit vẫn ở `/var/lib/soar/app`, `/var/log/soar` (giữ làm bằng chứng; xóa tay nếu muốn).
`/etc/soar/secrets.env` không bị đụng tới.

## Giới hạn

- Chỉ chạy **một** tiến trình trên một database (có khóa file). Đừng chạy tay `soar.app` song song với dịch vụ.
- VM5 tắt thì VIC tự gỡ rule sau hạn + 2 phút (cần bản `soar_contain.sh` mới trên VIC).
- Mất điện giữa lúc áp rule: **không tự chặn lại**. Khởi động lại, dịch vụ hỏi VIC và nhắn một trong ba:
  "ĐÃ bị chặn, cần xác nhận", "CHƯA bị chặn" (đã hỏi), hoặc "KHÔNG XÁC ĐỊNH" (chưa hỏi được).
- Action ở trạng thái `needs_review` chặn việc đề xuất mới cho cùng IP; chưa có lệnh đóng nó.
- Chưa có chương trình xoay vòng file audit.
