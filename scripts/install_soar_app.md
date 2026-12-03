# Cài và gỡ dịch vụ `soar-app` trên VM5 (BẠN chạy, cần sudo)

Claude chưa chạy lệnh nào dưới đây. Unit chưa được thử trên VM5.

Dịch vụ chạy `python -m soar.app`: đọc log SO → triage → Telegram → policy → executor → reconciler.
**Executor mặc định DRY-RUN**: không rule nào được áp trên VIC.

## 1. Chép code mới sang VM5

Trong WSL, thư mục dự án (không cần sudo; không có bí mật nào trong gói):

```bash
tar --exclude=__pycache__ --exclude=config/analysts.yaml -cf - soar config scripts docs/spec docs/DECISIONS.md requirements.lock \
  | ssh lab-vm5-ai-soar 'rm -rf ~/soar-deploy/new && mkdir -p ~/soar-deploy/new && tar -xf - -C ~/soar-deploy/new'
```

Không cần wheel mới: dùng lại `/opt/soar/app/.venv` đã cài. Sau bước 2, thư mục code thuộc `root`, nên từ giờ cập nhật
theo file này (lệnh `sudo -u soar tar` trong `deploy_vm5.md` bước 2 sẽ không ghi được nữa).

## 2. Đặt vào /opt/soar/app (trên VM5)

Nên chụp snapshot VM5 trước.

```bash
sudo systemctl stop soar-app 2>/dev/null || true
# giữ lại cấu hình bạn đã sửa trên VM5 (nếu có)
[ -d /opt/soar/app/config ] && sudo cp -a /opt/soar/app/config ~/soar-config.bak-$(date +%Y%m%d-%H%M%S)
cd ~/soar-deploy/new
sudo cp -r soar config scripts docs requirements.lock /opt/soar/app/
# dịch vụ chỉ được ĐỌC code và cấu hình (nhất là danh sách người duyệt)
sudo chown -R root:soar /opt/soar/app/soar /opt/soar/app/config /opt/soar/app/docs /opt/soar/app/scripts
sudo chmod -R u=rwX,g=rX,o= /opt/soar/app/soar /opt/soar/app/config /opt/soar/app/docs /opt/soar/app/scripts
sudo chown -R root:soar /opt/soar/app/.venv && sudo chmod -R u=rwX,g=rX,o= /opt/soar/app/.venv
sudo chown root:soar /opt/soar/app /opt/soar && sudo chmod 750 /opt/soar/app /opt/soar
sudo install -d -o soar -g soar -m 750 /var/lib/soar/app /var/log/soar
```

## 3. Điền cấu hình (trên VM5)

```bash
sudoedit /opt/soar/app/config/settings.yaml      # llm_model: "<tên model Gemini của bạn>"
sudoedit /opt/soar/app/config/analysts.yaml      # user_id, chat_id, role: senior_analyst
```

Sau `sudoedit`, kiểm tra quyền vẫn là `root:soar`. Mỗi người duyệt phải bấm **Start** với bot một lần,
nếu không Telegram không cho bot nhắn trước.

## 4. Cài unit và chạy

```bash
sudo install -o root -g root -m 644 /opt/soar/app/scripts/soar-app.service /etc/systemd/system/soar-app.service
sudo systemd-analyze verify /etc/systemd/system/soar-app.service
sudo systemctl daemon-reload
sudo systemctl start soar-app
sudo journalctl -u soar-app -n 30 --no-pager
```

Dòng đầu phải có: `LLM=openai_compat:<model>; Telegram=on; analysts=1; executor=DRY-RUN`.

| Thấy | Nghĩa là |
|---|---|
| `LLM=FakeLLM (llm_model chưa được điền)` | chưa sửa `llm_model` |
| `CHẾ ĐỘ DỌN DẸP (thiếu ... / ... sai dạng)` | file bí mật thiếu hoặc hỏng, xem "Chế độ dọn dẹp" bên dưới |
| `telegram_delivery_failed ... chat not found` | người duyệt chưa bấm Start, hoặc `chat_id` sai |
| `loop_error loop=ingest` | không đọc được SO (mạng, key, known_hosts) |

Ổn thì cho chạy cùng máy: `sudo systemctl enable soar-app`.

Alert cũ hơn 6 giờ chỉ ghi audit. Muốn thấy tin duyệt: chạy lại tấn công trên Kali **sau** khi dịch vụ đã chạy;
alert được xử lý sau khoảng 5 phút (`zeek_delay_seconds`).

Kiểm tra audit (trên VM5):

```bash
sudo -u soar sh -c 'cd /opt/soar/app && .venv/bin/python -m soar.common.audit verify /var/log/soar/audit.jsonl'
```

### Chế độ dọn dẹp

Khi thiếu hoặc hỏng `TELEGRAM_BOT_TOKEN` / `GEMINI_API_KEY` (kể cả mất cả file), dịch vụ vẫn khởi động nhưng:

- **Làm:** gỡ rule `SOAR-*` đã quá hạn (cần `SOAR_EXECUTOR_LIVE=1` như bình thường); mọi việc ghi vào audit.
- **Không:** đọc log, triage, Telegram, thực thi yêu cầu đã duyệt, áp hay gia hạn rule.
- Không có Telegram nên **không ai được báo**: xem `journalctl -u soar-app` và audit (`cleanup_mode_start`).
- Ở DRY-RUN, rule thật quá hạn được đánh dấu `needs_review` thay vì coi là đã gỡ.

Sửa file bí mật xong: `sudo systemctl restart soar-app`.

## 5. Bật chế độ chặn thật (chỉ khi bạn quyết)

Điều kiện: đã làm `setup_vic_soar_exec.md` và thử bằng IP giả; đã chạy dry-run ổn trên lab.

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
