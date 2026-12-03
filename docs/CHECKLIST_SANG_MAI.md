# Checklist sáng mai — làm đúng theo thứ tự (bạn tự chạy)

Claude **chưa** SSH vào VM nào, **chưa** đọc file bí mật, **chưa** gọi Gemini hay Telegram thật. Mọi thứ mới chạy
trên fixture trong WSL. Gặp bước không đạt thì dừng ở đó.

## 0. Chuẩn bị

- [ ] Chụp **snapshot VM5** trong VMware.
- [ ] Chọn tên model Gemini trong tài khoản của bạn (Claude không đoán tên).
- [ ] Mở bot trên Telegram, bấm **Start**, gửi một tin bất kỳ (để bước 1 thấy ID của bạn).

## 1. Lấy Telegram user ID (trên máy bạn có Internet, không phải VM5)

```bash
read -rs T; curl -s "https://api.telegram.org/bot$T/getUpdates"; unset T
```

Tìm `"from":{"id":<số>` và `"chat":{"id":<số>,"type":"private"}`. Không dán output hay URL có token vào chat.
Làm bước này **trước** khi dịch vụ chạy (dịch vụ sẽ nhận mất các update).

## 2. Chép code mới sang VM5 (WSL, thư mục dự án)

```bash
tar --exclude=__pycache__ -cf - soar config scripts docs/spec docs/DECISIONS.md requirements.lock \
  | ssh lab-vm5-ai-soar 'rm -rf ~/soar-deploy/new && mkdir -p ~/soar-deploy/new && tar -xf - -C ~/soar-deploy/new'
```

## 3. Kiểm tra bí mật và mở egress (trên VM5)

```bash
cd ~/soar-deploy/new/scripts
sudo bash morning_vm5.sh --dry-run
```

- [ ] Mục 1 `[OK]`: `/etc/soar/secrets.env` đúng quyền, đúng hai biến `GEMINI_API_KEY`, `TELEGRAM_BOT_TOKEN`.
- [ ] Mục 2: xem các dòng sẽ thêm. Nếu báo **không nhận ra định dạng**: script không sửa gì; tự thêm hai tên miền
      theo đúng kiểu của file, hoặc gửi nội dung `egress.conf` cho Claude.
- [ ] Mục 3: ghi lại **cái gì đọc `egress.conf`**. Nếu là một systemd unit:

```bash
sudo bash morning_vm5.sh --apply-unit <tên unit>
```

  Nếu là script hay file nftables khác: chạy `sudo bash morning_vm5.sh`, rồi tự áp lại theo cách bạn đã cài,
  rồi chạy `sudo bash morning_vm5.sh` lần nữa. Nếu **không có gì** đọc file đó thì firewall phải sửa tay.
- [ ] Lần chạy cuối phải ra `KẾT QUẢ: đạt.`: hai đích mới tới được, `1.1.1.1`, `8.8.8.8`, `example.com`,
      `api.openai.com` bị chặn, `ip_forward = 0`.

## 4. Cài code và điền cấu hình (trên VM5)

Làm `scripts/install_soar_app.md` **mục 2 và 3**:

- [ ] `config/settings.yaml`: `llm_model: "<tên model Gemini>"`.
- [ ] `config/analysts.yaml`:

```yaml
language: vi
analysts:
  - {user_id: <số from.id>, chat_id: <số chat.id>, role: senior_analyst}
```

## 5. Chạy dịch vụ ở DRY-RUN

Làm `scripts/install_soar_app.md` **mục 4**.

- [ ] Log có `LLM=openai_compat:<model>; Telegram=on; analysts=1; executor=DRY-RUN`.
- [ ] Không có `telegram_delivery_failed` hay `loop_error` lặp lại.

## 6. Thử đầu-cuối với tấn công thật trên lab

- [ ] Chạy lại brute-force FTP từ Kali sang VIC; chờ khoảng 5–6 phút.
- [ ] Nhận một tin cảnh báo có `[DRY-RUN]`. Nếu đầu tin ghi "LLM không trả lời được" hoặc "LLM giả lập" thì Gemini
      chưa được dùng: xem `sudo grep triage_ /var/log/soar/audit.jsonl | tail -3` (lỗi 429, model sai, JSON bị cắt).
      JSON bị cắt thì tăng `llm_max_tokens`.
- [ ] Bấm **Bằng chứng**, **Phân tích AI**, rồi **Duyệt**: trạng thái thành `active` (DRY-RUN), 30 phút sau `rolled_back`.
- [ ] Tắt VM5 đột ngột (Power Off trong VMware) lúc còn một yêu cầu chờ duyệt, bật lại: không có yêu cầu thứ hai.
- [ ] Kiểm tra audit (mục 4 của hướng dẫn cài) ra OK.
- [ ] Ổn thì `sudo systemctl enable soar-app`.

## 7. Chặn thật (để sau, khi bạn quyết)

1. [ ] Snapshot VIC; làm `scripts/setup_vic_soar_exec.md`, thử bằng IP giả `10.10.10.250`.
2. [ ] `/etc/soar/keys/soar_exec` thuộc `soar` quyền 600; `/etc/soar/known_hosts` có host key của VIC.
3. [ ] Làm `scripts/install_soar_app.md` **mục 5** (`SOAR_EXECUTOR_LIVE=1` bằng drop-in, không ghi vào file bí mật).

## Mặc định an toàn nếu bạn dừng giữa chừng

Không điền model: LLM giả. Không điền người duyệt: không ai duyệt được. Không làm bước 7: không rule nào được áp.

## Chưa kiểm chứng (có thể phải sửa sáng mai)

- Gemini endpoint tương thích OpenAI có nhận `response_format=json_object` và `max_tokens` với model bạn chọn.
- Cách `/usr/local/sbin/vm5-egress.sh` áp `egress.conf` vào firewall (định dạng file đã biết và script đã hiểu).
- Unit systemd trên VM5, nhất là lệnh bật/tắt live bằng `systemctl edit`.
- Python 3.10.12 của VM5 (đã kiểm trên 3.10.22).
- Bật LLM thật nghĩa là tóm tắt log lab (đã che dữ liệu nhạy cảm) rời mạng lab, tới Google và Telegram.
