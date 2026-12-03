# Checklist — các bước còn lại (bạn tự chạy)

Đã xong ngày 2026-12-03 (chi tiết: `BAO_CAO_VM5_THAT.md`): firewall, code mới trong `/opt/soar/app`, 361 test trên
Python 3.10.12, Gemini `gemini-3.5-flash-lite`, Telegram gửi/nhận/sửa tin, `analysts.yaml` trên VM5.
Dịch vụ `soar-app` **chưa** cài. Executor mặc định DRY-RUN.

## 1–4. Cài dịch vụ (trên VM5, cần root)

Chụp snapshot VM5 trước.

**Code trên VM5 đang cũ hơn repo** (chưa có chế độ dọn dẹp, báo cáo sau mất điện, hạn dùng trên VIC).
Chép bản mới trước: `scripts/install_soar_app.md` **mục 1 và 2** (đã loại `analysts.yaml` khỏi gói chép), rồi chạy
khối dưới đây.

```bash
cd /tmp
# dịch vụ chỉ được đọc code, cấu hình và venv
sudo sh -c 'cd /opt/soar/app && chown -R root:soar soar config docs scripts .venv && chmod -R u=rwX,g=rX,o= soar config docs scripts .venv'
sudo chown root:soar /opt/soar /opt/soar/app && sudo chmod 750 /opt/soar /opt/soar/app
sudo install -d -o soar -g soar -m 750 /var/lib/soar/app /var/log/soar
sudo install -o root -g root -m 644 /opt/soar/app/scripts/soar-app.service /etc/systemd/system/soar-app.service
sudo systemd-analyze verify /etc/systemd/system/soar-app.service
sudo systemctl daemon-reload
sudo systemctl start soar-app
sudo journalctl -u soar-app -n 30 --no-pager
```

(`sudo sh -c 'cd ...'` cần thiết vì user của bạn không vào được `/opt/soar`.)

## 5. Kiểm tra dịch vụ

- [ ] Log có `LLM=openai_compat:gemini-3.5-flash-lite; Telegram=on; analysts=1; executor=DRY-RUN`.
- [ ] Không có `telegram_delivery_failed` hay `loop_error` lặp lại. Bảng lỗi thường gặp: `scripts/install_soar_app.md` mục 4.
- [ ] Sau bước này, cập nhật code cần quyền root (Claude chỉ có `sudo -u soar` sẽ không ghi được nữa).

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

1. [ ] Snapshot VIC; làm `scripts/setup_vic_soar_exec.md`, thử bằng IP giả `10.10.10.250`, **kể cả bài thử tự gỡ
   sau hạn** ở mục 7.
2. [ ] `/etc/soar/keys/soar_exec` thuộc `soar` quyền 600; `/etc/soar/known_hosts` có host key của VIC.
3. [ ] Làm `scripts/install_soar_app.md` **mục 5** (`SOAR_EXECUTOR_LIVE=1` bằng drop-in, không ghi vào file bí mật).

## Mặc định an toàn nếu bạn dừng giữa chừng

Không điền model: LLM giả. Không điền người duyệt: không ai duyệt được. Không làm bước 7: không rule nào được áp.

## Chưa kiểm chứng

- Unit systemd chạy thật trên VM5 (mới qua `systemd-analyze verify` bằng user `soar`), nhất là bật/tắt live bằng drop-in.
- Dịch vụ đọc log SO thật rồi gửi Gemini/Telegram (smoke chỉ dùng cảnh báo giả).
- Firewall cho phép theo IP, làm mới mỗi 10 phút; IP của Gemini đổi thường xuyên nên có thể lúc được lúc không.
- Gemini quá tải (503) thì tin Telegram dùng phân tích theo luật và ghi rõ.
- Bật dịch vụ nghĩa là tóm tắt log lab (đã che dữ liệu nhạy cảm) rời mạng lab, tới Google và Telegram.
