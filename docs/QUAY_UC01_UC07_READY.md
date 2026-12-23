# Sẵn sàng quay UC01–UC07 (cập nhật 2026-12-21)

> **Đã thay thế (2026-12-24):** dùng `docs/FINAL_RECORDING_READINESS.md`. Bản chặn nhiễu mô tả trước ngày này không có tác dụng trên VM5 (sửa ở `2a0dcec`).

**Kết luận trung thực:** phần kỹ thuật đã triển khai và kiểm bằng test tổng hợp; **hạn mức LLM chưa đủ để quay ngay** (Groq token/ngày gần cạn, xem §4). Đừng bắt đầu quay có AI thật trước giờ ở §4.

## 1. Đã đổi để bớt nhiễu / tiết kiệm hạn mức (đều cấu hình được, không đụng SO)

| Việc | Cách làm | Đảo ngược |
|---|---|---|
| Chặn nhiễu trước LLM | `noise_suppress` (`config/settings.yaml`): đúng SID **2034567** (curl UA), **2034635/2034636** (banner Python), chỉ khi **cả src và dst thuộc `lab_cidr`**. Mỗi alert bị chặn ghi audit `alert_suppressed` (sid, IP, lý do, `count_for_sid`); log gốc trên SO còn nguyên | `noise_suppress: []` + sync + restart (§6) |
| Vẫn báo (đã test đối chứng) | 2002383 (UC02), **2018752 (UC07 tải .bin)**, mọi heuristic Zeek (UC01/03/04/05/06/07), cùng SID nhưng đích ngoài lab, SID lân cận | — |
| Giãn nhịp gọi LLM | `llm_min_interval_seconds: 60` (TPM 8000 ≈ 1 alert/45 s) | đặt `0` |
| 429 không dồn dập | 429 ⇒ nghỉ đúng `Retry-After` (tối đa 6 h), alert trong lúc nghỉ đi thẳng sang luật dự phòng, **không gọi HTTP**; sau hạn nghỉ chỉ thăm dò 1 request; không repair/retry thêm khi 429 | — |
| Chỉ rõ nguồn phân tích | Tin Telegram có dòng **🤖 Nguồn phân tích: LLM** hoặc **⚠️ … LUẬT dự phòng (rule-based), KHÔNG phải LLM** | — |

Bằng chứng: `tests/unit/test_noise_and_quota.py` (6 test) + 231 test đơn vị đạt, ruff/mypy --strict sạch. **Chưa chạy lại 7 UC trực tiếp** (theo yêu cầu, tránh tốn token), nên hiệu quả giảm nhiễu trên traffic thật chưa đo.

## 2. Preflight (làm đúng thứ tự, ~5 phút)

1. Mạng: trên VM5/VIC `ip neigh show 192.168.17.2` phải `REACHABLE` (không `FAILED`). Nếu `FAILED`: NAT VMnet8 treo ⇒ trên Windows (Admin) restart **VMware NAT Service** và **VMware DHCP Service** (`data/orca/fix_nat.ps1`), rồi kiểm DNS + HTTPS Groq/Telegram từ VM5. Đây là lỗi mạng, **không phải hạn mức**.
2. VM5: `systemctl is-active soar-app` = active; `journalctl -u soar-app | grep executor=` = `DRY-RUN`; không có `/etc/systemd/system/soar-app.service.d`.
3. VIC: `sudo iptables -S | grep -c -E "SOAR-ACT|UC05"` = 0; vsftpd + apache2 active. Kali: không còn `:8000/:8080`, không còn `/tmp/uc0*`.
4. Hạn mức: `sudo -u soar /opt/soar/app/.venv/bin/python -B /opt/soar/app/scripts/check_groq_quota.py` (1 request ~90 token). Đọc `remaining-requests` (RPD). Header **không** cho TPD ⇒ xem §4.

## 3. Thứ tự quay và thời gian chờ (đã đo 2026-12-21)

Cách nhau ≥3 phút. Chi tiết lệnh: `docs/UC01_UC07_LAB_VALIDATION.md`. "Chờ" = từ lúc traffic xong đến lúc Telegram tới.

| # | UC | Chờ | Ghi chú |
|---|---|---|---|
| 1 | UC02 hydra | ~6 phút (Suricata) | nút Duyệt chỉ khi AI đề xuất + sid 2002383 (~50% lần) |
| 2 | UC01 nmap | ~10–12 | không nút |
| 3 | UC03 FTP | ~11 | tạo `uc03tmp` rồi **xoá** sau khi bundle tới |
| 4 | UC04 DVWA | ~11 | không nút |
| 5 | UC06 POST | ~11 | AI hay trả `unknown` (cần PCAP) — đúng spec |
| 6 | UC07 | .bin ~6; beacon ~14–16 sau beacon cuối | tín hiệu thật: 2018752 + heuristic `beacon` (không bị chặn) |
| 7 | UC05 flood cổng 9999 (DROP tạm trên VIC) | ~10 | **làm cuối, khi bạn sẵn sàng bấm**: có nút ✅ Duyệt / ⛔ Từ chối, hạn duyệt **15 phút** kể từ lúc tin tới |

Tổng ≈ 40–45 phút. Dọn: gỡ DROP `UC05-TEST`, xoá `uc03tmp`, tắt sink/http.server.

## 4. Hạn mức: không hứa đủ

- Groq `openai/gpt-oss-20b` free: RPD 100 (còn 64 lúc 08:22Z, reset sau ~8h38m), TPM 8000, **TPD 200 000 (cạn 07:50Z hôm nay, `Used 199844`)**.
- Ước tính từ log của mình (không có số liệu chính thức từ Groq): TPD tính cuốn chiếu 24 h; token tiêu ngày 12-21 ≈ 70 k (05 h) + 61 k (06 h) + 86 k (07 h). Chúng "rời cửa sổ" từ **12-22 05:00Z** (12:00 giờ VN). Từ ~**06:30Z (13:30 VN) còn ≈130 k** (ước tính), từ ~08:00Z gần đầy.
- Nhu cầu bảy UC sau khi chặn nhiễu ≈ 8–10 lần gọi × 4,5–6 k ≈ **40–60 k token** — vừa trong 130 k nếu ước tính đúng. Nếu sai, 429 sẽ lộ ngay `Used/Limit` trong audit.
- Kết quả preflight hôm nay: request 88 token thành công ⇒ chưa chứng minh còn đủ 6 k cho một alert thật.

**Khi tin Telegram ghi "LUẬT dự phòng" hoặc audit có `triage_fallback` + `hết hạn mức`:** DỪNG sinh traffic mới. Đừng chạy lại UC. Chờ đúng thời gian trong thông báo (`Retry-After`/giờ reset), kiểm lại bằng `check_groq_quota.py`. Dùng video có chữ "LUẬT dự phòng" như minh chứng fallback, không nói đó là LLM.
Nhận biết AI thật: Telegram `🤖 Nguồn phân tích: LLM`; audit `triage_ok` (có `usage` token); fallback = `triage_fallback` + `warnings: llm_unavailable…`.

## 5. Trạng thái triển khai lúc viết

VM5 `soar-app` active (bản có suppression/pacing/quota), `executor=DRY-RUN`, không drop-in, 0 pending alert/action. VIC: 0 rule SOAR/UC05, `uc03tmp` đã xoá. Kali sạch. Chưa kiểm LIVE lại (không cần để quay DRY-RUN).

## 6. Bật lại tất cả alert (đảo suppression)

Sửa `config/settings.yaml`: `noise_suppress: []` (và `llm_min_interval_seconds: 0` nếu muốn bỏ giãn nhịp), rồi trên máy dev: rsync tới `~/soar-deploy/new` trên VM5, `sudo bash ~/soar-deploy/new/scripts/user_sync_vm5.sh && sudo bash ~/soar-deploy/new/scripts/user_run_vm5.sh` (lệnh đã dùng hôm nay). Alert đã chặn vẫn tra được ở audit `alert_suppressed` và log SO.
