# Kiểm chứng UC01–UC07 trên lab cô lập (2026-12-21)

Phạm vi: Kali `10.10.10.10` → VIC `10.10.10.20` (VMnet lab, MS2 tắt). Traffic nhỏ, có giới hạn, dữ liệu lành tính, dịch vụ do mình dựng
(Kali sink 8080 / http.server 8000, vsftpd + DVWA sẵn trên VIC). Không malware, không đích ngoài lab. SOAR luôn **DRY-RUN**.
Giờ = UTC. Nguồn số liệu: `/var/log/soar/audit.jsonl` (chuỗi hash), bảng `bundles` trong `soar.db`, SFTP chỉ-đọc `soar-reader` vào SO.

## Kết luận nhanh

| UC | Kết quả | Phát hiện (SO / SOAR) | AI | Telegram | Nút |
|---|---|---|---|---|---|
| UC01 quét cổng | **PASS** (sau khi bổ sung heuristic) | SO **không** có alert (nmap -sS không khớp rule ET); Zeek conn 1024 bản ghi REJ/RSTO. Thêm heuristic `port_scan` | `recon`, action none | gửi 06:48:41 | không (không có policy, đúng thiết kế) |
| UC02 brute-force FTP | **PASS** (dùng lại 06:12 + kiểm tra sẵn sàng) | Suricata sid 2002383 ×8; bundle có `pcap_excerpt` | `brute-force-ftp`, action none lần này | gửi 06:18:04 | có khi AI đề xuất + sid 2002383 (đã chứng minh LIVE 2026-12-18/19) |
| UC03 lạm dụng FTP | **PASS** (heuristic mới `ftp_xfer`) | SO không có alert; Zeek `ftp.log` STOR/RETR 226. | `ftp-abuse` + 1 trích dẫn KB | gửi 07:09:19 | không |
| UC04 SQLi DVWA | **PASS** (heuristic mới `http_sqli`) | ET **không** bắt `UNION SELECT`; Zeek `http.log` có URI | `sqli` + 1 trích dẫn KB | gửi 07:07:55 | không |
| UC05 SYN flood | **PASS** (đường nút tới Từ chối; xem lưu ý) | Zeek conn_s0: 16 030 phiên, heuristic `conn_s0` | `dos` + `propose_contain_ip` qua **fallback rule** (LLM 429), policy PCY-CONTAIN-DOS khớp | gửi 07:24:52 | ACT-20261221-fd4e60a7; bạn bấm ⛔ Từ chối 07:35 → `rejected` |
| UC06 POST exfil | **PASS có lưu ý AI** (heuristic mới `http_post`) | Suricata chỉ có `ET INFO Python BaseHTTP ServerBanner` (nhiễu); heuristic bắt 3 POST ≥1 KB | `unknown` (thận trọng, đúng spec: cần PCAP) | gửi 07:11:07 | không |
| UC07 beacon/C2 | **PASS** (heuristic mới `beacon`; lỗi trùng alert đã sửa) | Suricata: `ET HUNTING Generic .bin download from Dotted Quad` (2018752) + banner; Zeek conn chu kỳ 20 s | `c2` (2 lần), 2 lần fallback | gửi 07:20:30 | không |

PASS nghĩa là: traffic có thật → có log/alert thật trên SO → bundle có bằng chứng và cờ `available` → triage → Telegram **đã giao** (audit `telegram_delivered`) → dọn xong.
Không UC nào dựa vào fixture. Chưa có nhãn người, điểm số, giá token (việc của bạn trong `data/eval/final-20261221`).

## Heuristic mới (SOAR phía VM5; SO không cấp được sudo nên **không** sửa rule Suricata)

`soar/integration/heuristics.py` (+ `scan_*` trong `config/settings.yaml`), mỗi luật có test dương **và** đối chứng lành tính
(`tests/unit/test_heuristics_port_scan.py`, 7 test):

| Luật | Điều kiện | Đối chứng lành tính (không được báo) |
|---|---|---|
| `port_scan` | ≥20 cổng đích **khác nhau** bị REJ/S0/RSTO/RSTOS0 từ 1 nguồn tới 1 đích trong 30 s | web SF; 500 REJ cùng 1 cổng; 19 cổng; cổng rải >30 s |
| `ftp_xfer` | ≥3 lệnh STOR/RETR/APPE/DELE trả 2xx trong 60 s | LIST ×10; RETR 550 ×10; 2 transfer |
| `http_sqli` | URI (giải mã URL) có `union select`, `or 1=1`, `information_schema`, `sleep(n)`, `;drop table` | `id=1`; tìm kiếm chứa "select a union rep" |
| `http_post` | ≥3 POST có `request_body_len` ≥1024 trong 60 s | 20 POST 200 B; chỉ 2 POST lớn |
| `beacon` | ≥6 kết nối SF nhỏ (≤2 KB) cùng đích:cổng, khoảng cách TB ≥5 s, CV ≤0.2, im lặng ≥ `late_window` | khoảng cách bất thường; <6 lần; burst 0.2 s; thân lớn |

Đối chứng thật trên lab: curl/GET `id=1` bình thường, LIST+1 STOR+1 RETR, 6 POST 18 B, 3 curl liên tiếp, 30 SYN (<100) **không** sinh alert heuristic.
Policy/HITL/bằng chứng giữ nguyên: các luật mới chỉ tạo alert; không luật nào có policy ⇒ không có nút, không thực thi.

## Lệnh chạy lại (Kali = `lab-kali`, VIC = `lab-ubuntu22`)

```bash
# UC01  (đối chứng: curl http://10.10.10.20/ trước)
sudo nmap -sS -p 1-1024 -T4 --max-retries 1 10.10.10.20
# UC03  VIC cần tài khoản FTP hợp lệ tạm (tạo rồi xoá: useradd -s /bin/rbash uc03tmp; userdel -r uc03tmp). Python ftplib: STOR×2 + RETR×3
# UC04  đăng nhập DVWA (admin/password, security=low) rồi
curl -b $JAR -G http://10.10.10.20/DVWA/vulnerabilities/sqli/ --data-urlencode "id=1' UNION SELECT NULL,NULL-- -" --data-urlencode Submit=Submit
# UC05  PHẢI nhắm cổng im lặng, xem lưu ý. Trên VIC: sudo iptables -I INPUT 1 -i ens38 -s 10.10.10.10 -p tcp --dport 9999 -m comment --comment UC05-TEST -j DROP
sudo hping3 -S -p 9999 -i u500 -c 16000 10.10.10.20     # xong: iptables -D INPUT ... (cùng tham số)
# UC06  Kali: python3 -I sink (10.10.10.10:8080, chỉ đếm Content-Length); VIC: 3× curl -X POST --data-binary @- (4 KB chữ A base64)
# UC07  Kali: python3 -m http.server 8000 --bind 10.10.10.10; VIC: vòng 10× curl http://10.10.10.10:8000/beacon; sleep 20
```

Xem kết quả: SO SFTP chỉ-đọc (`peek`), audit `bundle_built` → `triage_ok|triage_fallback` → `telegram_delivered`.

## Phát hiện quan trọng (phải biết trước khi quay)

1. **UC05 theo runbook cũ không chạy được**: `hping3 -p 21` vào cổng đang mở cho trạng thái Zeek `RSTO` (kernel Kali gửi RST), không phải `S0`; policy DoS đòi `conn_states.S0 ≥ 100`. Chạy vào cổng im lặng (DROP tạm trên VIC) mới ra S0. Lần chạy `-p 21` cũng sinh alert `ftp_conn` (16 000 phiên): AI/fallback đề xuất chặn nhưng policy **từ chối** (`sid eq 2002383` sai) — đúng fail-closed.
2. **Độ trễ heuristic ≈ cửa sổ + `late_window_seconds` (600 s) + trễ Zeek** ⇒ alert tới Telegram sau ~12–16 phút (Suricata ~6 phút). Quay phải cắt/ghép hoặc đợi.
3. **Nhiễu Suricata**: mọi `curl` từ Kali/VIC bắn `ET HUNTING curl User-Agent to Dotted Quad` (2034567); python http.server bắn `ET INFO Python …ServerBanner` mỗi kết nối. ~28 tin Telegram nhiễu + ~20 triage dính LLM 429 (TPM 8000) → fallback `unknown`. Đây là hành vi thật, chưa gộp theo signature. Muốn quay sạch: dùng client không phải curl, hoặc tắt rule nhiễu ở SO (cần quyền root SO của bạn).
4. **Trùng alert beacon** (4 alert cho 1 chuỗi) do dọn bảng sự kiện giữa các lần flush → đã sửa (tiêu thụ chuỗi sau khi báo) + test hồi quy. Chạy lại live: xem mục UC07.
5. **SO**: tài khoản `admin` không có sudo không mật khẩu ⇒ không quản lý được rule Suricata. Không nới bảo vệ SO. Muốn thêm rule ET/Suricata (nmap scan, SQLi UNION) bạn phải tự cài trên SO; heuristic SOAR là phương án thay thế đã triển khai.
6. UC02 `labuser` **không tồn tại** trên VIC (hydra chỉ sinh 530 — vẫn đúng cho UC02). UC03 cần tài khoản thật, nên đã tạo tài khoản tạm `uc03tmp` (mật khẩu ngẫu nhiên, không lưu trong repo) và **đã xoá**.

## Chi tiết từng UC (bundle id rút gọn 8 ký tự cuối)

- **UC01** — nmap 06:38:25 (1024 cổng, 0.93 s). Đối chứng 06:33:10 `curl /` ⇒ chỉ ET 2034567, label `unknown`. Heuristic `heuristic:port_scan:CXKQdpg8UODNOyvN6`; bundle `e455c8e2` 06:48:37: `zeek_conn_summary` (available, 1024, không cắt) + `pcap_excerpt` (available, truncated). Triage `recon`, 2958→1457 token, 0 trích dẫn (KB chưa có mục recon). Telegram 06:48:41. Không dọn gì thêm.
- **UC02** — hydra 40 mật khẩu sai 06:12:08–06:12:47; Suricata sid 2002383 ×8 (06:12:22–06:12:46); bundle 06:17:58 (8 alert gộp); `triage_ok` action none 06:18:03; Telegram 06:18:04. Sẵn sàng: VIC `soar_contain.sh` có mặt, 0 rule `SOAR-ACT`, vsftpd active, VM5 DRY-RUN không drop-in. Chuỗi LIVE duyệt→chặn→restart→tự gỡ đã có chứng cứ ACT-20261218-4f316d09. Lưu ý: bundle chỉ-heuristic (không sid) bị policy từ chối.
- **UC03** — đối chứng 06:57:06 (LIST + 1 STOR + 1 RETR) không alert; tấn công 06:58:23 (2 STOR + 3 RETR + LIST). Heuristic `ftp_xfer`; bundle `65cc0121` 07:09:11: `zeek_ftp_log` 16 dòng available, `zeek_conn_summary` 2, pcap truncated. `ftp-abuse`, trích dẫn `docs/spec/02…#L568-L572`. Telegram 07:09:19. SO: không alert Suricata cho FTP.
- **UC04** — 06:56:03 login + `id=1` + tìm "select a union rep" (đối chứng, không alert heuristic); 06:56:23 `UNION SELECT NULL,NULL`. Suricata chỉ có curl-UA. Bundle `e5ce2071` 07:07:26 (`zeek_http_log` 7, conn 7, pcap truncated). `sqli`, 1 trích dẫn. Telegram 07:07:55.
- **UC05** — đối chứng 30 SYN 07:13:52 (<100, không alert); flood 16 000 SYN cổng 9999 07:14:27–07:14:41 (DROP tạm trên VIC, đã gỡ: 0 rule `UC05-TEST`/`SOAR-ACT`). Bundle `2d4345f7` 07:24:32 (`zeek_conn_summary` 16 030 truncated, `zeek_conn_log` 16 030 truncated, pcap truncated). **LLM bị 429 TPM ⇒ `triage_fallback`** (rule `dos`, `propose_contain_ip`, 2 trích dẫn). Policy PCY-CONTAIN-DOS khớp → `ACT-20261221-fd4e60a7` pending (dry_run=1, hạn duyệt 07:39:43Z, hành động tối đa 15 phút). Telegram 07:24:52 có nút; bạn bấm **⛔ Từ chối** 07:35 → state `rejected`, approver = analyst. Không có rule iptables nào. LLM thật cho UC05 đã đạt 4/4 ngày 12-19 (xem báo cáo 12-19), lần này là đường fallback. Alert thứ hai (cùng flood, cửa sổ 07:14:30) không tạo action thứ hai.
- **UC06** — Kali sink 10.10.10.10:8080; đối chứng 06:58:40 6 POST 18 B (không alert heuristic); 07:00:03 3 POST 4053 B. Bundle `455db6d0` 07:11:02 (`zeek_http_log` 9, conn 9, pcap truncated). Heuristic `http_post`; AI `unknown`, 0 trích dẫn (không khẳng định exfil khi chưa giải mã PCAP — khớp spec). Telegram 07:11:07. Sink đã tắt, file xoá.
- **UC07** — Kali http.server 8000 (file nhị phân 64 KB ngẫu nhiên, SHA-256 hai phía khớp `294410ed27d7f28c…`); đối chứng 3 curl liên tiếp; beacon 10× cách 20 s 07:01:29–07:04:49. Suricata 2018752 + banner; heuristic `beacon` ban đầu bắn 4 lần (7/8/9/11 sự kiện, bundle 07:20:20…07:22:30; 2 `c2`, 2 fallback). Sau sửa lỗi: xem "Chạy lại UC07".

## Chạy lại UC07 sau sửa lỗi

8 beacon cách 20 s, 07:38:46–07:41:26 (Kali http.server 8000, đã tắt). Kết quả: **đúng 1 alert** (bundle `6ea75e13`, 07:51:12) thay vì 4 ⇒ lỗi trùng đã hết.
Giới hạn còn lại: cửa sổ bằng chứng là `evidence_after_seconds: 60` tính từ beacon đầu nên bundle chỉ thấy 3 phiên (lần đầu 7–11). AI ở lần này là `triage_fallback` vì **Groq hết hạn mức ngày**
(`tokens per day (TPD): Limit 200000, Used 199844`) — không phải lỗi mạng; reset sau ~24 h từ lúc dùng, không thử lại dồn dập. Telegram vẫn giao 07:51:17.

## Trạng thái cuối

VM5 `soar-app` active, `executor_live:false`, không drop-in. VIC: 0 rule `SOAR-ACT`/`UC05-TEST`, tài khoản `uc03tmp` đã xoá, vsftpd/DVWA giữ nguyên. Kali: không còn tiến trình 8000/8080, không còn `/tmp/uc0*`, `/tmp/ftp-sai.txt`.
Groq TPD đã cạn lúc ~07:50Z: muốn quay có LLM thật phải đợi reset (kiểm tra bằng 1 request) — đừng chạy thêm đánh giá/alert dồn trước giờ quay.
Chưa chạy trong đợt này: nút ↩️ Gỡ chặn / 🧹 Đã xử lý LIVE; UC05 LIVE; nhãn/điểm người chấm.

## Sau đợt này (2026-12-24)

Sửa: chặn nhiễu trước LLM (trước đó không có tác dụng), beacon sau lần tải lệch nhịp, cửa sổ bằng chứng beacon, thêm `files.log`. Chưa chạy lại 7 UC. Chi tiết: `FINAL_RECORDING_READINESS.md`.
