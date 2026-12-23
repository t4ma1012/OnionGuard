# Runbook quay use case (lập 2026-12-19) — đã kiểm vs chưa kiểm

> **Đã thay thế (2026-12-24):** dùng `docs/FINAL_RECORDING_READINESS.md`. Bản chặn nhiễu mô tả trước ngày này không có tác dụng trên VM5 (sửa ở `2a0dcec`).

Lệnh chi tiết từng UC: `docs/HUONG_DAN_QUAY_USECASE.md`. File này chỉ ghi **trạng thái thật** và điều kiện trước khi quay.
Chạy trên Kali (`ssh lab-kali`), nạn nhân VIC `10.10.10.20`. VM5 phải ở **DRY-RUN** khi quay (trừ khi quay cảnh chặn thật, xem UC02).

## Điều kiện trước khi quay (kỹ thuật)

| Mục | Trạng thái | Ghi chú |
|---|---|---|
| Mạng lab, DNS, Telegram + Groq từ VM5 | **Đã kiểm 2026-12-19** | NAT VMnet8 hết treo |
| VM5 chạy bản mới (ngân sách prompt), DRY-RUN, audit hợp lệ | **Đã kiểm** | `user_run_vm5.sh` đạt 01:01 |
| Alert thật → bundle + PCAP → Telegram | **Đã kiểm** (UC02, 3 đợt) | trễ alert→Telegram ≈ 5–8 phút (300 s chờ Zeek + 120 s gộp) |
| LLM+RAG thật | **Đã kiểm 2026-12-21** | Hạn mức ngày Groq đã giải phóng; bộ cuối 19/20 lượt LLM ok. Vẫn giới hạn 8000 token/phút: không bắn hai alert sát nhau (mỗi alert ≈ 6k token). NAT VMnet8 có thể treo lại sau khi máy nghỉ: nếu VM mất Internet, restart `VMware NAT Service` + `VMnetDHCP` |
| Duyệt → chặn LIVE thật → tự gỡ | xem mục "Kết quả test LIVE" trong `BAO_CAO_LAB_2026-12-18.md` | phụ thuộc người bấm |

## Từng UC

| UC | Lệnh (Kali) | Có alert/Telegram? | Trạng thái |
|---|---|---|---|
| UC02 brute-force FTP | `seq -f 'sai%g' 1 40 > /tmp/ftp-sai.txt; hydra -l labuser -P /tmp/ftp-sai.txt -t 4 ftp://10.10.10.20` | Có (Suricata sid 2002383, ~8 alert gộp 1). AI ra `propose_contain_ip` khoảng nửa số lần; có nút khi policy khớp | **Đã chạy thật 5 lần**. Hai bundle đầu không ra nút (AI chọn `none` / bundle heuristic Zeek không có sid → policy từ chối đúng thiết kế). Lúc nào cũng có thể ra tin không nút: báo trước trong video |
| UC05 DoS | Trên VIC: `sudo iptables -I INPUT 1 -i ens38 -s 10.10.10.10 -p tcp --dport 9999 -m comment --comment UC05-TEST -j DROP`; Kali: `sudo hping3 -S -p 9999 -i u500 -c 16000 10.10.10.20`; xong gỡ rule (`-D`). **Không dùng `-p 21`** (Zeek ra RSTO, không phải S0) | Heuristic `conn_s0` (≥100 S0/10 s) | **Đã chạy thật 2026-12-21 07:14Z**: bundle 16 030 phiên, `dos` + `propose_contain_ip`, ACT-20261221-fd4e60a7, bạn bấm Từ chối OK. Alert tới Telegram sau ~10 phút |
| UC01 quét cổng | `sudo nmap -sS -p 1-1024 -T4 --max-retries 1 10.10.10.20` | Heuristic `port_scan` (≥20 cổng khác nhau bị REJ/S0/RSTO trong 30 s); SO không có rule | **PASS 2026-12-21** (`recon`, không nút), tới Telegram ~10 phút |
| UC03 lạm dụng FTP | tài khoản FTP hợp lệ tạm, 2 STOR + 3 RETR | Heuristic `ftp_xfer` (≥3 transfer 2xx/60 s) | **PASS** (`ftp-abuse`, không nút), ~11 phút |
| UC04 SQLi | DVWA `UNION SELECT` bằng curl (xem `UC01_UC07_LAB_VALIDATION.md`) | Heuristic `http_sqli` (ET không bắt) | **PASS** (`sqli`, không nút), ~11 phút |
| UC06 POST exfil | Kali sink 8080 + 3 POST 4 KB từ VIC | Heuristic `http_post` (≥3 POST ≥1 KB/60 s) + ET INFO banner (nhiễu) | **PASS**, AI `unknown` (cần PCAP), không nút, ~11 phút |
| UC07 beacon | Kali http.server 8000 + 8–10 curl cách 20 s từ VIC | Heuristic `beacon` + ET 2018752 | **PASS**, `c2` khi LLM sống, không nút, ~14–16 phút |

Mọi `curl` bắn thêm `ET HUNTING curl User-Agent to Dotted Quad` và python http.server bắn banner ET: nhiều tin Telegram nhiễu + 429 Groq. Chạy UC cách nhau ≥3 phút, bật hạn mức LLM trước. Chi tiết, lệnh, đối chứng: `docs/UC01_UC07_LAB_VALIDATION.md`.

Quy tắc nút: chỉ UC02/UC05 có thể có nút (khi `action != none` và policy khớp). Người bấm Duyệt luôn là bạn; hạn duyệt 15 phút; **báo trước giờ bấm** (tin tới trễ ~6–8 phút sau traffic).

## Dọn dẹp sau mỗi lần quay

- DRY-RUN: không có gì để dọn trên VIC. Kiểm: `ssh lab-ubuntu22 'sudo /usr/local/sbin/soar_contain.sh list'` phải rỗng.
- LIVE (chỉ khi cố ý): sau khi quay chạy `sudo rm /etc/systemd/system/soar-app.service.d/live.conf && sudo systemctl daemon-reload && sudo systemctl restart soar-app`, rồi `journalctl -u soar-app | grep executor=` phải thấy `DRY-RUN`.

## Việc của người (tách khỏi kỹ thuật; không ai khác làm thay)

1. **Baseline thủ công**: mở `data/eval/final-20261221/bundles/<case>.json`, tự bấm giờ, điền `data/eval/final-20261221/baseline/worksheet.csv` (cột analyst, started_at, ended_at, label, summary, evidence_cited, missing_info, action), không xem kết quả AI; rồi `python -m soar.evaluation import-worksheet --out data/eval/final-20261221 --sheet <file>`.
2. **Nhãn chuẩn**: điền `data/eval/final-20261221/labels_template.csv` (5 dòng, cột label/analyst/confirmed_at/basis) → `import-labels`.
3. **Chấm tay (≥ 2 người)**: mỗi người một bản sao `rating/sheet.csv` (đã che nhánh), điền rater + các cột điểm → `import-scores`.
4. **Giá token**: điền `config/eval/prices.yaml` từ trang giá nhà cung cấp (ghi URL + ngày).
5. **Bộ dữ liệu cuối** đã có: `data/eval/final-20261221` (19/20 LLM ok, 1 dòng luật do 429, công bố trong báo cáo). Dùng bộ này cho cả 4 mục trên (đã sinh worksheet, labels_template, rating/sheet.csv). `real-20261218` chỉ là bằng chứng từng phần.


**2026-12-21 (quota-09):** bản sẵn sàng quay, preflight, thứ tự/thời gian chờ, hạn mức, đảo suppression: `docs/QUAY_UC01_UC07_READY.md` (đọc trước khi quay; hạn mức LLM chưa chắc đủ).
