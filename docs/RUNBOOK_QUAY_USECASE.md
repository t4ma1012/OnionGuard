# Runbook quay use case (lập 2026-12-19) — đã kiểm vs chưa kiểm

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
| UC05 DoS | `sudo hping3 -S -p 21 -i u500 -c 16000 10.10.10.20` | Heuristic Zeek `conn_s0` (ngưỡng chưa xác minh) | **Chưa chạy thật trên lab.** Phần LLM đã sửa (bundle ~18.8k ký tự vượt 8000 token/phút → nay rút mẫu, 4/4 gọi thật đạt trên fixture). Nên chạy thử 1 lần không quay |
| UC01, UC03, UC04, UC06, UC07 | xem `HUONG_DAN_QUAY_USECASE.md` | Chỉ có Telegram nếu Suricata bắn alert; không có heuristic riêng, không có nút | **Chưa chạy trên pipeline này.** Quay SOC Console (Hunt) làm bằng chứng NSM; nói rõ không có alert nào nếu không có |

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
