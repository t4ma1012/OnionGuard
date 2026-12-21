# UC01 — Port scan: Script phụ đề tiếng Việt cho video demo

> Lập ngày 2026-12-04. Bằng chứng đã kiểm chứng trực tiếp trên SOC Console (`192.168.94.133`) và chat bot SOAR `@Gehihi1210_bot`.
> Dùng phụ đề ngắn, mỗi dòng ≤ ~14 chữ để hiện gọn dưới màn hình. Cột "Hình" = thứ đang quay.

## Dữ kiện đã xác minh (để nói đúng, không bịa)

- Scan: `sudo nmap -sS -p 1-1024 -T4 10.10.10.30` từ Kali (10.10.10.10) → MS2 (10.10.10.30), lúc **13:05:24 +07**.
- Kết quả nmap: 12 cổng mở (21,22,23,25,53,80,111,139,445,512,513,514), xong trong 1.31s.
- SO ghi nhận: **1,036 bản ghi `zeek.conn`** từ 10.10.10.10 → 10.10.10.30, cùng 1 source port (45188) → **~1024 cổng đích khác nhau**, mỗi cổng ~1 kết nối (port 22 = 13). Timeline dồn 1 điểm 13:05. = recon / MITRE **T1046**.
- Suricata alert cho scan (Kali→MS2): **0**. (40 alert "ET SCAN FTP Brute-Force" trên hệ thống là chiều Kali→VIC 10.10.10.20, từ test UC02 lúc ~9h sáng — KHÔNG liên quan scan.)
- Telegram: tin SOAR mới nhất là **9:12 & 9:17 sáng** (brute-force-ftp tới VIC, từ UC02). **Không có tin nào cho scan 13:05.** → UC01 Telegram im lặng, đúng thiết kế.

## Vì sao im lặng (nói trong video, đây là điểm trung thực)

`soar/integration/heuristics.py` chỉ có 3 heuristic Zeek: `ftp_530`, `ftp_conn` (UC02), `conn_s0` (UC05). **Không có heuristic cho port scan.** Mà `conn_s0` cần ≥100 kết nối S0 tới **cùng 1 cổng** trong 10s; scan rải mỗi cổng 1 ít nên không đạt ngưỡng. Vì vậy UC01 chỉ lên Telegram nếu **Suricata** tự bắn rule scan — ruleset trên lab không có rule khớp nmap SYN scan này → pipeline AI/SOAR không có alert nào để phân tích. **Đây là giới hạn rule, không phải AI chạy sai.**

---

## Script phụ đề theo cảnh

| # | Hình (đang quay) | Phụ đề tiếng Việt |
|---|---|---|
| 1 | Tiêu đề / sơ đồ lab | "UC01 — Dò quét cổng (Port scan). Kẻ tấn công Kali 10.10.10.10, nạn nhân MS2 10.10.10.30." |
| 2 | Terminal Kali chạy nmap | "Từ Kali, chạy nmap SYN scan 1024 cổng đầu của MS2." |
| 3 | Kết quả nmap (12 cổng mở) | "Phát hiện 12 cổng mở: FTP, SSH, Telnet, SMB... Quét xong trong 1.3 giây." |
| 4 | SOC Console → Hunt, Total 1,036 | "Security Onion đã ghi lại toàn bộ: 1.036 kết nối từ một nguồn tới MS2." |
| 5 | Biểu đồ Most Occurrences / Timeline | "Một địa chỉ nguồn chạm hàng loạt cổng, mỗi cổng một lần, dồn vào lúc 13:05." |
| 6 | Bảng group destination.port (1,2,3...,22) | "Cổng đích trải đều 1→1024 — đúng vân tay của hành vi dò quét." |
| 7 | Bảng Events (zeek.conn 13:05:24) | "Toàn bộ xảy ra trong chưa tới một giây — kỹ thuật MITRE T1046, Network Service Discovery." |
| 8 | SOC Console → Alerts | "Lưu ý: Suricata KHÔNG sinh alert riêng cho scan này." |
| 9 | (giải thích) | "Theo thiết kế, UC01 không có heuristic và không có rule scan khớp — nên pipeline AI không có cảnh báo để xử lý." |
| 10 | Telegram (tin 9h sáng, không có tin mới) | "Vì vậy Telegram im lặng cho UC01 — đây là giới hạn thật của bộ rule, không phải lỗi hệ thống." |
| 11 | Kết luận | "UC01 dừng ở tầng giám sát NSM: ghi nhận đầy đủ, không phản ứng tự động — đúng nguyên tắc an toàn." |
| 12 | Kết luận / chuyển cảnh | "Giá trị AI–SOAR (phân tích tự động, phê duyệt, cách ly, tự gỡ) sẽ thấy rõ ở UC02 và UC05." |

## Lời bình đầy đủ (nếu đọc voice-over, không phải sub ngắn)

"Ở use case 1, chúng tôi mô phỏng bước trinh sát đầu tiên của kẻ tấn công: dò quét cổng. Từ máy Kali, một lệnh nmap quét 1024 cổng đầu của máy nạn nhân Metasploitable2, phát hiện 12 dịch vụ đang mở chỉ trong hơn một giây.

Trên Security Onion, toàn bộ hành vi này được Zeek ghi lại: hơn một nghìn kết nối xuất phát từ đúng một địa chỉ nguồn, chạm tới gần như toàn bộ dải cổng, mỗi cổng chỉ một lần, và dồn lại trong cùng một thời điểm. Đây chính là vân tay đặc trưng của kỹ thuật Network Service Discovery, mã T1046 trong MITRE ATT&CK.

Tuy nhiên, với use case này, Suricata không sinh ra một cảnh báo riêng cho hành vi quét cổng, và theo thiết kế, pipeline AI–SOAR của chúng tôi cũng không có heuristic riêng cho scan. Do đó, không có cảnh báo nào được đẩy sang phân tích AI, và Telegram im lặng. Chúng tôi nêu rõ điều này: đó là giới hạn của bộ rule hiện có, không phải AI phân tích sai — và việc hệ thống không bịa ra một cảnh báo không tồn tại cũng chính là một tiêu chí an toàn mà đồ án hướng tới.

Vì vậy, use case 1 dừng lại ở tầng giám sát: hệ thống quan sát và lưu bằng chứng đầy đủ, nhưng không phản ứng tự động — đúng với nguyên tắc 'chỉ giám sát, không chặn' cho hành vi trinh sát đơn lẻ. Giá trị thực sự của lớp AI và SOAR — phân tích tự động, phê duyệt của con người, cách ly có kiểm soát và tự gỡ chặn — sẽ được trình diễn đầy đủ ở use case 2 và use case 5."
