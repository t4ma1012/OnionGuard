# Ghi chú kỹ thuật cho AI triage

Mỗi mục: dấu hiệu quan sát được, cách kiểm tra thêm, mã MITRE ATT&CK (nếu có trong tài liệu dự án) kèm
nguồn công khai. KHÔNG ghi kết luận, mức tin cậy hay hành động đề xuất cho alert cụ thể nào — đó là việc
của bước phân tích, không phải của ghi chú tham khảo này.

## KB-RECON — Dò quét cổng

- Dấu hiệu: một địa chỉ nguồn kết nối tới nhiều cổng đích khác nhau trong thời gian ngắn; `conn.log` có
  nhiều phiên trạng thái `S0`/`REJ` cùng từ nguồn đó.
- Kiểm tra thêm: đếm số cổng đích khác nhau trong cửa sổ thời gian của alert; so với lịch quét định kỳ
  đã biết của quản trị (cùng nguồn, cùng khung giờ) để phân biệt với hoạt động hợp lệ.
- MITRE ATT&CK: T1046 (Network Service Discovery). Nguồn: https://attack.mitre.org/techniques/T1046/

## KB-FTP-BRUTE — Dò mật khẩu FTP

- Dấu hiệu: `ftp.log` của Zeek có nhiều `reply_code=530` liên tiếp từ cùng nguồn tới cùng dịch vụ FTP;
  hoặc rule Suricata brute-force FTP khớp cùng cặp địa chỉ.
- Kiểm tra thêm: đếm số lần `530` trong cửa sổ thời gian của alert; đối chiếu `conn.log` số phiên cùng
  cổng để xem có khớp số lần thử không.
- MITRE ATT&CK: T1110 (Brute Force). Nguồn: https://attack.mitre.org/techniques/T1110/

## KB-FTP-ABUSE — Truyền file FTP bất thường

- Dấu hiệu: `ftp.log` có lệnh `RETR`/`STOR`; `files.log` ghi file tương ứng trong cùng phiên.
- Kiểm tra thêm: tài khoản dùng để truyền có quyền hợp lệ trên đường dẫn đó không; kích thước, giờ và
  nhịp truyền có khác thường so với cách dùng thông thường của tài khoản đó không.
- Mã MITRE: tài liệu dự án chưa gán kỹ thuật cụ thể cho trường hợp này; không suy diễn thêm ở đây.

## KB-SQLI — SQL Injection

- Dấu hiệu: `http.log` có payload mang cú pháp SQL (dấu nháy, `UNION`, `SLEEP`, mẫu `OR 1=1`...), lặp lại
  từ cùng nguồn.
- Kiểm tra thêm: tìm chuỗi lỗi cơ sở dữ liệu hoặc độ trễ bất thường trong response tương ứng; lưu ý
  HTTPS làm log không thấy được nội dung payload.
- Tham chiếu: OWASP Top 10 A03:2021 – Injection. https://owasp.org/Top10/A03_2021-Injection/

## KB-DOS — Flood một nguồn

- Dấu hiệu: một địa chỉ nguồn duy nhất mở rất nhiều kết nối ngắn/nửa-mở (`conn_state=S0`) tới cùng một
  cổng đích trong thời gian ngắn.
- Kiểm tra thêm: đếm số kết nối riêng biệt từ đúng một nguồn đó trong cửa sổ thời gian; flood từ nhiều
  nguồn khác nhau là hiện tượng khác, không nên gọi cùng tên.
- MITRE ATT&CK: T1498 (Network Denial of Service) / T1499 (Endpoint Denial of Service).
  Nguồn: https://attack.mitre.org/techniques/T1498/ , https://attack.mitre.org/techniques/T1499/

## KB-EXFIL — Nghi ngờ rò dữ liệu qua HTTP

- Dấu hiệu: một HTTP POST lớn đi ra ngoài từ host nội bộ, hoặc đích/khối lượng bất thường trong
  `conn.log`.
- Kiểm tra thêm: một POST lớn chỉ là dấu hiệu; cần giải mã nội dung thật trong PCAP mới xác nhận có dữ
  liệu nhạy cảm bị gửi đi hay không.
- MITRE ATT&CK: T1048 (Exfiltration Over Alternative Protocol), nhánh T1048.003 cho giao thức không mã
  hoá, không phải C2. Nguồn: https://attack.mitre.org/techniques/T1048/

## KB-C2 — Nghi ngờ C2 (beacon)

- Dấu hiệu: một host có các kết nối ra ngoài lặp lại ("beacon") tới cùng đích theo nhịp khá đều;
  `files.log` có hash khớp danh sách xấu đã biết (nếu có tra hash).
- Kiểm tra thêm: đo độ đều của nhịp kết nối qua nhiều chu kỳ; một kết nối đơn lẻ không đủ để gọi là
  beacon.
- MITRE ATT&CK: T1071 (Application Layer Protocol) / T1105 (Ingress Tool Transfer).
  Nguồn: https://attack.mitre.org/techniques/T1071/ , https://attack.mitre.org/techniques/T1105/
