# Kịch bản demo (quay video)

Mở thư mục UC cần quay, bấm đúp file `CHAY_UC<số>.bat` trong đó.

Script tự kiểm tra lab, tự bật chặn thật (LIVE), tự dẫn lời, tự mở đúng trang Security Onion, tự dọn và trả VM5 về
DRY-RUN khi xong, kể cả khi bấm Ctrl+C. Bạn chỉ: nhấn Enter khi được hỏi, và bấm nút trên Telegram
(**Bằng chứng → Phân tích AI → Duyệt**, lát sau **Gỡ chặn**).

Mỗi UC chặn chứng minh theo ba pha bằng **cùng một lệnh**: trước khi chặn thì được → sau khi chặn thì không
→ gỡ chặn thì được lại. Cuối phim có bảng tổng hợp ĐẠT / CHƯA ĐẠT.

## Vì sao xếp thứ tự này
UC1–UC6 đi theo các bước của một cuộc tấn công (tham chiếu MITRE ATT&CK). UC7–UC8 kiểm tra chính hệ thống SOC.

| UC | Bước tấn công | Nội dung | Thành phần Security Onion | Tên cũ |
|---|---|---|---|---|
| UC1 | Dò tài khoản (T1110) | Dò mật khẩu FTP | Suricata, Zeek, Alerts | UC02 |
| UC2 | Đưa mã độc vào (T1105) | Tải mã độc (mẫu vô hại) | Zeek files, Strelka, Hunt | UC-A |
| UC3 | Bám trụ (T1053.003) | Mã độc cài vào cron | Elastic Agent, Fleet, Logstash, Hunt | UC-B |
| UC4 | Điều khiển từ xa (T1071.001) | C2 beacon | Zeek conn, Hunt, PCAP | UC-C |
| UC5 | Lấy dữ liệu ra (T1048.003) | Tuồn dữ liệu qua DNS | Zeek DNS, Hunt, CyberChef | UC-D |
| UC6 | Phá hoại (T1498/T1499) | SYN flood | Zeek conn | UC05 |
| UC7 | Vận hành SOC | Hỏi đáp với AI trên Telegram (không chặn) | Zeek, Hunt | UC-E |
| UC8 | Vận hành SOC | Elasticsearch chết, SOAR vẫn chặn được | Redis, Logstash, Elasticsearch | UC-F |

Các UC là những kịch bản độc lập, không phải một cuộc tấn công liền mạch.

UC2, tùy chọn: để Strelka báo tên quy tắc, vào SOC → Detections → thêm quy tắc YARA với nội dung
`UC2_TaiMaDoc/demo_uc2.yar`. Không thêm thì UC2 vẫn chạy đủ, vì SOAR phát hiện bằng mã băm của Zeek.

`_lib/demo.ps1` là phần dùng chung, đừng xóa.
