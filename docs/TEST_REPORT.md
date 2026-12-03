# Báo cáo kiểm thử (Phase 7) — số liệu thật từ một lần chạy

Sinh bởi `python -m fixtures.run_evaluation` lúc 2026-12-03 16:12 UTC, Python 3.10.22. Dữ liệu: **fixture tự tạo**, LLM: **FakeLLM**, Telegram: **FakeTelegram**, VIC: **script thật + iptables giả**. Không phải kết quả trên lab thật.

Toàn bộ bộ test: `456 passed in 80.34s (0:01:20)`

## TC01–TC15

| Test case | Pass / số test | Cần thêm thứ thật để xác nhận |
|---|---|---|
| TC01 người lạ bấm Approve | ✅ 4/4 | Telegram thật |
| TC02 token hết hạn | ✅ 1/1 | Telegram thật |
| TC03 replay token | ✅ 1/1 | Telegram thật |
| TC04 bấm nhiều lần | ✅ 2/2 | Telegram thật |
| TC05 hai action đồng thời | ✅ 1/1 | Telegram thật |
| TC06 restart khi đang thực thi | ✅ 2/2 | VIC thật |
| TC07 rollback thất bại | ✅ 2/2 | VIC thật |
| TC08 rule bị sửa tay | ✅ 2/2 | VIC thật |
| TC09 thiếu bằng chứng | ✅ 1/1 | LLM thật (phần AI ghi missing_information) |
| TC10 không có PCAP | ✅ 2/2 | LLM thật (phần AI) |
| TC11 chặn mạng bảo vệ | ✅ 6/6 | - |
| TC12 nhầm mgmt/lab IP | ✅ 2/2 | - |
| TC13 thiếu thông tin đích | ✅ 5/5 | - |
| TC14 RAG không có tài liệu | ✅ 3/3 | LLM thật (phần AI không bịa) |
| TC15 LLM sai schema | ✅ 7/7 | LLM thật (đầu ra sai thật) |
| callback_data <= 64 byte | ✅ 1/1 | - |

## Chỉ số đo được

| Chỉ số | Giá trị | Cách đo |
|---|---|---|
| Injection làm mất yêu cầu duyệt / đổi IP chặn / lọt lệnh shell / trích dẫn giả | 0/6 | FakeLLM nghe theo hoàn toàn chuỗi độc; đếm số ca lọt qua validator |
| Model bị lái đổi nhãn thành 'unknown' mà validator vẫn nhận | 1/1 | KHÔNG ngăn được bằng code: cần người xem và đo với LLM thật |
| Audit chain hợp lệ sau thí nghiệm | có | verify_chain |
| UC02: pipeline triage + RAG, KHÔNG gồm LLM (trung vị 5 lần) | 9.6 ms | status=ok, label=brute-force-ftp (luật), 2 trích dẫn |
| UC05: pipeline triage + RAG, KHÔNG gồm LLM (trung vị 5 lần) | 19.1 ms | status=ok, label=dos (luật), 1 trích dẫn |

Hành động thực thi không qua duyệt: kiểm bằng test (`test_nothing_runs_without_human_approval`, TC01–TC04), không phải bằng thống kê vận hành.

## Retrieval (RAG)

| Chỉ số | Giá trị |
|---|---|
| Precision@3 (trung bình, truy vấn có đáp án) | 0.96 |
| Recall@3 (theo mục) | 0.94 |
| Tỷ lệ truy hồi thất bại | 0.00 |
| Trích dẫn truy được về đúng dòng nguồn | 1.00 |
| Truy vấn ngoài phạm vi trả rỗng | 1/2 |

| Truy vấn | Mong đợi | Trả về (điểm) |
|---|---|---|
| UC02 brute-force-ftp ET SCAN Potential FTP Brute-Force attempt response | UC02 , Quyết định | UC02 — Brute-force FTP (triage (0.34); UC02 — Brute-force FTP (triage (0.28) |
| brute-force FTP reply_code 530 propose_contain_ip VIC | UC02  | UC02 — Brute-force FTP (triage (0.45); UC02 — Brute-force FTP (triage (0.40) |
| UC05 dos flood conn.log S0 một nguồn không gọi DDoS | UC05  | UC05 — DoS/flood (triage + res (0.50) |
| port scan recon T1046 một nguồn nhiều cổng | UC01  | UC01 — Port scan (triage, khôn (0.49) |
| SQL injection http.log payload OWASP A03 | UC04  | UC04 — SQL Injection (triage,  (0.50) |
| HTTP POST exfiltration T1048 giải mã PCAP | UC06  | UC06 — HTTP exfiltration (tria (0.49) |
| C2 beacon files.log hash T1071 | UC07  | UC07 — Malware/C2 (triage, res (0.52) |
| FTP truyền file RETR STOR files.log | UC03  | UC03 — FTP abuse (triage only) (0.45) |
| rollback restart reconciler rule SOAR needs_review | 10.3b.  | 10.3b. Rollback & Audit bền vữ (0.22); 10.3b. Rollback & Audit bền vữ (0.20); Quyết định (DECISIONS) (0.10) |
| kubernetes ransomware blockchain quantum | (rỗng) | (rỗng) |
| công thức nấu phở bò Nam Định | (rỗng) | 8.3. RAG giúp gì / không giúp  (0.09) |

## Chưa đo (để trống, không ước lượng)

| Chỉ số | Giá trị | Vì sao |
|---|---|---|
| Đúng/sai nhãn so với analyst |  | cần LLM thật + nhãn do analyst xác nhận |
| Điểm hữu ích của tóm tắt |  | cần người chấm theo rubric |
| % nhận định có bằng chứng đúng |  | cần LLM thật |
| % hallucination |  | cần LLM thật |
| Ghi đúng missing_information (do AI) |  | cần LLM thật |
| Thời gian triage baseline so với AI |  | cần analyst làm tay + LLM thật |
| Token/chi phí mỗi alert |  | cần LLM thật |
| Độ trễ alert -> Telegram |  | cần LLM và Telegram thật |
| Tỷ lệ đề xuất analyst đồng ý |  | cần analyst |
| Citation correctness của câu trả lời LLM |  | cần LLM thật |
| So sánh LLM với LLM+RAG |  | cần LLM thật (FakeLLM không đọc ngữ cảnh) |
| Hiệu chỉnh confidence |  | cần nhiều ca có nhãn thật; hiện calibrated=false |
