# Đánh giá retrieval (Phase 4) — số đo thật

Sinh bằng `python -m soar.rag.eval` trên `config/rag_eval_queries.yaml` (11 truy vấn; nhãn đúng do người viết code gán, chưa được analyst xác nhận; ngưỡng `min_score` chọn trên chính bộ này nên số đẹp hơn thực tế).

| Chỉ số | Giá trị |
|---|---|
| Precision@3 (trung bình, truy vấn có đáp án) | 1.00 |
| Recall@3 (theo mục) | 0.94 |
| Tỷ lệ truy hồi thất bại | 0.00 |
| Trích dẫn truy được về đúng dòng nguồn | 1.00 |
| Truy vấn ngoài phạm vi trả rỗng | 1/2 |

| Truy vấn | Mong đợi | Trả về (điểm) |
|---|---|---|
| UC02 brute-force-ftp ET SCAN Potential FTP Brute-Force attempt response | UC02 , Quyết định | UC02 — Brute-force FTP (triage (0.31); UC02 — Brute-force FTP (triage (0.26) |
| brute-force FTP reply_code 530 propose_contain_ip VIC | UC02  | UC02 — Brute-force FTP (triage (0.42); UC02 — Brute-force FTP (triage (0.38) |
| UC05 dos flood conn.log S0 một nguồn không gọi DDoS | UC05  | UC05 — DoS/flood (triage + res (0.48) |
| port scan recon T1046 một nguồn nhiều cổng | UC01  | UC01 — Port scan (triage, khôn (0.49) |
| SQL injection http.log payload OWASP A03 | UC04  | UC04 — SQL Injection (triage,  (0.49) |
| HTTP POST exfiltration T1048 giải mã PCAP | UC06  | UC06 — HTTP exfiltration (tria (0.47) |
| C2 beacon files.log hash T1071 | UC07  | UC07 — Malware/C2 (triage, res (0.50) |
| FTP truyền file RETR STOR files.log | UC03  | UC03 — FTP abuse (triage only) (0.44) |
| rollback restart reconciler rule SOAR needs_review | 10.3b.  | 10.3b. Rollback & Audit bền vữ (0.23); 10.3b. Rollback & Audit bền vữ (0.21) |
| kubernetes ransomware blockchain quantum | (rỗng) | (rỗng) |
| công thức nấu phở bò Nam Định | (rỗng) | 8.3. RAG giúp gì / không giúp  (0.08) |

Kết quả âm: truy vấn tiếng Việt ngoài phạm vi ("công thức nấu phở bò") vẫn trả 1 đoạn chung vì trùng từ phổ biến (TF-IDF không hiểu nghĩa). Citation correctness của câu trả lời LLM **chưa đo** (cần LLM thật).
