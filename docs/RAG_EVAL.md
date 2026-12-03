# Đánh giá retrieval (Phase 4) — số đo thật

Sinh bằng `python -m soar.rag.eval` trên `config/rag_eval_queries.yaml` (11 truy vấn; nhãn đúng do người viết code gán, chưa được analyst xác nhận; ngưỡng `min_score` chọn trên chính bộ này nên số đẹp hơn thực tế).

| Chỉ số | Giá trị |
|---|---|
| Precision@3 (trung bình, truy vấn có đáp án) | 0.96 |
| Recall@3 (theo mục) | 0.94 |
| Tỷ lệ truy hồi thất bại | 0.00 |
| Trích dẫn truy được về đúng dòng nguồn | 1.00 |
| Truy vấn ngoài phạm vi trả rỗng | 2/2 |

| Truy vấn | Mong đợi | Trả về (điểm) |
|---|---|---|
| FTP ET SCAN Potential FTP Brute-Force attempt response reply_code 530 | KB-FTP-BRUTE , Quyết định | KB-FTP-BRUTE — Dò mật khẩu FTP (0.36) |
| brute-force FTP reply_code 530 nhiều phiên cùng cổng VIC | KB-FTP-BRUTE  | KB-FTP-BRUTE — Dò mật khẩu FTP (0.59) |
| dos flood conn.log S0 một nguồn không gọi DDoS | KB-DOS  | KB-DOS — Flood một nguồn (0.36) |
| port scan recon T1046 một nguồn nhiều cổng | KB-RECON  | KB-RECON — Dò quét cổng (0.34) |
| SQL injection http.log payload OWASP A03 | KB-SQLI  | KB-SQLI — SQL Injection (0.59) |
| HTTP POST exfiltration T1048 giải mã PCAP | KB-EXFIL  | KB-EXFIL — Nghi ngờ rò dữ liệu (0.46) |
| C2 beacon files.log hash T1071 | KB-C2  | KB-C2 — Nghi ngờ C2 (beacon) (0.51) |
| FTP truyền file RETR STOR files.log | KB-FTP-ABUSE  | KB-FTP-ABUSE — Truyền file FTP (0.49) |
| rollback restart reconciler rule SOAR needs_review | 10.3b.  | 10.3b. Rollback & Audit bền vữ (0.23); 10.3b. Rollback & Audit bền vữ (0.22); Quyết định (DECISIONS) (0.12) |
| kubernetes ransomware blockchain quantum | (rỗng) | (rỗng) |
| công thức nấu phở bò Nam Định | (rỗng) | (rỗng) |


Kết quả âm: cả hai truy vấn ngoài phạm vi (tiếng Anh và tiếng Việt) nay trả rỗng. Citation correctness của câu trả lời LLM **chưa đo** (cần LLM thật).

2026-12-04: bỏ các mục UC01–UC07 của file đặc tả (có ghi sẵn `label=`/đề xuất hành động) khỏi kho này sau khi phát hiện rò rỉ đáp án (xem `docs/BAO_CAO_VM5_THAT.md` Đợt 8, D43); thay bằng `docs/kb/attack_indicators.md` (chỉ dấu hiệu, cách kiểm tra, mã MITRE), được `soar/rag/store.py` quét tự động để không lặp lại.
