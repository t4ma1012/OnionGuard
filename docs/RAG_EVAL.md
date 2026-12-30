# Đánh giá retrieval (Phase 4) — số đo thật: TF-IDF so với embedding cục bộ

Bảng dưới (giữa hai dấu `GENERATED`) do lệnh sau sinh ra, **không sửa tay con số nào**:

```bash
HF_HUB_OFFLINE=1 .venv-rag/bin/python -m soar.rag.eval \
  --semantic ~/.cache/huggingface/hub/models--sentence-transformers--paraphrase-multilingual-MiniLM-L12-v2 \
  --semantic ~/.cache/huggingface/hub/models--sentence-transformers--all-MiniLM-L6-v2@0.40 \
  --write docs/RAG_EVAL.md
```

Trung thực về phép đo (đọc trước khi dùng số):
- **22 truy vấn**: 9 `keyword` (trùng từ khoá với KB), 8 `paraphrase` (cùng ý, khác từ — kể cả tiếng Anh và tiếng Việt),
  5 ngoài phạm vi (kết quả đúng là rỗng). Nhãn "đoạn đúng" do **người viết code gán**, chưa được analyst xác nhận.
- Mẫu nhỏ (17 truy vấn có đáp án): chênh 0.05 giữa hai cột là nhiễu, không phải kết luận.
- **Ngưỡng bị chỉnh trên chính bộ này** (`min_score`, `margin` của semantic; `min_score` của TF-IDF), nên số đẹp hơn thực tế.
  Ngưỡng 0.30/margin 0.15 của model đa ngữ chọn từ một lần quét ngưỡng trên bộ này; model `all-MiniLM-L6-v2` dùng ngưỡng 0.40
  (tốt nhất của nó trong lần quét đó). Hai dòng cuối bảng tóm tắt cho thấy khoảng cách giữa điểm thấp nhất của đoạn đúng và
  điểm cao nhất của truy vấn ngoài phạm vi: nếu âm hoặc ~0 thì **không có ngưỡng nào tách được** hai loại, ngưỡng chỉ là may rủi.
- 5 truy vấn ngoài phạm vi chỉ là mẫu, không chứng minh model từ chối được mọi câu lạ.
- Mỗi truy vấn lọc theo nhãn như chạy thật (`general` luôn được phép), nên các đoạn spec `general` luôn là ứng viên.
- Citation correctness của câu trả lời LLM **chưa đo** (cần LLM thật); "trích dẫn truy được" chỉ kiểm path + dòng + sha256.
- Chạy trên máy dev (Python 3.10, CPU, FAISS `IndexFlatIP`); chưa chạy trên VM5. Sinh lại 2026-12-18 sau khi `docs/DECISIONS.md` (nằm trong KB) có thêm D45–D48 (D49 thêm sau đó).
- Khi đo bảng này VM5 còn chạy TF-IDF (CAU_HOI 36). Từ khi cài `scripts/user_install_rag_vm5.sh`, VM5 chạy model đa ngữ
  (nhật ký `rag_backend` ngày 30/12/2026: `sentence-transformers`, FAISS, `fallback_reason` rỗng).

<!-- BEGIN GENERATED (python -m soar.rag.eval) -->

| Chỉ số | tfidf | semantic:models--sentence-transformers--paraphrase-multilingual-MiniLM-L12-v2 | semantic:models--sentence-transformers--all-MiniLM-L6-v2 |
|---|---|---|---|
| Precision@3 (trung bình, truy vấn có đáp án) | 0.80 | 0.78 | 0.61 |
| Recall@3 (theo mục) | 0.85 | 0.88 | 0.79 |
| Tỷ lệ truy hồi thất bại | 0.12 | 0.12 | 0.18 |
| Trích dẫn truy được về đúng dòng nguồn | 1.00 | 1.00 | 1.00 |
| Truy vấn ngoài phạm vi trả rỗng | 5/5 | 5/5 | 3/5 |
| — nhóm `keyword` (n=9): Precision@3 / Recall@3 | 0.96 / 0.94 | 0.96 / 1.00 | 0.96 / 0.94 |
| — nhóm `paraphrase` (n=8): Precision@3 / Recall@3 | 0.62 / 0.75 | 0.58 / 0.75 | 0.21 / 0.62 |
| Điểm thấp nhất của đoạn đúng đầu bảng (truy vấn có đáp án) | 0.00 | 0.27 | 0.27 |
| Điểm cao nhất của truy vấn ngoài phạm vi (trước ngưỡng) | 0.07 | 0.28 | 0.63 |

| Truy vấn | Nhóm | Mong đợi | tfidf | semantic:models--sentence-transformers--paraphrase-multilingual-MiniLM-L12-v2 | semantic:models--sentence-transformers--all-MiniLM-L6-v2 |
|---|---|---|---|---|---|
| FTP ET SCAN Potential FTP Brute-Force attempt response reply_code 530 | keyword | KB-FTP-BRUTE , Quyết định | KB-FTP-BRUTE — Dò mật khẩu FTP (0.37) | KB-FTP-BRUTE — Dò mật khẩu FTP (0.50); 15.2. Giới hạn cốt lõi (nêu th (0.41); Quyết định (DECISIONS) (0.38) | KB-FTP-BRUTE — Dò mật khẩu FTP (0.53) |
| brute-force FTP reply_code 530 nhiều phiên cùng cổng VIC | keyword | KB-FTP-BRUTE  | KB-FTP-BRUTE — Dò mật khẩu FTP (0.60) | KB-FTP-BRUTE — Dò mật khẩu FTP (0.63) | KB-FTP-BRUTE — Dò mật khẩu FTP (0.74) |
| dos flood conn.log S0 một nguồn không gọi DDoS | keyword | KB-DOS  | KB-DOS — Flood một nguồn (0.36) | KB-DOS — Flood một nguồn (0.56) | KB-DOS — Flood một nguồn (0.73) |
| port scan recon T1046 một nguồn nhiều cổng | keyword | KB-RECON  | KB-RECON — Dò quét cổng (0.36) | KB-RECON — Dò quét cổng (0.47) | KB-RECON — Dò quét cổng (0.45) |
| SQL injection http.log payload OWASP A03 | keyword | KB-SQLI  | KB-SQLI — SQL Injection (0.60) | KB-SQLI — SQL Injection (0.69) | KB-SQLI — SQL Injection (0.60) |
| HTTP POST exfiltration T1048 giải mã PCAP | keyword | KB-EXFIL  | KB-EXFIL — Nghi ngờ rò dữ liệu (0.46) | KB-EXFIL — Nghi ngờ rò dữ liệu (0.72) | KB-EXFIL — Nghi ngờ rò dữ liệu (0.69) |
| C2 beacon files.log hash T1071 | keyword | KB-C2  | KB-C2 — Nghi ngờ C2 (beacon) (0.52) | KB-C2 — Nghi ngờ C2 (beacon) (0.61) | KB-C2 — Nghi ngờ C2 (beacon) (0.61) |
| FTP truyền file RETR STOR files.log | keyword | KB-FTP-ABUSE  | KB-FTP-ABUSE — Truyền file FTP (0.51) | KB-FTP-ABUSE — Truyền file FTP (0.66) | KB-FTP-ABUSE — Truyền file FTP (0.48) |
| rollback restart reconciler rule SOAR needs_review | keyword | 10.3b.  | 10.3b. Rollback & Audit bền vữ (0.24); 10.3b. Rollback & Audit bền vữ (0.21); Quyết định (DECISIONS) (0.16) | 10.3b. Rollback & Audit bền vữ (0.62); 10.3b. Rollback & Audit bền vữ (0.55) | 10.3b. Rollback & Audit bền vữ (0.56); 10.3b. Rollback & Audit bền vữ (0.55); Quyết định (DECISIONS) (0.45) |
| kubernetes ransomware blockchain quantum | ngoài phạm vi | (rỗng) | (rỗng; điểm cao nhất 0.00) | (rỗng; điểm cao nhất 0.28) | (rỗng; điểm cao nhất 0.17) |
| công thức nấu phở bò Nam Định | ngoài phạm vi | (rỗng) | (rỗng; điểm cao nhất 0.07) | (rỗng; điểm cao nhất 0.15) | 15.2. Giới hạn cốt lõi (nêu th (0.63); 8.3. RAG giúp gì / không giúp  (0.63); 4.10. AI Hallucination & Evide (0.58) |
| kẻ tấn công thử đoán mật khẩu tài khoản FTP liên tục | paraphrase | KB-FTP-BRUTE  | KB-FTP-BRUTE — Dò mật khẩu FTP (0.31); Quyết định (DECISIONS) (0.10) | KB-FTP-BRUTE — Dò mật khẩu FTP (0.57) | 15.2. Giới hạn cốt lõi (nêu th (0.63); Quyết định (DECISIONS) (0.59); KB-FTP-BRUTE — Dò mật khẩu FTP (0.58) |
| một máy thăm dò xem máy chủ đang mở những dịch vụ nào | paraphrase | KB-RECON  | (rỗng; điểm cao nhất 0.07) | KB-RECON — Dò quét cổng (0.37) | 15.2. Giới hạn cốt lõi (nêu th (0.56); KB-RECON — Dò quét cổng (0.47); 8.3. RAG giúp gì / không giúp  (0.43) |
| chèn câu lệnh cơ sở dữ liệu độc hại vào tham số của trang web | paraphrase | KB-SQLI  | KB-SQLI — SQL Injection (0.15) | KB-SQLI — SQL Injection (0.44); 8.3. RAG giúp gì / không giúp  (0.38); 15.2. Giới hạn cốt lõi (nêu th (0.37) | 15.2. Giới hạn cốt lõi (nêu th (0.63); 8.3. RAG giúp gì / không giúp  (0.57); KB-SQLI — SQL Injection (0.51) |
| một nguồn làm ngập máy chủ bằng rất nhiều kết nối nửa mở khiến dịch vụ quá tải | paraphrase | KB-DOS  | KB-DOS — Flood một nguồn (0.22) | 10.1b. Điểm thực thi phản ứng  (0.40); 10.1b. Điểm thực thi phản ứng  (0.37); 10.1b. Điểm thực thi phản ứng  (0.34) | 15.2. Giới hạn cốt lõi (nêu th (0.53); 8.3. RAG giúp gì / không giúp  (0.47); KB-DOS — Flood một nguồn (0.43) |
| máy trong mạng gửi lượng lớn dữ liệu ra ngoài qua giao thức không mã hoá | paraphrase | KB-EXFIL  | KB-EXFIL — Nghi ngờ rò dữ liệu (0.40); 15.2. Giới hạn cốt lõi (nêu th (0.11) | KB-EXFIL — Nghi ngờ rò dữ liệu (0.55) | 15.2. Giới hạn cốt lõi (nêu th (0.61); 8.3. RAG giúp gì / không giúp  (0.59); 4.10. AI Hallucination & Evide (0.51) |
| máy bị nhiễm gọi về máy chủ điều khiển đều đặn theo chu kỳ | paraphrase | KB-C2  | KB-C2 — Nghi ngờ C2 (beacon) (0.14) | 15.2. Giới hạn cốt lõi (nêu th (0.30) | 15.2. Giới hạn cốt lõi (nêu th (0.55); 4.10. AI Hallucination & Evide (0.54); 8.3. RAG giúp gì / không giúp  (0.52) |
| người dùng tải lên và tải xuống tệp qua dịch vụ truyền tệp bất thường | paraphrase | KB-FTP-ABUSE  | KB-FTP-ABUSE — Truyền file FTP (0.22) | KB-FTP-ABUSE — Truyền file FTP (0.40) | KB-FTP-ABUSE — Truyền file FTP (0.56); 15.2. Giới hạn cốt lõi (nêu th (0.47); 8.3. RAG giúp gì / không giúp  (0.43) |
| attacker repeatedly guesses login credentials on the file transfer server | paraphrase | KB-FTP-BRUTE  | (rỗng; điểm cao nhất 0.03) | Quyết định (DECISIONS) (0.49); KB-FTP-BRUTE — Dò mật khẩu FTP (0.39); 8.3. RAG giúp gì / không giúp  (0.36) | (rỗng; điểm cao nhất 0.27) |
| hướng dẫn cài driver card đồ hoạ NVIDIA trên Windows | ngoài phạm vi | (rỗng) | (rỗng; điểm cao nhất 0.05) | (rỗng; điểm cao nhất 0.01) | (rỗng; điểm cao nhất 0.35) |
| lịch tiêm vắc xin cho trẻ nhỏ | ngoài phạm vi | (rỗng) | (rỗng; điểm cao nhất 0.05) | (rỗng; điểm cao nhất 0.13) | 15.2. Giới hạn cốt lõi (nêu th (0.46) |
| how to bake sourdough bread | ngoài phạm vi | (rỗng) | (rỗng; điểm cao nhất 0.00) | (rỗng; điểm cao nhất 0.02) | (rỗng; điểm cao nhất 0.14) |

- **tfidf**: backend=tfidf, fallback_reason=configured backend=tfidf, min_score=0.08
- **semantic:models--sentence-transformers--paraphrase-multilingual-MiniLM-L12-v2**: model=sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2@e8f8c211226b894fcb81acc59f3b34ba3efd5f42, backend=sentence-transformers, model_id=sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2@e8f8c211226b894fcb81acc59f3b34ba3efd5f42, index_status=loaded, search=faiss, min_score=0.3
- **semantic:models--sentence-transformers--all-MiniLM-L6-v2**: model=sentence-transformers/all-MiniLM-L6-v2@1110a243fdf4706b3f48f1d95db1a4f5529b4d41, backend=sentence-transformers, model_id=sentence-transformers/all-MiniLM-L6-v2@1110a243fdf4706b3f48f1d95db1a4f5529b4d41, index_status=built, search=faiss, min_score=0.4

<!-- END GENERATED -->

## Bộ mở rộng 100 truy vấn (30/12/2026)

Bộ 22 truy vấn ở trên quá dễ. Chạy thêm 100 truy vấn mới (`config/rag_eval_queries_100.yaml`), **giữ nguyên ngưỡng cũ**:

| Chỉ số (lọc theo nhãn như chạy thật) | TF-IDF | MiniLM đa ngữ (VM5 đang dùng) | MiniLM tiếng Anh |
|---|---|---|---|
| Recall@3, 70 truy vấn có đáp án [khoảng tin cậy 95%] | 0.49 [0.37–0.61] | **0.67** [0.56–0.79] | 0.41 [0.30–0.53] |
| Precision@3 | 0.46 | 0.55 | 0.24 |
| — `keyword` (n=21): Recall@3 | 1.00 | 0.95 | 0.81 |
| — `vi` (n=28): Recall@3 | 0.43 | 0.43 | 0.43 |
| — `en` (n=21): Recall@3 | 0.05 | 0.71 | 0.00 |
| Ngoài phạm vi trả rỗng: `xa` / `gan` | 14/15 · 15/15 | 14/15 · 12/15 | 5/15 · 7/15 |
| Recall@3 khi **bỏ** lọc nhãn | 0.49 | 0.57 | 0.31 |

- Model đa ngữ hơn TF-IDF 0.19 Recall@3 (bootstrap 95%: 0.04–0.33). Bỏ lọc nhãn thì chênh 0.09 (−0.04–0.23), chưa kết luận được.
- Điểm yếu: tiếng Việt diễn đạt tự do (0.43). Khi chạy thật, truy vấn do code tạo từ nhãn và tên cảnh báo, gần nhóm `keyword`.
- **Giới hạn:** câu hỏi và đáp án do AI soạn sau khi đã đọc KB, nhóm chưa rà lại. Phép đo chỉ chấm việc tìm tài liệu, không
  chấm câu trả lời của LLM. Chạy trên máy dev, không phải VM5.
- Khoảng tin cậy và dòng "bỏ lọc nhãn" tính bằng script riêng, lệnh dưới đây chỉ sinh lại các dòng còn lại (gộp hai nhóm
  ngoài phạm vi làm một).

```bash
HF_HUB_OFFLINE=1 .venv-rag/bin/python -m soar.rag.eval --queries config/rag_eval_queries_100.yaml \
  --semantic ~/.cache/huggingface/hub/models--sentence-transformers--paraphrase-multilingual-MiniLM-L12-v2 \
  --semantic ~/.cache/huggingface/hub/models--sentence-transformers--all-MiniLM-L6-v2@0.40
```

Lịch sử: 2026-12-04 bỏ các mục UC01–UC07 của file đặc tả (có ghi sẵn `label=`/đề xuất hành động) khỏi kho này sau khi
phát hiện rò rỉ đáp án (xem `docs/BAO_CAO_VM5_THAT.md` Đợt 8, D43); thay bằng `docs/kb/attack_indicators.md`
(chỉ dấu hiệu, cách kiểm tra, mã MITRE), được `soar/rag/store.py` quét tự động (`_LEAK_RE`) để không lặp lại.
Bảng TF-IDF 11 truy vấn trước Phase 4b: Precision@3 0.96, Recall@3 0.94, thất bại 0.00, ngoài phạm vi 2/2 (bộ truy vấn khi đó chỉ có
keyword; số cũ giữ để so, không còn sinh lại được vì bộ truy vấn đã đổi).
