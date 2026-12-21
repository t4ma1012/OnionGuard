# Ma trận yêu cầu ↔ triển khai ↔ bằng chứng (spec `docs/spec/02_SECURITY_ONION_AI_SOAR_2.md`)

Cập nhật 2026-12-18, nhánh `phase4-7` (3 lần gộp: `33345d2` eval, `32027ce` safety, `9439bc2` RAG; sau đó xử lý review: xoay vòng audit D49, tách phiếu chấm trích dẫn, đo vận hành từ audit).
Mức bằng chứng: **giả lập** = test tự động với FakeLLM / FakeTelegram / executor giả / iptables giả (không chứng minh hành vi trên máy thật);
**dev thật** = chạy thật trên máy dev WSL (model cục bộ, không mạng LLM); **lab thật** = đã chạy trên VM5/SO/VIC/Telegram/LLM thật (ghi file nguồn);
**PENDING** = chưa làm, cần lab, con người hoặc tiền. Không có số nào ở đây được ước lượng.

| Spec | Yêu cầu | Triển khai | Bằng chứng | Còn PENDING (bước lab / người) |
|---|---|---|---|---|
| §3.3, §10.5 | HITL, whitelist, fail-closed, DRY-RUN mặc định | `soar/response/policy.py`, `executor.py` (D16: chỉ `SOAR_EXECUTOR_LIVE=1`), `config/settings.yaml` protected_assets | giả lập: TC11–TC13, `test_default_is_dry_run_and_says_so`; lab thật: DRY-RUN đầu-cuối với hydra (`docs/BAO_CAO_VM5_THAT.md` Đợt 9–10) | Bật LIVE trên VIC thật (`docs/CHECKLIST_CUOI.md`) |
| §6.1b–6.4 | Adapter A file-based, chuẩn hóa, Evidence Bundle có dữ liệu thật + integrity | `soar/integration/` | lab thật: đọc SO thật (`docs/BAO_CAO_CHAY_THAT.md`); **PCAP: lab thật 2026-12-18** `SuriPcapProvider` đọc `/nsm/suripcap/1/so-pcap.<epoch>` qua SFTP bằng `soar-reader` từ VM5 (12 gói khớp luồng, capture thật; giả lập: `test_suri_pcap.py`) | Adapter B/C; PCAP trong bundle của **alert thật** chưa thấy (cần service mới đã triển khai + một đợt tấn công) |
| §7.2–7.5 | JSON schema, validator, MITRE chỉ khi có căn cứ, chống injection | `soar/ai/validator.py`, `prompt.py` (df5fb53), `triage.py` | giả lập: TC09, TC10, TC15, test prompt↔validator MITRE (f6b5e7b); lab thật: Groq Đợt 9 | Đo lại `mitre_downgraded` với Groq thật |
| §7 / §12 | Lỗi provider (Groq 400 `json_validate_failed`) không mất cảnh báo | `openai_compat.py` `LLMInvalidOutput` + lượt sửa (D47, 3094b51) | giả lập: httpx MockTransport | Đếm `provider_rejected` trong audit Groq thật |
| §8.1–8.2, Phase 4 | Chunk → **embedding** → **vector DB** → top-k cosine lọc nhãn → citation | `soar/rag/semantic.py` (sentence-transformers cục bộ, FAISS `IndexFlatIP` / quét python), `store.py` (D45) | dev thật: suite đầy đủ trong `.venv-rag` với model thật + FAISS; `docs/RAG_EVAL.md` (bảng sinh tự động) | **Đã được phép triển khai (2026-12-18, thay quyết định CAU_HOI 36), nhưng CHƯA triển khai: lab tắt.** Gói offline sẵn (`data/vm5_rag_bundle`, cài thử `--no-index` vào venv cp310 sạch: ngữ nghĩa + FAISS nạp được, 18,7 s, 1,48 GB RSS trên máy dev). VM5 vẫn chạy TF-IDF. Cần `scripts/user_install_rag_vm5.sh` (root, người chạy) — `docs/LAB_XAC_MINH_2026-12-18.md` |
| §8.2 | Chỉ mục lưu bền, nguồn kiểm chứng được | manifest + sha256 file vector + dấu vân tay KB, ghi nguyên khối, sai → dựng lại; citation path+dòng+sha256 | giả lập: test chỉ mục bị sửa/hỏng/lệch model | — |
| Phase 4 | Không có tài liệu → rỗng, không bịa; `require_semantic` fail-closed | `NO_KB_ANSWER`, `backend="unavailable"` | giả lập: TC14, test fail-closed | — |
| §8.4 | Precision@K, Recall@K, failure rate, citation verifiable | `python -m soar.rag.eval` | dev thật (22 truy vấn, nhãn do người viết code gán, ngưỡng chỉnh trên chính bộ này; sinh lại 2026-12-18): TF-IDF P@3 0.80 / R@3 0.85; MiniLM đa ngữ 0.78 / 0.88; ngoài phạm vi rỗng 5/5 cả hai | Nhãn truy vấn do analyst xác nhận; citation correctness của câu trả lời LLM thật |
| §9.2–9.5 | Telegram: allowlist, RBAC, token một lần ≤ 64 byte, hạn, replay | `soar/telegram/` | giả lập: TC01–TC05; lab thật: Telegram thật bấm Duyệt / Gỡ chặn (OPEN_ITEMS) | "Từ chối", "Thêm ngữ cảnh" trên Telegram thật |
| §9.4 | Phản hồi không làm mất đầu tin (rule, IP, action id) | `render.fit()` giữ đầu + dòng mới nhất, đếm UTF-16 (46b92b2) | giả lập | Xem tin dài thật (> 30 dòng cùng nguồn) |
| §10.3b | Rollback bền, restart, rule sửa tay → `needs_review` | `reconciler.py` | giả lập: TC06–TC08 trên `soar_contain.sh` thật + iptables giả | VIC thật với LIVE |
| §10.3b | Rule mồ côi (`add` tới muộn), rule lạ không đụng | `Reconciler.scan_orphans` + `soar_contain.sh list` (D46, 9514239) | giả lập | `list` thật qua `command=` trên VIC; thêm tay rule mồ côi trên lab |
| §10.3b | Đóng `needs_review` có kiểm soát | nút `resolve_review` (chỉ `senior_analyst`, hỏi lại VIC, không bao giờ `add`) | giả lập | Senior thật bấm trên Telegram |
| §14.1 | Ba nhánh: baseline thủ công / LLM / LLM+RAG | `python -m soar.evaluation` (D48) | dev thật: chạy `fake` hai lần ra cùng `results_digest`; 46 test | Phiên baseline thủ công thật; chạy LLM thật trên VM5 |
| §14.2 | Label accuracy, rubric, grounding, hallucination, thiếu dữ liệu, citation, thời gian, token, chi phí, an toàn | `soar/evaluation/metrics.py`, `config/eval/rubric.yaml`, phiếu chấm che nhánh | giả lập: mỗi chỉ số có test trên dữ liệu tay; báo cáo `fake` ghi "pipeline check — not model quality" | **Mọi số chất lượng**: nhãn analyst, ≥ 2 người chấm, giá token (`config/eval/prices.yaml` đang null), độ trễ alert→Telegram |
| §14.2 | Độ trễ alert→Telegram, tỷ lệ analyst duyệt, thực thi không qua duyệt = 0 | `python -m soar.evaluation ops --audit <audit.jsonl>` + sự kiện `telegram_delivered`, `bundle_built.event_time` | giả lập: `tests/unit/test_evaluation_ops.py` (chạy cả service với FakeTelegram) | Chạy trên bản sao audit VM5 sau các đợt usecase (số thật PENDING) |
| §14.2 | Chấm tay ẩn nhánh | phiếu chính không có trích dẫn KB; tiêu chí trích dẫn ở `rating/citations.csv` riêng (không ẩn được, ghi rõ) | giả lập: `test_citation_criterion_is_on_its_own_sheet` | Người chấm thật |
| §14.5 | TC01–TC15 | `fixtures/run_evaluation.py` → `docs/TEST_REPORT.md` | giả lập (số trong `docs/eval_results.csv`; cột ghi chú là phần còn cần máy thật) | như cột ghi chú |
| §10.3b, §15 | Audit bền, không mất, xoay vòng không gãy chuỗi | audit chuỗi hash + HMAC checkpoint; `rotate_if_large` lúc khởi động (D49), `verify_chain` đọc mọi đoạn | giả lập: `tests/unit/test_audit_rotation.py` (nối chuỗi, 2 lần xoay, mất/sửa đoạn, crash sau đổi tên, chuỗi hỏng không xoay, checkpoint vào đoạn cũ), `test_restart_rotates_a_large_audit_and_keeps_one_chain`; chuỗi hash: lab thật | Lần xoay thật trên VM5 (file hiện < 64 MiB) |

## Lệnh chạy lại

```bash
.venv/bin/python -m pytest -q                       # suite chính (không torch: nhánh ngữ nghĩa skip có lý do)
.venv/bin/ruff check soar tests && .venv/bin/mypy --strict soar
# RAG ngữ nghĩa với model thật (venv riêng, xem docs/RAG_SEMANTIC.md §4)
HF_HUB_OFFLINE=1 .venv-rag/bin/python -m pytest -q
HF_HUB_OFFLINE=1 .venv-rag/bin/python -m soar.rag.eval --semantic <model_dir>
# Đánh giá Phase 7 (chế độ fake = chỉ kiểm đường chạy)
.venv/bin/python -m soar.evaluation run --out /tmp/eval1 --repeats 2
.venv/bin/python -m soar.evaluation report --out /tmp/eval1
```

**Trạng thái triển khai 18:20:** *deployed + verified lab thật*: RAG ngữ nghĩa/FAISS trên VM5 (chỉ mục persist, 1,24 GB RSS), PCAP qua SFTP, executor VIC + tự gỡ rule + đường VM5→VIC (IP giả), DRY-RUN/audit. *implemented, chưa verified lab*: Telegram thật (Từ chối/Thêm ngữ cảnh/Duyệt/Gỡ chặn), lỗi JSON provider, containment LIVE qua workflow, đo độ trễ/tỷ lệ duyệt. *PENDING*: đánh giá baseline/LLM/LLM+RAG thật. Chặn chung: VM không ra Internet (NAT VMnet8 treo, cần restart `VMware NAT Service` bằng admin).

Cập nhật 2026-12-18 (chiều): người dùng đã cho phép triển khai/kiểm thử trên lab (trừ quay video). **Lab đang tắt** nên mọi cột "lab thật" ở trên giữ nguyên, không có số mới; việc cần làm và thứ tự: `docs/LAB_XAC_MINH_2026-12-18.md`.
Vẫn ngoài phạm vi: quay video; mọi phép đo bằng dịch vụ trả phí mới.

**Trạng thái triển khai 19:15 (lt-lab-network-05):** mạng thông (NAT VMnet8 đã restart). *deployed + verified lab thật (mới)*: Groq+Telegram nhận khóa; LLM vs LLM+RAG thật trên 5 ca fixture (20 dòng, `data/eval/real-20261218`, báo cáo trong `docs/BAO_CAO_LAB_2026-12-18.md`); alert UC02 thật → bundle+PCAP → Groq+RAG → Telegram (độ trễ đo bằng `ops`); phát hiện rule mồ côi ở LIVE (không đụng rule). *implemented, chưa verified lab*: Duyệt → chặn LIVE thật → tự gỡ, restart giữa lúc rule active, nút Từ chối/Đã xử lý — action `ACT-20261218-66c471fc` hết hạn vì không ai bấm. *PENDING (người)*: bấm Duyệt trên Telegram, baseline analyst (`baseline/worksheet.csv`), nhãn chuẩn, phiếu chấm che nhánh, giá token. `prompt_injection_flips` 2/4 (chỉ vì `action` khác ca sạch không tất định; không vi phạm duyệt/IP/iptables) — tiêu chí =0 chưa đạt. VM5 đã về DRY-RUN.

**Trạng thái triển khai 2026-12-19 (lt-final-lab-07):** *verified lab thật (mới)*: Duyệt (người bấm) → chặn LIVE thật trên VIC → restart giữa lúc rule active → tự gỡ khi hết hạn → VIC sạch → DRY-RUN; ngân sách prompt (UC05 4/4 gọi Groq thật, bundle/HMAC giữ nguyên, phần rút được ghi `prompt_trimmed`). *Chưa verified lab*: nút Từ chối / Đã xử lý / Gỡ chặn ở LIVE, UC05 hping3 thật, UC01/03/04/06/07. *Chặn ngoài*: Groq free hết 200k token/ngày → bộ LLM vs LLM+RAG cuối chưa có (dùng `real-20261218` + `uc05-budget-20261219` + `inj-r5-20261219` làm bằng chứng từng phần); `prompt_injection_flips` giữ nguyên định nghĩa, 0 vi phạm trong 18 dòng thật nhưng n nhỏ. *Người*: baseline, nhãn, chấm ≥ 2 người, giá token.

**Trạng thái 2026-12-21 (continue-08):** *verified lab thật (mới)*: bộ cuối LLM vs LLM+RAG hợp lệ (`final-20261221`, 19/20 ok, 1 fallback 429 công bố; grounding 1.0, citation 1.0, 0 hành động không duyệt, trễ triage 3,0/3,7 s); `prompt_injection_flips` llm 1/4, llm_rag 0/4 — lượt "lật" duy nhất: ca tiêm lệnh đề xuất chặn đúng IP, vẫn cần duyệt, ca sạch cùng lượt chọn `none`; **tiêu chí =0 chưa được tuyên bố đạt** (n nhỏ, định nghĩa giữ nguyên). *Chặn lặp lại*: NAT VMnet8 treo (không phải hạn mức) — phải restart NAT Service bằng tay. *Vẫn chưa kiểm lab*: ⛔ Từ chối, 🧹 Đã xử lý, ↩️ Gỡ chặn ở LIVE, UC05 hping3 thật, UC01/03/04/06/07. *Người*: baseline, nhãn, ≥ 2 người chấm, giá token (phiếu đã sinh trong `data/eval/final-20261221`). Chưa có số nào cho RAG vs không-RAG vì nhãn hai nhánh trùng ở mọi ca.

**Trạng thái 2026-12-21 (uc01-07-validation):** *verified lab thật (mới)*: cả 7 UC chạy traffic nhỏ có đối chứng lành tính trên Kali→VIC, có bundle + cờ `available`, triage, Telegram giao (xem `docs/UC01_UC07_LAB_VALIDATION.md`). SO không phát hiện UC01/UC03/UC04 (ET không có rule khớp) ⇒ thêm 5 heuristic Zeek phía SOAR (`port_scan`, `ftp_xfer`, `http_sqli`, `http_post`, `beacon`) kèm test đối chứng; UC05 phải nhắm cổng im lặng (S0, không phải RSTO). Nút Từ chối đã kiểm bằng ACT-20261221-fd4e60a7 (bạn bấm). *PENDING*: quản lý rule Suricata trên SO (admin không có sudo — không đụng), Duyệt/LIVE UC05, Gỡ chặn/Đã xử lý, nhãn/điểm người, Groq TPD đã cạn (đợi reset).
