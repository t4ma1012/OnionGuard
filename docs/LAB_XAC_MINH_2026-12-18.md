# Xác minh trên lab thật — 2026-12-18 (trạng thái + việc cần bạn làm)

**Trạng thái lúc ghi: lab TẮT.** Không có tiến trình `vmware-vmx` trên host Windows, host không có adapter VMnet10, SSH tới
SO `10.10.1.2`, VM5 `10.10.1.30`, VIC `10.10.1.20`, Kali `10.10.1.10` đều `Connection timed out` (`scripts/lab_preflight.sh`).
`vmrun` bị từ chối quyền ở phiên này nên không bật VM được. Chưa có lệnh nào chạm lab. Không có số liệu lab mới trong đợt này.

## 1. Bạn cần làm (≈ 5 phút), rồi bảo Claude chạy tiếp

1. Bật 4 VM trong VMware: **Security Onion (so-eval)**, **VM5-AI-SOAR**, **VIC = Ubuntu 22**, **Kali** (đợi SO lên hẳn, ~5 phút).
2. Trong WSL: `scripts/lab_preflight.sh` — phải ra 4 dòng `OK`. Nếu vẫn timeout: kiểm VMware → Edit → Virtual Network Editor có mạng host-only `10.10.1.0/24` và `10.10.10.0/24`, rồi gửi `ipconfig` của host.
3. (Việc người, làm được ngay, không cần lab) **Baseline thủ công** — mục 3 dưới đây.

Sau đó Claude làm theo thứ tự (mỗi bước dừng nếu không đạt, rollback = bỏ drop-in / xoá rule thử / DRY-RUN):

| # | Bước | Cần root? | Gói đã chuẩn bị |
|---|---|---|---|
| 1 | Chép code mới vào `~/soar-deploy/new` trên VM5 (ssh, `git archive`) | không | `scripts/install_soar_app.md` §1 |
| 2 | `sudo bash ~/soar-deploy/new/scripts/user_run_vm5.sh` (đồng bộ app, DRY-RUN) | **bạn** | có sẵn |
| 3 | `scp -r data/vm5_rag_bundle t4ma@10.10.1.30:~/rag-bundle` (≈ 750 MB) rồi `sudo bash ~/soar-deploy/new/scripts/user_install_rag_vm5.sh` (sha256, cài wheel, model, drop-in, restart, in `rag_backend`; `--rollback` để về TF-IDF) | **bạn** | `data/vm5_rag_bundle/` (47 wheel + model, đã thử cài offline vào venv cp310 sạch) |
| 4 | Đo RAM / thời gian nạp model trên VM5 (8 GB; máy dev cần 1,4 GB, 19 s), `require_semantic` giữ `false` | không | — |
| 5 | Telegram thật: "Từ chối", "Thêm ngữ cảnh", "Duyệt", "Gỡ chặn" — **bạn bấm** | bạn | — |
| 6 | Bật LIVE có giới hạn trên VIC (`CHECKLIST_CUOI.md` C+D): chặn/gỡ IP Kali thử, restart giữa chừng, rule mồ côi thêm tay, rồi **trả về DRY-RUN** | **bạn** (bật LIVE) | `scripts/user_run_vic.sh`, `SAFETY_RECOVERY.md` |
| 7 | Chạy UC (hydra FTP, hping3 SYN) từ Kali tới VIC `10.10.10.20` có giới hạn; lấy bundle thật; chạy `evaluation run --llm configured --allow-network-llm` (Groq trong hạn mức hiện có) | không | `docs/EVALUATION.md` §3, §7 |
| 8 | `python -m soar.evaluation ops --audit <bản sao audit>` cho độ trễ alert→Telegram, tỷ lệ duyệt, thực thi không duyệt | không | có sẵn |
| 9 | PCAP trên SO bản free (`/nsm/suripcap/`, OPEN_ITEMS): thử, ghi kết quả đúng thực tế (có thể là "không hỗ trợ") | không | — |

Ràng buộc giữ nguyên: không đọc `secrets.env`; `sudo -u soar` không phải root; không bấm thay người duyệt; Kali chỉ tấn công `10.10.10.20`;
máy quản trị `10.10.1.0/24` và host `10.10.10.1` luôn được bảo vệ.

## 2. Đã làm được không cần lab (đạt ở máy dev, ghi rõ không phải bằng chứng lab)

- Gói offline RAG ngữ nghĩa cho VM5: `data/vm5_rag_bundle/` (gitignore): 47 wheel cp310 (torch 2.14.1+cpu, sentence-transformers 6.3.0, faiss-cpu 1.16.1, numpy 2.2.6…), `model.tgz` 441 MB, `SHA256SUMS`.
  Thử cài `--no-index` vào venv Python 3.10 sạch + `requirements.lock`: nạp được `sentence-transformers` + FAISS flat, `index_status=built`, 18,7 s, RSS 1,48 GB.
- Biến môi trường `SOAR_RAG_MODEL_PATH`, `SOAR_RAG_INDEX_DIR` (`soar/rag/store.py`) vì `/opt/soar/app` chỉ đọc; test `test_env_overrides_point_index_and_model_outside_the_repo`.
- `scripts/user_install_rag_vm5.sh` (chỉ cài gói chưa có trong `requirements.lock`: 37/47; không đụng executor/secrets; có `--rollback`). Mới kiểm `bash -n` và lọc gói, **chưa chạy thật**.
- `scripts/lab_preflight.sh`.
- Phiếu baseline cho analyst (5 ca fixture): `data/eval/real-20261218/baseline/worksheet.csv`.

## 3. Baseline thủ công (việc của người, làm ngay được)

Chỉ analyst thật làm; Claude không điền hộ, không bịa giờ. Mở `data/eval/real-20261218/baseline/worksheet.csv` (Excel/LibreOffice, UTF-8).
Với mỗi hàng (5 ca): mở file ở cột `bundle_file`, **đừng xem kết quả AI**, bấm giờ rồi điền `analyst`, `started_at`, `ended_at` (vd `2026-12-18T21:00:00+07:00`),
`label` (một trong `brute-force-ftp, sqli, dos, exfil, c2, recon, ftp-abuse, unknown`), `summary`, `evidence_cited` (item id, cách nhau `;`), `missing_info`, `action` (`none|propose_contain_ip|isolate_sim`).
Xong: `python -m soar.evaluation import-worksheet --out data/eval/real-20261218 --sheet data/eval/real-20261218/baseline/worksheet.csv`.
Nhãn chuẩn (ground truth) `labels.csv`: `case_id,label,analyst,confirmed_at,basis`, rồi `import-labels`. Chấm tay che nhánh (≥ 2 người) chỉ làm được sau khi có kết quả LLM thật (bước 7).
Các ca lab thật (bước 7) sẽ cần thêm một phiếu baseline nữa; Claude sẽ xuất sau khi có bundle.
