# OPEN ITEMS — cần xác minh trên lab thật

Mỗi `TODO(CONFIRM)` trong code phải có một dòng ở đây.

| Mục | Nơi trong code | Cách xác minh | Trạng thái |
|---|---|---|---|
| Tên interface lab của VIC (`ens34`?) | `scripts/soar_contain.sh` (`LAB_IFACE="CHANGE_ME"`, script từ chối chạy khi chưa sửa) | `ip a` trên VIC, theo `scripts/setup_vic_soar_exec.md` | Chưa xác minh |
| `community_id` có bật trong Suricata/Zeek của SO không | `soar/integration` | xem 1 bản ghi eve/conn.log có trường `community_id` | **ĐÃ XÁC MINH** (có sẵn dạng `1:<base64>`, không tự tính lại) |
| Cách lấy PCAP programmatic trên bản SO free | `soar/integration/pcap.py` (`SuriPcapProvider`, `pcap_dir`) | `/nsm/suripcap/1/so-pcap.<epoch>` (o+r, cổng SFTP của `soar-reader` đọc được) | **ĐÃ XÁC MINH** 2026-12-18 (đọc + lọc luồng trên VM5); chưa có bundle alert thật kèm PCAP |
| Nhà cung cấp/model LLM | `config/settings.yaml` | chọn theo mục 12 spec | Groq `openai/gpt-oss-20b` (D39) |
| Model embedding + vector DB trên VM5 | `soar/rag/semantic.py`, `config/rag_sources.yaml` (`embedding:`) | Đã làm trên máy dev (D45): `paraphrase-multilingual-MiniLM-L12-v2` + FAISS, đo trong `docs/RAG_EVAL.md`. VM5: cài wheel + chép model + `index_dir` ghi được theo `docs/RAG_SEMANTIC.md` §5 | Code xong; gói offline + script cài sẵn (2026-12-18, được phép cài); **VM5 chưa cài vì lab tắt** (đang chạy TF-IDF, `fallback_reason` ghi rõ) |
| Định dạng Zeek trên SO (JSON với `ts` hay TSV) | `soar/integration/normalize.py` | Xem trực tiếp 1 dòng `/nsm/zeek/logs/current/conn.log` trên SO | **ĐÃ XÁC MINH** (JSON từng dòng, `ts` epoch float, có field mở rộng như `ja4`/`orig_mac_oui`, bỏ TODO) |
| Đường dẫn và cấu trúc xoay file Zeek trong thư mục ngày | `soar/integration/adapter_a_file.py` | Kiểm tra `/nsm/zeek/logs/current` và `/nsm/zeek/logs/YYYY-MM-DD/` trên SO | **ĐÃ XÁC MINH** (`current` là symlink tới `/nsm/zeek/spool/logger`; xoay mỗi giờ sang `<YYYY-MM-DD>/<type>.<HH:MM:SS>-<HH:MM:SS>.log.gz`; không giả định có `ftp.log`/`http.log`, bỏ TODO) |
| Endpoint, index pattern và cơ chế xác thực Elasticsearch nội bộ trên SO (Adapter B) | `soar/integration/adapter_b_es.py` | Kiểm tra cấu hình Elasticsearch / Elastic Agent trên SO | Chưa xác minh |
| Endpoint REST, OAuth2 token URL và scope của Connect API trên SO Pro (Adapter C) | `soar/integration/adapter_c_connect.py` | Tài liệu Connect API bản Pro khi có license | Chưa xác minh |
| Gemini `gemini-3.5-flash-lite` qua endpoint tương thích OpenAI nhận `response_format`, `max_tokens`; JSON qua validator | `config/settings.yaml` | `smoke_live --llm` trên VM5 | Đã xác minh 2026-12-03 (cảnh báo giả) |
| VM5 có `python3.10-venv` (ensurepip) không | `scripts/deploy_vm5.md` bước 3.2 | `python3 -m venv /tmp/t && echo ok` trên VM5 (có đường dự phòng bằng `PYTHONPATH` + wheel pip) |
| Tài khoản SSH `<USER>` trên VM5 và IP của host Windows trên VMnet10 | `scripts/deploy_vm5.md`, `config/settings.yaml` (protected_assets) | `whoami` trên VM5; `ipconfig` trên host |
| UC02 chỉ phát hiện chắc chắn qua Suricata sid 2002383; heuristic Zeek phụ không bắt được 2 đợt tấn công thật (độ dài kết nối > 10 s, cửa sổ cố định, không có `ftp.log`) | `soar/integration/heuristics.py` | Quyết định D12; muốn chỉnh thì thử thêm với tấn công và FTP bình thường | Giới hạn đã biết |
| NAT VMware đổi 192.168.94.0/24 → 192.168.17.0/24 (SO .130, VM5 .131, VIC .132, Kali .129, gw .2); đã thêm vào protected_assets/networks (54ce8d2). Firewall egress VM5 còn dải cũ → `scripts/user_fix_egress_nat.sh` (root, người chạy) | `config/settings.yaml` | `ip a` các VM 2026-12-18 | Đã áp trong repo; VM5 chờ root |
| IP host VMware trên VMnet10 (đang bảo vệ mặc định `10.10.10.1`) | `config/settings.yaml`, `scripts/soar_contain.sh` | `ipconfig` trên Windows | Chưa xác minh |
| Ngưỡng policy UC05 (S0 ≥ 100; ≥ 20 trong 10 s) | `config/policies/PCY-CONTAIN-DOS.yaml` | chạy hping3 thật trên lab | Chưa xác minh |
| Executor SSH tới VIC thật, `shellcheck` cho `soar_contain.sh` | `soar/response/executor.py`, `scripts/` | làm theo `scripts/setup_vic_soar_exec.md` mục 7 | Chưa xác minh |
| Giới hạn: ai giữ key `soar-exec` gọi thẳng được wrapper (không qua policy/duyệt); danh sách bảo vệ trên VIC là bản chép tĩnh | `scripts/soar_contain.sh` | giữ key chỉ cho user `soar`; đổi `protected_assets` thì cài lại wrapper | Chấp nhận tạm |
| Giới hạn: flood giả mạo IP nguồn có thể làm policy UC05 đề xuất chặn máy vô can; chỉ người duyệt ngăn được | `config/policies/PCY-CONTAIN-DOS.yaml` | quyết ở CAU_HOI 18 | Chưa quyết |
| Giới hạn: lệnh `add` treo trên VIC quá 120 s rồi mới chạy sẽ để lại rule không ai theo dõi | `soar/response/reconciler.py` (`scan_orphans`) | `docs/SAFETY_RECOVERY.md` mục "Còn PENDING trên lab" bước 1–2 | **Đã làm** (D46, test giả lập); chờ thử `list` thật trên VIC |
| Firewall VM5 cho phép theo IP đã phân giải (`vm5-egress.sh`, timer 10 phút): IP Gemini đổi nhanh có thể làm gọi LLM lỗi chập chờn (khi đó dùng phân tích theo luật) | `/usr/local/sbin/vm5-egress.sh` trên VM5 | theo dõi audit `triage_*`; nếu hay lỗi thì cho timer chạy dày hơn hoặc gộp IP cũ | Chưa quan sát |
| Unit `soar-app.service` chạy thật, bật live bằng drop-in. Telegram Bot API thật đã xác minh bằng `smoke_live --telegram` | `scripts/soar-app.service` | `docs/CHECKLIST_SANG_MAI.md` bước 5–7 | Unit chưa chạy |
| Action `needs_review` chặn đề xuất mới cho cùng IP | `soar/response/reconciler.py` (`resolve_review`), `soar/telegram/callbacks.py` | `SAFETY_RECOVERY.md` bước 3 (senior thật bấm "Đã xử lý") | **Đã làm** (D46, test giả lập); chờ Telegram thật |
| Xoay vòng file audit | `soar/common/audit.py` (`rotate_if_large`), `soar/app.py` | đợi file thật trên VM5 vượt 64 MiB, hoặc chạy thử với `audit_rotate_bytes` nhỏ trên bản sao | **Đã làm** (D49, test giả lập); chưa xoay trên VM5 |
| Timer hết hạn trên VIC thật (`systemd-run` do root gọi, tự gỡ khi VM5 chết) | `scripts/soar_contain.sh` | `setup_vic_soar_exec.md` mục 7, bài thử tự gỡ | Chưa xác minh (mới thử cú pháp bằng timer user trên WSL) |
| Chế độ dọn dẹp chạy dưới systemd trên VM5 khi thiếu file bí mật | `soar/app.py`, `scripts/soar-app.service` | đổi tên tạm file bí mật, restart, xem journal | Chưa xác minh |
| `user_run_vm5.sh`, `user_run_vic.sh` trên máy thật (mới chạy với lệnh hệ thống giả lập) | `scripts/` | chạy `--dry-run` rồi chạy thật theo `CHECKLIST_CUOI.md` | Chưa xác minh |
| Khóa `command=` qua sshd thật và `restrict` trên phiên bản OpenSSH của VIC | `scripts/user_run_vic.sh` | `CHECKLIST_CUOI.md` C6, C7 | Chưa xác minh |
| Giới hạn: rule SOAR được nạp lại sau reboot (nếu bạn lưu iptables) không còn timer trên VIC; chỉ VM5 còn sống mới gỡ | `scripts/soar_contain.sh`, `user_run_vic.sh` chỉ cảnh báo `netfilter-persistent` | đừng lưu iptables khi đang có rule SOAR | Chấp nhận tạm |
| Giới hạn: hai script chạy bằng root nằm trong home user thường; ai sửa được thư mục đó thì sửa được thứ root chạy | `~/soar-deploy/new`, `~/soar-vic` | xem lại file trước khi `sudo bash`; không cho người khác ghi | Chấp nhận |
| `user_run_vic.sh`: đăng nhập SSH thật từ VM5 qua `from=`/`command=`, `sudo -l` thật, `userdel` với home thuộc root | `scripts/user_run_vic.sh` | `CHECKLIST_CUOI.md` phần C | Chưa xác minh |
| Nút ↩️ Gỡ chặn trên Telegram thật | `soar/telegram` | — | **ĐÃ XÁC MINH** 2026-12-04 03:23 (DRY-RUN); còn "Từ chối" và "Thêm ngữ cảnh" bản mới |
| `vm5-egress.sh`: đã sửa để dùng IP cũ khi phân giải lỗi (áp 2026-12-04 03:01) | `/usr/local/sbin/vm5-egress.sh` | `journalctl -u vm5-egress` có dòng "không phân giải được" mà Telegram vẫn thông | Đã áp; nhánh lỗi chưa gặp trên máy thật |
| Nghỉ khi quá tải (D37) trên lab thật | `soar/ai/llm/openai_compat.py` | cần một đợt LLM trả 503/quá hạn khi có tấn công | Chưa gặp |
| Groq gói free: 8000 token/phút; một bundle thật dùng 7079 | `config/settings.yaml` | đếm `triage_fallback` khi có hai đợt tấn công sát nhau | Một đợt thật đạt (2026-12-04); hai đợt sát nhau chưa thử |
| Groq trả HTTP 400 `json_validate_failed` (1/7 lần đo) | `soar/ai/llm/openai_compat.py`, `soar/ai/triage.py` | đếm `provider_rejected` trong audit Groq thật | **Đã làm** (D47, test MockTransport); chờ đếm trên Groq thật |
| Nhiều dòng "cùng nguồn" nối vào một tin duyệt có thể cắt mất đầu tin | `soar/telegram/render.py` (`fit`) | tấn công kéo dài, xem tin trên Telegram | **Đã làm** (giữ đầu + dòng mới nhất, đếm UTF-16); chờ xem Telegram thật |
| Kho RAG chứa kết quả mong đợi của UC01–UC07 (rò rỉ đáp án) | `config/rag_sources.yaml` | — | **ĐÃ SỬA** 2026-12-04 (D43); chờ đo lại bước B với kho mới |
| `mitre_downgraded` xuất hiện ở lần chạy thật và các lần đo Groq | `soar/ai/prompt.py` | đo lại với Groq thật | Prompt đã sửa (df5fb53), test prompt khớp validator (f6b5e7b); **chờ đo lại** |
| Đánh giá Phase 7: bundle thật, nhãn analyst, phiên baseline thủ công, chấm tay che nhánh, chạy LLM thật, giá token | `soar/evaluation`, `config/eval/` | `docs/EVALUATION.md` (lệnh từng bước) | Khung xong (D48); **mọi số liệu chất lượng PENDING** |
| Độ trễ alert→Telegram, tỷ lệ analyst duyệt, số lần thực thi không có duyệt (§14.2) | `soar/evaluation/ops.py` (`python -m soar.evaluation ops --audit <audit.jsonl>`), sự kiện `telegram_delivered` | chạy trên bản sao audit VM5 sau các đợt usecase | Công cụ xong; **số thật PENDING** (cần audit từ lab, có sự kiện mới này) |
