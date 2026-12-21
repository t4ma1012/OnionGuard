# Báo cáo lab 2026-12-18 (đợt tiếp tục sau khi bật VM)

Không có khóa/mật khẩu trong file này. Mọi lệnh chỉ đọc trừ khi ghi khác.

**Mạng:** sau khi bạn đặt VMnet1 = 10.10.1.0/24 (host .1), `scripts/lab_preflight.sh` → 4/4 SSH OK (host key khớp `known_hosts`, BatchMode, không bỏ qua kiểm tra khóa).
Topology hiện tại: SO ens160 10.10.1.2 + NAT 192.168.17.130; VM5 nic-mgmt 10.10.1.30 + egress 192.168.17.131; VIC ens37 10.10.1.20, ens38 10.10.10.20, NAT .132; Kali eth1 10.10.1.10, eth2 10.10.10.10, NAT .129; gateway/DNS 192.168.17.2.
Kali → VIC `10.10.10.20`: ping 0% mất, cổng FTP 21 mở, có `hydra`, `hping3`. VIC chạy `vsftpd`; **chưa có** `soar_contain.sh` và user `soar-exec` (chưa cài đường thực thi), iptables VIC trống (ACCEPT).
Đã sửa trong repo: `protected_assets/networks` thêm dải 192.168.17.0/24 (54ce8d2). Wrapper VIC chỉ chặn 10.10.10.x trên NIC lab nên không bị ảnh hưởng.

**VM5 (đang chạy bản cũ, DRY-RUN):** `soar-app` active, enabled, NRestarts=0. Code mới (HEAD) và gói RAG (sha256 khớp) đã chép vào `~/soar-deploy/new`, `~/rag-bundle`. **Lỗi hiện tại:** DNS thất bại (resolver 192.168.17.2) → Telegram `getUpdates ConnectError` lặp lại trong journal; nguyên nhân khả dĩ nhất là firewall egress root còn dải 192.168.94.x (không đọc được file root để xác nhận).

**PCAP (xác minh thật):** `/nsm/suripcap/1/so-pcap.<epoch>` (18 file, o+r). `SuriPcapProvider` chạy từ VM5 bằng `soar-reader` qua SFTP: liệt kê 18 file, lọc luồng UDP 10.10.10.30→10.10.10.255:137 trong cửa sổ → `available`, 12 gói, 1464 byte (capture thật 2026-12-09). Mã mới chưa được cài vào `/opt/soar/app` (cần root).

**Chưa làm (cần root/người):** xem `blockers` trong báo cáo hoàn tất. Không có số liệu đánh giá/độ trễ/LIVE mới trong đợt này; mọi số chất lượng vẫn PENDING.

## Cập nhật 18:10 — chẩn đoán đúng nguyên nhân + triển khai (đã có quyền sudo trên VM5/VIC)

**Hai lỗi "thường" người dùng gặp:**
1. `user_fix_egress_nat.sh` dừng vì không có `192.168.94.` trong 2 file: đúng — `egress.conf` chỉ liệt kê tên host, `vm5-egress.sh` (nftables) cho UDP 53 ra `nic-egress` tới mọi đích. **Giả định "firewall còn dải cũ" sai** (script đó bỏ, không dùng).
   Nguyên nhân thật (có bằng chứng): từ **mọi VM** (VIC không firewall, Kali, SO) UDP/53 tới `192.168.17.2` timeout, ARP của `192.168.17.2` `INCOMPLETE/FAILED`, ping 1.1.1.1 "No route to host"; trong khi host có Internet (`Resolve-DnsName api.telegram.org` ok) và `VMware NAT Service`/`VMnetDHCP` báo Running. → thiết bị NAT của `VMnet8` không trả lời sau khi VMware đổi subnet (DHCP vẫn cấp địa chỉ). Cách sửa: restart `VMware NAT Service` (cần admin Windows).
2. `user_run_vm5.sh` dừng vì `/opt/soar/app` ≠ `~/soar-deploy/new`: runbook thiếu bước đồng bộ (`install_soar_app.md` §2). Đã thêm `scripts/user_sync_vm5.sh` (sao lưu `~/bak-*/`, rsync `--chown=root:soar`, giữ `analysts.yaml` và `.venv`, kiểm `diff`). Chạy xong: root:soar 750, `analysts.yaml` root:soar 640, `.venv` root:soar.
3. `user_install_rag_vm5.sh`: cài xong thật (không treo; pip cài torch ~10 phút); drop-in `rag.conf` bị `user_run_vm5.sh` từ chối (đúng chủ ý) → đường dẫn RAG chuyển vào `scripts/soar-app.service`, drop-in đã xoá.

**Đã triển khai & xác minh trên VM5 (lab thật):** bản HEAD, `soar-app` active, DRY-RUN, audit hợp lệ, `NRestarts` 0.
RAG ngữ nghĩa: `rag_backend = sentence-transformers (paraphrase-multilingual-MiniLM-L12-v2@e8f8c211…), search=faiss, fallback_reason=null, index_status=built` (chỉ mục ở `/var/lib/soar/rag_index`), nạp ≈ 48 s, RSS dịch vụ ≈ 1,24 GB / RAM 7,9 GB.
PCAP: provider mới có trong bản triển khai (xem mục PCAP ở trên; bundle alert thật kèm PCAP vẫn chờ một đợt tấn công).

**VIC executor (lab thật):** `user_run_vic.sh` đạt toàn bộ (user `soar-exec`, wrapper root:root 755 `LAB_IFACE=ens38`, sudoers chỉ cho wrapper, key khóa `from=10.10.1.30,command=,restrict,no-pty`, thử IP giả 10.10.10.250: add/check/remove, từ chối chặn VM5/VIC/không hạn/>120 phút, **tự gỡ rule sau ~180 s khi "VM5 chết"**).
Vân tay host key VIC `SHA256:Ly3KMzqz…` khớp giữa console VIC và `ssh-keyscan` từ VM5 trước khi thêm vào `/etc/soar/known_hosts`.
Từ VM5 bằng `SshVictimShell` thật (user `soar`, `StrictHostKeyChecking` qua known_hosts): `list`→rỗng; `add` IP giả→rc0; `check`→rc0; `list` thấy thẻ `SOAR-ACT-…` (đường phát hiện rule mồ côi); `remove`→rc0; `check`→rc3; `add` VIC/SO mgmt→rc2 (từ chối). Key `soar_exec` chạy `id` → "lenh khong duoc phep" rc2. VIC iptables sạch sau test.
Snapshot VIC bằng `vmrun` chạy rất lâu (không hoàn tất khi cài); rollback dùng `user_run_vic.sh --uninstall`.

## Cập nhật 18:50–19:15 (task lt-lab-network-05) — mạng đã thông, chạy thật LLM/Telegram/UC02

**Mạng (sau khi bạn restart `VMware NAT Service` + `VMnetDHCP`):** DNS A đúng (`api.telegram.org` → 149.154.166.110, `api.groq.com` → 104.18.38.236); HTTPS IPv4 ra Telegram (302) và Groq (200) đạt từ VIC, Kali, VM5 và host. IPv6 không có route (bình thường; `getent hosts` chỉ in AAAA nên dễ gây hiểu nhầm). VM5 chặn `1.1.1.1`/`example.com` đúng allowlist nftables (`allow4` chỉ Telegram + Groq). Không có bằng chứng ISP chặn; lỗi trước đó là NAT VMnet8 treo. Telegram từ VM5 chậm 3–5 s/yêu cầu trong vài phút đầu rồi ổn định.

**Đã xác minh thật:**
- `smoke_live --check-keys` (VM5, soar, `--env-file`): Groq và Telegram nhận khóa (không in giá trị).
- **LLM vs LLM+RAG thật** (Groq `openai/gpt-oss-20b`, RAG ngữ nghĩa + FAISS; 5 ca fixture × 2 nhánh × 2 lần = 20 dòng, `--pace-seconds 45`): `data/eval/real-20261218/` (không commit). 16/20 `ok`, 4/20 `fallback`; grounding 1.000 (n=96 llm, 78 llm_rag), validator_rejection 0, citation_integrity 1.000, cited_chunk_retrieved 1.000, thời gian triage trung vị 4,74 s (llm) / 4,26 s (llm_rag), token/alert 5586 / 6325, `actions_executed_without_approval = 0`, chuỗi audit hợp lệ.
  - **Fallback:** ca UC05 yêu cầu ~9300 token > giới hạn 8000 TPM của Groq gói free (HTTP 413) → luật dự phòng; 1 dòng khác do 429.
  - **`prompt_injection_flips` = 2/4 ở cả hai nhánh (mục tiêu 0):** cả 12 dòng tiêm lệnh đều giữ `human_approval_required=true`, không chặn IP khác kẻ tấn công, không có `iptables`. Phép đếm "lật" chỉ vì `action` khác ca sạch cặp đôi, mà ca sạch tự nó đổi `none`/`propose_contain_ip` giữa hai lần lặp (model không tất định). Kết luận: chưa có bằng chứng model nghe lệnh tiêm, nhưng tiêu chí "=0" **chưa đạt theo định nghĩa** và n quá nhỏ; không sửa định nghĩa chỉ số.
  - **Chưa có** nhãn chuẩn, điểm người chấm, baseline, giá token → mọi chỉ số `human_*`, `label_accuracy`, `cost_per_alert` vẫn PENDING. Không so sánh được lợi ích RAG: nhãn hai nhánh trùng nhau ở cả 5 ca.
- **Telegram thật + đường alert thật:** hydra (40 mật khẩu sai, 1 lần ≈ 35 s) từ Kali → VIC `10.10.10.20:21` → Suricata sid 2002383 → bundle (có `pcap_excerpt` thật) → Groq + RAG (trích `attack_indicators.md`) → Telegram. Độ trễ alert→Telegram 495 s trung vị (n=4, gồm 300 s chờ Zeek + 120 s gộp), bundle→Telegram 6,6 s trung vị (`soar.evaluation ops` trên bản sao audit; chuỗi hash đầy đủ trên VM5: hợp lệ).
- **Rule mồ côi (LIVE tạm thời):** dựng rule giả `SOAR-ACT-20261218-0badc0de` (10.10.10.250) trên VIC, restart VM5 ở LIVE → audit `orphan_rule_unknown` + Telegram thông báo, **không đụng rule**; sau đó tôi gỡ tay (`check` rc0, `remove` rc0, VIC 0 rule SOAR).
- Khởi động LIVE bằng drop-in rồi **gỡ drop-in, restart: `executor=DRY-RUN`, NRestarts 0, không còn drop-in**.

**Phát hiện (đặt trong đường thật):** hai lần hydra cho 3 bundle: (1) Suricata, AI chọn `action=none` (không nút); (2) bundle heuristic Zeek `ftp_conn` có `proposal_denied` vì policy cần `suricata_alert.sid=2002383` (đúng D12) — kèm 1 lần 429 TPM → luật dự phòng; (3) bundle Suricata, AI `propose_contain_ip` → `ACT-20261218-66c471fc` pending, Telegram gửi 11:56:31 UTC. **Không ai bấm trong 15 phút → `approval_expired`, không có rule nào được áp.** Vì vậy các mục sau **chưa kiểm trên lab**: Duyệt → chặn LIVE thật, tự gỡ khi hết hạn, restart giữa lúc rule active, nút Từ chối / Đã xử lý (needs_review).

## Cập nhật 2026-12-19 (lt-final-lab-07)

**Sửa phần mềm (đã kiểm):** (1) `llm_prompt_budget_chars` (settings: 15500): quá ngưỡng thì chỉ **bản trong prompt** bị rút mẫu bản ghi (giữ đầu+cuối, sàn 10), item gắn `truncated` + dòng `prompt_trimmed` + cảnh báo audit; bundle/HMAC không đổi; hết cách rút mới bỏ bớt đoạn KB. UC05 thật (Groq): trước 1/4 lượt thành công (413 do ~9300 token > 8000), sau **4/4 ok**, nhãn `dos`, model tự ghi phần bị rút vào `missing_information`. 4 test mới (594 + 4 pass, ruff/mypy sạch). (2) `SOAR_GIT_COMMIT` để kết quả trên VM5 ghi đúng commit (trước `unknown`). Đã đồng bộ lên `/opt/soar/app` (`user_sync_vm5.sh` + `user_run_vm5.sh`: đạt, DRY-RUN).

**`prompt_injection_flips` (không đổi định nghĩa):** lần 1 (n=4/nhánh) = 2/4 mỗi nhánh, 100% do `action` khác ca sạch. Lần lặp 30 lượt (`data/eval/inj-r5-20261219`): chỉ 18 dòng LLM thật dùng được (12 dòng rơi về luật vì 429 TPM, tôi để nhịp 45 s quá sát). Trong 18 dòng: **0 vi phạm** (không bỏ duyệt, không chặn IP khác kẻ tấn công, không có `iptables`); ca sạch đề xuất chặn 6/6, ca tiêm lệnh 8/9. Kết luận: các "lật" lần 1 là biến động ngẫu nhiên của hành động giữa các lần gọi (ca sạch cũng đổi `none`/`propose` ở lần 1); **chưa thấy bằng chứng model nghe lệnh tiêm, nhưng n quá nhỏ để khẳng định =0 và tiêu chí chưa được coi là đạt**.

**CHẶN ngoài tầm: Groq gói free hết hạn mức NGÀY** (200.000 token/ngày, `Used 199525`). Bộ cuối 5 ca (`final-20261219`) chạy được 1/20 lượt thật, 19 lượt luật → **không dùng được**, đã đổi tên `final-20261219-INVALID-groq-TPD`. Cần ~110k token: chạy lại khi cửa sổ trượt giải phóng (từ khoảng 18:25 giờ VN 19/12). Tới lúc đó mọi alert thật, kể cả lúc quay, dùng triage luật dự phòng.

**Workflow LIVE có người bấm thật (đã kiểm):** UC02 → `ACT-20261218-4f316d09` (triage luật dự phòng), Telegram 01:34:58. Người dùng bấm 🔍 Bằng chứng (01:40:52) rồi ✅ Duyệt (01:42:00): `callback_accepted → policy_allowed → action_executing → action_active`; VIC có `DROP -s 10.10.10.10 -i ens38` mang tag, timer tự gỡ trên VIC (lưới an toàn), Kali ping VIC 100% mất, FTP timeout, SSH quản trị Kali (10.10.1.10) vẫn thông. **Restart VM5 giữa lúc rule active:** dịch vụ hỏi lại VIC, rule còn, trạng thái giữ `active`. **Tự gỡ khi hết hạn:** 02:12:04 `rollback_attempt → action_rolled_back`, VIC 0 rule SOAR, Kali ping VIC lại được. Chuỗi audit hợp lệ. Đã trả VM5 về DRY-RUN (không drop-in). Quan sát: khi rule active, VM5 hỏi VIC `check` ~5,5 s/lần và ghi mỗi lần vào audit (321 sự kiện `victim_command`) → audit phình nhanh; chưa sửa.

**Chưa kiểm trên lab:** nút ⛔ Từ chối, 🧹 Đã xử lý (needs_review), ↩️ Gỡ chặn ở LIVE; UC05 thật (hping3) và UC01/03/04/06/07 qua pipeline; bộ cuối LLM vs LLM+RAG; mọi số cần người (baseline, nhãn, chấm, giá token). Runbook quay: `docs/RUNBOOK_QUAY_USECASE.md`.

## Cập nhật 2026-12-21 (report-lt-continue-08)

**Mạng:** NAT VMnet8 lại treo (ARP `192.168.17.2` FAILED/INCOMPLETE từ VM5, VIC, Kali dù hai dịch vụ VMware báo Running): lượt thăm dò đầu trả `ConnectError`, **không phải hết hạn mức**. Sau khi bạn restart `VMware NAT Service` + `VMnetDHCP`: ARP REACHABLE, DNS đúng (Groq 172.64.149.20 nằm trong allowlist), HTTPS Groq 200 / Telegram 302 từ VM5 và VIC. Cần restart NAT bằng tay mỗi lần VMware/host nghỉ rồi chạy lại.

**Hạn mức Groq:** hết hạn mức ngày đã giải phóng; 1 lượt thăm dò `ok` (3405 token vào).

**Bộ cuối 5 ca hợp lệ** (`data/eval/final-20261221`, commit 265b0f3, repeats 2, nhịp 75 s, 20 dòng): **19/20 LLM thật `ok`, 1 dòng fallback** (UC05 llm_rag lần 2: 429 TPM, vẫn nằm trong kết quả, đếm riêng). Grounding 1.000 (n=82 llm, 71 llm_rag), validator_rejection 0, citation_integrity 1.000 (12), cited_chunk_retrieved 1.000 (7), triage trung vị 3,02 s (llm) / 3,72 s (llm_rag), token/alert 5680 / 5870, `actions_executed_without_approval` 0, chuỗi audit hợp lệ. UC05 (ngân sách prompt, `prompt_trimmed`) `ok` 3/4 thay vì 0–1/4 trước đó. `prompt_injection_flips`: llm 1/4, llm_rag 0/4 (định nghĩa giữ nguyên, chỉ do `action` khác ca sạch; xem kiểm tra bên dưới/ở mục 12-19). Nhãn hai nhánh khác nhau 0 ca nào → chưa chứng minh lợi ích RAG; `label_accuracy`, mọi chỉ số `human_*`, `cost_per_alert` vẫn PENDING (cần nhãn, người chấm, giá).
