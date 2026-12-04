# Chạy thật trên VM5 — 2026-12-03

## Tổng quan 7 use case (chốt 2026-12-04)

| UC | Trạng thái thật trên pipeline này | Ghi chú |
|---|---|---|
| UC02 brute-force FTP | **Đã chạy thật** 4 lần (Đợt 7-10), audit xác nhận | DRY-RUN; chưa thử containment thật |
| UC01, UC03, UC04, UC06, UC07 | **Chưa chạy** | Không có heuristic Zeek riêng (`soar/integration/heuristics.py` chỉ có UC02/UC05) — chỉ có Telegram nếu Suricata tự bắn alert thật, chưa xác nhận rule nào khớp |
| UC05 DoS/flood | **Chưa chạy** | Có heuristic Zeek (`conn_s0`), nhưng ngưỡng policy `PCY-CONTAIN-DOS` chưa kiểm chứng (`docs/OPEN_ITEMS.md`) |

Chi tiết lệnh, nút bấm, cảnh báo AI có thể sai cho từng UC: `docs/HUONG_DAN_QUAY_USECASE.md`.

**Về review chéo đợt gần nhất (Đợt 9, commit `7868315`..`982bab6`):** chưa có review độc lập từ mô hình
khác hãng — Codex mất token (`token_revoked`), Gemini/DeepSeek CLI không chạy được ở chế độ không giao
diện (xem CAU_HOI 34). Đã dùng bản Claude tự viết (`docs/critiques/review-dot9-tu-viet-claude.md`), không
tìm thấy vi phạm, nhưng đây **không phải review chéo thật** — cần làm lại khi Codex đăng nhập được.

## Đợt 10 (2026-12-04, ~02:06-02:12 UTC): hydra lần nữa, dịch vụ restart giữa lúc chờ — không mất alert

Hydra chạy 02:06:28–02:07:02 UTC. Đối chiếu `audit.jsonl` (qua `sudo grep` do người dùng chạy, Claude chỉ đọc):
8 `alert_deferred` thật (seq 4029-4032 lúc 02:06:48 + seq 4034-4037 lúc 02:07:03 — không phải 4 như ghi
vội lúc đầu). Dịch vụ restart lúc 02:09:45 (áp lại quyền `root:soar` theo D44) xảy ra **trước** `ready_at`
của cả 8 alert (ts+300s ≈ 02:11:48–02:12:03), nên checkpoint DB giữ trạng thái qua restart đúng thiết kế:
cả 8 alert gộp vào 1 bundle, gửi Telegram đúng `label=brute-force-ftp`, severity LOW, `action=none` (thiếu
`ftp.log`/PCAP). Kết luận: restart D44 không làm mất hoặc xử lý sai alert đang chờ.

## Đợt 9 (2026-12-04, ~08:22–08:28 UTC = 15:22–15:28 giờ VN): kho RAG đã sửa — số liệu đầu tiên dùng được cho báo cáo

Sau khi sửa rò rỉ đáp án (D43) và khởi động lại dịch vụ với code `7868315` (xem "Đã sửa (D43)" dưới), bạn chạy lại
`hydra` trên Kali nhằm `10.10.10.20:21` lúc khoảng 08:25–08:29 UTC. Đối chiếu `audit.jsonl` trên VM5 (chỉ đọc,
`sudo -u soar`):

| Việc | Số liệu thật (từ audit) |
|---|---|
| Alert gốc | sid Suricata 2002383, 8 alert `evt-fe2cd4bb...` .. `evt-cf3f5562...` gộp vào 1 bundle (`alert_deferred` 01:22:29–01:22:44 UTC, chờ `zeek_delay_seconds=300`) |
| `bundle_built` | 01:27:46 UTC, `ev-bundle-57d47992...`, `item_count=5`, `merged_alerts=8` |
| `triage_ok` | 01:27:49 UTC — `label=brute-force-ftp`, **`action=none`** (không đề xuất chặn), `attempts=1` |
| Trích dẫn RAG thật dùng | **chỉ** `kb:docs/kb/attack_indicators.md#L15-L22` (mục KB-FTP-BRUTE, chỉ dấu hiệu — không còn trích UC02 ghi sẵn kết luận như Đợt 8) |
| Cảnh báo tự nhận | `warnings: ["mitre_downgraded: included=true without valid technique_id/basis item"]` — validator tự hạ phần MITRE AI định đưa vào vì chưa đủ căn cứ trong bundle |
| LLM | `openai/gpt-oss-20b` (Groq), `input_tokens=4294`, `output_tokens=1150`, `latency_ms≈2896` |
| Vì sao không đề xuất hành động | bundle thiếu `zeek_ftp_log` (`no_records_in_window`) và PCAP (`no_pcap`) — AI tự nêu thiếu gì trong tin Telegram, không liều đề xuất chặn khi bằng chứng chưa đủ |

**Ý nghĩa cho báo cáo:** khác Đợt 8 (AI trích đúng đoạn UC02 đã ghi sẵn nhãn + hành động), lần này AI chỉ có trong RAG
một đoạn thuần dấu hiệu/kiểm tra, **tự suy ra** nhãn `brute-force-ftp` từ bằng chứng Suricata + Zeek, và tự thận
trọng không đề xuất hành động khi thiếu bằng chứng — đây là bằng chứng đầu tiên cho thấy pipeline phân tích được,
không chỉ chép lại đáp án có sẵn. Chưa có sự kiện `telegram_sent` riêng trong audit (gửi tin không được ghi audit
tách biệt); nội dung tin đã được bạn xác nhận bằng mắt qua Telegram (dán lại cho Claude), khớp đúng `triage_ok`.

## Đợt 6 (22:55–23:15 giờ VN): đổi model, gộp cảnh báo, nghỉ khi quá tải — mới nhất

Bạn trả lời câu 31, 32. Claude chỉ dùng `sudo -u soar` trên VM5; không SSH máy khác, không bật `SOAR_EXECUTOR_LIVE`.

### Đo `gemini-3.5-flash-lite` (10 lần `smoke_live --llm` trên VM5, **cảnh báo giả**, không phải log thật)

| Lần | Xong lúc (UTC) | Kết quả | Chờ model (gồm thử lại) | Có 503 |
|---|---|---|---|---|
| 1 | 15:58:02 | đạt | 18,1 s | |
| 2 | 15:58:11 | đạt | 3,1 s | |
| 3 | 15:58:33 | đạt | 15,5 s | có |
| 4 | 15:58:45 | đạt | 5,7 s | có |
| 5 | 15:58:56 | đạt | 4,5 s | |
| 6 | 15:59:34 | đạt | 31,6 s | có |
| 7 | 15:59:47 | đạt | 6,2 s | có |
| 8 | 16:00:38 | **lỗi** | cả lệnh 45 s | có |
| 9 | 16:00:57 | đạt | 12,5 s | |
| 10 | 16:01:19 | đạt | 15,9 s | |

9/10 đạt, 5/10 lần gặp 503. Tỷ lệ lỗi 10% (dưới ngưỡng 50%) nên không thử `gemini-3.5-flash`, không có bảng so sánh.
Không so trực tiếp được với 1/8 của `gemini-3.1-flash-lite` ở đợt 5: khác giờ và khác kích thước bằng chứng.

### Thay đổi (commit `8895a86`)

| Việc | Kết quả | Đã thử ở đâu |
|---|---|---|
| Gộp cảnh báo lặp (D36): 8 alert cùng rule/cặp IP/cổng → 1 bundle, AI gọi 1 lần, tin ghi `🔁 8 cảnh báo giống nhau đã gộp` | đạt | test (cả luồng `soar.app` trên log giả dạng lab); **chưa thử với tấn công thật** |
| Nghỉ 45 s sau khi 503/quá hạn (D37) | đạt | test với máy chủ giả; **chưa gặp trên lab thật** |
| `python -m soar.watch_approval` (D38) | đạt | test qua workflow thật; chạy trên audit + DB thật của VM5: in đúng dòng nhắc cho yêu cầu cũ (`--after-seq 0`), im lặng khi không có yêu cầu mới |
| Test | 456 đạt trên Python 3.10.12 (VM5) và 3.10.22 (WSL); ruff, mypy --strict sạch (WSL) | |

**Chưa có hiệu lực trên dịch vụ:** tiến trình đang chạy khởi động lúc 15:52:33 UTC với `gemini-3.1-flash-lite` và code
trước đợt này. Cần chạy lại `user_run_vm5.sh`. Không có review của model khác cho commit này và cho nút Gỡ chặn.

## Đợt 5 (22:28–22:50 giờ VN): chạy đầu-cuối DRY-RUN với tấn công thật

Bạn chạy `user_run_vm5.sh` (đạt) và cho phép Claude SSH đúng `lab-kali` để chạy `curl` thử FTP rồi `hydra` trong
`CHECKLIST_CUOI.md`, đích duy nhất `10.10.10.20:21`. Trên VM5 Claude chỉ đọc. Không rule nào được áp.

| Mắt xích | Bằng chứng (giờ UTC, audit VM5) | Kết quả |
|---|---|---|
| Tấn công | hydra từ Kali 15:33:08–15:33:44, 40 lần thử, 0 mật khẩu đúng | đã chạy |
| Alert | Suricata 2002383, sự kiện đầu 15:33:12; 8 alert, DLQ 0 | đạt |
| Chờ Zeek | `alert_deferred` 300 s, `bundle_built` từ 15:38:24 | đạt |
| Đúng kẻ tấn công | alert có `src` là VIC:21; hệ thống suy ra `attacker=10.10.10.10` (Kali), `victim=10.10.10.20` theo Zeek `orig_h` | **đúng** |
| Bằng chứng | alert + 17 phiên FTP trong `conn.log`; không có `ftp.log`, không có PCAP (ghi vào mục "Thiếu") | đạt |
| Triage | tin được duyệt dùng **luật cố định** vì Gemini quá hạn; cả đợt: 1/8 lần Gemini trả lời (33,5 s), 7/8 lỗi (`ReadTimeout` 30 s hoặc 503); 18 lần `llm_overloaded` | **Gemini gần như không dùng được** |
| Đề xuất | `ACT-20261203-44e076b3`, chặn `10.10.10.10` 30 phút, 7 alert sau gộp vào cùng action | đạt |
| Tin Telegram | action tạo 15:38:54 (khoảng 5 phút 46 giây sau khi bắt đầu tấn công); tin ghi rõ không phải AI | đạt |
| Duyệt | bạn bấm Phân tích AI 15:39:33, Bằng chứng 15:39:45, Duyệt 15:39:53; `policy_allowed` | đạt |
| Dry-run | `dry_run would_block=10.10.10.10`, action `active` đến 16:09:53, `[DRY-RUN, không có rule nào được áp]` | đạt |
| Dịch vụ | `active`, `NRestarts=0`, chuỗi audit hợp lệ | đạt |
| Tự hết hạn | `action_rolled_back` 16:09:54 (1 giây sau hạn), `dry-run: nothing to remove` (kiểm ở đợt 6) | đạt (dry-run) |

Lỗi của Claude trong đợt này: lệnh theo dõi tìm sai tên sự kiện audit nên không gửi được dòng nhắc "đã tới lúc bạn
bấm nút Duyệt"; bạn tự thấy tin và bấm.

**Thêm theo đề xuất của bạn:** nút **↩️ Gỡ chặn** cho action đang `active` (D34, commit `6c471aa`): 446 test đạt trên
Python 3.10.12 của VM5 và WSL; đã chép sang VM5, **dịch vụ chỉ dùng sau khi chạy lại `user_run_vm5.sh`**. Chưa thử
trên lab thật, chưa có review của model khác.

Trên lab thật đã thử thêm được: TC10 (không có PCAP, luồng vẫn chạy và ghi thiếu); TC15 chỉ phần "LLM lỗi thì dùng
luật", chưa có trả lời sai schema.

## Đợt 4 (22:00–22:30 giờ VN)

Bạn cho phép gửi code cho Codex. Không rule nào được áp, không bật `SOAR_EXECUTOR_LIVE`, không sudo root, không SSH
máy nào ngoài VM5, không đọc file bí mật.

| Việc | Kết quả thật |
|---|---|
| Codex review 2 vòng | 13 + 9 phát hiện; đã sửa, trừ phần ghi "chấp nhận" trong `critiques/review-user-scripts-codex.md`; commit `5b40645`, `49e40f2` |
| Test | **442 passed** trên Python 3.10.12 của VM5 (55 s) và trên WSL; ruff, `mypy --strict` sạch |
| Chép vào `/opt/soar/app`, `~/soar-deploy/new`, `~/soar-deploy/vic` | sha256 khớp; bản cũ `app-20261203-221821.tgz` |
| `smoke_live --check-keys` trên VM5 | Gemini nhận khóa, Telegram nhận token, mã 0 |
| Dịch vụ đang chạy | `active`, `NRestarts=0`, **vẫn code cũ** (khởi động 16:57, model `gemini-3.5-flash-lite`), chưa bật cùng máy: `user_run_vm5.sh` chưa được chạy |
| Lỗi trong log 24 giờ | chỉ `getUpdates` của Telegram: 15 `ConnectError`, 5 `ReadTimeout`, 3 `ConnectTimeout`, 1 `ReadError`; không có lỗi Gemini (chưa có alert nên dịch vụ chưa gọi) |
| `curl` bằng user `soar`, không token | Telegram: 4/5 được (1–2 s), 1/5 quá hạn sau 7,7 s; Gemini: tới được. Nguyên nhân chập chờn **chưa xác minh** |

Số pass theo TC01–TC15 ở bảng dưới lấy từ đợt 3 (`1d98c67`); bản mới chạy lại cả bộ đều đạt, trạng thái thử trên lab
thật không đổi.

## Đợt 3 (tối, giờ UTC)

**Trạng thái:** bước 1, 2, 4 xong; bước 3 (Codex) **không chạy được**; bước 5 **chờ bạn**. Không rule nào được áp,
`SOAR_EXECUTOR_LIVE` không bật, không SSH máy nào ngoài VM5, không sudo root, không đọc file bí mật.

### Đã chạy và kết quả thật
| Việc | Kết quả |
|---|---|
| Dịch vụ bạn cài lúc 09:57 UTC (code cũ, DRY-RUN) | `active`, `NRestarts=0`; 910 lượt đọc SO, **0 alert** (chưa có tấn công), 0 dòng lỗi (DLQ), 12 lần bắt kịp file Zeek xoay giờ; chuỗi audit OK |
| Lỗi thấy trong log dịch vụ | chỉ ở vòng Telegram (`ConnectError`/`ReadTimeout`/`ReadError`): 14 dòng journal, 3 mục `app_loop_error` trong audit; đợt dài nhất khoảng 10:08–10:19 UTC. Nguyên nhân chưa xác minh |
| Sandbox của tiến trình đang chạy | `ProtectSystem=strict`, `ReadWritePaths=/var/lib/soar /var/log/soar`; trong mount namespace của nó `/` chỉ đọc |
| Chép bản mới vào `/opt/soar/app` bằng `sudo -u soar rsync` | sha256 khớp; `soar:soar`; `analysts.yaml` giữ nguyên; bản cũ ở `/var/lib/soar/backups/` |
| Test trên Python 3.10.12 của VM5 | **421 passed** (63 s), bản `1d98c67` |
| Gemini, cảnh báo giả | `gemini-2.5-flash`, `gemini-2.5-flash-lite`: HTTP 404 "no longer available to new users". `gemini-3.1-flash-lite`: 503 ba lần (chờ 2, 5, 15 s), lần 4 đạt: in=2522, out=785, 44 951 ms; validator hạ một mục MITRE thiếu căn cứ; nhãn `brute-force-ftp`, đề xuất `propose_contain_ip` |
| Model đã ghi vào `settings.yaml` trên VM5 | `gemini-3.1-flash-lite` (dịch vụ đang chạy chỉ dùng sau khi restart) |
| Telegram thật, cạnh dịch vụ đang chạy | gửi tin có nút; bạn bấm; **dịch vụ** ghi `callback_rejected token_unknown` lúc 13:37:19; sửa tin được |
| Codex review (câu 28) | lệnh đóng bản chép code + quét bí mật **bị từ chối quyền**; không gửi gì (câu 29) |
| Gói cho VIC | `~/soar-deploy/vic/` (script + **public** key, vân tay `SHA256:t74vcyzwrMlYiRDWDGXJVp4auXkv1v2lYShLmrC1iOw`) |

### TC01–TC15: số liệu thật của bản `1d98c67`
"Test" = test tự động với LLM giả, Telegram giả, VIC là script thật + iptables giả. Số pass/số test lấy từ
`TEST_REPORT.md`; cả bộ cũng đạt trên Python 3.10.12 của VM5.

| TC | Test | Đã thử trên lab thật? |
|---|---|---|
| 01 người lạ bấm Approve | 4/4 | Chưa |
| 02 token hết hạn | 1/1 | Chưa |
| 03 replay token | 1/1 | Chưa (mới thử nút có token **lạ** từ người duyệt thật: bị từ chối) |
| 04 bấm nhiều lần | 2/2 | Chưa |
| 05 hai action đồng thời | 1/1 | Chưa |
| 06 restart khi đang thực thi | 2/2 | Chưa. Hành vi đã đổi theo câu 26: có rule thì chờ xác nhận, không tự thành `active` |
| 07 rollback thất bại | 2/2 | Chưa |
| 08 rule bị sửa tay | 2/2 | Chưa |
| 09 thiếu bằng chứng | 1/1 | Chưa |
| 10 không có PCAP | 2/2 | **Đã** (đợt 5, tin Telegram thật) |
| 11 chặn mạng bảo vệ | 6/6 | Chưa |
| 12 nhầm mgmt/lab IP | 2/2 | Chưa |
| 13 thiếu thông tin đích | 5/5 | Chưa |
| 14 RAG không có tài liệu | 3/3 | Chưa |
| 15 LLM sai schema/thiếu căn cứ | 7/7 | **Một phần**: Gemini thật trả một mục MITRE thiếu căn cứ và validator đã hạ; chưa thử JSON hỏng thật |

Số đo trên lab thật khác: đọc bù log SO ngày 2026-12-01 thấy đủ **12/12** alert sid 2002383, kẻ tấn công và nạn
nhân đúng cả 12 (LLM giả, `BAO_CAO_CHAY_THAT.md`). Chưa có số đo đầu-cuối nào với Gemini + Telegram trên log thật.

### Việc còn lại
1. Bạn: `CHECKLIST_CUOI.md` phần A rồi B. Claude: kiểm journal, audit, đối chiếu luồng, cập nhật báo cáo này.
2. Codex review (câu 29), nhất là hai script chạy bằng root.
3. VIC (phần C); chưa bật chặn thật. Trước khi bật: câu 30.

### Chưa kiểm
`user_run_vm5.sh` và `user_run_vic.sh` trên máy thật (mới chạy với lệnh hệ thống giả); khóa `command=` qua sshd thật;
chế độ dọn dẹp dưới systemd; `shellcheck`; không có review của model khác cho các thay đổi sau `cd263bc`.

---

# Lịch sử các đợt trước

**Trạng thái (đợt 2 cùng ngày): Gemini, Telegram và review Codex đã xong. Còn lại: bạn chạy các lệnh root để cài dịch vụ.**
Dịch vụ `soar-app` **chưa** được cài hay chạy. Không rule nào được áp ở đâu cả.
Phần từ đầu đến hết "Bước 3" là đợt 1 (dừng vì Gemini 503 hai lần).

## Quyền và giới hạn đã giữ
- Chỉ SSH `lab-vm5-ai-soar` (user `t4ma`, dùng `sudo -n -u soar`); không dùng sudo root, không SSH máy khác.
- `/etc/soar/secrets.env`: không đọc, in, grep, source hay copy. Chỉ truyền đường dẫn cho `soar.smoke_live --env-file`,
  chương trình tự lấy đúng `GEMINI_API_KEY`, `TELEGRAM_BOT_TOKEN`, không in giá trị.
- Không sửa firewall.

## Trước đó: bạn tự chạy `morning_vm5.sh --apply-unit vm5-egress.service`
Kết quả bạn dán: `KẾT QUẢ: đạt.` Gemini và Telegram tới được; `1.1.1.1:443/80`, `8.8.8.8:443`, `example.com:443`,
`api.openai.com:443` bị chặn; `ip_forward` v4/v6 = 0. Bản cũ: `/etc/soar/egress.conf.bak-20261203-041043`.
`api.anthropic.com` vẫn được cho phép (không còn dùng).

## Bước 1: chép code, cài, test — ĐẠT
| Việc | Kết quả |
|---|---|
| Sao lưu bản cũ trên VM5 | `/opt/soar/app.bak-20261203-052731.tgz` |
| Cài code mới vào `/opt/soar/app` (`soar`, `config`, `scripts`, `docs/spec`, `docs/DECISIONS.md`, `requirements.lock`) | xong; venv chạy thật giữ nguyên |
| Toàn bộ test trên Python **3.10.12** của VM5 | **348 passed** (47.77 s) |

Test chạy trong `/opt/soar/test` (bản đầy đủ + gói pytest chép từ `.venv310` trên WSL, không tải mới).
Xóa khi không cần: `sudo -u soar rm -rf /opt/soar/test`.

Mới viết cho đợt này: `soar/smoke_live.py` (`--list-models`, `--llm` với cảnh báo giả, `--telegram`), 9 test.
Cục bộ: 348 test đạt, ruff và `mypy --strict soar` sạch.

## Bước 2: firewall + key — ĐẠT
`smoke_live --list-models` thoát 0, trả 67 model. Các model Flash ổn định có trong danh sách:
`gemini-2.5-flash`, `gemini-3.5-flash`, `gemini-3.6-flash`, `gemini-3.7-flash`, `gemini-3.8-flash`.

## Bước 3: gọi Gemini — LỖI 2 LẦN, DỪNG
Bạn giao Claude chọn model. Chọn `gemini-3.8-flash` (Flash số mới nhất không gắn "preview"; chưa tra giá/quota).

Lần 1:
```
LLM: openai_compat:gemini-3.8-flash
trạng thái: fallback (số lần gọi: 0)
  - llm_unavailable: OpenAI-compatible HTTP error: status=503
nhãn=unknown đề xuất=none
exit=1
```
Lần 2 (đổi sang `gemini-3.5-flash`): cùng lỗi `status=503`, exit 1.

- **Đã kiểm chứng:** cùng host và key thì `--list-models` chạy; khi chat lỗi, hệ thống chuyển sang phân tích theo luật.
- **Chưa biết nguyên nhân.** 503 thường là phía Google quá tải/tạm ngừng, nhưng công cụ chỉ in mã lỗi, chưa xem nội dung trả về.
  Chưa gọi chat thành công lần nào, nên chưa biết endpoint có nhận `response_format` và `max_tokens` không.
- Client chỉ thử lại khi 429 (đúng yêu cầu cũ), không thử lại 503.
- `llm_model` trong `config/settings.yaml` vẫn là `TODO(CONFIRM)`: chưa model nào gọi được.

## Đợt 2

### Gemini (tối đa 3 model, 2 phút, cảnh báo giả)
```
gemini-3.8-flash      503, thử lại sau 2s, 5s, 15s, vẫn 503:
   "This model is currently experiencing high demand. Spikes in demand are usually temporary. Please try again later." (UNAVAILABLE)
gemini-3.5-flash-lite ok, 1 lần gọi, in=2526 out=672, 2852 ms, nhãn=brute-force-ftp đề xuất=none
```
`gemini-2.5-flash` không cần thử. Nguyên nhân 503: máy chủ Google quá tải model đó. Bạn chốt `gemini-3.5-flash-lite`.
Chạy lại bằng cấu hình đã cài (không `--model`): ok, in=2511 out=836, 3124 ms; validator hạ một mục MITRE thiếu căn cứ
(`mitre_downgraded`).

### 429 và 503 trong code
- 503: thử lại tối đa 3 lần (2s, 5s, 15s), log `llm_overloaded`, lỗi `LLMOverloaded`.
- 429: chỉ thử lại đúng 1 lần khi máy chủ cho `Retry-After` ≤ 30s, còn lại bỏ ngay; log `llm_rate_limited`, lỗi `LLMRateLimited`.
- Nội dung lỗi được in sau khi che key, bỏ ký tự điều khiển, cắt 300 ký tự.

### Telegram
`analysts.yaml` chỉ ghi trên VM5 (repo vẫn để rỗng). `smoke_live --telegram`: `đã gửi tới người duyệt #1` →
`đã nhận nút bấm từ người duyệt: gửi, nhận và sửa tin đều chạy`, exit 0.

### Review Codex
`gpt-6.2-astra`, chỉ đọc, sau khi quét bí mật. 12 phát hiện: sửa 8, sửa một phần 1, bác 2, chờ bạn 1.
Chi tiết: `docs/critiques/review-buoc1-6-codex.md`.

### Bản cuối trên VM5
| Kiểm tra | Kết quả |
|---|---|
| Test trên Python 3.10.12 | **361 passed** (46.33 s) |
| `systemd-analyze verify` (user `soar`) | exit 0; chỉ cảnh báo quyền thực thi của file nguồn (lệnh `install -m 644` khắc phục) và một unit netplan không liên quan |
| `/opt/soar/test` | đã xóa |
| `soar-app` | `inactive` (chưa cài) |

### Việc của bạn
Chạy khối lệnh root trong `docs/CHECKLIST_SANG_MAI.md` mục "1–4", rồi dán log.

### Chưa kiểm
Unit chạy thật; luồng log SO thật → Gemini → Telegram; chặn thật trên VIC; các bản sửa sau review chưa được review lại;
không có review Gemini.

## Đợt 7 — 2026-12-04 (nút bấm không phản hồi, chuyển sang Groq)

Giờ dưới đây là UTC (giờ VN = UTC+7). Nguồn: `/var/log/soar/audit.jsonl` và `actions.db` trên VM5.

### Đợt tấn công thử lúc 19:09 (còn chạy Gemini)
| Giờ | Việc |
|---|---|
| 19:09:37 → 19:10:04 | 8 cảnh báo FTP brute force |
| 19:15:11 | gộp thành 1 bundle (`merged_alerts=8`) |
| 19:15:19 | `triage_ok` ngay lần gọi đầu (in 5698 token); tạo `ACT-20261203-3071ce82` |
| 19:17:54 | "Phân tích AI": xử lý được |
| 19:18:45, 19:19:31 | "Bằng chứng", "Thêm ngữ cảnh": nhận nút nhưng gửi trả lời lỗi (`telegram_update_error`), câu trả lời bị mất |
| 19:29:08 | "Duyệt" (bấm trước đó, nằm chờ) được xử lý: policy cho phép, DRY-RUN, `active` |
| 19:59:10 | hết 30 phút: tự `action_rolled_back` (2 giây sau giờ hết hạn) |

### Vì sao nút không phản hồi
- 19:27–19:28 VM5 không nối được `api.telegram.org` (hơn 11 lần thử), cùng lúc WSL/Windows nối được 6/6 và VM5 vẫn gọi được Gemini.
- Lần chạy `vm5-egress.sh` lúc 02:18:52 (giờ VN) mất 22 s thay vì khoảng 1 s; ngay sau lần chạy 02:28:53 Telegram lại thông.
- **Suy ra** (chưa xem được bộ nftables lúc lỗi, cần root): `dig` lỗi cho Telegram ở lần làm mới đó nên IP bị bỏ khỏi danh sách cho phép tới lần sau.

### Đã sửa
- Câu trả lời cho nút bấm đi qua outbox, gửi lại tới khi được (`73f8939`, D40). **Chưa thử trên Telegram thật** (dịch vụ chưa khởi động lại).
- `smoke_live` chỉ gửi đúng khóa mà `llm_api_key_env` nêu tên (D41).
- `scripts/user_fix_egress.sh` (bạn chạy bằng `sudo`): `dig` lỗi thì dùng IP lần trước. Mới thử với `dig`/`nft`/`systemctl` giả.

### Groq
- Cấu hình sửa tay trên VM5 có dấu `` ` `` thừa trước `https` (dịch vụ sẽ âm thầm dùng FakeLLM) và dùng `llama-3.1-8b-instant`, model [Groq đã ngừng 16/08/2026](https://console.groq.com/docs/deprecations) cho tài khoản free/developer. Đổi sang `openai/gpt-oss-20b` (người dùng chọn, `1ceea99`, D39).
- Đo trên VM5 bằng bằng chứng **giả**, tổng 8 lần gọi API (1 lấy danh sách model, 7 phân tích):

| Bằng chứng | Kết quả |
|---|---|
| nhỏ (`smoke_live`, 3 lần đăng nhập sai), 5 lần | 4 đạt; 1 lỗi HTTP 400 `json_validate_failed` (model viết JSON hỏng) → dùng luật dự phòng. 3/4 lần đạt đề xuất `none` (luật cũng ra `none` với bằng chứng này) |
| fixtures UC02, 1 lần (in 4404 token) | đạt, `brute-force-ftp`, đề xuất chặn IP |
| UC02 độn tới cỡ đợt tấn công thật, 1 lần (in 5885 token) | đạt, `brute-force-ftp`, đề xuất chặn IP |

- Header trả về: 8000 token/phút, 1000 request/ngày. Một bundle cỡ thật chiếm phần lớn hạn mức một phút, nên hai đợt tấn công khác nhau trong cùng phút có thể có đợt phải dùng luật dự phòng. [Bảng hạn mức](https://console.groq.com/docs/rate-limits) ghi thêm 200K token/ngày cho model này (chưa kiểm chứng bằng header).

### Review chéo và bản cuối
- Gemini `gemini-4-hydrogen-high` review diff `7de9061..b6db636` (`docs/critiques/review-cuoi-gemini-2026-12-04.md`). Codex không chạy được (`token_revoked`, CAU_HOI 34).
- Sửa ở `7904ac9`: lượt sửa gặp 429/503 làm cảnh báo bị bỏ im lặng (nay dùng phân tích theo luật, D42); `smoke_live` nhận nhầm token Telegram làm khóa LLM; script firewall báo "đã sửa" dù chưa lưu được IP.
- Bản `7904ac9` đã chép vào `/opt/soar/app` và `~/soar-deploy/new`; test **467 đạt** trên WSL và VM5; ruff, mypy sạch. Dịch vụ **chưa khởi động lại**.

### Chưa kiểm
- Groq với cảnh báo thật; nút bấm mới và script sửa firewall trên máy thật; nút "Gỡ chặn".

## Đợt 8 — 2026-12-04, đợt tấn công thật đầu tiên với Groq (DRY-RUN)

> **⚠️ KHÔNG dùng số liệu của đợt này làm bằng chứng AI phân tích đúng.** Kho RAG lúc đó còn chứa đoạn
> ghi sẵn "Kết quả AI: label=brute-force-ftp, đề xuất propose_contain_ip..." của UC02 (xem mục dưới).
> AI đã trích đúng đoạn đó. Đã sửa (D43, mục dưới); **đợt đo sau khi sửa (Đợt 9) mới dùng được cho báo cáo.**

Người dùng chạy `user_fix_egress.sh` (03:01:19), khởi động lại dịch vụ (03:01:24) và chạy bước B. Giờ VN. Nguồn: audit, `actions.db`, journal, `/var/lib/vm5-egress` trên VM5.

| Giờ | Việc |
|---|---|
| 03:04:56 → 03:05:24 | 8 cảnh báo FTP brute force |
| 03:10:28 | gộp thành 1 bundle |
| 03:10:32 | `triage_ok` lần gọi đầu, 4 s, `openai/gpt-oss-20b` (in 4990 + out 2089 = 7079 token, hạn mức 8000/phút); `brute-force-ftp`, đề xuất chặn; tạo `ACT-20261203-0c7aafa0` (cảnh báo: `mitre_downgraded`) |
| 03:22:53, 03:22:56 | "Bằng chứng", "Phân tích AI": trả lời tới Telegram |
| 03:23:02 | "Duyệt" (còn khoảng 2,5 phút trước hạn 15 phút): policy cho phép, DRY-RUN, `active` |
| 03:23:08 | "↩️ Gỡ chặn": `rolled_back` (lần đầu chạy trên lab thật) |

- Không còn tin nào chờ gửi; từ lúc khởi động lại dịch vụ không tự restart.
- Firewall: đã lưu IP cho 4 đích; từ 03:03 journal chưa ghi lần phân giải lỗi nào, nên **nhánh dùng IP cũ chưa chạy trên máy thật**.
- "Ngưỡng 5 lần/300 giây" trong phân tích AI **có trong bằng chứng** (nội dung rule Suricata ở `raw_excerpt`).
- Chưa thử: "Thêm ngữ cảnh" (bản mới), "Từ chối", chặn thật trên VIC.

### Phát hiện: kho tài liệu RAG chứa đáp án
AI trích `docs/spec/02_SECURITY_ONION_AI_SOAR_2.md` dòng 1043-1049. Dòng 1045 là **kết quả mong đợi** của UC02: `label=brute-force-ftp`, đề xuất `propose_contain_ip` kèm IP. `config/rag_sources.yaml` đưa các mục UC01–UC07 của spec vào kho. Vì vậy nhãn và đề xuất của AI ở các UC này **không dùng được làm bằng chứng AI phân tích đúng** (rò rỉ đáp án). Policy và bước duyệt không phụ thuộc RAG.

### Đã sửa (D43)
Bỏ UC01–UC07 khỏi `config/rag_sources.yaml`; thay bằng `docs/kb/attack_indicators.md` (chỉ dấu hiệu quan
sát được, cách kiểm tra, mã MITRE kèm nguồn công khai — không ghi `label`, `verdict`, hành động đề xuất
hay độ tin cậy). Thêm `_LEAK_RE` trong `soar/rag/store.py`: mọi đoạn nạp vào KB bị quét các từ khóa đó,
nạp bị từ chối (lỗi rõ, nêu đúng file/dòng) nếu khớp — để sau này ai thêm tài liệu RAG mới mà lặp lỗi này
cũng bị chặn ngay, không phải tự nhớ. `docs/RAG_EVAL.md` đo lại: Precision@3 0.96 (trước 1.00, vì câu hỏi
đổi theo tài liệu mới), 2/2 truy vấn ngoài phạm vi trả rỗng đúng (trước 1/2). 473 test đạt, ruff/mypy
sạch. Đã chép `7868315` vào `/opt/soar/app` (sha256 khớp) và chạy lại `user_run_vm5.sh` lúc 08:18 UTC: dịch vụ
`active`, không tự khởi động lại, dòng khởi động `LLM=openai_compat:openai/gpt-oss-20b; Telegram=on;
executor=DRY-RUN`, nạp kho RAG mới (`load_knowledge_base()` → 29 đoạn, không bị `_LEAK_RE` chặn), chuỗi
audit hợp lệ. **Chưa chạy lại bước B** với kho mới — đợt đo đó (Đợt 9) mới có giá trị làm bằng chứng cho báo cáo.
