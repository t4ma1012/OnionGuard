# SAFETY / RECOVERY — rà soát và sửa các mục mở (nhánh `t4ma1012/safety-recovery`)

Phạm vi: spec §7.2–7.5, §9.3–9.5, §10 (10.1b, 10.2, 10.3, 10.3b, 10.4, 10.5), §14.5 TC01–TC15.
Mọi bằng chứng dưới đây là **test offline**: FakeTelegram, FakeLLM / `httpx.MockTransport`, và
"VIC giả" (`tests/safety/victim.py`: chạy **script thật** `scripts/soar_contain.sh` trên `iptables`,
`systemd-run`, `ip`, `sudo` giả). Không SSH, không VM, không gọi LLM thật, không bật LIVE.

## Tóm tắt

| # | Mục | Kết quả | Commit |
|---|---|---|---|
| 1 | `add` treo rồi chạy muộn để lại rule không ai theo dõi | **Đã làm**: quét `soar_contain.sh list` đối chiếu store | 9514239 |
| 2 | `needs_review` không đóng được, chặn đề xuất mới cho cùng IP | **Đã làm**: nút Telegram cho `senior_analyst`, hỏi lại VIC trước | 9514239 |
| 3 | `mitre_downgraded`: prompt chưa nói `basis` phải chứa `item_id` | **Đã sửa từ trước** (df5fb53); thêm test ràng buộc prompt ↔ validator | f6b5e7b |
| 4 | `progress()` giữ phần cuối, cắt mất đầu tin | **Đã làm**: giữ đầu, cắt giữa có dấu, đếm UTF-16 | 46b92b2 |
| 5 | Groq HTTP 400 `json_validate_failed` → thẳng luật dự phòng | **Đã làm**: dùng lượt sửa với `failed_generation` đã che/cắt/bọc | 3094b51 |
| 6 | Rà các dòng OPEN_ITEMS còn lại | Phân loại bên dưới; không sửa thêm (xoay vòng audit không "nhỏ") | — |

DRY-RUN mặc định **không đổi**: `soar/response/executor.py::executor_from_env` chỉ live khi
`SOAR_EXECUTOR_LIVE == "1"`; được khẳng định bởi `tests/safety/test_response.py::test_default_is_dry_run_and_says_so`,
`test_live_mode_needs_the_exact_flag` và `tests/safety/test_safety_recovery.py::test_dry_run_stays_the_default`.

## 1. Rule mồ côi (late executor)

**Vấn đề.** `add` treo trên VIC lâu hơn timeout SSH: action ở `executing` + "không xác định"; sau
`APPLY_GRACE` (120 s) reconciler hỏi VIC, thấy không có rule → `failed` ("IP CHƯA bị chặn"). Nếu sau đó
`add` mới chạy xong, VIC có rule `SOAR-<id>` mà store coi là kết thúc → không ai gỡ (chỉ còn timer
`systemd-run` trên VIC, vốn được hẹn TRƯỚC khi rule được thêm, nên vẫn tự gỡ sau `<phút>+2`).

**Đã làm** (`soar/response/reconciler.py::Reconciler.scan_orphans`, `executor.py::Executor.list_tags`,
`workflow.py::ResponseWorkflow.scan_orphans`, gọi trong `App.act_once`):

- Chạy khi khởi động và mỗi `ORPHAN_SCAN_EVERY` = 10 phút; **chỉ khi executor live** (DRY-RUN không
  liên lạc VIC). Giữ `executor.lock` nên không xen với thực thi/rollback.
- `list_tags`: chỉ gửi `sudo -n /usr/local/sbin/soar_contain.sh list` tới `management_ip` **có trong
  inventory**; mã thoát ≠ 0 → `VictimUnreachable` (không bao giờ hiểu là "không có rule"); chỉ nhận từ
  output những từ khớp đúng `SOAR-ACT-YYYYMMDD-xxxxxxxx`.
- Xử lý theo §10.3b:

| Thấy trên VIC | Xử lý |
|---|---|
| Tag không có action trong store (hoặc action của máy khác) | **Không đụng**; audit `orphan_rule_unknown` + báo Telegram **một lần** (bảng `orphan_rules`) |
| Rule không mang tag | Không thấy được và không bao giờ đụng (`list` chỉ in tag `SOAR-ACT-…`) |
| Action đang mở (`pending…needs_review`) | Bỏ qua: đường thường đã theo dõi |
| Action `failed`, `check` = đúng rule | Rule của mình tới muộn = nghĩa vụ rollback: chuyển `active` (`LATE_APPLY`, audit `late_apply_detected`), báo "🆘 ĐANG bị chặn dù trước đó báo thất bại"; rollback thường gỡ + kiểm tra khi hết hạn (đã quá hạn → gỡ ngay ở vòng sau), có retry/backoff/needs_review như cũ |
| Action `expired`/`rejected`/dry-run (chưa từng gửi `add`), hoặc `rolled_back` mà rule xuất hiện lại | `needs_review`, không gỡ (có thể người can thiệp) |
| `check` = MISMATCH (rule bị sửa/nhân đôi) | `needs_review`, không gỡ |
| `check` = ABSENT (vừa mất) / không hỏi được | Không đổi gì, lần quét sau hỏi lại |

- **Không mở đường chặn mới**: không gọi `add`; đường gỡ duy nhất là rollback thường (`remove` của wrapper
  chỉ gỡ đúng rule khớp tag + IP + card mạng, rule bị sửa → mã 4, không gỡ).
- Lý do đưa về `active` thay vì gỡ ngay: rule nằm trong thời hạn người duyệt đã cho; gỡ đúng hạn qua đường
  rollback đã kiểm chứng (TC07) thay vì viết đường gỡ thứ hai.
- `CleanupApp` (chế độ thiếu bí mật) **không** quét: `RemoveOnlyShell` chỉ cho `check|remove`.

Test (`tests/safety/test_safety_recovery.py`): `test_late_add_after_failed_becomes_active_and_is_rolled_back_at_expiry`,
`test_unknown_or_untagged_rules_are_never_touched_but_reported_once`,
`test_a_rule_of_an_ended_action_that_we_did_not_put_there_goes_to_a_human[rejected|rolled_back_then_readded|failed_then_changed]`,
`test_orphan_scan_needs_a_live_executor_and_an_answer`, `test_list_passes_the_command_gate_and_only_inventory_hosts_are_asked`.
Test cũ đếm chính xác lệnh gửi VIC (`test_app.py`, `test_cleanup.py`) nay bỏ qua `list` (chỉ đọc).

## 2. Đóng `needs_review`

**Vấn đề.** `needs_review` nằm trong `OPEN_STATES` → chặn đề xuất mới cho cùng (máy, IP); ngoài
`_close_if_gone` (chỉ cho "rollback failed" khi rule đã mất) không gì đóng được.

**Đã làm** — tái dùng cơ chế token callback (`soar/telegram/callbacks.py`, `bot.py`, `workflow.py`,
`reconciler.py::resolve_review`):

- Op mới `resolve_review` ("🧹 Đã xử lý, đóng review"), **chỉ** gắn vào tin báo needs_review
  (`_alarm` → `bot.notice(..., review=action)`), không có trong luồng tin duyệt.
- Đủ 9 kiểm tra §9.3: allowlist user, private chat đã đăng ký, RBAC `senior_analyst` (`_MIN_ROLE`),
  action tồn tại, nonce, hết hạn (`RESOLVE_TTL` = 24 h), state phải là `needs_review`, token một lần
  (atomic trong transaction), idempotent. Nút chỉ hiện khi state = `needs_review`.
- Bấm chỉ **ghi quyết định** (bảng `review_resolutions`, audit `callback_accepted`) rồi đánh thức vòng act;
  `process_resolutions()` (giữ `executor.lock`) audit `review_resolution_requested`, rồi:

| VIC trả lời | Kết quả |
|---|---|
| Không có rule | Đóng: `rolled_back` (đã từng áp) hoặc `failed` + `CHECKED_ABSENT`; audit `review_resolved` |
| Đúng rule vẫn còn | `active` với `expires_at = now` → rollback thường gỡ và kiểm tra |
| Rule bị sửa / không hỏi được / tiến trình DRY-RUN mà action thật | **Giữ** `needs_review`, audit `review_resolution_refused`, gửi nút mới |
| Action dry-run (chưa từng có rule) | Đóng mà không hỏi ai |

- Đóng review **không bao giờ gọi `add`**. Lặp lại sau crash an toàn (state không còn `needs_review` → không làm gì).
- Nút hết hạn/đã dùng mà review vẫn mở: người đã qua kiểm tra danh tính nhận nút mới (không thực hiện yêu cầu cũ).
- Không làm lệnh CLI: `soar/cli_readonly.py` là công cụ chỉ đọc; thêm đường ghi vào đó sai mục đích.

Test: `test_closing_a_review_needs_a_senior_and_asks_the_victim_first` (analyst bị từ chối, người lạ, group,
replay), `test_closing_a_review_with_the_rule_still_there_removes_it_through_the_rollback`,
`test_a_review_that_cannot_be_checked_stays_open_with_a_fresh_button[changed_by_hand|unreachable]`,
`test_an_expired_close_button_is_replaced_not_honoured`, `test_a_dry_run_review_closes_without_asking_anyone`.

Giới hạn: tin báo needs_review khử trùng theo khóa `review:<id>`; nếu cùng action vào needs_review lần hai,
không có tin mới tự động — bấm nút cũ (đã dùng) sẽ nhận nút mới.

## 3. MITRE `basis`

Đã sửa ở commit df5fb53 (trước đợt này): `SYSTEM_PROMPT` luật 4 và mô tả trường `MitreAttack.basis` trong
schema nói đúng điều validator áp: `basis` phải **chứa nguyên văn** `item_id` của một evidence item
**available**, `technique_id` đúng dạng `T####(.###)`; nếu không → bỏ technique. Validator **không nới**.
Đợt này thêm test: `test_prompt_states_the_mitre_basis_rule_the_validator_enforces` (ví dụ trong prompt và
schema khớp đúng `REF_RE` của validator), `test_compliant_mitre_answer_is_kept_and_non_compliant_ones_are_dropped`
(diễn giải, item unavailable, technique sai dạng → bị hạ; đáp án đúng → giữ).
**PENDING**: đo lại tỉ lệ `mitre_downgraded` với Groq thật (cần LLM thật).

## 4. Cắt tin Telegram

`render.fit()` thay cho `[-MESSAGE_MAX:]`/`[:MESSAGE_MAX]` trong `bot.notify/notice/progress`: tin vượt
giới hạn thì **giữ phần đầu** (tối đa `HEAD_MAX` = 2600, cắt ở ranh giới dòng: tiêu đề rule, IP, đề xuất,
action id) + dấu `… [đã lược bớt các dòng giữa] …` + **các dòng mới nhất**. Độ dài đếm theo **UTF-16 code
unit** (Telegram tính độ dài theo UTF-16: <https://core.telegram.org/api/entities>; giới hạn `text`
1–4096 ký tự của `sendMessage`: <https://core.telegram.org/bots/api#sendmessage> — dòng này tôi chỉ đọc qua
bản tóm tắt, chưa thấy nguyên văn). `MESSAGE_MAX` = 4000 giữ biên an toàn. Nút bấm không đổi.
Test: `test_fit_keeps_head_and_newest_lines_with_a_marker`, `test_many_same_source_lines_never_cut_the_rule_name_ip_or_action`.
Giới hạn: dòng đã bị lược khỏi giữa có thể bị nối lại khi phát lại sau restart (chống lặp chỉ nhìn văn bản hiện có).
**PENDING**: xem tin dài thật trên Telegram.

## 5. Groq HTTP 400 `json_validate_failed`

Tài liệu Groq (<https://console.groq.com/docs/errors>, <https://console.groq.com/docs/structured-outputs>)
**không** mô tả `error.code = "json_validate_failed"` hay `error.failed_generation`; hai trường này là
hành vi **quan sát được** (OPEN_ITEMS: 1/7 lần đo). Vì vậy code xử lý phòng thủ, chỉ khi cả hai có mặt:

- `openai_compat.py`: 400 + `code == "json_validate_failed"` + `failed_generation` là chuỗi →
  `LLMInvalidOutput` (lớp con của `LLMUnavailable`, nên mọi chỗ khác vẫn coi là "LLM không dùng được").
  `generation` đã: thay API key bằng `***`, `redact_text` (mật khẩu FTP, token…), `strip_control`, cắt 4096.
  400 khác → `LLMUnavailable` như cũ.
- `triage.py`: ở lượt 1, đưa `generation` vào **lượt sửa duy nhất** qua `build_repair_prompt` (đã bọc
  `<<<UNTRUSTED_DATA id=nonce>>>`, nói rõ là DATA). Audit ghi `provider_rejected` + `output_sha256`, không ghi
  văn bản. Lượt sửa ra đáp án hợp lệ → `ok`. Lượt sửa hỏng (400 lần nữa, JSON sai, LLM sập) → **luật dự phòng**,
  đúng như hành vi trước đây (không tệ hơn: cảnh báo vẫn đến analyst, không im lặng).
- TC15 giữ: văn bản LLM hỏng không bao giờ được chuyển đi (test so `summary` với kết quả luật).

Test: `test_json_validate_failed_goes_to_the_repair_turn_as_redacted_data` (không lộ `hunter2`, API key, ký tự
điều khiển trong lượt sửa lẫn audit; lời chèn lệnh chỉ nằm trong khối dữ liệu),
`test_a_failed_repair_after_json_validate_failed_never_forwards_llm_text[3 kiểu]`,
`test_other_http_400_is_still_plain_unavailable`. **PENDING**: đếm trong audit Groq thật xem lượt sửa cứu được bao nhiêu.

## 6. Các dòng OPEN_ITEMS còn lại

| Dòng | Loại | Ghi chú |
|---|---|---|
| `LAB_IFACE`, IP host VMnet10, VIC timer thật, `command=`/`restrict` sshd thật, `user_run_*.sh`, `soar-app.service`, chế độ dọn dẹp dưới systemd, venv VM5, tài khoản SSH | Chỉ lab | Giữ PENDING |
| PCAP programmatic, Adapter B (ES), Adapter C (Connect API) | Lab / license | Giữ PENDING |
| Ngưỡng UC05, executor SSH thật | Lab (hping3, VIC thật) | `shellcheck` không có trên máy này (`which shellcheck` rỗng) → vẫn PENDING |
| Nghỉ khi quá tải (D37), Groq 8000 token/phút, egress firewall VM5 | Lab (provider thật) | Giữ PENDING |
| Flood giả mạo IP (CAU_HOI 18), key `soar-exec`, rule sau reboot, script root trong home | Quyết định / chấp nhận | Không phải lỗi phần mềm |
| Xoay vòng file audit | Phần mềm, **không nhỏ** | Chưa làm: chuỗi hash phải nối qua file (hash đầu file mới = hash cuối file cũ), `verify_chain`, `verify_checkpoints`, `read_audit`, `watch_approval` phải đọc nhiều file, và `repair_torn_tail` chỉ sửa file hiện tại. `logrotate copytruncate` sẽ làm gãy chuỗi. Đề xuất: xoay khi khởi động nếu > N MB, file mới bắt đầu bằng sự kiện `audit_rotated {prev_file, prev_hash}`, công cụ kiểm tra đi theo chuỗi file |
| Rule mồ côi, đóng needs_review, cắt tin, Groq 400, MITRE prompt | Phần mềm | Đã làm (mục 1–5); còn bước lab bên dưới |

## Còn PENDING trên lab (theo thứ tự)

1. VIC thật: `sudo -n /usr/local/sbin/soar_contain.sh list` qua key `soar-exec` (`command=` gate) trả đúng tag
   (cú pháp đã thử bằng gate giả trong test).
2. Tạo rule mồ côi thật: thêm tay một rule `SOAR-ACT-20260101-deadbeef` trên VIC (lab), khởi động lại
   `soar-app` → Telegram báo một lần, rule còn nguyên; xóa tay sau đó.
3. Đưa một action vào `needs_review` (vd. xóa tay rule đang active), bấm "🧹 Đã xử lý" bằng tài khoản
   `senior_analyst` thật → state đóng, audit có `review_resolved`; bấm bằng `analyst` → bị từ chối.
4. Tấn công kéo dài để có > 30 dòng "cùng nguồn": tin duyệt vẫn giữ dòng đầu và action id.
5. Đếm `provider_rejected` trong `audit.jsonl` sau các đợt Groq thật; đo lại `mitre_downgraded`.

## Lệnh đã chạy (máy WSL, venv của checkout cha)

```
P=".../LT/.venv/bin"
"$P/python" -m pytest -q          # 500 passed (baseline 477)
"$P/ruff" check soar tests        # All checks passed!
"$P/mypy" --strict soar           # Success: no issues found in 60 source files
```
