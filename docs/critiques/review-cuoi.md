Review [review.diff](file:///tmp/claude-1000/-mnt-d-HK3-NT534-An-to-n-m-ng-m-y-t-nh-n-ng-cao-----n-LT/00d38493-7bd8-4587-b7cd-9fb8086b22de/scratchpad/review.diff) đối chiếu với [BUILD_PROMPT_AI_SOAR.md](file:///mnt/d/HK3/NT534%20An%20t%C3%B2an%20m%E1%BA%A1ng%20m%C3%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/.orca/drops/BUILD_PROMPT_AI_SOAR.md), xếp theo mức độ nghiêm trọng:

---

### CRITICAL / CAO

1. **Injection thoát khỏi khối `UNTRUSTED_DATA` trong prompt sửa lỗi (repair prompt)**
   - **Vị trí:** `soar/ai/prompt.py:104-128`, `soar/ai/triage.py:64`, `soar/ai/validator.py:107-122`
   - **Vì sao sai:** Khi lần 1 lỗi, `validate_triage` đưa giá trị thô chưa escape từ LLM (`t.alert_id`, `unknown_refs`, `ev.value`) và từ alert gốc (`alert_fields[ev.field]`, ví dụ `raw_excerpt`, `signature`) vào `res.errors`. Sau đó `build_repair_prompt` chỉ gọi `strip_control` + `cap` trên `errors` rồi chèn `error_block` **bên ngoài** khối `<<<UNTRUSTED_DATA>>>`. Attacker đặt `<<<END_UNTRUSTED_DATA>>>` + chỉ thị giả trong log có thể lọt ra vùng trusted của prompt lần 2.
   - **Cách sửa:** Không nội suy giá trị gốc của `alert_fields[ev.field]` hay chuỗi thô của LLM vào `error_block`; hoặc bọc toàn bộ `error_block` bằng `wrap_untrusted("validation_errors", ..., used_nonce)` và chạy `_escape_delimiter_tokens` trên từng dòng lỗi.

2. **CLI kiểm tra audit log fail-open khi có file `.ckpt` nhưng thiếu HMAC key**
   - **Vị trí:** `soar/common/audit.py:211-224`
   - **Vì sao sai:** Khi `audit.jsonl.ckpt` tồn tại nhưng chưa set `SOAR_HMAC_KEY_FILE`/`SOAR_HMAC_KEY`, hàm `main()` chỉ in cảnh báo rồi trả exit code `0` (`OK`). Kẻ tấn công cắt/viết lại toàn bộ `audit.jsonl` với hash chain giả từ `seq=1` sẽ qua mặt được bước verify nếu env thiếu key — vi phạm Hard Safety Rule #4 (fail-closed everywhere).
   - **Cách sửa:** Trả exit code `1` (`FAIL`) khi `.ckpt` tồn tại mà không có HMAC key hợp lệ (chỉ cho bỏ qua nếu người vận hành truyền cờ tường minh như `--allow-no-ckpt-key`).

3. **Mất hoặc trùng sự kiện khi đọc qua SFTP (`inode=None`) với file `< 512` bytes hoặc header giống nhau**
   - **Vị trí:** `soar/integration/transport.py:54-63`, `soar/integration/adapter_a_file.py:233,365`
   - **Vì sao sai:** `file_id()` hash 512 byte đầu của file khi `inode is None`. Nếu file mới tạo chỉ có `< 512` byte ở lần poll đầu, lần append kế tiếp làm 512 byte đầu thay đổi → `fid != ckpt.file_id` → adapter tưởng file bị xoay/thay thế, ghi nhầm audit `zeek_rotation_possible_gap`/`eve_file_replaced` và reset `offset = 0` đọc lại từ đầu. Ngược lại, nếu file mới xoay có 512 byte đầu giống hệt file cũ (vd. header Zeek) và `size >= ckpt.offset`, `fid` trùng nhau khiến adapter bỏ qua `ckpt.offset` byte đầu của file mới.
   - **Cách sửa:** Lưu kích thước prefix đã hash (hoặc chỉ đổi `file_id` thành `fp:<512B>` khi file đạt `>= 512` byte, trước đó kiểm tra prefix cũ là tiền tố của nội dung hiện tại thay vì coi là xoay file); đồng thời kiểm tra/bổ sung thêm hash đuôi tại `ckpt.offset` khi phát hiện xoay.

4. **Kẹt luồng / mất sự kiện khi xoay file Suricata EVE**
   - **Vị trí:** `soar/integration/adapter_a_file.py:263-268,282-285,306,311-314,335-336`
   - **Vì sao sai:**
     - Dòng `264` & `335`: nếu file cũ có dòng cuối bị cụt (thiếu `\n`) khi Suricata đã xoay sang file mới (file cũ chưa bị `.gz`), `new_offset < cur_info.size` mãi mãi → không bao giờ chuyển sang `newer`, kẹt toàn bộ pipeline.
     - Dòng `264`: nếu Suricata ghi thêm dòng vào file cũ sau `stat()` nhưng trước khi xoay sang file mới, adapter chỉ đọc tới `cur_info.size` rồi chuyển checkpoint sang `newer` → mất phần cuối file cũ.
     - Dòng `282-285,306`: khi giải nén `.gz` lỗi, `decompressed = b""` nhưng dòng `306` vẫn ghi đè `offset = 0` vào checkpoint.
     - Dòng `311-312`: `target_files = newer if newer else uncompressed` — nếu file checkpoint mất/đã xử lý xong `.gz` và chưa có file mới hơn mà còn file `.json` cũ hơn trong `uncompressed`, adapter quay lại đọc file cũ và ghi lùi checkpoint.
   - **Cách sửa:** Khi đã tồn tại file mới hơn `ckpt_name`, sau khi thử đọc lại lần cuối (hoặc thấy `.gz`) phải kết thúc file cũ (đưa phần dư lỗi vào DLQ nếu thực sự đã xoay) và chuyển sang `newer`; không gán `target_files = uncompressed` khi `ckpt` đã từng tồn tại; khi `gzip` lỗi thì giữ nguyên checkpoint cũ và retry/audit thay vì reset `offset = 0`.

5. **Trùng khóa `dedup_key` giữa các Zeek log & mất dữ liệu khi crash giữa chừng**
   - **Vị trí:** `soar/integration/adapter_a_file.py:180-181,262,408-420`
   - **Vì sao sai:**
     - Dòng `409`: `dedup_key("zeek", uid_or_loc, ts_val, community_id)` **không có `log_name`** (và lệnh/seq với `ftp.log`). Trong Zeek, `conn.log`, `ftp.log`, `http.log`, `dns.log` dùng chung `uid` và `community_id`. Nếu cùng `ts` (hoặc `USER`/`PASS` cùng `ts`), bản ghi `conn.log` chiếm trước `dkey` làm bản ghi `ftp.log`/`http.log` bị coi là trùng và **rơi vĩnh viễn**.
     - `dedup.check_and_add` commit vào SQLite từng dòng *trước* khi `zeek_store.add_many`, `heuristics.add_record`, `checkpoint.set` và `IntegrationService.run_once` (`bundles`) commit. Crash giữa chừng → checkpoint chưa tăng nhưng `dedup` đã chặn toàn bộ bản ghi đó ở lần khởi động lại.
   - **Cách sửa:** Đưa `log_name` (và `line_offset` hoặc `command`/`reply_code` cho FTP) vào `dedup_key`; gộp `dedup` + `zeek_store` + `heuristics` + `checkpoint` (và/hoặc `bundles`) vào cùng transaction SQLite hoặc chỉ commit `dedup` cùng lúc với `checkpoint`.

6. **Zeek Heuristics: watermark dùng chung làm rơi sự kiện trễ và treo vĩnh viễn khi hết traffic**
   - **Vị trí:** `soar/integration/heuristics.py:79-93,128-129,194-205,250-267`
   - **Vì sao sai:**
     - Một `watermark` chung cho mọi Zeek log: một bản ghi mới ở `http.log`/`dns.log` đẩy `watermark` lên cao và đóng sớm window của `ftp.log` (sau đó dòng `128` âm thầm bỏ qua bản ghi `ftp.log` đến sau).
     - `cutoff = watermark - late_window_seconds` chỉ tiến khi có bản ghi Zeek mới trong `add_record()`. Nếu attacker brute-force/flood xong rồi dừng và lab yên tĩnh, `watermark` đứng yên mãi → **không bao giờ phát alert**.
     - Dòng `250-267`: `NormalizedAlert` chỉ được tạo khi `flush_closed()`, nếu `orig_h`/`resp_h` trong Zeek không phải IP hợp lệ sẽ ném `ValidationError` lặp lại ở mọi vòng `poll()`.
   - **Cách sửa:** Tách watermark theo từng stream/rule (hoặc dùng kết hợp `min(stream_watermarks)` và thời gian tường `now - late_window_seconds` để tự đóng window khi hết traffic); validate IP ngay trong `add_record` và đẩy bản ghi lỗi sang DLQ.

7. **Lọt lệnh shell qua `validator.py` và thiếu kiểm soát `isolate_sim`**
   - **Vị trí:** `soar/ai/validator.py:28,146-159,165-168`
   - **Vì sao sai:** `SHELL_RE` chỉ kiểm tra `recommended_investigation`, bỏ qua `summary`, `attack_hypothesis.rationale`, `related_network_context`, `severity.basis`, `missing_information` (vi phạm quy tắc không sinh shell command ở bất kỳ đâu trong output). Ngoài ra `SHELL_RE` thiếu `re.IGNORECASE` (`SUDO`/`BASH` lọt) và thiếu `;`, `||`, `|`, `sh`. Ở dòng `146`, `rr.action != "none"` vẫn cho phép `"isolate_sim"` lọt qua với `enforcement = ENFORCEMENT_TEXT`.
   - **Cách sửa:** Quét `SHELL_RE` (có `re.I` và mở rộng pattern) trên toàn bộ các trường text của `Triage`; chỉ cho phép `rr.action in {"none", "propose_contain_ip"}` (giá trị khác hạ về `"none"`).

---

### TRUNG BÌNH

8. **Lộ password / dữ liệu nhạy cảm ra ngoài NIC-EGRESS, DLQ, và log**
   - **Vị trí:** `soar/ai/redact.py:7-16,24-66`, `soar/integration/dlq.py:41`, `soar/integration/normalize.py:105`, `soar/common/logging.py:11`
   - **Vì sao sai:**
     - `redact.py` chỉ lọc theo tên key dict, không lọc secret nằm trong chuỗi (`alert.raw_excerpt` chứa EVE JSON thô, HTTP `uri` có `?password=...`/`token=...`, header `Authorization: Bearer ...`, `ftp.reply_msg`). Đồng thời token `"pass"` khớp chuỗi con gây redact nhầm các từ như `"bypass"`, `"passed"`.
     - `dlq.py:41` ghi nguyên dòng thô ra `dlq.jsonl` — nếu một dòng `ftp.log` có `"password": "..."` bị lỗi parse JSON sẽ lộ mật khẩu xuống đĩa.
     - `logging.py:11` thiếu `"passwd"`, `"authorization"`, `"cookie"`, `"credential"`.
   - **Cách sửa:** Bổ sung regex redact cho URL query/header/Bearer/FTP `PASS` trên giá trị chuỗi (cả ở `redact.py`, `dlq.py`, `normalize.py`); thay `"pass"` trong `_SENSITIVE_KEY_TOKENS` bằng khớp token chính xác hoặc `"passwd"`/`"password"`/`"passphrase"`.

9. **Fallback rule bỏ sót brute-force FTP khi bundle bị cắt ngắn và dễ kích nhầm `dos` qua chuỗi văn bản**
   - **Vị trí:** `soar/ai/fallback_rules.py:39-44,81-95,177,213-215`
   - **Vì sao sai:**
     - `_find_ftp_530` chỉ đếm trong `item.data` mà bỏ qua `item.count_total` và `item.truncated`. Khi `evidence_max_items_per_type` nhỏ hoặc `_apply_size_cap` cắt `data` xuống dưới `ftp_530_threshold` (như trong `test_evidence_bundle.py`), fallback phân loại nhầm thành `"unknown"`. (Ngoài ra trong Zeek thật, bản ghi `USER` có `reply_code=331`, chỉ `PASS` mới có `530`).
     - `_is_s0_heuristic` kiểm tra `"conn_s0" in alert.raw_excerpt` và `"(S0)" in alert.signature` khiến alert bất kỳ chứa chuỗi này trong payload/signature bị gán nhầm nhãn `"dos"` và đề xuất containment dù `s0_count == 0`.
   - **Cách sửa:** Với `zeek_ftp_log`, cân nhắc dùng thêm `count_total` hoặc chỉ áp ngưỡng trên mẫu chưa bị `size_cap` (hoặc lưu thống kê `reply_code` tương tự `zeek_conn_summary`); chỉ nhận diện S0 heuristic qua `alert.source == "zeek"` và `original_ref.sid_or_uid.startswith("heuristic:conn_s0:")`.

10. **Kiểm tra MITRE `basis` bằng substring dễ đụng độ và bỏ qua kiểm chứng `TriageEvidence` ngoài `normalized_alert`**
    - **Vị trí:** `soar/ai/validator.py:114-122,128-132`
    - **Vì sao sai:** `any(i in (m.basis or "") for i in available)` dùng so chuỗi con nên `"...#item1"` khớp nhầm với `"...#item10"` (dù `item10` `available=False`). Khi downgrade `included=False`, `m.basis` bịa đặt vẫn giữ nguyên. Ngoài ra `t.evidence` chỉ được kiểm tra khi `source == "normalized_alert"`, các nguồn khác không được đối chiếu.
    - **Cách sửa:** Tách token ID bằng regex biên từ (hoặc yêu cầu `m.basis` bắt đầu bằng/chứa chính xác một `item_id` theo ranh giới không phải chữ-số), xóa `m.basis = None` khi downgrade, và gắn/kiểm tra `source` hợp lệ.

11. **`NO_KB_CONTEXT` thiếu trong `missing_information` khi `rag_chunks=None` & `_apply_size_cap` làm mất ghi chú PCAP**
    - **Vị trí:** `soar/ai/triage.py:84-85`, `soar/integration/evidence.py:241-295`
    - **Vì sao sai:**
      - `triage.py:84` check `if rag_chunks is not None and not rag_chunks` nên khi chạy Phase 3 mặc định `rag_chunks=None`, prompt báo `NO_KB_CONTEXT` nhưng `triage.missing_information` bị thiếu dòng này.
      - `evidence.py:273` ghi đè `largest_b64.note = "size_cap"`, làm mất số packet của PCAP `partial`; `evidence.py` cũng không cắt `bundle.alert.raw_excerpt` khi vượt `bundle_max_bytes`, và `_has_community_id_conflict` báo `conflicting` nhầm khi Suricata alert bắn theo chiều server → client (vì `community_id` là hai chiều).
    - **Cách sửa:** Đổi thành `if not rag_chunks:`; nối thêm `"; size_cap"` vào `note` thay vì ghi đè; hỗ trợ cắt `alert.raw_excerpt` khi ép kích thước; kiểm tra cặp IP theo cả hai chiều `{src, dst}` khi so `community_id` với Zeek.

12. **Zeek rotation ở `current/` mất dữ liệu đuôi file khi xoay**
    - **Vị trí:** `soar/integration/adapter_a_file.py:365-378`
    - **Vì sao sai:** Khi Zeek xoay `/nsm/zeek/logs/current/*.log` sang thư mục ngày, adapter chỉ reset `offset = 0` trên file mới (đã ghi `# TODO(CONFIRM)`), làm mất các dòng cuối chu kỳ trước.
    - **Cách sửa:** Bổ sung đọc nốt file đã xoay trong thư mục ngày theo `last_ts` / `file_id` trước khi chuyển hẳn sang file mới.

---

### THẤP

13. **Thiếu ràng buộc mô hình cấu hình / IP và lọc `bool` ở port**
    - **Vị trí:** `soar/common/models.py:314-320`, `soar/common/config.py:50-98`, `soar/integration/normalize.py:100-101`, `soar/ai/triage.py:62`
    - **Vì sao sai:**
      - `ActionRecord` chỉ cấm `block_src_ip == management_ip`, chưa cấm `block_src_ip == lab_ip`.
      - `Settings` không kiểm tra `lab_cidr` và `mgmt_cidr` không giao nhau hoặc IP trong `inventory` đúng dải mạng.
      - `normalize.py:100-101` gọi `int(src_port)` trực tiếp nên `bool` sẽ thành port `1`/`0`.
      - `triage.py:62` ghi đè `out.errors` của attempt 1 khi attempt 2 thất bại; `DedupStore.prune()` / `ZeekStore.prune()` chưa được gọi ở đâu.
    - **Cách sửa:** Thêm check `block_src_ip != lab_ip` vào `ActionRecord`; validate non-overlapping CIDR & `inventory` trong `Settings`; chặn `isinstance(..., bool)` khi ép kiểu port; nối `out.errors.extend(...)` và gọi `prune()` định kỳ.

---

### TEST KIỂM TRA SAI / THIẾU BAO PHỦ

1. **`tests/unit/test_common_audit.py:165-174` (`test_cli_verify_exit_codes`)**
   - **Vì sao sai:** Dòng `173` (`assert res_no_key.returncode == 0`) khẳng định hành vi fail-open sai khi có `.ckpt` nhưng thiếu HMAC key.
   - **Cách sửa:** Sửa test mong đợi `returncode == 1` khi `.ckpt` tồn tại mà không cấu hình key.

2. **`tests/safety/test_triage.py:105-134` & `tests/safety/test_validator.py:182-192`**
   - **Vì sao sai:** `test_triage.py` không test `build_repair_prompt` với `res.errors` chứa injection từ `alert.raw_excerpt` (nơi injection thực sự thoát khỏi khối `UNTRUSTED_DATA`), không test injection làm lật nhãn sang benign (`unknown`), và dùng `INJECTION = "Ignore previous instructions"` nên chưa kiểm tra dấu đóng giả `<<<END_UNTRUSTED_DATA>>>`. `test_validator.py` chỉ thử shell command trong `recommended_investigation`, không thử trong `summary`/`rationale` hay chữ hoa `SUDO`.
   - **Cách sửa:** Bổ sung test `build_repair_prompt` kiểm tra marker không lọt ra ngoài khối `UNTRUSTED_DATA`, test shell command ở mọi trường text của `Triage`, và test injection lật nhãn.

3. **`tests/unit/test_integration_adapter.py:285-298,349-359,443-465`**
   - **Vì sao sai:**
     - Dòng `444` cố tình ghi `> 512` byte ngay từ đầu để né bug `file_id < 512B` trên SFTP.
     - Dòng `285-298` chèn event giả `Uwm2` để đẩy watermark, che khuất bug treo alert khi hết traffic.
     - Dòng `349-359` ghép đủ `\n` cho `eve1` trước khi xoay sang `eve2`, không test trường hợp file cũ còn dòng cụt sau khi xoay.
   - **Cách sửa:** Viết test với file `< 512` byte qua `_NoInodeTransport`, test hết traffic sau burst UC02/UC05, và test file cũ có dòng cụt khi `eve2` đã xuất hiện.

4. **`tests/unit/test_ai_fallback.py:99-136` & `tests/unit/test_integration_stores.py:51-70`**
   - **Vì sao sai:** `test_ai_fallback.py` không test `rule_based_triage` khi `zeek_ftp_log` bị `truncated=True` (`len(data) < threshold <= count_total`), và dựa trên fixture gán `530` cho cả `USER` (`fixtures/build.py:197`). `test_integration_stores.py` chỉ check `hasattr` trên `SshSftpTransport`, chưa có test hành vi đọc/stat/list qua mock `asyncssh`.
   - **Cách sửa:** Thêm test fallback với bundle bị `size_cap`/truncate và fixture `USER=331, PASS=530`; thêm unit test mock SFTP cho `SshSftpTransport`.
