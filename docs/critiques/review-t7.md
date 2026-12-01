Đánh giá `review2.diff` đối chiếu với phần `VERIFIED` trong [BUILD_PROMPT_AI_SOAR copy.md](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1ng%20m%C3%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/.orca/drops/BUILD_PROMPT_AI_SOAR%20copy.md#L56).

**Tóm tắt nhanh theo 4 trọng tâm:**
- **(1) Đường làm `block_src_ip` là nạn nhân / tài sản được bảo vệ:** **Không thấy lỗi nghiêm trọng** ở luồng hiện tại (Phase 0–3). `sid 2002383` (`src_ip=10.10.10.20`) được đảo đúng qua `signature_response_rule` + xác nhận `community_id` từ Zeek `conn`, và cả `validate_triage` lẫn `rule_based_triage` đều chặn qua `block_target_violation` (fail-closed khi xung đột hoặc thiếu hướng). Chỉ còn rủi ro phụ nếu khởi tạo `Settings()` không qua [config/settings.yaml](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1ng%20m%C3%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/config/settings.yaml#L22-L27) (`protected_assets` mặc định rỗng).
- **(2) Evidence dùng `src_ip`/`dst_ip` thô:** Còn **2 lỗi mức Cao** (`pcap.py:flow_key`, `evidence.py:_has_community_id_conflict`) và **1 lỗi Trung bình** (`fallback_rules.py`).
- **(3) Rotation tail `.gz`, symlink, hoãn build:** Còn **3 lỗi mức Cao** gây **mất sự kiện** khi xoay Zeek qua SFTP (`inode=None`), `.log.gz` chưa nén xong, hoặc xoay nhiều giờ; và **2 lỗi Trung bình** ở `_zeek_archive_root` và `IntegrationService`.
- **(4) Test kiểm tra sai / thiếu:** Có **2 lỗi Trung bình** và **2 lỗi Thấp**.

---

### Mức CAO (High)

1. **`fp:empty` + `inode=None` (SFTP thật) làm mất toàn bộ log ghi rồi xoay giữa 2 lần poll**
   - **Vị trí:** [adapter_a_file.py:180-181](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1ng%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/soar/integration/adapter_a_file.py#L180-L181) (`_is_same_file`) và [transport.py:64-65](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1ng%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/soar/integration/transport.py#L64-L65) (`file_id`).
   - **Vì sao:** Trên `SshSftpTransport` (SFTP v3 luôn có `inode=None`), file 0 byte cho `file_id="fp:empty"`, `offset=0`. Nếu giữa 2 lần poll, file được ghi log rồi xoay sang `.log.gz` và tạo file mới, poll sau gọi `_is_same_file` và dính `if ckpt.file_id == "fp:empty" and ckpt.offset == 0: return True`, bỏ qua `_recover_zeek_rotated_tail` nên mất sạch log trong file `.log.gz` vừa xoay.
   - **Cách sửa:** Không trả `True` vô điều kiện khi `ckpt.file_id == "fp:empty"`; với Zeek kiểm tra xem trong thư mục ngày đã xuất hiện `.log.gz` mới sau `ckpt.last_ts` (hoặc kích thước mới = 0 khi trước đó có thể đã xoay) để vẫn chạy khôi phục archive khi cần, và tránh khớp nhầm archive cũ bằng `dedup` + kiểm tra `last_ts`.

2. **Zeek `_recover_zeek_rotated_tail` ghi đè checkpoint mới khi `.log.gz` chưa kịp xuất hiện hoặc đang nén dở -> mất đuôi vĩnh viễn**
   - **Vị trí:** [adapter_a_file.py:788-843](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1ng%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/soar/integration/adapter_a_file.py#L788-L843) và [adapter_a_file.py:877-905](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1ng%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/soar/integration/adapter_a_file.py#L877-L905).
   - **Vì sao:** Nếu `poll()` chạy đúng lúc Zeek vừa đổi `conn.log` nhưng chưa tạo xong hoặc đang nén `conn.*.log.gz` (`gzip.decompress` ném `EOFError`/`zlib.error` ở dòng 794-796), hàm ghi `zeek_rotation_gap` và trả rỗng. Sau đó dòng 905 vẫn ghi đè checkpoint sang `fid` của file mới; poll kế tiếp không bao giờ quay lại đọc phần đuôi trong `.log.gz` nữa.
   - **Cách sửa:** Nếu phát hiện xoay mà gặp lỗi giải nén hoặc chưa thấy `.gz` khớp `tail_hash` (trong ngưỡng chờ ngắn), giữ nguyên `ckpt` cũ (tương tự `_recover_eve_gz` ở dòng 360-366) và không đọc/ghi đè checkpoint sang file mới cho tới khi thu hồi xong hoặc quá hạn mới chốt `zeek_rotation_gap`.

3. **Xoay nhiều giờ liên tiếp (`>= 2` archive) hoặc `conn.log` có `ts` phiên dài lệch giờ làm mất archive trung gian / đọc nhầm archive**
   - **Vị trí:** [adapter_a_file.py:739-749](file:///mnt/d/HK3/NT534%20An%20to%20%C3%A0n%20m%E1%BA%A1ng%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/soar/integration/adapter_a_file.py#L739-L749) và [adapter_a_file.py:764-830](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1ng%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/soar/integration/adapter_a_file.py#L764-L830).
   - **Vì sao:**
     - Dòng 829 `return` ngay sau 1 `.log.gz` đầu tiên và chỉ lọc `start_ts <= ckpt.last_ts <= end_ts` trong `[ref_dt, ref_dt + 1 day]`: nếu service dừng `>= 2` giờ, mọi `.log.gz` ở các giờ giữa bị bỏ qua hoàn toàn.
     - Trong Zeek `conn.log`, `ts` là lúc **bắt đầu** kết nối; nếu các dòng đã đọc ở file giờ `10:00-11:00` là kết nối mở từ `09:58`, `ckpt.last_ts < 10:00` sẽ không khớp `10:00:00-11:00:00.log.gz`.
     - Nếu `ckpt.offset == 0` (bỏ qua kiểm tra `tail_hash` ở dòng 800) và `ckpt.last_ts` trùng đúng biên giờ (vd `11:00:00.0`), `start_ts <= last_ts <= end_ts` khớp cả `10:00-11:00` và `11:00-12:00`, thứ tự `reverse=True` chọn nhầm `11:00-12:00`.
   - **Cách sửa:** Dùng nửa khoảng `[start_ts, end_ts)`, duyệt các ngày từ `ref_dt` đến `self._clock()`, dùng `tail_hash` làm neo chính cho archive đầu (nếu không khớp ở giờ `last_ts` thì thử các archive kế tiếp), rồi đọc tuần tự các `.log.gz` sau đó theo chiều thời gian tăng dần trước khi đọc file live.

4. **`flow_key()` tra cứu PCAP vẫn dùng `src_ip`/`dst_ip`/`dst_port` thô**
   - **Vị trí:** [pcap.py:35-49](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/soar/integration/pcap.py#L35-L49) (gọi tại [evidence.py:554-556](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1ng%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/soar/integration/evidence.py#L554-L556)).
   - **Vì sao:** Với `sid 2002383` (`src_ip=10.10.10.20:21`, `dst_ip=10.10.10.10:51001`), `flow_key` xuất hướng ngược và sai cổng đích (`51001` thay vì `21`). Khi thiếu `community_id` hoặc provider tra cứu theo tuple (`StaticPcapProvider` fallback dòng 91-101), tra cứu PCAP theo chiều `attacker -> victim:21` sẽ trượt.
   - **Cách sửa:** Trong `flow_key()`, ưu tiên `alert.attacker_ip or alert.src_ip`, `alert.victim_ip or alert.dst_ip`, `alert.victim_port if alert.victim_port is not None else alert.dst_port` (và giữ thêm `attacker_ip`/`victim_ip`/`victim_port` nếu cần).

5. **`_has_community_id_conflict()` đối chiếu theo `src_ip`/`dst_ip`/`dst_port` thô, bỏ sót xung đột hướng trên rule response**
   - **Vị trí:** [evidence.py:210-255](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1ng%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/soar/integration/evidence.py#L210-L255).
   - **Vì sao:** Nếu `sid 2002383` (`src=10.10.10.20:21, dst=10.10.10.10:51001`) gặp Zeek `conn` cùng `community_id` nhưng `id.orig_h=10.10.10.20, id.resp_h=10.10.10.10, id.resp_p=51001`, `confirm_with_conn` đã đánh dấu `direction_basis="unresolved"` do mâu thuẫn; nhưng `_tuple_differs` vẫn so với `src/dst/dport` thô nên trả `False`, khiến `correlation.level` thành `"partial"` thay vì `"conflicting"`.
   - **Cách sửa:** Nếu `alert.direction_basis == "unresolved"` khi có `comm_conns`, hoặc `attacker_ip`/`victim_ip`/`victim_port` đã xác định mà lệch với `orig_h`/`resp_h`/`resp_p`, trả `True` trong `_has_community_id_conflict`.

---

### Mức TRUNG BÌNH (Medium)

6. **`_zeek_archive_root()` suy sai thư mục archive khi `zeek_dir` trỏ thẳng vào spool**
   - **Vị trí:** [adapter_a_file.py:654-661](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1ng%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/soar/integration/adapter_a_file.py#L654-L661).
   - **Vì sao:** Nếu đặt `zeek_dir="/nsm/zeek/spool/logger"` và giữ mặc định `zeek_archive_dir="/nsm/zeek/logs"`, điều kiện `if configured != "/nsm/zeek/logs"` sai nên hàm trả `"/nsm/zeek/spool"`, không tìm thấy thư mục ngày `/nsm/zeek/logs/<YYYY-MM-DD>/`.
   - **Cách sửa:** Tin cậy `self._settings.zeek_archive_dir` khi được cấu hình tường minh; chỉ suy luận từ `dirname(zeek_dir)` nếu `zeek_archive_dir` để `None`.

7. **`IntegrationService` hoãn build (`zeek_delay_seconds`): nguy cơ mất alert giữa `poll()` và `pending_alerts`, và trì hoãn cả alert Zeek**
   - **Vị trí:** [service.py:108-191](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1ng%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/soar/integration/service.py#L108-L191).
   - **Vì sao:** `self._source.poll()` (dòng 108) đã commit checkpoint và dedup vào SQLite trước khi `run_once()` chèn vào `pending_alerts` (dòng 118-129); crash ở giữa sẽ mất alert. Tương tự nếu crash sau khi `DELETE FROM pending_alerts` (dòng 174) trước khi consumer xử lý xong `self._queue` (in-memory), bundle chỉ còn trong bảng `bundles` chứ không tự đưa lại vào hàng đợi khi restart. Ngoài ra alert có `source == "zeek"` (vốn đã chờ `window + late_window_seconds`) không cần bị hoãn thêm ở đây.
   - **Cách sửa:** Giảm delay về `0` khi `alert.source == "zeek"`; khi khởi động lại có thể nạp bổ sung các bundle chưa có bản ghi triage/audit hoàn tất (hoặc gộp ghi `pending_alerts` trong cùng transaction với poll).

8. **`rule_based_triage()` vẫn dùng `src_ip`/`dst_ip`/`dst_port` thô trong `base_evidence`, nhánh `dos` và nhánh `unknown`**
   - **Vị trí:** [fallback_rules.py:200-207](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/soar/ai/fallback_rules.py#L200-L207), [fallback_rules.py:311-323](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/soar/ai/fallback_rules.py#L311-L323), [fallback_rules.py:346-349](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/soar/ai/fallback_rules.py#L346-L349) (và `_collect_missing_info` dòng 56-69 thiếu cảnh báo `direction_basis`).
   - **Vì sao:** `base_evidence` chỉ trích `src_ip`/`dst_ip`/`dst_port` thô (với `sid 2002383` thành `src_ip=10.10.10.20, dst_port=51001`); nhánh `dos` và `unknown` vẫn in summary/hướng dẫn theo `alert.src_ip`/`alert.dst_ip` thay vì `attacker_label`/`victim_label`/`vport_val` (vd nếu `sid 2002383` chưa đạt `ftp_conn_threshold` sẽ tóm tắt nhầm tấn công từ `10.10.10.20` tới `10.10.10.10`).
   - **Cách sửa:** Dùng `attacker_label`, `victim_label`, `vport_val` ở cả nhánh `dos` và `unknown`; bổ sung `attacker_ip`, `victim_ip`, `victim_port`, `direction_basis` vào `base_evidence`; đồng bộ cảnh báo `direction_basis` vào `_collect_missing_info`.

9. **Test `test_protected_assets_never_block_targets` tự chêm tay `"10.10.10.30"` thay vì test cấu hình thật**
   - **Vị trí:** [test_validator.py:267-273](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/tests/safety/test_validator.py#L267-L273) và [config.py:79](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/soar/common/config.py#L79).
   - **Vì sao:** Dòng 271 gọi `settings().model_copy(update={"protected_assets": ["10.10.10.30"]})` (bỏ qua validator Pydantic và không đọc [config/settings.yaml](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/config/settings.yaml#L22-L27)). Các IP `10.10.1.x` đều bị chặn bởi `mgmt_cidr`, nên test không kiểm chứng được `settings.yaml` có đủ 5 tài sản bảo vệ hay không (và `Settings.protected_assets` mặc định trong code là `[]`).
   - **Cách sửa:** Load `config/settings.yaml` bằng `load_settings()` để kiểm tra đủ 5 IP được bảo vệ (`10.10.10.20`, `10.10.10.30`, `10.10.1.2`, `10.10.1.30`, `10.10.1.1`) nằm trong cấu hình mặc định và đều bị `block_target_violation` từ chối.

10. **Test `test_zeek_rotation_tail_recovers_archive_no_loss_no_dup_and_midnight` không test đúng case `allow_prev_day_wrap` và thiếu SFTP (`inode=None`)**
    - **Vị trí:** [test_lab_verified.py:269-375](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/tests/unit/test_lab_verified.py#L269-L375) và [build.py:416-420](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/fixtures/build.py#L416-L420).
    - **Vì sao:** `rotate_zeek` luôn đặt file `23:00:00-00:00:00.log.gz` vào thư mục ngày `start_dt` (`2026-12-01/`), nên nhánh `allow_prev_day_wrap` (archive `23:00:00-00:00:00.log.gz` nằm trong `2026-12-02/`) chưa hề được test; ngoài ra dòng 340 chỉ assert `zeek_rotation_gap not in audit_text` trước bước qua đêm (không assert lại sau dòng 369), và cả file chỉ dùng `LocalFileTransport` (có `inode`).
    - **Cách sửa:** Bổ sung test đặt `23:00:00-00:00:00.log.gz` trong `2026-12-02/`, assert `zeek_rotation_gap` không xuất hiện ở cuối test, và thêm test với `_NoInodeTransport` (gồm cả case bắt đầu từ file 0 byte `fp:empty`).

---

### Mức THẤP (Low)

11. **`test_community_id_bidirectional_match_and_s0_heuristic_strict_prefix` có assertion PCAP bị vô hiệu sau sửa đổi**
    - **Vị trí:** [test_evidence_bundle.py:535-547](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/tests/unit/test_evidence_bundle.py#L535-L547).
    - **Vì sao:** Sau khi đổi dòng 540 sang `bundle.correlation.level == "corroborated"` (do đã khớp Zeek `conn`), đoạn kiểm tra `bundle_with_pcap.correlation.level == "corroborated"` ở dòng 543-547 không còn chứng minh được PCAP góp phần nâng mức correlation.
    - **Cách sửa:** Tách case `pcap_ok` với một alert không có bản ghi Zeek trong `zeek_store` nếu muốn kiểm tra đóng góp từ PCAP.

12. **`test_symlink_zeek_current_resolved_once_per_poll` chưa xác minh đường dẫn thực của `stat`/`read`**
    - **Vị trí:** [test_lab_verified.py:242-266](file:///mnt/d/HK3/NT534%20An%20to%C3%A0n%20m%E1%BA%A1y%20t%C3%ADnh%20n%C3%A2ng%20cao/%C4%90%E1%BB%93%20%C3%A1n/LT/tests/unit/test_lab_verified.py#L242-L266).
    - **Vì sao:** `_RealpathSpyTransport` chỉ ghi `realpath_calls`, chưa kiểm tra `stat()`/`read()` đi qua đường dẫn đã resolve (`zeek/spool/logger/conn.log`).
    - **Cách sửa:** Ghi lại `stat_paths` trong spy và assert có `str(paths["spool_conn_log"])`.
