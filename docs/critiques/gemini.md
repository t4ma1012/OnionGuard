### 1. 3 cách plan này sẽ thất bại
1. **Checkpoint `(path, inode, offset)` gãy trên SFTP thật:** `LocalFileTransport` lấy được `st_ino` qua `os.stat()`, nhưng giao thức SFTP (`asyncssh`) không trả về `inode` trong thuộc tính file (`SFTPAttrs`). Thiết kế rotation phụ thuộc `inode` trên cả 2 transport sẽ lỗi hoặc mất tác dụng khi kết nối Security Onion thật.
2. **Vỡ contract giữa T4a (Gemini) và T4b (Claude):** T4a viết `prompt`, `sanitize`, `redact`, `fallback_rules`, `llm/*`; T4b viết `validator`, `triage`. Không có bước chốt interface/schema trung gian trước (đặc biệt `fallback_rules` ở T4a phải tạo output qua được `validator` ở T4b), dẫn đến T4b phải sửa ngược code T4a hoặc chắp vá.
3. **Tự mâu thuẫn dependency & toolchain ở T0:** Quy ước cấm cài thư viện ngoài danh sách (`pydantic, pyyaml, structlog, asyncssh, httpx, pytest, pytest-asyncio`), nhưng lệnh kiểm tra chung lại chạy `.venv/bin/ruff` và `.venv/bin/mypy --strict`. Ngoài ra, ép Python 3.14 dễ gặp lỗi tương thích wheel/typing với `pydantic`, `asyncssh`, `mypy`.

---

### 2. Task chia chưa hợp lý
- **T1 làm vượt phạm vi dừng:** Phạm vi chỉ làm Phase 0, 2, 3 nhưng T1 bắt code chặt models cho cả §10.2 (`Policy`) và §10.3b (`Action state`) của Phase 6. Viết sớm khi chưa có consumer gần như chắc chắn phải sửa lại.
- **T2 quá nặng (9 module + rotation + fixtures + heuristics):** Nhồi `transport`, `checkpoint`, `dedup`, `normalize`, `dlq`, `zeek_store`, `heuristics`, `adapter_a_file` vào một task rất dễ rối coupling, khó cô lập lỗi giữa lớp đọc file và lớp tổng hợp sự kiện.
- **T4a tách `fallback_rules.py` khỏi `triage.py` (T4b):** `fallback_rules` là nhánh dự phòng nằm trực tiếp trong luồng `triage` khi LLM lỗi/timeout; tách cho 2 task/2 model làm riêng là thừa rủi ro lệch chuẩn.
- **T3 ôm thêm `adapter_b_es` và `adapter_c_connect`:** Hai file này chỉ là stub nhưng nằm chung task với `evidence`, `pcap`, `service` (phần cốt lõi của Phase 2b).

---

### 3. Giả định chưa kiểm chứng
- **Định dạng Zeek log trên SO 3.3.0:** Chưa xác minh `/nsm/zeek/logs/current/*.log` xuất JSON hay TSV (`#separator \x09`), và `ftp.log` / `http.log` có thực sự xuất hiện trong `current/` hay không (BP mới ghi nhận thấy `conn.log, dns.log, known_hosts.log, notice.log`).
- **Quyền & đường dẫn PCAP (§6.5):** Chưa kiểm chứng trên SO bản miễn phí tài khoản `soar-reader` có đọc được file PCAP qua SFTP hay không, đường dẫn lưu ở đâu, và VM5 trích lọc PCAP bằng công cụ/thư viện nào khi danh sách thư viện không có `scapy`/`dpkt`.
- **`community_id` và hành vi nén log của Suricata:** Chưa xác minh Suricata và Zeek trên lab đã bật `community_id` đồng bộ chưa, và file `eve-*.json` khi rotate có bị `gzip` ngay lúc adapter đang đọc dở (gây rớt dòng cuối) hay không.
- **Chi tiết vận hành `SOAR_HMAC_KEY_FILE`:** Chưa chốt đường dẫn mặc định và cách xử lý khi chạy trên filesystem không giữ nguyên POSIX permissions `0600` (ví dụ mount từ Windows/WSL).

---

### 4. Phương án đơn giản hơn
- **Thay `inode` bằng hash đầu file:** Checkpoint lưu `(filename, offset, header_sha256)` (hash 4KB đầu file hoặc dòng đầu tiên). Hoạt động giống hệt nhau trên cả `LocalFileTransport` và `asyncssh` SFTP.
- **Giới hạn `models.py` ở T1 trong Phase 0, 2, 3:** Bỏ qua hoặc chỉ để stub tối thiểu cho `Policy`/`Action` đến khi làm Phase 5–6.
- **Tách lại T2–T4 theo ranh giới sạch:**
  - **T0:** Khung repo, Python 3.11/3.12 (tách rõ runtime deps và dev deps `ruff`/`mypy`), định nghĩa sẵn interface/protocol cho `Transport`, `LLMClient`, `TriageResult`.
  - **T2:** Chỉ làm lớp đọc & chuẩn hóa (`transport`, `checkpoint`, `dlq`, `normalize`, `adapter_a_file`).
  - **T3:** Làm lớp tổng hợp & bằng chứng (`zeek_store`, `heuristics`, `evidence`, `pcap`, `service`); bỏ hẳn hoặc để stub 5 dòng cho `adapter_b/c` trong `base.py`.
  - **T4a / T4b:** T4a chỉ làm `sanitize`, `redact`, `prompt`, `llm/*`; gom `triage + validator + fallback_rules` vào chung T4b.
