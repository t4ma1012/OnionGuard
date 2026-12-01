# Quyết định (DECISIONS)

| # | Quyết định | Lý do |
|---|---|---|
| D1 | Python 3.14 (máy chỉ có 3.14) thay vì 3.11 | BP cho phép đổi kèm ghi chú; code không dùng tính năng riêng của 3.14, `requires-python>=3.11`. |
| D2 | Adapter A đọc EVE theo glob `eve-*.json` (không phải `eve.json`) | Đã xác minh trên lab thật (BP Phase 2), ghi đè đoán của spec §6.1b. |
| D3 | LLM client gọi HTTP bằng httpx, không dùng SDK | Giảm phụ thuộc; dễ fake trong test. |
| D4 | Phase 0/2/3 trước, Phase 4–8 chưa làm | Người dùng yêu cầu dừng sau Phase 3. |
| D5 | Chỉ có Gemini Hydrogen → mọi task Gemini dùng Hydrogen/high | `agy models` không liệt kê Neon/Carbon. |
| D7 | Định danh file = inode nếu có, không thì hash 512 byte đầu; coi là xoay khi id khác hoặc size < offset | SFTP v3 (OpenSSH) không trả inode (phản biện Gemini). |
| D8 | Model Policy/ActionRecord (§10.2, §10.3b) viết ở Phase 0 dù dùng ở Phase 6 | BP Phase 0 yêu cầu rõ; chỉ là model dữ liệu, rẻ để sửa. |
