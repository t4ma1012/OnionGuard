# Quyết định (DECISIONS)

| # | Quyết định | Lý do |
|---|---|---|
| D1 | Python 3.14 (máy chỉ có 3.14) thay vì 3.11 | BP cho phép đổi kèm ghi chú; code không dùng tính năng riêng của 3.14, `requires-python>=3.11`. |
| D2 | Adapter A đọc EVE theo glob `eve-*.json` (không phải `eve.json`) | Đã xác minh trên lab thật (BP Phase 2), ghi đè đoán của spec §6.1b. |
| D3 | LLM client gọi HTTP bằng httpx, không dùng SDK | Giảm phụ thuộc; dễ fake trong test. |
| D4 | Phase 0/2/3 trước, Phase 4–8 chưa làm | Người dùng yêu cầu dừng sau Phase 3. |
| D5 | Chỉ có Gemini Hydrogen → mọi task Gemini dùng Hydrogen/high | `agy models` không liệt kê Neon/Carbon. |
| D6 | Quy tắc correlation trong EvidenceBundle: nguồn độc lập có dữ liệu ∈ {suricata (alert từ suricata), zeek (item zeek available), pcap (available hoặc truncated)}; ≥2 → corroborated, 1 → partial; pcap partial/ambiguous hạ corroborated xuống partial; community_id trùng nhưng 4-tuple Zeek khác alert → conflicting | Chuẩn hóa tiêu chí tương quan §6.4/§6.5 để AI triage và Policy đánh giá nhất quán. |
| D7 | Định danh file = inode nếu có, không thì hash 512 byte đầu; coi là xoay khi id khác hoặc size < offset | SFTP v3 (OpenSSH) không trả inode (phản biện Gemini). |
| D8 | Model Policy/ActionRecord (§10.2, §10.3b) viết ở Phase 0 dù dùng ở Phase 6 | BP Phase 0 yêu cầu rõ; chỉ là model dữ liệu, rẻ để sửa. |
| D9 | Xác định hướng tấn công theo thứ tự ưu tiên: `zeek_conn_orig_h` (khớp `community_id`) > `signature_response_rule` (danh sách `response_signature_ids`) > `port_direction` (`src_port < 1024 <= dst_port`) > `alert_src_assumed` (`src_ip`); nếu rule response mâu thuẫn với Zeek `id.orig_h` thì gán `unresolved` (fail-closed, không đề xuất containment) | Đã xác minh trên lab thật sid `2002383` bắn theo chiều server response (`src_ip` = nạn nhân `10.10.10.20`); không được lấy mù quáng `src_ip` làm đối tượng chặn. |
