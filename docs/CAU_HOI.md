# Câu hỏi chờ bạn quyết

1. **Nhà cung cấp LLM và model** (spec §12, OPEN_ITEMS). Đề xuất: Anthropic API qua NIC-EGRESS, model chốt khi có key; hiện mặc định trong `config/settings.yaml` chỉ là chỗ giữ chỗ (TODO(CONFIRM)).
2. **Ngưỡng heuristic UC02/UC05** (10×530/60s, 100×S0/10s). Chạy thật: UC02 **không báo** với 2 đợt tấn công 10 kết nối (SO không có `ftp.log`; kết nối dài 8,7–10,7 s nhưng chỉ đếm ≤ 10 s; cửa sổ 60 s chia đôi đợt). Đề xuất: nâng giới hạn độ dài lên 15 s và đổi sang cửa sổ trượt 60 s, giữ ngưỡng 10; thử thêm với FTP bình thường để đo báo nhầm.
3. ~~Python 3.14 thay 3.11?~~ Đã chốt: runtime là Python 3.10.12 trên VM5.
7. ~~Sửa 23 lỗi mypy?~~ Đã sửa.
8. ~~Bật VM5 và Security Onion?~~ Đã bật.
9. ~~3 alert mục tiêu xảy ra lúc nào?~~ 2026-12-01 18:25 UTC; đã đọc bằng chế độ đọc bù.
4. ~~Làm tiếp Phase 4 hay xác minh lab trước?~~ Đã có sự thật lab (bản `copy` của build prompt) và đã áp dụng.
5. ~~`protected_assets` đã đủ chưa?~~ Đã bổ sung theo trả lời của bạn (thêm 192.168.94.x, VIC mgmt, gateway) + lớp 2 cấm cả dải 10.10.1.0/24 và 192.168.94.0/24. Còn thiếu: IP của host Windows trên VMnet10 (nếu có) — cho tôi biết để thêm.
6. **Làm tiếp Phase 4 (RAG)?** Đề xuất: chạy thử UC02 thật trên lab với Phase 2/3 trước (chỉ đọc log, không chặn gì), rồi mới làm Phase 4.
10. **SO có 12 alert sid 2002383 ngày 12-01, không phải 3** (2 đợt: 18:20 và 18:24, mỗi đợt 6). Đề xuất: coi 12 là đúng; kiểm tra lịch sử lệnh trên Kali xem bạn chạy tấn công mấy lần.
11. **Cho phép gửi diff commit `c120fcb` cho Codex review?** (lần trước bị từ chối quyền). Đề xuất: cho phép, diff chỉ có code, không có key hay log SO.
12. **Gộp nhánh `vm5-readonly-run` vào `master`?** Đề xuất: gộp sau khi có review ở câu 11; chưa push.
13. **Vân tay SSH của SO** trong `docs/BAO_CAO_CHAY_THAT.md` mục 1 chưa đối chiếu. Đề xuất: bạn chạy `for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf $f; done` trên console SO và so.
14. **Xóa `~t4ma/soar-deploy` trên VM5?** (bản chép tạm, `survey.txt` chứa dòng log SO). Đề xuất: xóa.
