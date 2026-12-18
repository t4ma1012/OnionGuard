# Câu hỏi chờ bạn quyết

1. ~~Nhà cung cấp LLM~~ Đã chốt: Gemini qua endpoint tương thích OpenAI; còn tên model (câu 21). (Câu cũ:) **Nhà cung cấp LLM và model** (spec §12, OPEN_ITEMS). Đề xuất: Anthropic API qua NIC-EGRESS, model chốt khi có key; hiện mặc định trong `config/settings.yaml` chỉ là chỗ giữ chỗ (TODO(CONFIRM)).
2. ~~Ngưỡng heuristic UC02/UC05?~~ Đã chốt 2026-12-03: UC02 dùng alert Suricata làm nguồn chính, heuristic Zeek chỉ phụ (DECISIONS D12). Ngưỡng UC05 vẫn chưa thử thật.
3. ~~Python 3.14 thay 3.11?~~ Đã chốt: runtime là Python 3.10.12 trên VM5.
7. ~~Sửa 23 lỗi mypy?~~ Đã sửa.
8. ~~Bật VM5 và Security Onion?~~ Đã bật.
9. ~~3 alert mục tiêu xảy ra lúc nào?~~ 2026-12-01 18:25 UTC; đã đọc bằng chế độ đọc bù.
4. ~~Làm tiếp Phase 4 hay xác minh lab trước?~~ Đã có sự thật lab (bản `copy` của build prompt) và đã áp dụng.
5. ~~`protected_assets` đã đủ chưa?~~ Đã bổ sung theo trả lời của bạn (thêm 192.168.94.x, VIC mgmt, gateway) + lớp 2 cấm cả dải 10.10.1.0/24 và 192.168.94.0/24. Còn thiếu: IP của host Windows trên VMnet10 (nếu có) — cho tôi biết để thêm.
6. ~~Làm tiếp Phase 4?~~ Bạn đã yêu cầu làm Phase 4–7. (Câu cũ:) **Làm tiếp Phase 4 (RAG)?** Đề xuất: chạy thử UC02 thật trên lab với Phase 2/3 trước (chỉ đọc log, không chặn gì), rồi mới làm Phase 4.
10. ~~SO có 12 alert sid 2002383~~ Đã chốt 2026-12-04: chấp nhận 12 là đúng, không truy thêm lịch sử lệnh Kali.
11. **Cho phép gửi diff commit `c120fcb` cho Codex review?** (lần trước bị từ chối quyền). Đề xuất: cho phép, diff chỉ có code, không có key hay log SO.
12. **Gộp nhánh `vm5-readonly-run` vào `master`?** Đề xuất: gộp sau khi có review ở câu 11; chưa push.
13. **Vân tay SSH của SO** trong `docs/BAO_CAO_CHAY_THAT.md` mục 1 chưa đối chiếu. Đề xuất: bạn chạy `for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf $f; done` trên console SO và so.
14. ~~Xóa `~t4ma/soar-deploy` trên VM5?~~ Đã chốt 2026-12-04: xóa (`sudo -u soar rm -rf ~t4ma/soar-deploy` hoặc tương đương quyền của bạn — bạn tự chạy, xem `docs/CHECKLIST_CUOI.md` mục D).
15. ~~Làm 3 mảnh code~~ Đã làm theo yêu cầu của bạn. (Câu cũ:) **Làm 3 mảnh code còn thiếu để chạy thật (chọn LLM theo cấu hình, client Telegram thật, Phase 8 `soar/app.py`)?** Đề xuất: làm, vẫn test bằng giả lập. Mặc định nếu chưa trả lời: không làm, FakeLLM/FakeTelegram.
16. ~~Provider~~ Đã chốt Gemini, xem câu 21. (Câu cũ:) **Provider và model LLM?** Đề xuất: OpenAI-compatible (`OPENAI_API_KEY`), bạn chọn tên model. Mặc định: FakeLLM, không gửi gì ra ngoài.
17. **Chấp nhận việc ai giữ key `soar-exec` gọi thẳng được wrapper?** Đề xuất: chấp nhận cho lab, key chỉ user `soar` đọc. Mặc định: chưa cài key trên VIC.
18. **Policy UC05 (DoS) có được phép đề xuất chặn không, khi IP nguồn có thể giả mạo?** Đề xuất: giữ, vì vẫn cần người duyệt và rule hết hạn sau 15 phút. Mặc định: executor dry-run.
19. **IP host Windows trên VMnet10 có phải `10.10.10.1`; ai là người duyệt (Telegram user ID, vai trò)?** Đề xuất: kiểm bằng `ipconfig`; bạn là `senior_analyst`. Mặc định: `10.10.10.1` được bảo vệ, danh sách người duyệt rỗng.
20. **Cho `agy` quyền chạy lệnh đọc để review (allow-rule trong settings của nó)?** Đề xuất: chỉ cho lệnh đọc, bạn tự thêm; không dùng `--dangerously-skip-permissions`. Mặc định: chỉ Codex review.
21. ~~Tên model~~ Đã chốt `gemini-3.5-flash-lite` (2026-12-03). (Câu cũ:) **Tên model Gemini?** Đề xuất: chọn model bạn có quota và hỗ trợ trả JSON. Mặc định: `TODO(CONFIRM)` → FakeLLM, không gửi gì tới Google.
22. (Đã có nội dung `egress.conf`; còn cần xem `vm5-egress.sh`) **Nội dung `/etc/soar/egress.conf` (`cat` trên VM5; không phải bí mật) và thứ đọc nó?** Đề xuất: chạy `morning_vm5.sh --dry-run` rồi gửi mục 2–3. Mặc định: script không sửa nếu dạng lạ.
23. ~~Review~~ Codex đã chạy 2026-12-03 (`critiques/review-buoc1-6-codex.md`). **Cho phép gửi bản chép code (không có bí mật, log SO) cho Codex/Gemini để review bước 1–6?** Lần này lệnh xuất code cho Codex bị từ chối quyền nên Claude không gửi gì. Đề xuất: cho phép review chỉ đọc trước khi bật dịch vụ. Mặc định: không gửi; code chưa có review chéo.
24. **Alert cũ hơn 6 giờ chỉ ghi audit — đúng ý không?** Đề xuất: giữ. Muốn đổi: `alert_max_age_seconds` (0 = không giới hạn).
25. ~~503~~ Đã xử lý: tách 429/503, đổi model. (Câu cũ:) **Gemini trả 503 hai lần (3.8-flash, 3.5-flash): làm gì tiếp?** Đề xuất: đợi 15–30 phút, thêm in nội dung lỗi (che key) và thử lại có giới hạn khi 503, rồi gọi lại; trong lúc chờ cho làm tiếp Telegram, cài dịch vụ DRY-RUN, review Codex. Mặc định: dừng, chưa cài gì. Xem `BAO_CAO_VM5_THAT.md`.
26. ~~Mất điện~~ Đã trả lời: không tự chặn lại; báo theo kết quả hỏi VIC (D26). (Câu cũ:) **Mất điện giữa lúc áp rule thật: có tự chặn lại không?** Hiện tại: action thành `failed`, bot gửi tin mới "CHƯA bị chặn". Đề xuất: giữ vậy (không tự chặn khi người duyệt không biết). Phương án khác: kiểm lại policy + hạn duyệt rồi `add` lại cùng `action_id`.
27. ~~EnvironmentFile~~ Đã trả lời: đổi, chỉ cho chế độ dọn dẹp (D27). (Câu cũ:) **Cho phép dịch vụ khởi động khi thiếu `secrets.env` (`EnvironmentFile=-...`)?** Lợi: vẫn gỡ được rule LIVE quá hạn. Đề xuất: đổi trước khi bật LIVE. Mặc định: giữ đúng dòng bạn đã chỉ định.
28. ~~Review~~ Đã trả lời: có; đã chạy (xem câu 29).
29. ~~Codex chưa review~~ Đã chạy 2026-12-03 sau khi bạn cho phép: 2 vòng, 13 + 9 phát hiện, đã xử lý (`critiques/review-user-scripts-codex.md`). Bản sửa vòng 2 chưa được review lại.
30. ~~Đưa `/opt/soar/app` về root chỉ-đọc?~~ Đã trả lời 2026-12-04 (D44): đổi `root:soar`, `soar` chỉ đọc; `user_run_vm5.sh` tự áp lại + tự kiểm. **Bạn cần chạy** lệnh root in sẵn dưới để áp dụng lần này (chown một lần, rồi `user_run_vm5.sh` bản mới tự giữ từ sau).
31. ~~Đổi model Gemini?~~ Đã trả lời: đổi sang `gemini-3.5-flash-lite` (D35). Đo 10 lần trên VM5 (cảnh báo giả): 9/10 đạt, dưới ngưỡng lỗi 50% bạn đặt nên không thử `gemini-3.5-flash`.
32. ~~Gộp cảnh báo trùng?~~ Đã trả lời: gộp (D36).
33. ~~Sửa `vm5-egress.sh`?~~ Đã trả lời: bạn đã chạy `user_fix_egress.sh` 2026-12-04 03:01.
34. **Codex bị đăng xuất** (`token_revoked`, 2026-12-04 02:50) nên đợt này chưa được Codex review. Đề xuất: bạn gõ `! codex login` rồi bảo Claude chạy lại review. Mặc định: tạm chỉ có Gemini review.
    **2026-12-04 08:4x:** vẫn chưa đăng nhập lại được; thử tiếp Gemini (`agy --mode plan` lỗi "command permission"
    không thể cấp ở chế độ không giao diện — không tự thêm allow-rule) và `opencode`/DeepSeek (bản trả phí hết
    credit; bản free bị bộ phân loại an toàn tự chặn vì gửi code ra ngoài) cho diff `7904ac9..HEAD`. Không bên nào
    chạy được → Claude tự viết review (`docs/critiques/review-dot9-tu-viet-claude.md`), không tìm thấy vi phạm.
    Vẫn cần review độc lập thật khi Codex đăng nhập lại được.
    **2026-12-04 chốt:** chấp nhận bản tự review (`docs/critiques/review-dot9-tu-viet-claude.md`) cho đợt
    này; đã ghi rõ trong `docs/BAO_CAO_VM5_THAT.md` là "chưa có review độc lập từ mô hình khác, do Codex
    mất token và Gemini/DeepSeek CLI không chạy được ở chế độ không giao diện".
35. ~~Kho RAG chứa đáp án~~ Đã sửa 2026-12-04 (D43): bỏ UC01–07, thay bằng `docs/kb/attack_indicators.md`, có kiểm tra tự động. (Câu cũ:) **Kho RAG đang chứa đáp án** (mục UC của spec, gồm dòng "Kết quả AI: label=…, đề xuất…"). Đề xuất: bỏ các mục UC01–UC07 khỏi `config/rag_sources.yaml`, thay bằng ghi chú xử lý ngắn theo từng loại tấn công (dấu hiệu, cách kiểm tra, mã MITRE kèm link nguồn đã mở), không ghi kết luận mong đợi; rồi chạy lại bước B. Mặc định: chưa sửa.
36. ~~Cài RAG ngữ nghĩa lên VM5?~~ Chốt sáng 2026-12-18: không cài; **đổi chiều chiều 2026-12-18: người dùng cho phép cài** (đo xong mới kết luận có đáng không). Chưa cài vì lab tắt. (Câu cũ:) **Có cài RAG ngữ nghĩa lên VM5 không?** Đo 22 truy vấn: model đa ngữ ≈ TF-IDF (P@3 0.78 so với 0.79, R@3 0.88 so với 0.85), ngưỡng mong manh; cài cần ~0.5 GB model + torch CPU, chép offline, `index_dir` ghi được (cần root). Đề xuất: **chưa cài**, giữ TF-IDF trên VM5 (log ghi rõ `fallback_reason`); trước hết nhờ analyst gán nhãn lại bộ truy vấn và đo lại. Mặc định: không cài.
37. ~~Xoay vòng audit~~ Đã làm 2026-12-18 (D49). (Câu cũ:) **Xoay vòng file audit** (thiết kế trong `docs/SAFETY_RECOVERY.md` mục 6, chuỗi hash nối qua file) có làm trước khi bật LIVE không? Đề xuất: làm sau, file audit hiện nhỏ. Mặc định: chưa làm.
