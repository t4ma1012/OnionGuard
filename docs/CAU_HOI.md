# Câu hỏi chờ bạn quyết

1. **Nhà cung cấp LLM và model** (spec §12, OPEN_ITEMS). Đề xuất: Anthropic API qua NIC-EGRESS, model chốt khi có key; hiện mặc định trong `config/settings.yaml` chỉ là chỗ giữ chỗ (TODO(CONFIRM)).
2. **Ngưỡng heuristic UC02/UC05** (10×530/60s, 100×S0/10s). Đề xuất: giữ mặc định, chỉnh sau khi chạy Hydra/hping3 thật trên lab.
3. **Python 3.14 thay 3.11** (máy chỉ có 3.14). Đề xuất: giữ; VM5 Ubuntu 22.04 dùng `uv python install 3.11` nếu cần — code không dùng tính năng riêng của 3.14.
4. ~~Làm tiếp Phase 4 hay xác minh lab trước?~~ Đã có sự thật lab (bản `copy` của build prompt) và đã áp dụng.
5. ~~`protected_assets` đã đủ chưa?~~ Đã bổ sung theo trả lời của bạn (thêm 192.168.94.x, VIC mgmt, gateway) + lớp 2 cấm cả dải 10.10.1.0/24 và 192.168.94.0/24. Còn thiếu: IP của host Windows trên VMnet10 (nếu có) — cho tôi biết để thêm.
6. **Làm tiếp Phase 4 (RAG)?** Đề xuất: chạy thử UC02 thật trên lab với Phase 2/3 trước (chỉ đọc log, không chặn gì), rồi mới làm Phase 4.
