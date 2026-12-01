# Câu hỏi chờ bạn quyết

1. **Nhà cung cấp LLM và model** (spec §12, OPEN_ITEMS). Đề xuất: Anthropic API qua NIC-EGRESS, model chốt khi có key; hiện mặc định trong `config/settings.yaml` chỉ là chỗ giữ chỗ (TODO(CONFIRM)).
2. **Ngưỡng heuristic UC02/UC05** (10×530/60s, 100×S0/10s). Đề xuất: giữ mặc định, chỉnh sau khi chạy Hydra/hping3 thật trên lab.
3. **Python 3.14 thay 3.11** (máy chỉ có 3.14). Đề xuất: giữ; VM5 Ubuntu 22.04 dùng `uv python install 3.11` nếu cần — code không dùng tính năng riêng của 3.14.
4. ~~Làm tiếp Phase 4 hay xác minh lab trước?~~ Đã có sự thật lab (bản `copy` của build prompt) và đã áp dụng.
5. **`protected_assets`** trong `config/settings.yaml` (10.10.10.20, 10.10.10.30, 10.10.1.2, 10.10.1.30, 10.10.1.1) đã đủ chưa? Đề xuất: thêm IP nào khác của lab mà bạn không bao giờ muốn chặn.
6. **Làm tiếp Phase 4 (RAG)?** Đề xuất: chạy thử UC02 thật trên lab với Phase 2/3 trước (chỉ đọc log, không chặn gì), rồi mới làm Phase 4.
