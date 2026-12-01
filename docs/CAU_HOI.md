# Câu hỏi chờ bạn quyết

1. **Nhà cung cấp LLM và model** (spec §12, OPEN_ITEMS). Đề xuất: Anthropic API qua NIC-EGRESS, model chốt khi có key; hiện mặc định trong `config/settings.yaml` chỉ là chỗ giữ chỗ (TODO(CONFIRM)).
2. **Ngưỡng heuristic UC02/UC05** (10×530/60s, 100×S0/10s). Đề xuất: giữ mặc định, chỉnh sau khi chạy Hydra/hping3 thật trên lab.
3. **Python 3.14 thay 3.11** (máy chỉ có 3.14). Đề xuất: giữ; VM5 Ubuntu 22.04 dùng `uv python install 3.11` nếu cần — code không dùng tính năng riêng của 3.14.
4. **Làm tiếp Phase 4 (RAG) hay lên lab xác minh OPEN_ITEMS trước?** Đề xuất: lên lab xác minh định dạng Zeek + community_id trước (ảnh hưởng Phase 2), rồi mới làm Phase 4.
