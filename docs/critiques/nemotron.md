[0m
> build · nemotron-3.5-super-vl-free
[0m
3 cách plan sẽ thất bại:

1. **Task quá lớn, model kém:** T2/T3/T4 mỗi task là cả giai đoạn (adapter + normalize + dedup + PCAP + evidence + AI triage + LLM client + validator). Gemini Hydrogen không đủ phán đoán bảo mật → dễ vi phạm quy tắc an toàn (LLM tới shell, thiếu approval, fail-closed) và phải viết lại từ đầu.
2. **Task trùng & phụ thuộc dài:** T2 và T3 đều kế hoạch làm `adapter_a_file.py`; T4 dựa T3, T3 dựa T2, T2 dựa T1 — một task trễ toàn bộ dừng. Chạy song song sẽ xung đột file.
3. **Giả định chưa kiểm chứng làm source of truth:** đường dẫn `/nsm/*`, tài khoản `soar-reader`/`soar-exec`, key `/etc/soar/keys/`, interface `ens34`, Python 3.14, model `gemini-4-hydrogen-high` chưa được agent xác nhận trên lab thật. Code-build-theory → chạy lab thật bị lỗi, fixture không khớp.

Task chia chưa hợp lý:
- T2, T3, T4 gắn `[GEMINI]` nhưng cần phán đoán bảo mật (4 IP riêng, LLM không tới shell, ép approval, fail-closed) → phải là `[CLAUDE]` hoặc review bởi CLAUDE.
- T4 yêu cầu Anthropic/OpenAI thật nhưng lab không Internet (NIC-EGRESS chỉ cho LLM host + telegram) — mâu thuẫn, cần fake/stub trước.

Phương án đơn giản hơn:
- Chỉ làm Phase 0 (T0+T1) rồi dừng, đúng yêu cầu người dùng; hoặc Phase 0 + Phase 2 bản cắt giảm (local file transport, fake SSH, chỉ fixture, không gọi lab thật).
- Chia T2 thành checkpoint/dedup, normalize, adapter (local + SSH riêng).
- T4 chỉ FakeLLM + validator + fallback_rules; bỏ client thật, RAG, Telegram thật.
- Mọi code LLM/executor/policy do CLAUDE viết/review, GEMINI chỉ làm scaffold + test.
