# Plan — AI/SOAR VM5 (chỉ Phase 0, 2, 3)

Nguồn yêu cầu: `.orca/drops/BUILD_PROMPT_AI_SOAR.md` (gọi tắt BP) + spec `docs/spec/02_SECURITY_ONION_AI_SOAR_2.md`.
Phạm vi lần này: Phase 0, 2, 3 rồi DỪNG (người dùng yêu cầu). Phase 4–8 chưa làm.
Lệnh kiểm tra chung: `.venv/bin/python -m pytest -q && .venv/bin/ruff check soar tests && .venv/bin/mypy --strict soar/common`

Quy ước chung cho mọi task (Gemini phải theo):
- Package `soar/` ở gốc repo, test ở `tests/unit/`, `tests/safety/`; fixtures ở `fixtures/`.
- Python 3.14 (venv `.venv`), pydantic v2 (`model_config = ConfigDict(extra="forbid")`), không thêm thư viện ngoài danh sách: pydantic, pyyaml, structlog, asyncssh, httpx, pytest, pytest-asyncio.
- JSON chuẩn tắc (canonical) = `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` → dùng chung `soar.common.crypto.canonical_json`.
- Secret (HMAC key) đọc từ file (env `SOAR_HMAC_KEY_FILE`, bắt buộc quyền 0600) hoặc env `SOAR_HMAC_KEY` (chỉ dev/test). Không hardcode, không log key.
- Không bịa sid/field/chỉ số: chỗ chưa chắc ghi `# TODO(CONFIRM): ...` và thêm vào `docs/OPEN_ITEMS.md`.

## Task
- [ ] T0 [CLAUDE] Khung: chuyển spec vào docs/spec, venv, pyproject (ruff/mypy/pytest), Makefile, DECISIONS.md, OPEN_ITEMS.md.
- [ ] T1 [GEMINI] Phase 0: `soar/common/{config,models,crypto,audit,db,logging}.py` + `tests/unit/test_common_*.py`.
      Models đúng spec §6.3, §6.4, §7.2, §10.2, §10.3b. Audit JSONL hash chain + `python -m soar.common.audit verify <file>` + checkpoint HMAC. Test sửa/xóa/chèn dòng bị phát hiện.
      Kiểm tra: pytest tests/unit, mypy --strict soar/common.
- [ ] T2 [GEMINI] Phase 2a: `soar/integration/{base,transport(local+ssh),checkpoint,dedup,normalize,dlq,zeek_store,heuristics,adapter_a_file}.py` + đọc EVE xoay vòng (`eve-*.json`, file mới nhất chưa nén = live, theo inode+offset) + Zeek current/*.log; fixtures UC02 (chỉ Zeek ftp 530, không Suricata), UC05 (conn S0), http.log có injection.
      Test: rotation, restart không trùng, không sót, late event, DLQ, UC02 tổng hợp detection từ Zeek (`source=zeek`).
- [ ] T3 [GEMINI] Phase 2b: `soar/integration/{evidence,pcap,service,adapter_b_es,adapter_c_connect}.py`.
      Bundle §6.4 có provenance/count_total/truncated, size cap, correlation, PCAP 4 trường hợp §6.5, sha256 + HMAC, verify. Test: truncation, missing PCAP (TC10), HMAC verify/fail, ≥2 item.
- [ ] T4a [GEMINI] Phase 3 phần ngoài: `soar/ai/{sanitize,prompt,redact,fallback_rules}.py`, `soar/ai/llm/{base,anthropic,openai_compat,fake}.py` (client thật chỉ gọi khi có env; test chỉ dùng Fake).
- [ ] T4b [CLAUDE] Phase 3 lõi an toàn: `soar/ai/{validator,triage}.py` + tests safety (TC09-AI, TC10-AI, TC15, injection).
      Validator schema + ngữ nghĩa (refs tồn tại, MITRE chỉ khi included+basis hợp lệ, IP copy từ alert/inventory, ép approval=true, calibrated=false, cờ PCAP → missing_information). Lỗi → 1 lần repair → `triage_failed` + audit.
      Test: TC15, TC09 (phần AI), injection fixture không đổi kết luận/không thêm action.
- [ ] T5 [CLAUDE] Kiểm tra tổng, review cuối (Gemini), GIAI_THICH, báo kết quả.

Thứ tự: tuần tự (T2 phụ thuộc T1, T3 phụ thuộc T2, T4 phụ thuộc T3).
Model: chỉ có Gemini Hydrogen (`agy models` không có Neon/Carbon) → mọi task [GEMINI] dùng `gemini-4-hydrogen-high`.

## Phản biện (2026-12-02)
Reviewer chạy: Gemini Hydrogen/medium (lần 1 lỗi cờ `-m`, chạy lại), nemotron-3.5-super-vl-free (đạt), deepseek-v4.1-flash-free (thất bại: tự chạy lệnh, bị chặn quyền).
- NHẬN: T2 và T3 cùng ghi adapter_a_file.py → dồn vào T2.
- NHẬN: validator/triage là lõi an toàn, cần phán đoán → tách T4b [CLAUDE].
- NHẬN: lab không có Internet ở NIC-MGMT → test chỉ dùng FakeLLMClient; client thật chỉ chạy khi có env.
- BÁC: "chỉ làm Phase 0" — người dùng yêu cầu rõ Phase 0, 2, 3.
- BÁC: đường dẫn /nsm chưa xác minh — BP ghi đã xác minh trên lab thật (Dec 2026); phần còn lại để TODO(CONFIRM).
