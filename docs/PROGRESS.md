# Tiến độ (mới nhất ở trên)
ngày giờ | task | ai làm | kết quả | file
2026-12-03 08:19 | Review chéo Phase 4-6 + sửa lỗi | Claude | Codex gpt-6.2-sol/high 12 ý: sửa 9, giảm thiểu 1, ghi giới hạn 2; Gemini lỗi 2 lần (dừng); 266 test pass, ruff + mypy sạch | soar/response, soar/rag, scripts/soar_contain.sh, docs/BAO_CAO_DEM.md, docs/GIAI_THICH/2026-12-03-phase-4-7.md
2026-12-03 08:16 | Phase 7 đánh giá TC01-TC15 trên fixture + FakeLLM/FakeTelegram; checklist sáng mai | Claude | đạt: 256 test pass; 16/16 hàng TC đạt; injection lọt validator 0/6; đổi nhãn do model bị lái KHÔNG chặn được; Gemini review lỗi 2 lần | fixtures/run_evaluation.py, docs/TEST_REPORT.md, docs/CHECKLIST_SANG_MAI.md
2026-12-03 08:13 | Phase 6 SOAR: policy, executor DRY-RUN, state store, reconciler, soar_contain.sh, hướng dẫn VIC | Claude | đạt: 255 test pass, ruff + mypy --strict soar sạch; chưa chạy trên VIC thật; chưa shellcheck | soar/response, scripts/soar_contain.sh, scripts/setup_vic_soar_exec.md, config/policies
2026-12-03 08:07 | Phase 5 Telegram (FakeTelegram): 9 kiểm tra, token <=64 byte, TTL, chống replay, TC01-TC05 | Claude | đạt: 185 test pass, ruff + mypy --strict soar sạch | soar/telegram, soar/response/state_store.py, config/analysts.yaml
2026-12-03 08:05 | Phase 4 RAG nội bộ + trích dẫn + test injection | Claude | đạt: 168 test pass (3.10.22), ruff + mypy --strict soar sạch; P@3 1.00, R@3 0.94, ngoài phạm vi rỗng 1/2 | soar/rag, config/rag_sources.yaml, docs/RAG_EVAL.md
2026-12-03 02:15 | Chạy thật chỉ đọc trên VM5 với SO + đọc bù .gz + qua mốc xoay giờ | Claude | 12 alert sid 2002383 (mục tiêu ghi 3), attacker 10.10.10.10, mất/trùng 0, audit OK; heuristic UC02 không báo; chưa review khác hãng | docs/BAO_CAO_CHAY_THAT.md
2026-12-03 | Chép + cài offline vào ~/soar-deploy trên VM5, smoke test log giả lập | Claude | đạt (SHA, pip check, CLI --local); chờ xác nhận sudo để đọc key soar_reader | scripts/so_survey.sh
2026-12-03 | Sửa 23 lỗi mypy, make lint chạy cả soar/, CLI in sid/community_id/zeek_conns; thử vào VM5 | Claude | 149 test pass (3.10.12), mypy --strict soar sạch; CHƯA deploy: VM5 và SO đang tắt | soar/integration, soar/cli_readonly.py, Makefile
2026-12-03 | Kiểm chứng lại yêu cầu Python 3.10/gói offline trên đúng 3.10.12; sửa lệnh khóa trong deploy_vm5.md | Claude | 148 test pass, ruff + make-lint mypy sạch, cài offline OK; mypy cả soar/ còn 23 lỗi; SFTP chưa thử (lệnh bị từ chối quyền) | scripts/deploy_vm5.md
2026-12-02 02:48 | protected_assets 2 lớp + hỗ trợ Python 3.10 + gói offline + CLI chỉ đọc + deploy_vm5.md | Claude | đạt: 148 test pass trên 3.10.22 và 3.14, lint+mypy sạch | soar/common/compat.py, soar/cli_readonly.py, scripts/deploy_vm5.md
2026-12-02 02:18 | T7/T8 áp dụng sự thật lab (hướng tấn công, protected assets, Zeek rotation/symlink/delay, UC02 từ conn.log) | Claude (direction/safety/validator/fallback); Gemini:hydrogen/high (integration + review) | đạt 130 test | docs/GIAI_THICH/2026-12-02-cap-nhat-theo-lab-that.md
2026-12-02 01:15 | Review cuối + sửa lỗi review | Gemini:hydrogen/high review+sửa integration; Claude sửa validator/triage/audit/prompt/config | đạt 104 test, lint+mypy sạch | docs/critiques/review-cuoi.md
2026-12-02 00:57 | T4b validator + triage + safety tests | Claude | đạt (85 test tổng) | soar/ai/{validator,triage}.py, tests/safety
2026-12-02 00:57 | T4a Phase 3 prompt/sanitize/redact/llm/fallback | Gemini:hydrogen/high (+Claude sửa 3 lỗi mypy) | đạt | soar/ai
2026-12-02 00:49 | T3 Phase 2b evidence bundle | Gemini:hydrogen/high | đạt (61 test tổng) | soar/integration/{evidence,pcap,service,adapter_b_es,adapter_c_connect}.py
2026-12-02 00:44 | T2 Phase 2a adapter A | Gemini:hydrogen/high | đạt (52 test tổng) | soar/integration, fixtures/build.py
2026-12-02 00:36 | T0 khung + phản biện plan | Claude; Gemini:hydrogen/medium, FREE:nemotron | đạt | docs/PLAN.md
2026-12-02 00:36 | T1 Phase 0 common | Gemini:hydrogen/high (+Claude sửa cấu hình ruff) | đạt 22 test | soar/common, tests/unit
