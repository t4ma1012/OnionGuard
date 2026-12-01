# Cập nhật Phase 2/3 theo sự thật đã xác minh trên lab — 2026-12-02

## Tóm tắt (3 dòng)
- Đã làm: áp dụng đoạn "VERIFIED" mới trong `.orca/drops/BUILD_PROMPT_AI_SOAR copy.md` vào Phase 2/3; vẫn chưa làm Phase 4+.
- Kết quả: 130 test pass (`make test`), `make lint` sạch. Đã sửa một lỗi an toàn nghiêm trọng: trước đây hệ thống có thể đề xuất chặn chính nạn nhân 10.10.10.20.
- Bạn cần làm: xác nhận `protected_assets` trong `config/settings.yaml` đúng với lab; thử kịch bản UC02 thật (Hydra → VIC:21).

## Đã làm gì, từng bước
1. So sánh bản `copy` với bản cũ — Claude — chỉ khác một đoạn: sự thật đã xác minh trên lab (Zeek JSON, community_id có sẵn, Zeek xoay file mỗi giờ sang `.log.gz`, `current` là symlink, không có ftp.log, sid 2002383 bắn theo chiều phản hồi).
2. Hướng tấn công + tài sản được bảo vệ — Claude — thêm `attacker_ip/victim_ip/victim_port/direction_basis` vào alert; `soar/integration/direction.py` (thứ tự ưu tiên: Zeek conn `orig_h` qua community_id > danh sách sid "response" > hướng cổng > src_ip; mâu thuẫn → `unresolved`, không đề xuất chặn); `soar/common/safety.py` (một hàm kiểm tra IP chặn dùng chung cho validator, fallback và Policy Engine ở Phase 6); validator + fallback chuyển sang dùng nó; test "chọn src_ip ngây thơ sẽ chặn nạn nhân".
3. T7 — Gemini Hydrogen — nối hướng tấn công vào normalizer/heuristic/evidence, truy vấn bằng chứng theo attacker→victim, nối Suricata↔Zeek bằng community_id, hoãn đóng bundle tới khi Zeek kịp ghi (`zeek_delay_seconds=300`, hàng chờ lưu bền), resolve symlink, đọc nốt đuôi file Zeek trong archive `.gz`, UC02 từ conn.log (nhiều phiên ngắn tới :21), fixture `lab_verified` theo mẫu alert thật.
4. Review — Gemini Hydrogen (`docs/critiques/review-t7.md`) — lõi an toàn không có lỗi; còn lỗi ở các trường hợp biên khi xoay file và vài chỗ vẫn dùng IP thô → Gemini sửa (T8), Claude thêm test kiểm `settings.yaml` thật.

## Vì sao làm vậy
- Rule "...attempt response" đặt nạn nhân ở `src_ip`. Nếu lấy `src_ip` làm đối tượng chặn thì VIC tự chặn mình. Vì vậy hướng tấn công được xác định riêng, và có thêm danh sách tài sản không bao giờ được chặn (VIC, MS2, SO, VM5, host + mọi IP trong inventory).
- Khi Suricata và Zeek mâu thuẫn về hướng thì không đoán: chọn `unresolved` và không đề xuất hành động (fail-closed).
- Zeek ghi theo lô nên bundle phải chờ vài phút mới đóng, nếu không sẽ thiếu conn.log và mất bằng chứng xác nhận hướng.

## File thay đổi
| File | Thay đổi gì | Khi nào bạn cần đọc |
|---|---|---|
| `soar/integration/direction.py` | Xác định ai là kẻ tấn công | Khi giải thích UC02 trong báo cáo |
| `soar/common/safety.py` | Kiểm tra IP có được phép chặn | Phase 6 dùng lại |
| `config/settings.yaml` | `protected_assets`, `response_signature_ids`, `zeek_delay_seconds`, `late_window_seconds=600` | Trước khi chạy lab |
| `tests/unit/test_lab_verified.py` | Kịch bản theo mẫu log thật | Khi demo |
| `docs/DECISIONS.md` (D9–D11) | Quyết định mới | — |

## Tự kiểm tra lại
```bash
cd "/mnt/d/HK3/NT534 An toàn mạng máy tính nâng cao/Đồ án/LT"
make test && make lint
```
Kết quả mong đợi: 130 passed; ruff + mypy sạch.

## Thuật ngữ
- community_id: mã băm định danh một luồng mạng, giống nhau giữa Suricata và Zeek, dùng để nối hai nguồn.
- `id.orig_h` (Zeek): máy mở kết nối (client). Trong UC02 đó là kẻ tấn công.

## Còn thiếu / rủi ro
- Nếu chương trình crash đúng giữa lúc adapter lưu checkpoint và lúc service ghi hàng chờ thì có thể mất alert (D10). Muốn bịt hẳn phải làm outbox/transaction xuyên suốt, để lại sau.
- Khi Zeek xoay file mà archive `.gz` chưa xuất hiện, adapter chờ tối đa 15 phút (`zeek_rotation_wait_seconds`). Trong thời gian đó log mới của loại đó bị dừng đọc.
- `port_direction` (cổng nguồn < 1024 → coi là gói phản hồi) là suy luận, nên được ghi vào `missing_information` để analyst biết.
- Vẫn chưa chạy trên SO thật hay LLM thật.
