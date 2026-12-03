# Review Codex (gpt-6.2-sol, high, read-only) — diff Phase 4–6

Rà soát tĩnh `phase4-6.diff`. Số dòng bên dưới là số dòng sau khi áp diff. `bash -n` đã kiểm tra cú pháp wrapper. Các kịch bản SSH và rollback được phân tích theo đường chạy live. Diff hiện mới có các thành phần rời, còn chương trình chạy liên tục được ghi là Phase 8. [scripts/setup_vic_soar_exec.md:135]

1. **Cao — Quyền sudo trên VIC cho phép chặn IP ngoài luồng phê duyệt.** Tài khoản `soar-exec` có thể gọi trực tiếp wrapper với `add`. Wrapper chỉ kiểm tra tham số và denylist tĩnh, nên một lần gọi trực tiếp có thể tạo rule khi chưa có policy, người duyệt hay lịch rollback. Nếu `.40` vừa được thêm vào `protected_assets` trên VM5, wrapper vẫn chấp nhận vì danh sách trên VIC chỉ có `.1`, `.20` và `.30`. [scripts/setup_vic_soar_exec.md:44] · `scripts/soar_contain.sh:14,73`

2. **Cao — `Executor.call()` bỏ qua cổng policy và phê duyệt.** Khi executor có shell live, một caller Python gọi `call()` với bản ghi `PENDING` và verb `add` vẫn gửi lệnh nếu IP và inventory hợp lệ. Đường này cũng bỏ qua bước ghi `EXECUTING` và hạn rollback. `test_nothing_runs_without_human_approval` chỉ gọi `execute()` và các entry point của workflow, nên vẫn pass khi `call()` còn mở. [soar/response/executor.py:97] · `tests/safety/test_response.py:152`

3. **Cao — Telegram hiển thị `[DRY-RUN]` cho đề xuất sẽ chặn thật.** Bản ghi `PENDING` mặc định có `dry_run=True`, và bot dùng giá trị đó để trình bày đề xuất. Với executor live, analyst có thể bấm duyệt vì thấy nhãn mô phỏng, rồi executor đổi cờ lúc chuyển sang `EXECUTING` và áp rule thật. [soar/response/state_store.py:34] · `soar/telegram/render.py:103` · `soar/response/executor.py:154`

4. **Cao — Policy DoS có thể chặn nhầm IP nguồn bị giả mạo.** Hai điều kiện DoS dùng bản tổng hợp và mẫu `S0` từ cùng tập dữ liệu Zeek. Nếu flood mang IP nguồn của một máy lab vô can, cả hai ngưỡng vẫn có thể đạt. Policy chấp nhận `zeek_conn_orig_h` và correlation `partial`, nên sau khi analyst duyệt, rule chặn máy vô can. HMAC chỉ xác nhận bundle giữ nguyên kể từ lúc ký. [config/policies/PCY-CONTAIN-DOS.yaml:5] · `soar/integration/evidence.py:423,541` · `soar/response/policy.py:169`

5. **Cao — Rule có thể được áp sau khi phê duyệt hết hạn.** `authorize()` kiểm tra TTL rồi workflow chờ Telegram cập nhật tin nhắn. Nếu việc cập nhật hoặc chờ khóa executor kéo dài qua TTL, executor vẫn chuyển bản ghi `APPROVED` sang `EXECUTING` và gửi `add`. Test phê duyệt cũ chỉ đẩy đồng hồ qua hạn *trước* khi gọi `authorize()`. [soar/response/workflow.py:88] · `soar/response/executor.py:145` · `tests/safety/test_response.py:389`

6. **Cao — Action đang chờ vẫn dùng quyền duyệt cũ khi policy đã siết.** Nếu action được tạo khi policy cho `analyst` duyệt, rồi khởi động lại với policy yêu cầu `senior_analyst`, callback vẫn kiểm tra vai trò lưu trong action. Lần đánh giá policy trước thực thi không đối chiếu người duyệt với yêu cầu mới, nên chữ ký của `analyst` vẫn đủ để áp rule. [soar/telegram/callbacks.py:140] · `soar/response/policy.py:206`

7. **Cao — Hai worker có thể cùng áp một action, tạo rule trùng hoặc để rule kẹt.** Worker thua giao dịch `APPROVED → EXECUTING` vẫn nhận lại bản ghi `EXECUTING` từ `move()` và tiếp tục. Khóa Python chỉ thuộc từng executor, còn `iptables -w` khóa từng lệnh riêng lẻ. Nếu cả hai wrapper cùng thấy rule chưa tồn tại trước khi chèn, cả hai có thể chèn cùng tag và đưa action vào `NEEDS_REVIEW`. Test duplicate hiện chỉ gọi lại sau khi action đã `ACTIVE`. [soar/response/executor.py:124] · `scripts/soar_contain.sh:65,73` · `tests/safety/test_response.py:381`

8. **Cao — Lệnh `add` hoàn tất muộn có thể tạo rule mồ côi sau restart.** Nếu VM5 mất kết nối hoặc chết khi lệnh cũ vẫn đang chạy trên VIC, reconciler có thể kiểm tra trước lúc rule được chèn. Một kết quả `ABSENT` lập tức chuyển action sang `FAILED`. Nếu lệnh cũ chèn rule sau lần kiểm tra đó, các vòng sau bỏ qua action `FAILED`. Test restart chỉ mô phỏng hai trường hợp `add` đã hoàn tất hoặc chưa từng được gửi. [soar/response/reconciler.py:69] · `tests/safety/test_response.py:275`

9. **Cao — Khởi động lại ở dry-run làm mất đường rollback tự động cho rule thật.** Một action live hết hạn trong lúc VM5 chạy dry-run bị chuyển sang `NEEDS_REVIEW`. Khi cờ live được bật lại, reconciler vẫn bỏ qua trạng thái này, nên rule có thể còn trên VIC vô thời hạn. Test tương ứng dừng ngay khi thấy `NEEDS_REVIEW`. [soar/response/reconciler.py:25] · `soar/response/reconciler.py:47` · `tests/safety/test_response.py:400`

10. **Cao — Thay đổi danh sách bảo vệ có thể làm hỏng rollback của nhiều action.** Nếu `.40` được thêm vào `protected_assets` sau khi đã bị chặn, `Executor.call()` từ chối cả `check` lẫn `remove` bằng `ValueError`. Reconciler chỉ bắt `VictimUnreachable`, nên vòng quét thoát ở action đó và có thể bỏ qua các action hết hạn đứng sau nó ở mọi lần chạy tiếp theo. [soar/response/executor.py:97] · `soar/response/reconciler.py:25,85`

11. **Cao — Wrapper biến lỗi kiểm tra tạm thời thành kết luận rule đã bị sửa.** Nếu `iptables -S` thành công nhưng tiến trình `iptables -C` bị lỗi hoặc bị ngắt, wrapper trả `4` và bỏ stderr. Reconciler diễn giải mã này là `MISMATCH`, đưa action vào `NEEDS_REVIEW` và dừng retry dù rule đúng vẫn còn. Test lỗi iptables làm `-S` hỏng trước, nên chưa đi qua nhánh này. [scripts/soar_contain.sh:55] · `soar/response/reconciler.py:96` · `tests/safety/test_response.py:452`

12. **Trung bình — Allowlist RAG cho phép cả thư mục `docs` trỏ ra ngoài repo.** `_resolve_source()` resolve `root/docs` rồi dùng đích đó làm ranh giới. Nếu chính `docs` là symlink ra ngoài, file có đường dẫn và heading khớp cấu hình vẫn được nạp và có thể vào prompt LLM. Test chỉ thử symlink của một file bên trong thư mục `docs` thật, nên bỏ sót trường hợp này. [soar/rag/store.py:77] · `tests/safety/test_rag.py:58`

## Claude xử lý (sau review)

| Ý | Kết luận |
|---|---|
| 1 gọi thẳng wrapper / danh sách bảo vệ trên VIC là tĩnh | Giới hạn thiết kế: ghi OPEN_ITEMS, CAU_HOI 17; thêm test đối chiếu danh sách |
| 2, 3, 5, 6, 7, 9, 10, 11, 12 | NHẬN, đã sửa, có test hồi quy (ý 6: chỉ so vai trò duyệt) |
| 4 flood giả mạo IP nguồn | Không sửa được bằng policy: ghi OPEN_ITEMS, CAU_HOI 18 |
| 8 lệnh add đến muộn | Giảm thiểu: chờ 120 s mới kết luận failed; lệnh treo lâu hơn vẫn là rủi ro |
| (Claude tự thấy) rollback đếm 2 lần một lượt khi mất kết nối | Đã sửa, có test |

Các bản sửa này CHƯA được model khác hãng review lại.
