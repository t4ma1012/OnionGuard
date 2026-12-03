# Review Codex (gpt-6.2-astra, high, chỉ đọc) — diff 22da7de..HEAD, 2026-12-03

Gửi đi: bản chép `soar tests fixtures scripts config docs/spec docs/DECISIONS.md` + diff, sau khi quét bí mật
(chỉ khớp 1 chuỗi giả trong test). Không có log SO, không có `analysts.yaml` thật.

## Quyết định của Claude
| # | Mức (Codex) | Quyết định | Lý do / cách sửa |
|---|---|---|---|
| 1 | nghiêm trọng | SỬA | `check_mode` trả 0 khi sai quyền: giờ trả 1; mục 2 lỗi thì không restart unit |
| 2 | nghiêm trọng | SỬA (unit) | unit gỡ thêm `SOAR_LLM_*`, `SOAR_SO_HOST`, `SOAR_ANALYSTS_PATH` đến từ file bí mật |
| 3 | nghiêm trọng | BÁC | chưa từng có `actions.db` bản cũ trên VM5 (`/var/lib/soar` chỉ có `readonly`) |
| 4 | nghiêm trọng | SỬA | smoke `--telegram` không xác nhận lượt bấm của người khác |
| 5 | nghiêm trọng | SỬA MỘT PHẦN | thêm tin báo mới "THẤT BẠI, chưa bị chặn"; KHÔNG tự chặn lại (chờ bạn quyết, câu 26) |
| 6 | nghiêm trọng | SỬA | database bị khóa thì giữ offset Telegram, nhận lại lượt bấm |
| 7 | nghiêm trọng | CHỜ BẠN | đổi `EnvironmentFile=-` trái với dòng bạn chỉ định (câu 27) |
| 8 | vừa | SỬA | tạo action và ghi liên kết bundle trong cùng giao dịch |
| 9 | vừa | BÁC | tham số `shell=` chỉ test dùng; đường CLI/service luôn kiểm cờ |
| 10 | vừa | SỬA (hướng dẫn) | chuyển `.venv` và `/opt/soar` sang `root` trước khi bật dịch vụ |
| 11 | vừa | SỬA | bỏ hẳn bộ đọc theo dòng; chỉ hiểu mảng `ALLOW_HOSTS`; dạng lạ không in nội dung |
| 12 | vừa | SỬA | che token trước rồi mới cắt chuỗi |

Các bản sửa chưa được review lại. Chưa chạy review Gemini (chỉ được phép gửi Codex).

## Nguyên văn
1. **Nghiêm trọng — `scripts/morning_vm5.sh:62`, `:154`, `:217`.** Khi owner hoặc mode của `egress.conf` sai, `check_mode` kết thúc bằng `bad`, mà `bad` trả mã `0`. Tôi đã kiểm tra nhánh này với `stat` giả lập. Script tiếp tục xử lý file và vẫn restart unit dù đã ghi nhận lỗi. Nếu user khác ghi được file và unit firewall nạp nó như mã Bash dưới quyền root, nội dung chưa được tin cậy sẽ chạy bằng root. **Sửa:** trả `1` rõ ràng sau `bad` và dừng trước mọi thao tác ghi hoặc restart khi kiểm tra quyền hay định dạng thất bại.

2. **Nghiêm trọng — `scripts/soar-app.service:11`, `soar/ai/llm/factory.py:30`, `soar/smoke_live.py:84`.** Unit nhập mọi biến từ `secrets.env`. Nếu file còn `SOAR_LLM_BASE_URL` trỏ nhầm endpoint HTTPS và egress cho phép tới đó, dịch vụ gửi cả bearer key lẫn nội dung triage tới endpoint ấy. Riêng `--list-models` gửi đích danh `GEMINI_API_KEY` tới URL cấu hình, kể cả khi URL thuộc nhà cung cấp khác. **Sửa:** chỉ nạp hai credential được phép và ràng buộc mỗi key với hostname của nhà cung cấp trước khi gửi.

3. **Nghiêm trọng — `soar/telegram/bot.py:21`, `:86`, `:113`.** Database từ bản trước có bảng `tg_threads` năm cột. `CREATE TABLE IF NOT EXISTS` giữ nguyên bảng đó, trong khi code mới chèn sáu giá trị và truy vấn `dirty`. Sau nâng cấp, cả tạo yêu cầu duyệt lẫn gửi tin đang chờ đều lỗi SQLite. **Sửa:** thêm migration kiểm tra `PRAGMA table_info(tg_threads)` rồi thêm `dirty INTEGER NOT NULL DEFAULT 0` trước khi khởi động các vòng xử lý.

4. **Nghiêm trọng — `soar/smoke_live.py:220–227`.** Smoke test tăng `offset` cho **mọi** update trước khi kiểm tra nonce. Nếu lượt duyệt thật đến trước lượt bấm thử, lần `getUpdates` tiếp theo xác nhận luôn lượt duyệt thật với Telegram. Dịch vụ không còn nhận được quyết định đó, kể cả khi nó chỉ tạm dừng trong lúc chạy smoke test. **Sửa:** dùng bot token riêng cho smoke test hoặc để poller duy nhất của dịch vụ phân phối callback thử.

5. **Nghiêm trọng — `soar/app.py:229`, `soar/response/executor.py:164`, `soar/response/reconciler.py:92–97`.** Nếu mất điện sau khi ghi `EXECUTING` nhưng trước khi gửi `add`, lần khởi động sau thấy rule vắng mặt. Qua 120 giây, reconciler chuyển action sang `FAILED` dù lệnh chưa từng tới VIC. Người duyệt đã bấm nhưng IP chưa bị chặn. **Sửa:** khi xác nhận rule vắng mặt, kiểm tra lại policy và hạn duyệt rồi thử lại bằng cùng `action_id` với thao tác `add` có tính lũy đẳng. Nếu đã hết hạn, báo rõ cần duyệt lại.

6. **Nghiêm trọng — `soar/telegram/poller.py:49–53`.** Nếu SQLite tạm bị khóa trước khi callback ghi quyết định, poller bắt exception, ghi audit rồi vẫn lưu `update_id + 1`. Lần poll sau xác nhận lượt bấm với Telegram dù action còn `PENDING`. Điều này cũng có thể làm mất lượt **từ chối**. **Sửa:** với lỗi tạm thời, giữ nguyên offset và dừng xử lý batch tại update đó. Chỉ tăng offset sau khi quyết định đã commit hoặc update đã được xác định là không hợp lệ.

7. **Nghiêm trọng — `scripts/soar-app.service:11`.** Nếu `secrets.env` bị thiếu lúc VM5 khởi động lại, systemd dừng trước `ExecStart`. Nhánh chạy thiếu token trong `App` không bao giờ được gọi, nên rule LIVE đã quá hạn vẫn nằm trên VIC dù VM5 đã lên lại. **Sửa:** cho phép thiếu file bằng `EnvironmentFile=-/etc/soar/secrets.env` để reconciler vẫn chạy bằng cấu hình và khóa SSH của nó.

8. **Vừa — `soar/response/workflow.py:71–89`.** `create_pending()` commit trước khi ghi liên kết `bundle_id → action_id`. Nếu mất điện giữa hai lần ghi rồi khởi động lại sau TTL duyệt nhưng alert vẫn dưới sáu giờ, `create_pending()` cho action cũ hết hạn và tạo action thứ hai cho cùng bundle. Một bundle đã gộp vào action khác cũng có thể được đề xuất lại nếu action đó đã đóng. **Sửa:** tạo hoặc gộp action và ghi `action_alerts` trong cùng giao dịch SQLite.

9. **Vừa — `soar/app.py:159–163`.** Caller truyền `shell` vào `App` sẽ bỏ qua `executor_from_env`. Vì `Executor.live` chỉ kiểm tra `shell is not None`, một công cụ lab truyền `SshVictimShell` thật sẽ tạo đề xuất LIVE và có thể chặn thật sau duyệt dù thiếu `SOAR_EXECUTOR_LIVE=1`. Đường CLI mặc định đi qua kiểm tra cờ. **Sửa:** kiểm tra cờ ở một chỗ cho cả shell mặc định lẫn shell được truyền vào.

10. **Vừa — `scripts/soar-app.service:23`, `scripts/install_soar_app.md:31–33`.** Unit chạy Python từ `.venv` cũ do user `soar` tạo. Hướng dẫn chỉ đổi chủ các thư mục mã nguồn và thư mục cha, nên một tiến trình khác chạy bằng `soar` bên ngoài sandbox của unit vẫn có thể sửa package trong `.venv`. Lần restart sau, mã đó chạy trong tiến trình có token Telegram và key Gemini. **Sửa:** dựng lại `.venv` từ bộ wheel đã xác minh, đặt `root` làm chủ và bỏ quyền ghi của `soar` trước khi bật unit.

11. **Vừa — `scripts/morning_vm5.sh:172–189`.** Nhánh nhận dạng cấu hình theo dòng chấp nhận gần như mọi mẫu chứa đúng một tên miền. Một dòng `deny … 443` cũng được nhân thành hai dòng `deny` mới. Nếu định dạng bị từ chối, script lại in toàn bộ file ra terminal và đề nghị gửi nội dung đi, có thể lộ credential trong URL hoặc comment ngay cả ở `--dry-run`. **Sửa:** chỉ chấp nhận các cú pháp cho phép đã biết bằng regex khớp toàn dòng. Khi gặp dòng lạ, chỉ in số dòng.

12. **Vừa — `soar/telegram/bot_api.py:74–75`, `soar/telegram/bot.py:133`.** Code cắt `description` ở ký tự 200 **trước** khi che token. Nếu phản hồi lỗi chứa URL của bot và ranh giới cắt nằm giữa token, `replace()` không còn khớp. Phần đầu token đi vào journal qua `telegram_delivery_failed`. **Sửa:** chỉ ghi tên phương thức và mã lỗi số. Nếu cần giữ mô tả, che toàn bộ token trước khi cắt chuỗi.
