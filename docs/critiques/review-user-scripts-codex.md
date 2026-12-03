# Review Codex (gpt-6.2-astra, high, chỉ đọc) — script chạy bằng root, 2026-12-03

Người dùng cho phép ("cho phép quét và gửi Codex"). Gửi: bản chép `soar tests fixtures scripts config docs/spec
docs/DECISIONS.md` + diff, sau khi quét bí mật (chỉ khớp chuỗi giả trong test và tên biến). Không log SO, không
`analysts.yaml` thật. Vòng 1: diff `cd263bc..ee33f35`. Vòng 2: diff `ee33f35..5b40645`. Không có review Gemini
(chỉ được phép gửi Codex).

## Quyết định của Claude — vòng 1
| # | Quyết định | Cách sửa / lý do |
|---|---|---|
| 1 | SỬA MỘT PHẦN | unit được chụp bản riêng rồi mới kiểm và cài; phần "nguồn nằm trong home": chấp nhận (ai sửa được cây đó cũng sửa được chính script) |
| 2 | SỬA | từ chối mọi drop-in; kiểm `User`/`Group` hiệu lực |
| 3 | SỬA | cả home `soar-exec` thuộc root, user chỉ đọc |
| 4 | SỬA | chỉ dùng tài khoản do script tạo; quyền `sudo -l` phải đúng là wrapper |
| 5 | SỬA | `add`/`remove` dùng chung `flock` (có test đua, đã thấy đỏ khi bỏ khóa) |
| 6 | SỬA MỘT PHẦN | `add` gặp rule mất timer thì hẹn lại; rule khôi phục sau reboot: chỉ cảnh báo, ghi OPEN_ITEMS |
| 7 | SỬA | dấu cài đặt `/etc/soar-exec.installed` (uid); không khớp thì không đụng |
| 8 | SỬA | gỡ bằng chính wrapper (khớp đủ cấu trúc); timer chỉ dừng khi hết rule |
| 9 | SỬA | rollback hết lượt: vẫn hỏi VIC 10 phút/lần, hết rule thì đóng |
| 10 | SỬA | `secrets.env` phải `root:soar` 640/440, không symlink, không ACL |
| 11 | SỬA MỘT PHẦN | `smoke_live --check-keys`, script gọi sau khi cài; dịch vụ không tự đổi chế độ |
| 12 | SỬA | `--dry-run` không chạy python |
| 13 | SỬA | lỗi `ssh-keygen` làm dừng; kết quả ghi rõ chưa thử SSH từ VM5 |

## Quyết định của Claude — vòng 2: nhận cả 9
Khóa nằm trong thư mục root 0700; gỡ cài đặt cấm `add` dưới cùng khóa rồi mới liệt kê rule; `--check-keys` bỏ
biến `SOAR_*` của môi trường, chỉ 400/401/403 mới là "khóa bị từ chối", mã lạ của script là lỗi; cài lại thu hồi
key trước; kiểm ACL; mỗi vòng reconciler hỏi tối đa một action kẹt, sau các lần gỡ đến hạn; dọn mail spool.
Mục 5 làm đơn giản hơn đề xuất: chỉ nhận quyền file mà user `soar` đọc được.
**Bản sửa vòng 2 chưa được review lại.**

## Nguyên văn vòng 1
1. **Nghiêm trọng** — `scripts/user_run_vm5.sh:108`, `scripts/user_run_vic.sh:151`. Root chạy script và cài unit/wrapper từ cây nguồn trong home người dùng. Ai ghi được vào cây đó có thể thay mã mà root sẽ chạy. Trên VM5, file unit còn được mở lại sau bước kiểm tra. Dùng bộ cài đã xác thực trong thư mục chỉ root được ghi, rồi kiểm và cài cùng một bản.

2. **Nghiêm trọng** — `scripts/user_run_vm5.sh:129`, `scripts/soar-app.service:27`. Script kiểm `User=soar` trong file nguồn nhưng bỏ qua `User` và `Group` hiệu lực sau drop-in. Một drop-in cũ đặt `User=root` khiến lần restart chạy Python từ cây `soar` được sửa bằng quyền root. Kiểm danh tính và các lệnh `Exec*` hiệu lực trước khi enable/restart.

3. **Nghiêm trọng** — `scripts/user_run_vic.sh:144`, `scripts/user_run_vic.sh:164`. `.ssh` thuộc root nhưng home do `useradd --create-home` tạo vẫn thuộc `soar-exec`. Tiến trình mang UID này có thể thay cả thư mục `.ssh`, khiến khóa mới không còn bị ràng buộc bởi `from=` và `command=`. Đặt `AuthorizedKeysFile` ngoài home trong cây chỉ root được ghi, hoặc khóa cả home và kiểm các thành phần đường dẫn trước khi cài.

4. **Nghiêm trọng** — `scripts/user_run_vic.sh:143`, `scripts/user_run_vic.sh:201`. Với tài khoản có sẵn, script chỉ in `sudo -l` và thử phủ định đúng lệnh `iptables`. Một quyền sudo trực tiếp cho lệnh khác vẫn lọt dù script báo đạt. Từ chối cài nếu danh sách quyền sudo hiệu lực có mục ngoài wrapper.

5. **Nghiêm trọng** — `scripts/soar_contain.sh:109`, `scripts/soar_contain.sh:119`, `scripts/soar_contain.sh:124`. `remove` chạy giữa lúc `add` đã tạo timer và chưa chèn rule sẽ thấy rule vắng, hủy timer, rồi `add` chèn DROP thành công. Nếu VM5 mất kết nối, rule có thể tồn tại vô hạn. Dùng cùng một `flock` theo action cho toàn bộ chuỗi kiểm tra, đổi timer và đổi iptables.

6. **Nghiêm trọng** — `scripts/soar_contain.sh:104`, `scripts/soar_contain.sh:118`. Nếu VIC khôi phục iptables sau reboot, DROP trở lại nhưng timer tạm đã mất. `add` gặp đúng rule còn trả thành công ngay. Lưu hạn tuyệt đối trên VIC và đối soát khi khởi động, hoặc dùng cơ chế chặn có TTL gắn trực tiếp với phần tử bị chặn.

7. **Nghiêm trọng** — `scripts/user_run_vic.sh:80`, `scripts/user_run_vic.sh:96`. `--uninstall` xóa `authorized_keys` và gọi `userdel -r` chỉ dựa vào tên `soar-exec`, kể cả khi tài khoản đã có từ trước hoặc bộ cài chưa từng chạy. Ghi nhận UID, home và các file do bộ cài tạo. Chỉ xóa tài nguyên khớp bản ghi đó.

8. **Vừa** — `scripts/user_run_vic.sh:67`, `scripts/user_run_vic.sh:82`. Khi gỡ, chỉ cần comment bắt đầu bằng `SOAR-ACT-` là cả rule bị xóa, kể cả rule quản trị khác cấu trúc. Timer cũng bị dừng trước khi xác nhận gỡ thành công, nên lỗi xóa có thể để lại DROP mất hạn. Đối chiếu đầy đủ rule do wrapper tạo và chỉ hủy timer tương ứng sau khi xác nhận rule đã mất.

9. **Vừa** — `soar/response/reconciler.py:48`, `soar/response/reconciler.py:158`. Mất SSH đủ số lần rollback đẩy action sang `NEEDS_REVIEW`. Khi mạng hồi phục, cả chế độ dọn dẹp cũng bỏ qua lý do lỗi này. Dù timer đã gỡ rule, action vẫn mở và giữ mọi đề xuất mới cho cùng IP. Tiếp tục `check` với nhịp thưa sau khi cảnh báo và đóng action khi VIC xác nhận rule đã mất.

10. **Nghiêm trọng** — `scripts/user_run_vm5.sh:64`. `secrets.env` chỉ cần tồn tại là được báo OK. Bản sao có quyền `0644` vẫn đạt, dù tài khoản khác có thể đọc token Telegram và khóa Gemini nếu truy cập được thư mục cha. Kiểm chủ, nhóm, mode, symlink và quyền thư mục cha trước khi tiếp tục.

11. **Vừa** — `soar/app.py:110`, `scripts/user_run_vm5.sh:162`. Token Telegram đúng cú pháp nhưng đã bị thu hồi vẫn cho banner `Telegram=on`. Khóa Gemini sai nhưng toàn ký tự in được cũng qua kiểm tra. Dịch vụ có thể chạy chế độ đầy đủ và bộ cài báo đạt dù API từ chối xác thực. Kiểm xác thực thực tế, phân biệt lỗi mạng với lỗi khóa, và chuyển sang dọn dẹp khi xác nhận khóa hỏng.

12. **Vừa** — `scripts/user_run_vm5.sh:95`. `--dry-run` vẫn chạy `.venv/bin/python` và import ứng dụng bằng user `soar`, ngoài sandbox của dịch vụ. Venv thuộc `soar`, không nằm trong phép so sánh ở dòng 57, nên mã khởi động Python có thể ghi file dù có `-B`. Chuyển bước import sang lần cài thật hoặc chạy trong sandbox chỉ đọc.

13. **Vừa** — `scripts/user_run_vic.sh:109`, `scripts/user_run_vic.sh:178`. Lỗi `ssh-keygen -lf` bị che bởi lời gọi `ok`; một chuỗi khớp regex nhưng không giải mã được thành khóa vẫn qua. Các bài thử gọi gate bằng `runuser`, nên cài đặt có thể báo đạt dù VM5 không đăng nhập được. Kiểm mã thoát của `ssh-keygen` riêng và xác nhận SSH từ VM5 trước khi kết luận truy cập đã hoạt động.

## Nguyên văn vòng 2
1. **Cao** — `scripts/user_run_vic.sh:104`. Một lệnh `add` đã qua SSH có thể chèn rule sau lần kiểm tra `left`. Uninstall sau đó dừng timer và xóa wrapper, để lại rule `DROP` không còn đường tự gỡ. Dùng chung khóa với wrapper và đặt cờ ngừng nhận `add` dưới khóa trước khi liệt kê, gỡ rule.

2. **Cao** — `scripts/soar_contain.sh:112`. Với `umask 022`, file khóa trong `/run` được tạo với mode `0644`. Trên Linux, một tài khoản cục bộ có quyền đọc cũng có thể giữ `flock` độc quyền, khiến cả lệnh gỡ của timer hết thời gian chờ. Đặt file khóa trong thư mục `root:root` mode `0700`.

3. **Cao** — `soar/smoke_live.py:334`. `--check-keys` kế thừa `SOAR_LLM_BASE_URL` qua `load_settings()`, dù unit đã loại biến này. Nếu môi trường chạy script còn URL của một proxy thử nghiệm, phép kiểm sẽ gửi khóa Gemini thật tới proxy đó. Với `--check-keys`, lấy đích Gemini từ cấu hình tin cậy và chỉ lấy hai khóa từ `--env-file`.

4. **Trung bình** — `scripts/user_run_vic.sh:197`. Khi **cài lại**, nếu `sudo -l -U` lỗi thì `stop_here` chạy trước dòng thu hồi `authorized_keys`. Khóa SSH cũ vẫn dùng được dù script chưa xác minh quyền sudo. Thu hồi khóa cũ trước khi thay sudoers, chỉ cài lại khóa sau khi kiểm tra đạt.

5. **Trung bình** — `scripts/user_run_vm5.sh:203`. Script chấp nhận `root:root:600` và `400`, nhưng chạy phép kiểm bằng `soar`. Với hai mode này, `--check-keys` trả `2` trước khi gọi API, rồi script vẫn có thể báo “đạt”. Dùng transient unit có `User=soar` và `EnvironmentFile=` để systemd cấp khóa cho tiến trình kiểm tra như với dịch vụ thật.

6. **Trung bình** — `scripts/user_run_vm5.sh:68`. `stat %a` có thể báo `640` dù POSIX ACL cho một user khác đọc `secrets.env`. Khi đó phép kiểm quyền vẫn đạt. Kiểm tra thêm các mục user/group có tên trong access ACL và quyền đọc hiệu lực của chúng.

7. **Trung bình** — `soar/smoke_live.py:122`. Gemini trả `404` do sai đường dẫn `/models`, hoặc trả `200` với JSON sai dạng, đều bị báo “khóa thiếu hoặc bị từ chối”. Chỉ trả mã `1` khi thiếu khóa hoặc API xác nhận lỗi xác thực. Trả mã `3` khi phản hồi chưa đủ để kết luận.

8. **Trung bình** — `soar/response/reconciler.py:54`. Các bản ghi `NEEDS_REVIEW` được kiểm tra SSH tuần tự, dưới `ex.lock`, trước các rollback đến hạn. Khi VIC mất mạng, 10 bản ghi cũ có thể trì hoãn lần gỡ kế tiếp khoảng 200 giây. Xử lý rollback đến hạn trước và giới hạn số lần kiểm tra lại trong mỗi vòng.

9. **Thấp** — `scripts/user_run_vic.sh:111`. `userdel` không có `-r` giữ lại mail spool nếu có. Script chỉ xóa home rồi báo “đã gỡ hoàn toàn”. Ghi nhận UID trước `userdel` và dọn cả spool đã xác minh thuộc UID đó.
