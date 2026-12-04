# Checklist cuối — lệnh BẠN gõ, theo thứ tự (lập 2026-12-03)

Executor luôn **DRY-RUN** trong checklist này: không rule nào được áp cho IP thật. Không bước nào bật
`SOAR_EXECUTOR_LIVE`. Gặp `KẾT QUẢ: không đạt` hay `[LỖI]` thì dừng, dán kết quả cho Claude.

Code mới đã được Claude chép sẵn vào `/opt/soar/app`, `~/soar-deploy/new` và `~/soar-deploy/vic` trên VM5.

## A. Cài lại dịch vụ (trên VM5)

0. Trong VMware: chụp snapshot VM5.
   - Vì sao: bước sau chạy bằng root và đổi dịch vụ.
1. `sudo bash ~/soar-deploy/new/scripts/user_run_vm5.sh --dry-run`
   - Vì sao: xem trước sẽ đổi gì; không đổi gì cả.
2. `sudo bash ~/soar-deploy/new/scripts/user_run_vm5.sh`
   - Vì sao: áp chủ/quyền `root:soar` cho `/opt/soar/app` (từ D44 — `soar` chỉ đọc, không tự sửa được code của chính nó),
     cài unit mới, bật cùng máy, khởi động lại, tự kiểm tra (phải ra `KẾT QUẢ: đạt`).
     Mục 10 hỏi Gemini và Telegram xem có nhận khóa không; dòng `CHƯA xác minh được khóa` nghĩa là mạng hoặc máy chủ
     bận, chạy lại sau.
   - Lệnh gốc script tự chạy (chỉ để đối chiếu nếu bước trên báo lỗi, KHÔNG cần gõ tay):
     `chown -R root:soar /opt/soar/app && chmod -R u=rwX,g=rX,o= /opt/soar/app`.
3. Nhắn Claude: `đã chạy user_run_vm5` và dán dòng `KẾT QUẢ`.
   - Vì sao: Claude kiểm tra log và audit trước khi bạn tấn công thử.

## B. Thử đầu-cuối DRY-RUN (trên Kali, sau bước A)

VIC phải đang chạy FTP (`vsftpd`) ở `10.10.10.20:21`; Security Onion đang bật.

1. `seq -f 'sai%g' 1 40 > /tmp/ftp-sai.txt`
   - Vì sao: 40 mật khẩu chắc chắn sai, đủ vượt ngưỡng 10 phiên của policy.
Muốn được nhắc lúc cần bấm: **trước** lệnh `hydra`, trên VM5 chạy
`sudo -u soar sh -c 'cd /opt/soar/app && .venv/bin/python -B -m soar.watch_approval --audit /var/log/soar/audit.jsonl --actions-db /var/lib/soar/app/actions.db'`
(chờ tối đa 20 phút, in đúng một dòng `đã tới lúc bạn bấm nút Duyệt` khi tin mới đã tới Telegram).

2. `hydra -l labuser -P /tmp/ftp-sai.txt -t 4 -V ftp://10.10.10.20`
   - Vì sao: tạo tấn công brute-force FTP thật trên lab để SO ghi log.
3. Đợi khoảng 6–8 phút, mở Telegram.
   - Vì sao: dịch vụ chờ Zeek ghi đủ log (300 giây) cho cảnh báo cuối của nhóm gộp (cửa sổ 120 giây) rồi mới phân tích.
     Tin có dòng `🔁 N cảnh báo giống nhau đã gộp`.
4. Trên tin cảnh báo có `[DRY-RUN]`: bấm **🔍 Bằng chứng**, **🧠 Phân tích AI**, rồi **✅ Duyệt**.
   - Vì sao: thử đủ luồng duyệt; DRY-RUN chỉ ghi nhận, không chặn Kali.
Bấm nhầm Duyệt: sau vài giây tin có thêm nút **↩️ Gỡ chặn** (chỉ khi action đang `active`); bấm để gỡ sớm.

5. Nhắn Claude: `đã tấn công và đã duyệt`, kèm giờ chạy hydra.
   - Vì sao: Claude đối chiếu audit: alert, đúng kẻ tấn công, triage, tin Telegram, duyệt, dry-run.

## C. Chuẩn bị VIC (chỉ cần trước khi nghĩ tới chặn thật; làm sau cũng được)

Thay `<user-VIC>` bằng tên đăng nhập của bạn trên VIC.

0. Trong VMware: chụp snapshot VIC.
   - Vì sao: bước sau tạo tài khoản, sudoers và thử rule iptables.
1. Trên VM5: `scp -r ~/soar-deploy/vic <user-VIC>@10.10.1.20:soar-vic`
   - Vì sao: đưa script và **public** key của VM5 sang VIC.
2. Trên VIC: `sudo bash ~/soar-vic/user_run_vic.sh --dry-run`
   - Vì sao: kiểm đúng máy, đúng card lab, có systemd; không đổi gì.
3. Trên VIC: `sudo bash ~/soar-vic/user_run_vic.sh`
   - Vì sao: cài và tự thử bằng IP giả `10.10.10.250`, kể cả bài tự gỡ (mất khoảng 4 phút). Ghi lại vân tay ở mục 9.
4. Trên VM5: `ssh-keyscan -t ed25519 10.10.1.20 > /tmp/vic.host && ssh-keygen -lf /tmp/vic.host`
   - Vì sao: vân tay **phải trùng** mục 9 của VIC; khác thì dừng.
5. Trên VM5: `sudo sh -c 'cat /tmp/vic.host >> /etc/soar/known_hosts && chown root:soar /etc/soar/known_hosts && chmod 640 /etc/soar/known_hosts'`
   - Vì sao: VM5 chỉ nói chuyện với đúng VIC này.
6. Trên VM5: `sudo -u soar ssh -i /etc/soar/keys/soar_exec -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/soar/known_hosts soar-exec@10.10.1.20 'sudo -n /usr/local/sbin/soar_contain.sh list'; echo "rc=$?"`
   - Vì sao: thử đúng đường VM5 → VIC; mong đợi `rc=0`.
7. Trên VM5: `sudo -u soar ssh -i /etc/soar/keys/soar_exec -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/soar/known_hosts soar-exec@10.10.1.20 id; echo "rc=$?"`
   - Vì sao: key phải **không** chạy được lệnh khác; mong đợi `lenh khong duoc phep`, `rc=2`.

## D. Dọn rác trước khi quay (trên VM5)

1. `sudo -u soar rm -rf ~t4ma/soar-deploy` (hoặc `sudo rm -rf` nếu quyền `soar` không đủ xóa — bản chép
   tạm này chứa `survey.txt` có dòng log SO, đã chốt xóa ở CAU_HOI 14).
   - Vì sao: log sạch trước khi quay; code thật đã nằm ở `/opt/soar/app`, không cần bản chép này nữa.
2. `rm -f /tmp/ftp-sai.txt /tmp/vic.host /tmp/uc0*.* /tmp/uc0*_response.html` (xoá nếu còn sót từ các lần
   thử checklist/UC trước; lệnh không báo lỗi nếu file không tồn tại).
   - Vì sao: dọn file tạm dùng để thử, không phải bằng chứng cần giữ.
3. `ls -la ~ /tmp` — nếu thấy file/thư mục lạ khác không nằm trong 2 bước trên, dán cho Claude trước khi
   xóa (không tự đoán xóa thêm).
   - Vì sao: tránh xóa nhầm thứ gì đó bạn đang cần mà Claude không biết.

## E. (Tuỳ chọn) Bật chế độ chặn THẬT — chỉ khi muốn quay cảnh tự gỡ chặn thật của UC02/UC05

Rủi ro thật: Kali sẽ bị chặn thật trên VIC trong 15-30 phút. Xem `docs/HUONG_DAN_QUAY_USECASE.md` mục
"Quay cảnh tự gỡ chặn" trước khi làm bước này — cách an toàn hơn là bấm ↩️ Gỡ chặn tay ở chế độ DRY-RUN.

1. Trong VMware: chụp snapshot VIC (nếu chưa chụp ở mục C.0) và VM5.
   - Vì sao: bước này áp iptables thật trên VIC qua SSH.
2. `sudo systemctl edit soar-app`, dán đúng nội dung:
   ```ini
   [Service]
   UnsetEnvironment=
   UnsetEnvironment=SOAR_LLM_PROVIDER SOAR_LLM_BASE_URL SOAR_LLM_API_KEY_ENV SOAR_SO_HOST SOAR_ANALYSTS_PATH
   Environment=SOAR_EXECUTOR_LIVE=1
   ```
   - Vì sao: unit mặc định luôn `UnsetEnvironment=SOAR_EXECUTOR_LIVE` để không ai bật LIVE nhầm qua
     `secrets.env` (xem `scripts/soar-app.service`); đây là cách duy nhất được thiết kế để bật thật.
3. `sudo systemctl restart soar-app && sudo journalctl -u soar-app -n 5 --no-pager`
   - Vì sao: phải thấy dòng khởi động có `executor=LIVE`; nếu vẫn `DRY-RUN` thì bước 2 chưa đúng.
4. Tấn công UC02/UC05 (xem `HUONG_DAN_QUAY_USECASE.md`), bấm Duyệt, **không** bấm Gỡ chặn tay, đợi đúng
   15 phút (UC05) hoặc 30 phút (UC02) để quay lúc hệ thống tự gỡ.
   - Vì sao: đây chính là cảnh cần quay — `rollback: auto_unblock_on_expiry` trong policy tự chạy.
5. Xong, trước khi tắt máy: `sudo systemctl revert soar-app && sudo systemctl restart soar-app && sudo journalctl -u soar-app -n 5 --no-pager` (phải thấy lại `DRY-RUN`).
   - Vì sao: trả hệ thống về an toàn (DRY-RUN) ngay sau khi quay xong, không để LIVE chạy qua đêm.

## F. Gỡ (khi cần)

1. Trên VIC: `sudo bash ~/soar-vic/user_run_vic.sh --uninstall`
   - Vì sao: thu hồi key trước, gỡ rule `SOAR-*`, sudoers, wrapper, tài khoản. Chỉ đụng tài khoản do script tạo;
     rule lạ mang nhãn SOAR thì script dừng và in ra để bạn xem.
2. Trên VM5: `sudo systemctl disable --now soar-app`
   - Vì sao: dừng dịch vụ; dữ liệu và audit vẫn giữ.
