# Cài tài khoản `soar-exec` trên VIC (BẠN tự chạy)

Claude **không** chạy bất kỳ lệnh nào dưới đây, không SSH vào VIC, không chặn IP nào.

**Cách nhanh:** `scripts/user_run_vic.sh` làm mục 1–5, 7 (từ phía VIC) và 8 bằng một lệnh, xem
`docs/CHECKLIST_CUOI.md` phần C. Dưới đây là cách làm tay và giải thích. Chọn **một** cách: script không đụng tới
tài khoản `soar-exec` do bạn tạo tay (nó chỉ nhận tài khoản có ghi trong `/etc/soar-exec.installed`).

Mục tiêu: VM5 SSH vào VIC (qua mạng quản trị `10.10.1.20`) bằng key, và **chỉ** chạy được đúng một script
chặn/gỡ một IP lab trên card mạng lab của VIC. Đây là *endpoint containment* (chặn tại chính máy nạn nhân),
không phải chặn ở tầng mạng.

**Trước khi làm: chụp snapshot VIC trong VMware.**

## 1. Xác định card mạng lab (trên VIC)

```bash
ip -o -4 addr show
```

Tìm dòng có `inet 10.10.10.20/24`; tên đứng đầu dòng (ví dụ `ens34`) là card LAB. Card có `10.10.1.20` là card
quản trị, **không được** chọn. Script tự từ chối nếu card đã chọn mang địa chỉ `10.10.1.x`.

## 2. Tạo user không mật khẩu (trên VIC)

```bash
sudo useradd --create-home --shell /bin/bash soar-exec
sudo passwd -l soar-exec          # khóa đăng nhập bằng mật khẩu, chỉ vào được bằng key
```

## 3. Cài script (copy `scripts/soar_contain.sh` sang VIC rồi chạy trên VIC)

VIC phải dùng systemd: mỗi rule được hẹn giờ gỡ **ngay trên VIC** bằng một timer tạm. Kiểm tra trước:

```bash
test -x /usr/bin/systemd-run -a -x /usr/bin/systemctl && systemctl is-system-running   # running (hoặc degraded)
```

Không có thì `add` luôn thất bại (cố ý: không hẹn được giờ gỡ thì không chặn).

```bash
IFACE=ens34                       # thay bằng tên ở bước 1
sed "s/^LAB_IFACE=\"CHANGE_ME\"/LAB_IFACE=\"$IFACE\"/" soar_contain.sh > /tmp/soar_contain.sh
grep '^LAB_IFACE=' /tmp/soar_contain.sh            # phải thấy đúng tên card
sudo install -o root -g root -m 0755 /tmp/soar_contain.sh /usr/local/sbin/soar_contain.sh
rm /tmp/soar_contain.sh
ls -l /usr/local/sbin/soar_contain.sh              # root root, -rwxr-xr-x
command -v iptables                                # nếu khác /usr/sbin/iptables thì sửa biến IPTABLES
```

Script thuộc `root` và `soar-exec` không sửa được: đó là điều khiến quyền sudo bên dưới an toàn.

## 4. Quyền sudo: chỉ cho đúng script này

```bash
echo 'soar-exec ALL=(root) NOPASSWD: /usr/local/sbin/soar_contain.sh' > /tmp/soar-exec.sudoers
sudo visudo -cf /tmp/soar-exec.sudoers             # kiểm tra cú pháp TRƯỚC khi cài
sudo install -o root -g root -m 0440 /tmp/soar-exec.sudoers /etc/sudoers.d/soar-exec
rm /tmp/soar-exec.sudoers
sudo -l -U soar-exec                               # chỉ được thấy đúng 1 dòng script
```

Tham số của script không bị giới hạn ở sudoers; chính script kiểm tra chúng (chỉ `add|remove|check|list`,
IP `10.10.10.1-254` trừ `.1`, `.20`, `.30`; `add` bắt buộc có hạn 1–120 phút). `soar-exec` không gọi được
`systemd-run` trực tiếp: chỉ script (chạy bằng root) gọi nó.

## 5. Gắn public key của VM5 (trên VIC)

Trên VM5, xem **public** key (không bao giờ copy file không có đuôi `.pub`):

```bash
sudo cat /etc/soar/keys/soar_exec.pub
```

Trên VIC (dán dòng vừa xem vào chỗ `<PUBKEY>`):

```bash
sudo install -d -o soar-exec -g soar-exec -m 0700 /home/soar-exec/.ssh
echo 'from="10.10.1.30",command="/usr/local/sbin/soar_contain.sh gate",restrict,no-pty <PUBKEY>' \
  | sudo tee /home/soar-exec/.ssh/authorized_keys >/dev/null
sudo chown -R root:soar-exec /home/soar-exec          # cả home: soar-exec không thay được .ssh hay chèn .bashrc
sudo chmod -R u=rwX,g=rX,o= /home/soar-exec
```

`from=` chỉ nhận kết nối từ VM5; `command=` ép mọi phiên đi qua cổng kiểm tra của wrapper (chỉ chuyển đúng
`sudo -n /usr/local/sbin/soar_contain.sh add|remove|check|list ...`); `restrict`, `no-pty` tắt forwarding và terminal.

## 6. Cho VM5 tin host key của VIC (không tự chấp nhận mù)

Trên console VIC:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub   # ghi lại vân tay SHA256
```

Trên VM5:

```bash
ssh-keyscan -t ed25519 10.10.1.20 > /tmp/vic.host
ssh-keygen -lf /tmp/vic.host                       # PHẢI trùng vân tay ở trên, khác thì dừng
sudo sh -c 'cat /tmp/vic.host >> /etc/soar/known_hosts'
sudo chown root:soar /etc/soar/known_hosts && sudo chmod 640 /etc/soar/known_hosts
rm /tmp/vic.host
```

## 7. Kiểm thử bằng một IP giả (từ VM5)

Dùng `10.10.10.250` (không máy nào dùng), **chưa** dùng IP Kali.

```bash
run() { sudo -u soar ssh -i /etc/soar/keys/soar_exec -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile=/etc/soar/known_hosts soar-exec@10.10.1.20 "sudo -n /usr/local/sbin/soar_contain.sh $*"; echo "rc=$?"; }
ID=ACT-20261203-00000001
run list                          # rỗng, rc=0
run check  $ID 10.10.10.250       # rc=3 (chưa có)
run add    $ID 10.10.10.250 30    # rc=0   (hạn 30 phút; VIC tự gỡ sau 32 phút)
run check  $ID 10.10.10.250       # rc=0
run remove $ID 10.10.10.250       # rc=0   (hủy luôn timer)
run check  $ID 10.10.10.250       # rc=3
# các lệnh sau PHẢI bị từ chối (rc=2):
run add $ID 10.10.1.30 30
run add $ID 10.10.10.20 30
run add $ID 10.10.10.250          # thiếu hạn
run add $ID 10.10.10.250 121      # quá 120 phút
```

**Bắt buộc thử việc tự gỡ** (đây là lưới an toàn khi VM5 chết):

```bash
ID=ACT-20261203-00000002
run add $ID 10.10.10.250 1        # rc=0
# trên VIC: phải thấy một timer
systemctl list-timers --all 'soar-ttl-*'
# KHÔNG gỡ. Đợi 4 phút (1 phút hạn + 2 phút dự phòng + dư), rồi từ VM5:
run check  $ID 10.10.10.250       # rc=3
# trên VIC: không còn timer, và xem nhật ký lần gỡ
systemctl list-timers --all 'soar-ttl-*'
journalctl -u 'soar-ttl-*' -n 20 --no-pager
```

Kiểm tra quyền tối thiểu (phải bị từ chối):

```bash
sudo -u soar ssh -i /etc/soar/keys/soar_exec -o UserKnownHostsFile=/etc/soar/known_hosts \
  soar-exec@10.10.1.20 "sudo -n /usr/sbin/iptables -L"     # soar_contain: lenh khong duoc phep (rc=2)
```

Sau bước `add`, trên VIC: `sudo iptables -S INPUT` thấy một rule `-i <card lab> ... --comment SOAR-ACT-...`,
và SSH quản trị VM5 → VIC vẫn vào được.

## 8. Gỡ hoàn toàn (trên VIC)

Một lệnh (nếu cài bằng script): `sudo bash user_run_vic.sh --uninstall`. Làm tay:

```bash
# 0) dừng mọi timer hạn dùng của SOAR
sudo systemctl stop 'soar-ttl-*.timer' 2>/dev/null; sudo systemctl reset-failed 'soar-ttl-*' 2>/dev/null
systemctl list-timers --all 'soar-ttl-*'            # 0 timer
# 1) gỡ mọi rule do SOAR tạo (chỉ rule có tag SOAR-ACT-, KHÔNG dùng iptables -F)
sudo iptables -S INPUT | grep 'SOAR-ACT-' | sed 's/^-A /-D /' | while read -r line; do
  echo "$line" | xargs sudo iptables -w
done
sudo iptables -S INPUT | grep -c 'SOAR-ACT-'       # 0
# 2) thu hồi quyền và tài khoản
sudo rm -f /etc/sudoers.d/soar-exec /usr/local/sbin/soar_contain.sh
sudo userdel soar-exec && sudo rm -rf /home/soar-exec   # home thuộc root nên "userdel -r" không tự xóa
```

## Hạn dùng ngay trên VIC

- `add ... <phút>` hẹn timer `soar-ttl-<action_id>` **trước** khi thêm rule, nổ sau `<phút> + 2`.
- Bình thường VM5 gỡ rule đúng hạn và hủy timer. Nếu VM5 chết hoặc mất mạng, VIC tự gỡ.
- Gỡ lỗi (ví dụ card lab đổi địa chỉ) thì timer thử lại mỗi phút. Rule bị sửa tay (`rc=4`) thì không tự gỡ.
- Gọi `add` lần nữa cho rule đang có **không** gia hạn (nhưng nếu timer đã mất thì hẹn lại).
- `add` và `remove` dùng chung khóa `/run/soar_contain.lock`, nên không xen nhau.

Gỡ tay một rule và timer của nó (trên VIC):

```bash
sudo /usr/local/sbin/soar_contain.sh remove <action_id> <ip>
```

## Giới hạn cần biết

- Ai có private key của `soar-exec` gọi thẳng được script (không qua policy hay người duyệt). Giữ key chỉ cho user `soar`.
- Danh sách bảo vệ trong script là bản chép tĩnh: đổi `protected_assets` trên VM5 thì sửa và cài lại script.
- Timer tạm và rule iptables đều **mất khi VIC khởi động lại** (rule biến mất theo). Nếu bạn có cài thứ lưu iptables
  qua khởi động (`iptables-persistent`...), rule SOAR có thể được nạp lại mà **không có timer**: đừng lưu chúng.
- Nếu VIC dùng `ufw`/`nftables` riêng, kiểm tra rule SOAR không bị ghi đè.
- Bật chế độ thật trên VM5 cần `SOAR_EXECUTOR_LIVE=1` do **bạn** đặt (`install_soar_app.md` mục 5).
- Chưa chạy thử trên VIC thật và chưa qua `shellcheck` (máy dev không có). Cú pháp `systemd-run` và việc thử lại
  được thử bằng timer user trên WSL.
