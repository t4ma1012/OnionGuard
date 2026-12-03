# Cài tài khoản `soar-exec` trên VIC (BẠN tự chạy)

Claude **không** chạy bất kỳ lệnh nào dưới đây, không SSH vào VIC, không chặn IP nào.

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
IP `10.10.10.1-254` trừ `.1`, `.20`, `.30`).

## 5. Gắn public key của VM5 (trên VIC)

Trên VM5, xem **public** key (không bao giờ copy file không có đuôi `.pub`):

```bash
sudo cat /etc/soar/keys/soar_exec.pub
```

Trên VIC (dán dòng vừa xem vào chỗ `<PUBKEY>`):

```bash
sudo install -d -o soar-exec -g soar-exec -m 0700 /home/soar-exec/.ssh
echo 'from="10.10.1.30",restrict <PUBKEY>' | sudo tee /home/soar-exec/.ssh/authorized_keys >/dev/null
sudo chown soar-exec:soar-exec /home/soar-exec/.ssh/authorized_keys
sudo chmod 600 /home/soar-exec/.ssh/authorized_keys
```

`from=` chỉ nhận kết nối từ VM5; `restrict` tắt port-forwarding, terminal, agent.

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
run add    $ID 10.10.10.250       # rc=0
run check  $ID 10.10.10.250       # rc=0
run remove $ID 10.10.10.250       # rc=0
run check  $ID 10.10.10.250       # rc=3
# các lệnh sau PHẢI bị từ chối (rc=2):
run add $ID 10.10.1.30
run add $ID 10.10.10.20
```

Kiểm tra quyền tối thiểu (phải bị từ chối):

```bash
sudo -u soar ssh -i /etc/soar/keys/soar_exec -o UserKnownHostsFile=/etc/soar/known_hosts \
  soar-exec@10.10.1.20 "sudo -n /usr/sbin/iptables -L"     # sudo: a password is required
```

Sau bước `add`, trên VIC: `sudo iptables -S INPUT` thấy một rule `-i <card lab> ... --comment SOAR-ACT-...`,
và SSH quản trị VM5 → VIC vẫn vào được.

## 8. Gỡ hoàn toàn (trên VIC)

```bash
# 1) gỡ mọi rule do SOAR tạo (chỉ rule có tag SOAR-ACT-, KHÔNG dùng iptables -F)
sudo iptables -S INPUT | grep 'SOAR-ACT-' | sed 's/^-A /-D /' | while read -r line; do
  echo "$line" | xargs sudo iptables -w
done
sudo iptables -S INPUT | grep -c 'SOAR-ACT-'       # 0
# 2) thu hồi quyền và tài khoản
sudo rm -f /etc/sudoers.d/soar-exec /usr/local/sbin/soar_contain.sh
sudo userdel -r soar-exec
```

## Giới hạn cần biết

- Ai có private key của `soar-exec` gọi thẳng được script (không qua policy hay người duyệt). Giữ key chỉ cho user `soar`.
- Danh sách bảo vệ trong script là bản chép tĩnh: đổi `protected_assets` trên VM5 thì sửa và cài lại script.
- Rule iptables **không** được lưu qua khi VIC khởi động lại; ngược lại, nếu VM5 tắt thì rule **không tự hết hạn**
  trên VIC (việc gỡ do reconciler trên VM5 làm). Gỡ tay bằng mục 8 bước 1.
- Nếu VIC dùng `ufw`/`nftables` riêng, kiểm tra rule SOAR không bị ghi đè.
- Bật chế độ thật trên VM5 cần biến môi trường `SOAR_EXECUTOR_LIVE=1` do **bạn** đặt. Hiện **chưa có chương trình
  chạy liên tục** nối bot + executor + reconciler (Phase 8), nên đặt cờ lúc này chưa làm gì cả.
- Chưa chạy thử trên VIC thật và chưa qua `shellcheck` (máy dev không có).
