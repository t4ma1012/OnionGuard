#!/usr/bin/env bash
# Chạy TRÊN VIC, do BẠN chạy (CHỤP SNAPSHOT VIC trước). Đặt cạnh file này: soar_contain.sh, soar_exec.pub.
#   sudo bash user_run_vic.sh --dry-run      # chỉ kiểm tra, nói sẽ làm gì
#   sudo bash user_run_vic.sh                # cài, thử bằng IP giả 10.10.10.250, thử tự gỡ (~4 phút)
#   sudo bash user_run_vic.sh --uninstall    # gỡ hoàn toàn (thêm --dry-run để xem trước)
# Cài: user soar-exec không mật khẩu; wrapper root:root; sudoers CHỈ cho wrapper; public key của VM5 bị khóa
# bằng from=10.10.1.30, command=, restrict, no-pty. Không có bí mật nào được tạo hay in.
# Mã thoát: 0 đạt · 1 có mục không đạt · 2 dùng sai.
set +x
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

WRAPPER=/usr/local/sbin/soar_contain.sh
SUDOERS=/etc/sudoers.d/soar-exec
EXEC_USER=soar-exec
EXEC_HOME=/home/soar-exec
LOCKDIR=/run/soar_contain       # trùng với wrapper
MARKER=/etc/soar-exec.installed # uid của user do CHÍNH script này tạo: chỉ đụng/xóa đúng user đó
IPTABLES=/usr/sbin/iptables
SYSTEMD_RUN=/usr/bin/systemd-run
HOSTKEY=/etc/ssh/ssh_host_ed25519_key.pub
VM5_IP=10.10.1.30
VIC_MGMT=10.10.1.20
VIC_LAB=10.10.10.20
FAKE_IP=10.10.10.250
TTL_WAIT=300
POLL=15

HERE=$(cd "$(dirname "$0")" && pwd -P)
SOURCE="$HERE/soar_contain.sh"
PUBKEY_FILE="$HERE/soar_exec.pub"

failures=0
step() { echo; echo "== $1"; }
ok() { echo "  [OK]   $1"; }
bad() { echo "  [LỖI]  $1"; failures=$((failures + 1)); }
note() { echo "  [!]    $1"; }
stop_here() { echo; echo "DỪNG: $1"; echo "KẾT QUẢ: không đạt."; exit 1; }
usage() { echo "dùng: user_run_vic.sh [--dry-run] [--uninstall]" >&2; exit 2; }

dry=0
uninstall=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) dry=1 ;;
    --uninstall) uninstall=1 ;;
    *) usage ;;
  esac
  shift
done
[[ "$(id -u)" == "0" ]] || { echo "cần chạy bằng sudo" >&2; exit 2; }
[[ "$dry" == 0 ]] || echo "== DRY-RUN: không đổi gì"

step "1. Đúng máy VIC chưa"
addrs=$(ip -o -4 addr show) || stop_here "không đọc được địa chỉ mạng"
[[ "$addrs" == *" inet $VIC_MGMT/"* ]] || stop_here "máy này không có $VIC_MGMT: đây không phải VIC"
iface=$(awk -v a="$VIC_LAB/" 'index($4, a) == 1 { print $2 }' <<<"$addrs")
[[ "$iface" =~ ^[A-Za-z0-9._-]{1,15}$ ]] || stop_here "cần đúng một card mang $VIC_LAB, thấy: '$iface'"
if awk -v i="$iface" '$2 == i { print $4 }' <<<"$addrs" | grep -q '^10\.10\.1\.'; then
  stop_here "card $iface mang cả địa chỉ quản trị 10.10.1.x"
fi
ok "VIC: card lab $iface ($VIC_LAB), quản trị $VIC_MGMT"
[[ -x "$IPTABLES" ]] || stop_here "không có $IPTABLES"

soar_rules() { # lỗi liệt kê KHÔNG được coi là "không có rule"
  local all chain
  for chain in "${@:-INPUT}"; do
    all=$("$IPTABLES" -w -S "$chain") || return 1
    grep -E -- '--comment "?SOAR-ACT-' <<<"$all" || true
  done
}

has_user() { id -u "$EXEC_USER" >/dev/null 2>&1; }
ours() { [[ -f "$MARKER" ]] && [[ "$(<"$MARKER")" == "$(id -u "$EXEC_USER" 2>/dev/null)" ]]; }

if [[ "$uninstall" == 1 ]]; then
  step "2. Gỡ hoàn toàn"
  if has_user; then
    ours || stop_here "user $EXEC_USER không do script này tạo (không khớp $MARKER): không đổi gì"
  else
    [[ -f "$MARKER" ]] || stop_here "không có dấu cài đặt $MARKER: script này chưa cài gì, không đổi gì"
  fi
  rules=$(soar_rules) || stop_here "không liệt kê được iptables"
  if [[ "$dry" == 1 ]]; then
    note "sẽ xóa $EXEC_HOME/.ssh/authorized_keys (VM5 mất quyền vào trước tiên)"
    note "sẽ gỡ các rule SOAR sau bằng chính wrapper (không bao giờ iptables -F), rồi dừng timer soar-ttl-*:"
    sed 's/^/         /' <<<"${rules:-(không có)}"
    note "sẽ xóa $SUDOERS, $WRAPPER và user $EXEC_USER"
    exit 0
  fi
  rm -f "$EXEC_HOME/.ssh/authorized_keys"
  ok "đã thu hồi public key"
  # dưới đúng khóa của wrapper: chờ lệnh add đang chạy xong và cấm add mới, rồi mới liệt kê lại
  (umask 077; mkdir -p "$LOCKDIR" && flock -w 60 "$LOCKDIR/lock" touch "$LOCKDIR/no-add") \
    || stop_here "không lấy được khóa của wrapper, chưa gỡ gì thêm"
  rules=$(soar_rules) || stop_here "không liệt kê được iptables"
  tag_re='SOAR-(ACT-[0-9]{8}-[0-9a-f]{8})'
  src_re=' -s (10\.10\.10\.[0-9]{1,3})(/32)?( |$)'
  while read -r line; do
    [[ -n "$line" ]] || continue
    # wrapper chỉ gỡ rule đúng y hệt rule nó tạo, và chỉ hủy hẹn giờ sau khi rule đã mất
    if [[ "$line" =~ $tag_re ]] && aid="${BASH_REMATCH[1]}" && [[ "$line" =~ $src_re ]]; then
      rc=0
      "$WRAPPER" remove "$aid" "${BASH_REMATCH[1]}" >/dev/null 2>&1 || rc=$?
      [[ "$rc" == 0 || "$rc" == 3 ]] || bad "wrapper không gỡ (rc=$rc), xem rồi gỡ tay: $line"
    else
      bad "rule mang nhãn SOAR nhưng không đúng mẫu, xem rồi gỡ tay: $line"
    fi
  done <<<"$rules"
  left=$(soar_rules INPUT OUTPUT) || stop_here "không liệt kê được iptables sau khi gỡ"
  [[ -z "$left" ]] || stop_here "còn rule SOAR, chưa xóa wrapper/user: $left"
  ok "không còn rule SOAR"
  systemctl stop 'soar-ttl-*.timer' >/dev/null 2>&1 || true
  systemctl reset-failed 'soar-ttl-*' >/dev/null 2>&1 || true
  rm -f "$SUDOERS" "$WRAPPER"
  ok "đã xóa sudoers và wrapper"
  if has_user; then userdel "$EXEC_USER" || stop_here "userdel $EXEC_USER thất bại (còn phiên đang mở?)"; fi
  rm -rf "$EXEC_HOME" "/var/mail/$EXEC_USER"
  rm -f "$MARKER"
  ok "không còn user $EXEC_USER và $EXEC_HOME"
  echo
  [[ "$failures" == 0 ]] || stop_here "xem các mục [LỖI]"
  echo "KẾT QUẢ: đã gỡ hoàn toàn."
  exit 0
fi

step "2. Điều kiện"
[[ -f "$SOURCE" ]] || stop_here "thiếu $SOURCE"
[[ -f "$PUBKEY_FILE" ]] || stop_here "thiếu $PUBKEY_FILE (public key của VM5)"
mapfile -t keylines < <(grep -v '^[[:space:]]*$' "$PUBKEY_FILE")
keyre='^ssh-ed25519 AAAA[A-Za-z0-9+/=]+( [A-Za-z0-9@._:+-]+)*$'
[[ "${#keylines[@]}" == 1 && "${keylines[0]}" =~ $keyre ]] || stop_here "$PUBKEY_FILE phải là đúng một public key ed25519"
fingerprint=$(ssh-keygen -lf "$PUBKEY_FILE") || stop_here "$PUBKEY_FILE không phải public key hợp lệ"
ok "public key: $fingerprint"
[[ -x "$SYSTEMD_RUN" ]] || stop_here "không có $SYSTEMD_RUN: VIC không tự gỡ rule được"
state=$(systemctl is-system-running 2>/dev/null || true)
[[ "$state" == "running" || "$state" == "degraded" ]] || stop_here "systemd đang '$state'"
command -v visudo >/dev/null || stop_here "không có visudo"
ok "systemd ($state), systemd-run, visudo"
command -v flock >/dev/null || stop_here "không có flock"
if has_user; then
  ours || stop_here "user $EXEC_USER đã có nhưng không do script này tạo (không khớp $MARKER): không đụng vào"
else
  [[ ! -e "$EXEC_HOME" ]] || stop_here "$EXEC_HOME đã có trong khi user chưa có: xem rồi dọn trước"
fi
if command -v netfilter-persistent >/dev/null; then
  note "VIC có netfilter-persistent: ĐỪNG lưu iptables khi đang có rule SOAR (rule khôi phục sau reboot mất hẹn giờ)"
fi

if [[ "$dry" == 1 ]]; then
  step "3. (dry-run) sẽ làm"
  note "tạo user $EXEC_USER (không mật khẩu) nếu chưa có"
  note "cài $WRAPPER (root:root 755) với LAB_IFACE=$iface"
  note "cài $SUDOERS: $EXEC_USER ALL=(root) NOPASSWD: $WRAPPER"
  note "ghi authorized_keys: from=\"$VM5_IP\",command=\"$WRAPPER gate\",restrict,no-pty"
  note "thử với IP giả $FAKE_IP (thêm, kiểm, gỡ, các lệnh phải bị từ chối) và bài tự gỡ sau 1 phút + 2"
  echo
  echo "KẾT QUẢ: dry-run đạt. Chạy lại không có --dry-run để cài."
  exit 0
fi

work=$(mktemp -d)
day=$(date -u +%Y%m%d)
test_a="ACT-$day-5e1f0001"
test_b="ACT-$day-5e1f0002"
cleanup() { # không để rule thử nào ở lại, kể cả khi script bị ngắt
  if [[ -x "$WRAPPER" ]]; then
    "$WRAPPER" remove "$test_a" "$FAKE_IP" >/dev/null 2>&1 || true
    "$WRAPPER" remove "$test_b" "$FAKE_IP" >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

step "3. User $EXEC_USER"
if has_user; then note "đã có từ lần cài trước"; else
  useradd --create-home --home-dir "$EXEC_HOME" --shell /bin/bash "$EXEC_USER"
  id -u "$EXEC_USER" >"$MARKER"
  chmod 644 "$MARKER"
  ok "đã tạo"
fi
passwd -l "$EXEC_USER" >/dev/null
groups=$(id -nG "$EXEC_USER")
[[ "$groups" == "$EXEC_USER" ]] || stop_here "$EXEC_USER nằm trong nhóm khác ($groups): bỏ ra rồi chạy lại"
ok "khóa mật khẩu, không thuộc nhóm nào khác"
# home thuộc root: chính user này không thay được .ssh, không chèn được .bashrc chạy trước cổng command=
[[ -d "$EXEC_HOME" && ! -L "$EXEC_HOME" ]] || stop_here "$EXEC_HOME không phải thư mục thật"
chown -R "root:$EXEC_USER" "$EXEC_HOME"
chmod -R u=rwX,g=rX,o= "$EXEC_HOME"
ok "$EXEC_HOME thuộc root, $EXEC_USER chỉ đọc"

step "4. Wrapper $WRAPPER"
sed "s/^LAB_IFACE=\"CHANGE_ME\"/LAB_IFACE=\"$iface\"/" "$SOURCE" >"$work/wrapper"
grep -q "^LAB_IFACE=\"$iface\"" "$work/wrapper" || stop_here "không điền được LAB_IFACE vào wrapper"
bash -n "$work/wrapper" || stop_here "wrapper lỗi cú pháp"
install -o root -g root -m 755 "$work/wrapper" "$WRAPPER"
rm -f "$LOCKDIR/no-add" # còn lại từ một lần gỡ dở
ok "root:root 755, LAB_IFACE=$iface"

step "5. Sudoers: chỉ đúng wrapper"
rm -f "$EXEC_HOME/.ssh/authorized_keys" # cài lại: key chỉ được cấp lại ở mục 6, sau khi quyền sudo kiểm đạt
echo "$EXEC_USER ALL=(root) NOPASSWD: $WRAPPER" >"$work/sudoers"
visudo -cf "$work/sudoers" >/dev/null || stop_here "sudoers sai cú pháp, không cài"
install -o root -g root -m 440 "$work/sudoers" "$SUDOERS"
allowed=$(sudo -l -U "$EXEC_USER") || stop_here "không xem được quyền sudo của $EXEC_USER"
sed 's/^/         /' <<<"$allowed"
granted=$(awk 'on && NF { sub(/^[ \t]+/, ""); print } /may run the following commands/ { on = 1 }' <<<"$allowed")
[[ "$granted" == "(root) NOPASSWD: $WRAPPER" ]] \
  || stop_here "quyền sudo hiệu lực của $EXEC_USER không chỉ là wrapper (xem /etc/sudoers*); chưa cấp key"
ok "quyền sudo duy nhất là wrapper"

step "6. Public key của VM5, bị khóa"
install -d -o root -g "$EXEC_USER" -m 750 "$EXEC_HOME/.ssh"
echo "from=\"$VM5_IP\",command=\"$WRAPPER gate\",restrict,no-pty ${keylines[0]}" >"$work/authorized_keys"
install -o root -g "$EXEC_USER" -m 640 "$work/authorized_keys" "$EXEC_HOME/.ssh/authorized_keys"
ok "from=$VM5_IP, command=, restrict, no-pty; user $EXEC_USER không sửa được file này"
limits=$(sshd -T 2>/dev/null | grep -E '^(allowusers|allowgroups) ' || true)
[[ -z "$limits" ]] || note "sshd giới hạn người đăng nhập, kiểm tra có $EXEC_USER: $limits"

expect() { # <rc mong đợi> <mô tả> <lệnh...>
  local want="$1" what="$2" rc=0
  shift 2
  "$@" >/dev/null 2>&1 || rc=$?
  if [[ "$rc" == "$want" ]]; then ok "$what (rc=$rc)"; else bad "$what: rc=$rc, cần $want"; fi
}
run() { runuser -u "$EXEC_USER" -- sudo -n "$WRAPPER" "$@"; }
gate() { runuser -u "$EXEC_USER" -- env SSH_ORIGINAL_COMMAND="$1" "$WRAPPER" gate; }
tagged() { soar_rules | grep -c -- "SOAR-$1" || true; }
timer_on() { systemctl is-active --quiet "soar-ttl-$1.timer"; }

step "7. Thử bằng IP giả $FAKE_IP"
expect 0 "list" run list
expect 3 "check: chưa có rule" run check "$test_a" "$FAKE_IP"
expect 0 "add 30 phút" run add "$test_a" "$FAKE_IP" 30
expect 0 "check: có đúng rule" run check "$test_a" "$FAKE_IP"
[[ "$(tagged "$test_a")" == 1 ]] && ok "iptables có đúng một rule" || bad "iptables không có đúng một rule"
timer_on "$test_a" && ok "đã hẹn giờ tự gỡ" || bad "không thấy timer soar-ttl-$test_a"
expect 0 "remove" run remove "$test_a" "$FAKE_IP"
expect 3 "check: đã hết rule" run check "$test_a" "$FAKE_IP"
timer_on "$test_a" && bad "timer còn lại sau khi gỡ" || ok "timer đã hủy"
expect 2 "từ chối chặn VM5" run add "$test_a" "$VM5_IP" 30
expect 2 "từ chối chặn VIC" run add "$test_a" "$VIC_LAB" 30
expect 2 "từ chối add không hạn" run add "$test_a" "$FAKE_IP"
expect 2 "từ chối hạn 121 phút" run add "$test_a" "$FAKE_IP" 121
expect 0 "cổng SSH cho lệnh của VM5" gate "sudo -n $WRAPPER list"
expect 2 "cổng SSH từ chối lệnh khác" gate "id"
expect 2 "cổng SSH từ chối sudo iptables" gate "sudo -n $IPTABLES -L"
expect 2 "cổng SSH từ chối nối lệnh" gate "sudo -n $WRAPPER list; id"
if runuser -u "$EXEC_USER" -- sudo -n "$IPTABLES" -S >/dev/null 2>&1; then
  bad "$EXEC_USER sudo được iptables: quyền quá rộng"; else ok "$EXEC_USER không sudo được lệnh khác"; fi

step "8. Bài thử tự gỡ (VM5 coi như đã chết): add 1 phút, KHÔNG gỡ, chờ tối đa ${TTL_WAIT}s"
expect 0 "add 1 phút" run add "$test_b" "$FAKE_IP" 1
gone=0
for ((waited = 0; waited <= TTL_WAIT; waited += POLL)); do
  rc=0
  run check "$test_b" "$FAKE_IP" >/dev/null 2>&1 || rc=$?
  if [[ "$rc" == 3 ]]; then gone=1; break; fi
  echo "         ... còn rule sau ${waited}s"
  sleep "$POLL"
done
[[ "$gone" == 1 ]] && ok "VIC tự gỡ rule sau khoảng ${waited}s" || bad "rule KHÔNG tự gỡ sau ${TTL_WAIT}s"
[[ "$(tagged "$test_b")" == 0 ]] && ok "iptables không còn rule thử" || bad "iptables còn rule thử"
timer_on "$test_b" && bad "timer còn sau khi đã gỡ" || ok "timer đã tự hủy"
journalctl -u "soar-ttl-$test_b.service" -n 5 --no-pager 2>/dev/null | sed 's/^/         /' || true

step "9. Vân tay host key của VIC (để so trên VM5)"
ssh-keygen -lf "$HOSTKEY" | sed 's/^/         /' || bad "không đọc được $HOSTKEY"

echo
[[ "$failures" == 0 ]] || stop_here "$failures mục không đạt; gỡ hết bằng: sudo bash user_run_vic.sh --uninstall"
note "CHƯA thử đăng nhập SSH thật từ VM5: làm bước đó trong CHECKLIST_CUOI.md phần C"
echo "KẾT QUẢ: đạt (phần trên VIC). Gỡ hoàn toàn: sudo bash user_run_vic.sh --uninstall"
