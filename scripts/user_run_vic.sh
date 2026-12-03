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
  local all
  all=$("$IPTABLES" -w -S INPUT) || return 1
  grep -E -- '--comment "?SOAR-ACT-' <<<"$all" || true
}

if [[ "$uninstall" == 1 ]]; then
  step "2. Gỡ hoàn toàn"
  rules=$(soar_rules) || stop_here "không liệt kê được iptables"
  if [[ "$dry" == 1 ]]; then
    note "sẽ xóa $EXEC_HOME/.ssh/authorized_keys (VM5 mất quyền vào trước tiên)"
    note "sẽ dừng timer soar-ttl-* và gỡ các rule SOAR sau (không bao giờ iptables -F):"
    sed 's/^/         /' <<<"${rules:-(không có)}"
    note "sẽ xóa $SUDOERS, $WRAPPER và user $EXEC_USER"
    exit 0
  fi
  rm -f "$EXEC_HOME/.ssh/authorized_keys"
  ok "đã thu hồi public key"
  systemctl stop 'soar-ttl-*.timer' >/dev/null 2>&1 || true
  systemctl reset-failed 'soar-ttl-*' >/dev/null 2>&1 || true
  while read -r line; do
    [[ -n "$line" ]] || continue
    read -r -a words <<<"${line//\"/}"
    [[ "${words[0]}" == "-A" ]] || continue
    words[0]="-D"
    "$IPTABLES" -w "${words[@]}" || bad "không gỡ được: $line"
  done <<<"$rules"
  left=$(soar_rules) || stop_here "không liệt kê được iptables sau khi gỡ"
  [[ -z "$left" ]] || stop_here "còn rule SOAR, chưa xóa wrapper/user: $left"
  ok "không còn rule SOAR"
  rm -f "$SUDOERS" "$WRAPPER"
  ok "đã xóa sudoers và wrapper"
  if id -u "$EXEC_USER" >/dev/null 2>&1; then userdel -r "$EXEC_USER" 2>/dev/null || bad "userdel $EXEC_USER thất bại"; fi
  id -u "$EXEC_USER" >/dev/null 2>&1 || ok "không còn user $EXEC_USER"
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
ok "public key: $(ssh-keygen -lf "$PUBKEY_FILE")"
[[ -x "$SYSTEMD_RUN" ]] || stop_here "không có $SYSTEMD_RUN: VIC không tự gỡ rule được"
state=$(systemctl is-system-running 2>/dev/null || true)
[[ "$state" == "running" || "$state" == "degraded" ]] || stop_here "systemd đang '$state'"
command -v visudo >/dev/null || stop_here "không có visudo"
ok "systemd ($state), systemd-run, visudo"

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
if id -u "$EXEC_USER" >/dev/null 2>&1; then note "đã có sẵn"; else
  useradd --create-home --shell /bin/bash "$EXEC_USER"; ok "đã tạo"; fi
passwd -l "$EXEC_USER" >/dev/null
groups=$(id -nG "$EXEC_USER")
[[ "$groups" == "$EXEC_USER" ]] || stop_here "$EXEC_USER nằm trong nhóm khác ($groups): bỏ ra rồi chạy lại"
ok "khóa mật khẩu, không thuộc nhóm nào khác"

step "4. Wrapper $WRAPPER"
sed "s/^LAB_IFACE=\"CHANGE_ME\"/LAB_IFACE=\"$iface\"/" "$SOURCE" >"$work/wrapper"
grep -q "^LAB_IFACE=\"$iface\"" "$work/wrapper" || stop_here "không điền được LAB_IFACE vào wrapper"
bash -n "$work/wrapper" || stop_here "wrapper lỗi cú pháp"
install -o root -g root -m 755 "$work/wrapper" "$WRAPPER"
ok "root:root 755, LAB_IFACE=$iface"

step "5. Sudoers: chỉ đúng wrapper"
echo "$EXEC_USER ALL=(root) NOPASSWD: $WRAPPER" >"$work/sudoers"
visudo -cf "$work/sudoers" >/dev/null || stop_here "sudoers sai cú pháp, không cài"
install -o root -g root -m 440 "$work/sudoers" "$SUDOERS"
sudo -l -U "$EXEC_USER" | sed 's/^/         /'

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
echo "KẾT QUẢ: đạt. Gỡ hoàn toàn: sudo bash user_run_vic.sh --uninstall"
