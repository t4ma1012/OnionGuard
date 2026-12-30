#!/usr/bin/env bash
# Wrapper chạy TRÊN VIC (cài tại /usr/local/sbin/soar_contain.sh, root:root 0755), là lệnh DUY NHẤT
# user soar-exec được sudo. Chỉ ngăn chặn tại endpoint: DROP cả hai chiều với một IP lab trên card mạng lab.
#
#   soar_contain.sh add <ACT-YYYYMMDD-xxxxxxxx> <ip> <số phút 1..120>
#   soar_contain.sh remove|check <ACT-YYYYMMDD-xxxxxxxx> <ip>
#   soar_contain.sh list
#   soar_contain.sh gate     # command= trong authorized_keys: chỉ chuyển "sudo -n <script này> <lệnh trên>"
#
# Mỗi rule có hạn NGAY TRÊN VIC: trước khi thêm rule, một systemd timer tạm (soar-ttl-<action_id>) được hẹn
# gỡ nó sau <số phút> + 2, kể cả khi VM5 đã chết. Không hẹn được thì KHÔNG thêm rule.
#
# Mã thoát: 0 ok/rule đúng · 3 không có rule · 4 rule bị sửa/không khớp · 2 tham số bị từ chối · 1 lỗi khác
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

LAB_IFACE="CHANGE_ME"                                # TODO(CONFIRM): tên card mạng LAB của VIC (ip a)
PROTECTED="10.10.10.1 10.10.10.20 10.10.10.30"       # host VMnet10, VIC, MS2
IPTABLES="/usr/sbin/iptables"
IP_CMD="ip"
SYSTEMD_RUN="/usr/bin/systemd-run"
SYSTEMCTL="/usr/bin/systemctl"
SELF="/usr/local/sbin/soar_contain.sh"
SUDO="/usr/bin/sudo"
MAX_TTL_MIN=120
TTL_GRACE_MIN=2                                      # bình thường VM5 gỡ trước; VIC chỉ là lưới an toàn
LOCKDIR="/run/soar_contain"                          # root 0700: người dùng khác không giữ khóa được
LOCK_WAIT=30

die() { echo "soar_contain: $2" >&2; exit "$1"; }

# Chạy bằng soar-exec (chưa phải root), do sshd ép qua command=. Không eval, không shell: tách theo khoảng
# trắng, đòi đúng tiền tố, rồi bản chạy bằng root kiểm tra lại từng tham số.
if [[ "${1:-}" == "gate" ]]; then
  [[ $# -eq 1 ]] || die 2 "gate khong nhan tham so"
  original="${SSH_ORIGINAL_COMMAND:-}"
  [[ "$original" != *$'\n'* ]] || die 2 "lenh khong duoc phep"
  read -r -a words <<<"$original" || true
  [[ "${#words[@]}" -ge 4 && "${#words[@]}" -le 7 && "${words[0]}" == "sudo" && "${words[1]}" == "-n" \
    && "${words[2]}" == "$SELF" && "${words[3]}" =~ ^(add|remove|check|list)$ ]] || die 2 "lenh khong duoc phep"
  exec "$SUDO" -n "$SELF" "${words[@]:3}"
fi

check_iface() {
  [[ "$LAB_IFACE" =~ ^[a-zA-Z0-9._-]{1,15}$ && "$LAB_IFACE" != "CHANGE_ME" && "$LAB_IFACE" != "lo" ]] \
    || die 2 "LAB_IFACE chua duoc cau hinh"
  local addrs
  addrs=$("$IP_CMD" -o -4 addr show dev "$LAB_IFACE") || die 1 "khong doc duoc card $LAB_IFACE"
  [[ "$addrs" == *" inet 10.10.10."* ]] || die 2 "$LAB_IFACE khong mang dia chi lab 10.10.10.x"
  [[ "$addrs" != *" inet 10.10.1."* ]] || die 2 "$LAB_IFACE mang dia chi quan tri, tu choi"
}

# Liệt kê chain INPUT và OUTPUT; lỗi liệt kê KHÔNG BAO GIỜ được coi là "không có rule".
list_rules() {
  "$IPTABLES" -w -S INPUT || die 1 "khong liet ke duoc iptables"
  "$IPTABLES" -w -S OUTPUT || die 1 "khong liet ke duoc iptables"
}

verb="${1:-}"
if [[ "$verb" == "list" ]]; then
  [[ $# -eq 1 ]] || die 2 "list khong nhan tham so"
  rules=$(list_rules)
  grep -oE 'SOAR-ACT-[0-9]{8}-[0-9a-f]{8}' <<<"$rules" | sort -u || true
  exit 0
fi

[[ "$verb" == "add" || "$verb" == "remove" || "$verb" == "check" ]] || die 2 "lenh khong ho tro"
if [[ "$verb" == "add" ]]; then
  [[ $# -eq 4 ]] || die 2 "dung: add <action_id> <ip> <so phut>"
  ttl="$4"
  [[ "$ttl" =~ ^[1-9][0-9]{0,2}$ && "$ttl" -le "$MAX_TTL_MIN" ]] || die 2 "han phai la 1..$MAX_TTL_MIN phut"
else
  [[ $# -eq 3 ]] || die 2 "dung: remove|check <action_id> <ip>"
fi
action_id="$2"
ip="$3"
[[ "$action_id" =~ ^ACT-[0-9]{8}-[0-9a-f]{8}$ ]] || die 2 "action_id khong hop le"
# chỉ 10.10.10.1-254, không số 0 thừa, không CIDR; mọi mạng khác (kể cả 10.10.1.0/24) bị từ chối
[[ "$ip" =~ ^10\.10\.10\.([1-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-4])$ ]] || die 2 "ip ngoai dai lab"
for p in $PROTECTED; do
  [[ "$ip" != "$p" ]] || die 2 "$ip la tai san duoc bao ve"
done
check_iface

tag="SOAR-$action_id"
rule_in=(INPUT -i "$LAB_IFACE" -s "$ip" -m comment --comment "$tag" -j DROP)
rule_out=(OUTPUT -o "$LAB_IFACE" -d "$ip" -m comment --comment "$tag" -j DROP)

# 0 = đúng một rule mỗi chiều và đúng nội dung; 3 = không có; 4 = có tag nhưng thiếu, khác hoặc bị nhân đôi
has_rule() { # lỗi tạm thời của iptables: dừng, không được kết luận rule đã bị sửa
  local rc=0
  "$IPTABLES" -w -C "$@" 2>/dev/null || rc=$?
  [[ "$rc" == 0 || "$rc" == 1 ]] || die 1 "khong xac dinh duoc trang thai rule"
  return "$rc"
}
rule_status() {
  local rules count
  rules=$(list_rules) || exit 1
  count=$(grep -cE -- "--comment \"?${tag}\"?( |$)" <<<"$rules" || true)
  [[ "$count" != "0" ]] || return 3
  has_in=0 has_out=0
  has_rule "${rule_in[@]}" && has_in=1
  has_rule "${rule_out[@]}" && has_out=1
  [[ "$count" == "2" && "$has_in$has_out" == 11 ]] && return 0
  [[ "$count" == "1" && "$has_in$has_out" != 00 ]] && return 5 # một nửa của chính ta: chỉ được gỡ nốt
  return 4
}

timer="soar-ttl-$action_id"
cancel_ttl() {
  "$SYSTEMCTL" stop "$timer.timer" >/dev/null 2>&1 || true
  "$SYSTEMCTL" reset-failed "$timer.timer" "$timer.service" >/dev/null 2>&1 || true
}
schedule_ttl() { # gỡ lỗi thì cứ 1 phút thử lại; "remove" thành công (hoặc rule đã mất) tự hủy timer
  cancel_ttl
  "$SYSTEMD_RUN" --quiet --unit="$timer" --on-active="$((ttl + TTL_GRACE_MIN))min" --on-unit-inactive=1min \
    --timer-property=AccuracySec=1s "$SELF" remove "$action_id" "$ip"
}

# add và remove (kể cả do hẹn giờ gọi) không được xen nhau: nếu không, remove có thể hủy hẹn giờ ngay trước
# khi add chèn rule, để lại rule không bao giờ tự gỡ
umask 077
mkdir -p "$LOCKDIR" || die 1 "khong tao duoc thu muc khoa"
exec 9>"$LOCKDIR/lock" || die 1 "khong mo duoc file khoa"
flock -w "$LOCK_WAIT" 9 || die 1 "dang co lenh khac chay, thu lai sau"
[[ "$verb" != "add" || ! -e "$LOCKDIR/no-add" ]] || die 1 "dang go cai dat, khong nhan add"

status=0
rule_status || status=$?
[[ "$status" == 5 && "$verb" != "remove" ]] && status=4
[[ "$status" == 0 || "$status" == 3 || "$status" == 4 || "$status" == 5 ]] || die 1 "khong xac dinh duoc trang thai rule"

case "$verb" in
  check)
    exit "$status"
    ;;
  add)
    [[ "$status" != 4 ]] || die 4 "da co rule mang $tag nhung khac noi dung"
    if [[ "$status" == 0 ]]; then # đã có đúng rule: không thêm lần hai, không gia hạn; mất hẹn giờ (reboot) thì hẹn lại
      "$SYSTEMCTL" is-active --quiet "$timer.timer" || schedule_ttl || die 1 "rule co nhung khong hen duoc gio go"
      exit 0
    fi
    schedule_ttl || die 1 "khong hen duoc gio go tren VIC: KHONG them rule"
    "$IPTABLES" -w -I "${rule_in[@]}" || { cancel_ttl; die 1 "them rule that bai"; }
    if ! "$IPTABLES" -w -I "${rule_out[@]}"; then # không để lại một nửa
      if "$IPTABLES" -w -D "${rule_in[@]}"; then cancel_ttl; fi
      die 1 "them rule chieu ra that bai"
    fi
    rule_status || die 1 "da them nhung khong xac minh duoc rule"
    ;;
  remove)
    [[ "$status" != 3 ]] || { cancel_ttl; exit 3; }
    [[ "$status" == 0 || "$status" == 5 ]] || die 4 "rule $tag da bi sua, khong tu go"
    # chỉ đúng hai rule này, không bao giờ -F; gỡ dở dang thì lần sau gỡ nốt
    [[ "$has_out" == 0 ]] || "$IPTABLES" -w -D "${rule_out[@]}" || die 1 "go rule that bai"
    [[ "$has_in" == 0 ]] || "$IPTABLES" -w -D "${rule_in[@]}" || die 1 "go rule that bai"
    status=0
    rule_status || status=$?
    [[ "$status" == 3 ]] || die 1 "rule $tag van con sau khi go"
    cancel_ttl
    ;;
esac
