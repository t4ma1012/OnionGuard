#!/usr/bin/env bash
# Chạy TRÊN VM5, do BẠN chạy:   sudo bash morning_vm5.sh --dry-run
#                               sudo bash morning_vm5.sh [--apply-unit <unit đọc egress.conf>]
#
# Kiểm tra file bí mật (CHỈ tên biến và quyền, không bao giờ in giá trị), thêm 2 đích vào egress.conf
# (đọc định dạng đang có, sao lưu trước; dạng lạ thì dừng, không sửa), thử kết nối bằng user soar,
# kiểm tra các đích khác vẫn bị chặn và ip_forward=0. Mã thoát: 0 đạt · 1 có mục không đạt · 2 dùng sai.
set +x # kể cả khi gọi bằng "bash -x": không để lộ giá trị trong file bí mật
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

SECRETS=/etc/soar/secrets.env
EGRESS=/etc/soar/egress.conf
READER_KEY=/etc/soar/keys/soar_reader
IPFWD4=/proc/sys/net/ipv4/ip_forward
IPFWD6=/proc/sys/net/ipv6/conf/all/forwarding
SEARCH_DIRS="/etc/systemd/system /etc/nftables.conf /etc/nftables.d /etc/ufw /etc/cron.d /usr/local/sbin /usr/local/bin"
SERVICE_USER=soar
ALLOW="generativelanguage.googleapis.com api.telegram.org"
REQUIRED="GEMINI_API_KEY TELEGRAM_BOT_TOKEN"
MUST_BLOCK="1.1.1.1:443 1.1.1.1:80 8.8.8.8:443 example.com:443 api.openai.com:443"
FQDN='([A-Za-z0-9-]+\.)+[A-Za-z]{2,}'
# dạng thật trên VM5: đúng một dòng mảng bash, chỉ chứa tên miền trong ngoặc kép
ARRAY_RE='^ALLOW_HOSTS=\(([[:space:]]*"([A-Za-z0-9-]+\.)+[A-Za-z]{2,}")*[[:space:]]*\)$'

failures=0
ok() { echo "  [OK]   $1"; }
bad() { echo "  [LỖI]  $1"; failures=$((failures + 1)); }
note() { echo "  [!]    $1"; }

dry=0
unit=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) dry=1 ;;
    --apply-unit)
      [[ $# -ge 2 && "$2" =~ ^[A-Za-z0-9@._-]+$ ]] || { echo "--apply-unit cần tên unit" >&2; exit 2; }
      unit="$2"
      shift
      ;;
    *) echo "dùng: morning_vm5.sh [--dry-run] [--apply-unit <unit>]" >&2; exit 2 ;;
  esac
  shift
done
[[ "$(id -u)" == "0" ]] || { echo "cần chạy bằng sudo" >&2; exit 2; }
[[ "$dry" == 0 ]] || echo "== DRY-RUN: không ghi file, không khởi động lại gì"

check_mode() { # <file> <các "chủ:nhóm:quyền" được chấp nhận>
  local file="$1" got want
  if [[ ! -f "$file" || -L "$file" ]]; then
    bad "$file không có (hoặc là symlink)"
    return 1
  fi
  got=$(stat -c '%U:%G:%a' "$file")
  for want in $2; do
    if [[ "$got" == "$want" ]]; then
      ok "$file $got"
      return 0
    fi
  done
  bad "$file đang là $got, cần một trong: $2"
}

echo "== 1. File bí mật: tên biến và quyền (không in giá trị)"
check_secrets() {
  check_mode "$SECRETS" "root:soar:640 root:root:600 root:soar:440 root:root:400" || true
  [[ -f "$SECRETS" ]] || return 0
  local line name value n=0 seen=" " found_bad=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    [[ "$line" =~ ^[[:space:]]*([#\;].*)?$ ]] && continue
    if [[ "$line" == *$'\r' ]]; then
      bad "dòng $n kết thúc kiểu Windows (CRLF): sửa bằng sed -i 's/\r\$//'"
      found_bad=1
      continue
    fi
    if [[ ! "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
      bad "dòng $n không có dạng TEN=giatri (không dùng 'export', không khoảng trắng quanh '=')"
      found_bad=1
      continue
    fi
    name="${BASH_REMATCH[1]}"
    value="${BASH_REMATCH[2]}"
    if [[ " $REQUIRED " != *" $name "* ]]; then
      # chỉ in tên khi chắc chắn là tên cấu hình: một key dán lẻ cũng có thể trông giống "TEN="
      if [[ "$name" == SOAR_* ]]; then
        bad "dòng $n đặt $name: file bí mật không được chứa cấu hình SOAR_*"
      else
        bad "dòng $n đặt một biến không nằm trong danh sách ($REQUIRED)"
      fi
      found_bad=1
      continue
    fi
    [[ "$seen" != *" $name "* ]] || { bad "$name bị khai báo hai lần"; found_bad=1; }
    seen+="$name "
    value="${value%\"}"
    value="${value#\"}"
    [[ -n "$value" ]] || { bad "$name đang để trống"; found_bad=1; }
  done <"$SECRETS"
  for name in $REQUIRED; do
    [[ "$seen" == *" $name "* ]] || { bad "thiếu biến $name"; found_bad=1; }
  done
  [[ "$found_bad" == 1 ]] || ok "đúng hai biến: $REQUIRED"
}
check_secrets
check_mode "$READER_KEY" "soar:soar:600 soar:soar:400" || true

echo "== 2. Egress: $EGRESS"
replace_egress() { # nội dung mới ở stdin: sao lưu, giữ chủ và quyền, thay trong một bước
  local backup tmp
  backup="$EGRESS.bak-$(date -u +%Y%m%d-%H%M%S)"
  cp -p "$EGRESS" "$backup"
  tmp=$(mktemp "$EGRESS.new.XXXXXX")
  cp -p "$EGRESS" "$tmp"
  cat >"$tmp"
  mv "$tmp" "$EGRESS"
  ok "đã cập nhật; bản cũ: $backup (khôi phục: cp -p '$backup' '$EGRESS')"
}
note_extra() { # <các tên miền đang có>
  local h out=""
  for h in $1; do
    [[ " $ALLOW " == *" $h "* ]] || out+="$h "
  done
  [[ -z "$out" ]] || note "đích khác đang được cho phép sẵn (xem lại có cần không): $out"
}
update_array() { # <dòng ALLOW_HOSTS=(...)>
  local old="$1" new host line content present=" " add=""
  while read -r host; do
    present+="$host "
  done < <(grep -oE "$FQDN" <<<"$old" || true)
  ok 'định dạng: mảng bash ALLOW_HOSTS=("<tên miền>" ...)'
  for host in $ALLOW; do
    [[ "$present" == *" $host "* ]] || add+=" \"$host\""
  done
  note_extra "$present"
  if [[ -z "$add" ]]; then
    ok "đã có đủ hai đích, không sửa"
    return 0
  fi
  new="${old%\)}"
  new="${new%"${new##*[![:space:]]}"}$add )"
  if [[ "$dry" == 1 ]]; then
    note "sẽ sao lưu rồi đổi dòng ALLOW_HOSTS thành:"
    echo "         + $new"
    return 0
  fi
  content=$(while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" == "$old" ]]; then printf '%s\n' "$new"; else printf '%s\n' "$line"; fi
  done <"$EGRESS")
  replace_egress <<<"$content"
}
update_egress() {
  check_mode "$EGRESS" "root:root:644 root:root:640 root:root:600 root:soar:640 root:soar:644" || return 0
  local body
  body=$(grep -vE '^[[:space:]]*(#.*)?$' "$EGRESS" || true)
  if [[ "$body" != *$'\n'* && "$body" =~ $ARRAY_RE ]]; then
    update_array "$body"
    return 0
  fi
  local line trimmed host shape="" candidate present=" "
  local -a found
  while IFS= read -r line || [[ -n "$line" ]]; do
    trimmed="${line%%#*}"
    trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
    [[ -n "$trimmed" ]] || continue
    mapfile -t found < <(grep -oE "$FQDN" <<<"$trimmed" || true)
    if [[ ${#found[@]} -eq 0 ]]; then # dòng lạ: không đoán cấu trúc file
      shape="?"
      break
    fi
    candidate="${trimmed/"${found[0]}"/@HOST@}"
    if [[ ${#found[@]} -ne 1 || "$trimmed" == *"="* || "$trimmed" == *","* || (-n "$shape" && "$candidate" != "$shape") ]]; then
      shape="?"
      break
    fi
    shape="$candidate"
    present+="${found[0]} "
  done <"$EGRESS"
  if [[ -z "$shape" || "$shape" == "?" ]]; then
    bad "không nhận ra định dạng (cần mỗi dòng một tên miền, cùng một kiểu). KHÔNG sửa gì. Nội dung hiện tại:"
    cat -v "$EGRESS" | sed 's/^/         | /'
    note "gửi nội dung trên cho Claude, hoặc tự thêm: $ALLOW"
    return 0
  fi
  ok "định dạng mỗi dòng: ${shape/@HOST@/<tên miền>}"
  local -a add=()
  for host in $ALLOW; do
    [[ "$present" == *" $host "* ]] || add+=("${shape/@HOST@/$host}")
  done
  if [[ ${#add[@]} -eq 0 ]]; then
    ok "đã có đủ hai đích, không sửa"
  elif [[ "$dry" == 1 ]]; then
    note "sẽ sao lưu rồi thêm các dòng:"
    printf '         + %s\n' "${add[@]}"
  else
    local content
    content=$(cat "$EGRESS" && { [[ -z "$(tail -c1 "$EGRESS")" ]] || echo; } && printf '%s\n' "${add[@]}")
    replace_egress <<<"$content"
  fi
  note_extra "$present"
}
update_egress

echo "== 3. Cái gì áp egress.conf vào firewall?"
# shellcheck disable=SC2086
consumers=$(grep -rIl -- "egress.conf" $SEARCH_DIRS 2>/dev/null || true)
if [[ -n "$consumers" ]]; then
  note "các file nhắc tới egress.conf:"
  sed 's/^/         /' <<<"$consumers"
else
  note "không thấy gì đọc egress.conf: sửa file có thể CHƯA đổi firewall (xem: nft list ruleset)"
fi
if [[ -n "$unit" ]]; then
  if [[ "$dry" == 1 ]]; then
    note "sẽ chạy: systemctl restart $unit"
  elif systemctl restart "$unit"; then
    ok "đã khởi động lại $unit"
  else
    bad "systemctl restart $unit thất bại"
  fi
fi

echo "== 4. Kết nối thử bằng user $SERVICE_USER"
probe() { # <host> <port>
  runuser -u "$SERVICE_USER" -- timeout 6 bash -c 'exec 3<>"/dev/tcp/$1/$2"' probe "$1" "$2" >/dev/null 2>&1
}
if ! runuser -u "$SERVICE_USER" -- timeout 6 bash -c true >/dev/null 2>&1; then
  bad "không chạy được lệnh bằng user $SERVICE_USER: bỏ qua phần thử mạng"
else
  for host in $ALLOW; do
    if probe "$host" 443; then
      ok "$host:443 tới được"
    elif [[ "$dry" == 1 ]]; then
      note "$host:443 chưa tới được (dry-run: chưa sửa gì)"
    else
      bad "$host:443 KHÔNG tới được (firewall chưa áp lại, DNS, hoặc mạng)"
    fi
  done
  for target in $MUST_BLOCK; do
    if probe "${target%:*}" "${target##*:}"; then
      bad "$target TỚI ĐƯỢC: egress đang mở quá rộng"
    else
      ok "$target bị chặn"
    fi
  done
fi

echo "== 5. Không làm router"
for f in "$IPFWD4" "$IPFWD6"; do
  if [[ ! -r "$f" ]]; then
    note "không đọc được $f"
  elif [[ "$(<"$f")" == "0" ]]; then
    ok "$f = 0"
  else
    bad "$f = $(<"$f") (phải là 0)"
  fi
done

echo
if [[ "$failures" -gt 0 ]]; then
  echo "KẾT QUẢ: $failures mục KHÔNG đạt. Chưa bật dịch vụ."
  exit 1
fi
echo "KẾT QUẢ: đạt."
