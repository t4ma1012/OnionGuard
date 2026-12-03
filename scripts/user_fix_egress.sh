#!/usr/bin/env bash
# Chạy TRÊN VM5, do BẠN chạy:   sudo bash user_fix_egress.sh --dry-run
#                               sudo bash user_fix_egress.sh
#
# vm5-egress.sh thay cả bộ luật mỗi 10 phút bằng kết quả dig lúc đó: một lần dig lỗi là đích đó (Telegram,
# Groq) bị chặn tới lần sau. Bản sửa dùng lại IP của lần phân giải được gần nhất (đổi lại: IP cũ vẫn được
# phép ra cổng 443 trong lúc dig còn lỗi). Chỉ thay đúng vòng lặp dig; dạng lạ thì dừng, không sửa gì.
# Có sao lưu; unit chạy hỏng với bản mới thì trả lại bản cũ. Mã thoát: 0 đạt · 1 không sửa được · 2 dùng sai.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

TARGET=/usr/local/sbin/vm5-egress.sh
STATE=/var/lib/vm5-egress
UNIT=vm5-egress.service

dry=0
case "$#:${1:-}" in
  0:) ;;
  1:--dry-run) dry=1 ;;
  *) echo "dùng: user_fix_egress.sh [--dry-run]" >&2; exit 2 ;;
esac
[[ "$(id -u)" == "0" ]] || { echo "cần chạy bằng sudo" >&2; exit 2; }
fail() { echo "[LỖI] $1" >&2; exit 1; }
[[ -f "$TARGET" && ! -L "$TARGET" ]] || fail "không thấy $TARGET"

read -r -d '' OLD <<'EOS' || true
for h in "${ALLOW_HOSTS[@]}"; do
  while read -r ip; do [[ -n "$ip" ]] && ips+=("$ip"); done < <(dig +short A "$h" | grep -E '^[0-9.]+$')
done
EOS
read -r -d '' NEW <<'EOS' || true
cache=@CACHE@  # IP lần phân giải được gần nhất của từng đích
mkdir -p "$cache" || true
for h in "${ALLOW_HOSTS[@]}"; do
  found=$(dig +short A "$h" | grep -E '^[0-9.]+$') || found=""
  if [[ -n "$found" ]]; then
    printf '%s\n' "$found" > "$cache/$h" || true
  else
    found=$(grep -E '^[0-9.]+$' "$cache/$h" 2>/dev/null) || found=""
    echo "không phân giải được $h; IP lần trước: ${found:-không có}" >&2
  fi
  while read -r ip; do if [[ -n "$ip" ]]; then ips+=("$ip"); fi; done <<<"$found"
done
EOS
NEW=${NEW//@CACHE@/$STATE/ip}

src=$(<"$TARGET")
if [[ "$src" == *"$NEW"* ]]; then echo "[OK] $TARGET đã được sửa từ trước, không đổi gì"; exit 0; fi
[[ "$src" == *"$OLD"* && "${src#*"$OLD"}" != *"$OLD"* ]] || fail "$TARGET không có đúng một vòng lặp dig như đã biết: không sửa"
new=${src/"$OLD"/"$NEW"}
bash -n <<<"$new" || fail "bản sửa sai cú pháp: không sửa"

echo "== Thay đổi trong $TARGET"
diff <(printf '%s\n' "$src") <(printf '%s\n' "$new") || true
if [[ "$dry" == 1 ]]; then echo "== DRY-RUN: không ghi gì"; exit 0; fi

mkdir -p "$STATE/ip"
backup="$STATE/vm5-egress.sh.bak-$(date +%Y%m%d%H%M%S)"
cp -p "$TARGET" "$backup"
tmp=$(mktemp "$TARGET.XXXXXX")
printf '%s\n' "$new" > "$tmp"
chown --reference="$TARGET" "$tmp"
chmod --reference="$TARGET" "$tmp"
mv -f "$tmp" "$TARGET"
if ! systemctl start "$UNIT"; then
  cp -p "$backup" "$TARGET"
  systemctl start "$UNIT" || true
  fail "$UNIT chạy hỏng với bản mới: đã trả lại bản cũ"
fi
cached=$(grep -H . "$STATE"/ip/* 2>/dev/null | sed "s|^$STATE/ip/||") ||
  fail "đã cài bản mới (bản cũ: $backup) nhưng chưa lưu được IP nào: xem journalctl -u $UNIT, rồi chạy: sudo systemctl start $UNIT"
echo "[OK] đã sửa; bản cũ: $backup"
echo "== IP đã lưu cho từng đích (đích nào thiếu là lần này chưa phân giải được)"
echo "$cached"
