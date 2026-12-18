#!/usr/bin/env bash
# Chạy TRÊN VM5, do BẠN chạy:   sudo bash ~/soar-deploy/new/scripts/user_fix_egress_nat.sh
# VMware đổi dải NAT 192.168.94.0/24 -> 192.168.17.0/24 (gateway/DNS .2). Firewall egress của VM5 (root) còn nhớ dải cũ nên DNS/Telegram/LLM lỗi.
# Script: sao lưu /etc/soar/egress.conf và /usr/local/sbin/vm5-egress.sh, đổi đúng chuỗi "192.168.94." -> "192.168.17.", chạy lại, thử DNS.
# Không đụng quy tắc nào khác, không tắt firewall. Rollback: cp bản .bak-* về.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
ts=$(date +%Y%m%d-%H%M%S)
files=(/etc/soar/egress.conf /usr/local/sbin/vm5-egress.sh)
hit=0
for f in "${files[@]}"; do
  [[ -f $f ]] || { echo "thiếu $f" >&2; exit 1; }
  if grep -q "192\.168\.94\." "$f"; then hit=1; echo "-- $f còn dải cũ:"; grep -n "192\.168\.94\." "$f"; fi
done
[[ $hit -eq 1 ]] || { echo "không thấy 192.168.94. trong 2 file; dừng (xem tay: grep -rn 192.168 /etc/soar /usr/local/sbin/vm5-egress.sh)"; exit 1; }
for f in "${files[@]}"; do
  if grep -q "192\.168\.94\." "$f"; then cp -a "$f" "$f.bak-$ts"; sed -i 's/192\.168\.94\./192.168.17./g' "$f"; echo "đã sửa $f (bản cũ: $f.bak-$ts)"; fi
done
if systemctl list-unit-files 2>/dev/null | grep -q '^vm5-egress.service'; then systemctl restart vm5-egress.service; else bash /usr/local/sbin/vm5-egress.sh; fi
sleep 3
getent hosts api.telegram.org >/dev/null && echo "[OK] DNS" || { echo "[LỖI] DNS vẫn hỏng"; exit 1; }
curl -sS -m10 -o /dev/null -w "telegram http=%{http_code}\n" https://api.telegram.org || echo "[LỖI] telegram"
