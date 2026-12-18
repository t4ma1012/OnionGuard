#!/usr/bin/env bash
# Chạy trong WSL: kiểm 4 máy lab của đợt xác minh có SSH được không (chỉ đọc, không đổi gì). Mã thoát 0 = đủ.
bad=0
for h in lab-so-eval lab-vm5-ai-soar lab-ubuntu22 lab-kali; do   # SO, VM5, VIC (Ubuntu 22), Kali
  if out=$(ssh -o BatchMode=yes -o ConnectTimeout=6 "$h" 'echo OK; uptime -p' 2>&1); then echo "$h: ${out//$'\n'/ | }"; else echo "$h: KHÔNG VÀO ĐƯỢC (${out##*$'\n'})"; bad=1; fi
done
exit $bad
