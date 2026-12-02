# Chạy TRÊN SO qua key soar_reader (bash -s). CHỈ ĐỌC: ls, zcat, grep.
echo "== suricata";     ls -l /nsm/suricata | tail -25
echo "== zeek current"; ls -l /nsm/zeek/logs/current/
echo "== zeek theo ngay"; ls /nsm/zeek/logs | tail -10
echo "== file chua 3 community_id muc tieu"
for f in /nsm/suricata/eve-* /nsm/zeek/logs/current/conn.log /nsm/zeek/logs/2026-1[12]-*/conn.*.log.gz; do
  [ -r "$f" ] || continue
  n=$(zcat -f "$f" 2>/dev/null | grep -cE '1:(Q/jAEusb|Aw69P2hG|lIQt2FA)')
  if [ "$n" -gt 0 ]; then
    echo "--- $f : $n dong"
    zcat -f "$f" | grep -E '1:(Q/jAEusb|Aw69P2hG|lIQt2FA)' | head -6 | cut -c1-420
  fi
done
echo "== xong"
