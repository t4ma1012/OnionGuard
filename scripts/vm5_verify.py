"""Đối chiếu độc lập log trên SO với database của SOAR (chỉ đọc cả hai).

Chạy TRÊN VM5:  sudo -n -u soar /opt/soar/app/.venv/bin/python /opt/soar/app/vm5_verify.py 2026-12-01
Phía SO chỉ chạy zcat/grep qua key soar_reader; không dùng lại code đọc log của SOAR.
"""

import collections
import json
import sqlite3
import subprocess
import sys
from datetime import datetime

sys.path.insert(0, "/opt/soar/app")
from soar.common.audit import verify_chain  # noqa: E402

DATA = "/var/lib/soar/readonly"
SINCE = sys.argv[1]

SO_SCRIPT = f"""
cd /nsm/suricata && for f in eve-*.json eve-*.json.gz; do
  [ -r "$f" ] || continue; echo "=E $f"; zcat -f "$f" | grep '"event_type":"alert"'; done
for d in /nsm/zeek/logs/2*-*-*; do
  [ "$(basename "$d")" \\< "{SINCE}" ] && continue
  for f in "$d"/conn.*.log.gz; do [ -r "$f" ] || continue; echo "=C $f"; zcat "$f"; done; done
echo "=C /nsm/zeek/logs/current/conn.log"; cat /nsm/zeek/logs/current/conn.log
echo "=END"
"""

SSH = [
    "ssh", "-i", "/etc/soar/keys/soar_reader", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
    "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=/opt/soar/.ssh/known_hosts",
    "soar-reader@10.10.1.2", "bash -s",
]


def epoch(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00").replace("+0000", "+00:00")).timestamp()


out = subprocess.run(SSH, input=SO_SCRIPT, capture_output=True, text=True, timeout=240).stdout
assert out.rstrip().endswith("=END"), "SO output incomplete"

since_ts = epoch(f"{SINCE}T00:00:00+00:00")
so_alerts, so_conns, path, kind = collections.Counter(), {}, "", ""
bad_lines = 0
for line in out.splitlines():
    if line.startswith("="):
        kind, _, path = line[1:].partition(" ")
        continue
    try:
        rec = json.loads(line)
        if kind == "E":
            ts = epoch(rec["timestamp"])
            if ts >= since_ts:
                so_alerts[(str(rec["alert"]["signature_id"]), round(ts, 3), str(rec.get("flow_id")))] += 1
        elif kind == "C":
            so_conns[rec["uid"]] = (path, rec)
    except (ValueError, KeyError):
        bad_lines += 1

db = sqlite3.connect(f"file:{DATA}/soar.db?mode=ro", uri=True)
db_alerts = collections.Counter()
for (raw,) in db.execute("SELECT json FROM bundles"):
    a = json.loads(raw)["alert"]
    if a["source"] == "suricata":
        db_alerts[(a["original_ref"]["sid_or_uid"], round(epoch(a["event_time"]), 3), str(a["flow_id"]))] += 1
db_uids = collections.Counter(u for (u,) in db.execute("SELECT uid FROM zeek_records WHERE log='conn'"))
heur = sum(1 for (raw,) in db.execute("SELECT json FROM bundles") if json.loads(raw)["alert"]["source"] == "zeek")
pending = db.execute("SELECT COUNT(*) FROM pending_alerts").fetchone()[0]

print("== ALERT Suricata tu", SINCE)
print("SO:", sum(so_alerts.values()), dict(collections.Counter(k[0] for k in so_alerts.elements())))
print("DB bundle:", sum(db_alerts.values()), "| heuristic Zeek:", heur, "| dang cho:", pending)
print("mat (co tren SO, khong co trong DB):", sorted(set(so_alerts) - set(db_alerts)))
print("thua (co trong DB, khong co tren SO):", sorted(set(db_alerts) - set(so_alerts)))
print("trung trong DB:", {k: v for k, v in db_alerts.items() if v > so_alerts.get(k, 0)})

ftp = [r for _, r in so_conns.values() if r.get("id.orig_h") == "10.10.10.10" and r.get("id.resp_p") == 21]
print("== conn.log tu", SINCE)
print(
    "SO uid:", len(so_conns), "| DB dong:", sum(db_uids.values()),
    "| DB uid:", len(db_uids), "| dong hong tren SO:", bad_lines,
)
print("ket noi 10.10.10.10 -> :21 tren SO:", len(ftp))
missing = collections.Counter(so_conns[u][0] for u in set(so_conns) - set(db_uids))
print("mat theo file:", dict(missing))
print("trung uid trong DB:", sum(1 for v in db_uids.values() if v > 1))
print("uid trong DB khong con tren SO:", len(set(db_uids) - set(so_conns)))
per_file = collections.Counter(p for p, _ in so_conns.values())
for p in sorted(per_file)[-4:]:
    print(f"  {p}: SO {per_file[p]} dong, thieu {missing.get(p, 0)}")

print("== audit:", verify_chain(f"{DATA}/audit.jsonl"))
records = [json.loads(x) for x in open(f"{DATA}/audit.jsonl", encoding="utf-8")]
print(dict(collections.Counter(r["event"] for r in records)))
for r in records:
    if r["event"].startswith("zeek_rotation") or "error" in r["event"] or r["event"].startswith("eve_"):
        print(r["ts"], r["event"], json.dumps(r["data"])[:300])
try:
    print("dlq:", sum(1 for _ in open(f"{DATA}/dlq.jsonl", encoding="utf-8")))
except FileNotFoundError:
    print("dlq: 0")
