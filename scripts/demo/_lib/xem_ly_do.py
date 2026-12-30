"""Doc CHI DOC kho cua SOAR de cho thay he thong da gom gi, AI/RAG dua vao dau, policy so dieu kien nao.

  python3 xem_ly_do.py nguon                 SOAR dang doc nhung file log nao
  python3 xem_ly_do.py bang-chung ACT-...    goi bang chung cua mot hanh dong
  python3 xem_ly_do.py ai ACT-...            RAG lay doan nao, AI tra loi gi, luat va policy
"""

import json
import os
import re
import sqlite3
import sys
import textwrap

APP = os.environ.get("SOAR_APP", "/opt/soar/app")
DATA = os.environ.get("SOAR_DATA", "/var/lib/soar/app")
AUDIT = os.environ.get("SOAR_AUDIT", "/var/log/soar/audit.jsonl")
RAG = os.environ.get("SOAR_RAG", "/var/lib/soar/rag_index")


def events(*names):
    want = tuple(f'"event":"{n}"' for n in names)
    with open(AUDIT, encoding="utf-8") as f:
        return [json.loads(line) for line in f if any(w in line for w in want)]


def say(text, pad=4):
    print(textwrap.fill(str(text), 116, initial_indent=" " * pad, subsequent_indent=" " * pad))


def settings():
    out = {}
    with open(f"{APP}/config/settings.yaml", encoding="utf-8") as f:
        for line in f:
            m = re.match(r"^(\w+):\s*(.+?)(\s+#.*)?$", line)
            if m:
                out[m[1]] = m[2].strip('"')
    return out


def context(action):
    db = sqlite3.connect(f"file:{DATA}/actions.db?mode=ro", uri=True)
    row = db.execute("SELECT bundle, triage FROM tg_context WHERE action_id = ?", (action,)).fetchone()
    if row is None:
        sys.exit(f"Khong thay {action} trong {DATA}/actions.db")
    return json.loads(row[0]), json.loads(row[1])


def nguon():
    s = settings()
    print(f"  SSH vao may Security Onion : {s['so_user']}@{s['so_host']} (tai khoan chi doc)")
    print(f"  Chu ky doc                 : {s['poll_interval_seconds']} giay mot lan, doc tiep tu vi tri lan truoc")
    print(f"  Cho Zeek ghi du log        : {s['zeek_delay_seconds']} giay (canh bao Suricata), "
          f"{s['late_window_seconds']} giay (tu phat hien tu Zeek)")
    print(f"  Goi tin (PCAP)             : {s['pcap_dir']}, lay toi da {s['pcap_max_bytes']} byte moi vu")
    print("  File dang doc va vi tri (byte) o lan doc gan nhat:")
    polls = events("integration_poll")
    for name, pos in (polls[-1]["data"]["streams"] if polls else {}).items():
        print(f"    {name:<18} {pos['path']}  @ {pos['offset']}")


def bang_chung(action):
    b, _ = context(action)
    a = b["alert"]
    print(f"  Ma goi      : {b['bundle_id']}")
    print(f"  Canh bao    : {a['signature']}")
    print(f"  Ke tan cong : {a['attacker_ip']}   Nan nhan: {a['victim_ip']}")
    print(f"  Kho luu     : {DATA}/soar.db (bang bundles)")
    built = [e["data"] for e in events("bundle_built") if e["data"].get("bundle_id") == b["bundle_id"]]
    if built:
        print(f"  SHA-256     : {built[-1].get('sha256')}")
        print(f"  Gop         : {built[-1].get('merged_alerts', 1)} canh bao thanh 1 goi")
    print("  Cac manh bang chung:")
    for n, item in enumerate(b["evidence_items"]):
        ok = "CO   " if item["available"] else "THIEU"
        where = item["provenance"].get("path") or "(SOAR tu tinh)"
        if item["type"] == "pcap_excerpt":
            where = settings()["pcap_dir"]
        print(f"   #{n} {ok} {item['type']:<20} <- {where}")
        if not item["available"]:
            print(f"        ly do: {item.get('reason')}")
            continue
        data = item["data"]
        if item["type"] == "suricata_alert":
            data = {k: data[k] for k in ("sid", "src_ip", "src_port", "dst_ip", "dst_port") if k in data}
        elif item["type"] == "alert_group":
            data = {k: data[k] for k in ("alert_count", "first_event_time", "last_event_time") if k in data}
        elif item["type"] == "pcap_excerpt":
            data = f"{item.get('bytes_included')} byte goi tin goc"
        text = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False)
        say(text[:700] + (" ..." if len(text) > 700 else ""), 8)


def ai(action):
    b, t = context(action)
    s = settings()
    runs = [e for e in events("triage_ok", "triage_fallback") if e["data"].get("bundle_id") == b["bundle_id"]]
    run = runs[-1] if runs else {"event": "?", "data": {}}
    kb = run["data"].get("kb_backend") or {}
    print("  [RAG] tim tai lieu lien quan, chay NGAY TREN VM5")
    print(f"    Kho tai lieu : {APP}/docs   Chi muc: {RAG}")
    print(f"    Mo hinh vector: {str(kb.get('model_id')).split('@')[0]}   Tim bang: {kb.get('search')}")
    cites = run["data"].get("kb_citations") or []
    if not cites:
        print("    Khong co doan nao phu hop.")
    for doc in cites:
        m = re.match(r"kb:(docs/[\w./-]+)#L(\d+)-L(\d+)$", doc)
        if not m or ".." in m[1]:
            continue
        print(f"    Doan duoc chon: {m[1]} dong {m[2]}-{m[3]}")
        with open(f"{APP}/{m[1]}", encoding="utf-8") as f:
            for line in f.read().split("\n")[int(m[2]) - 1 : int(m[3])]:
                print(f"      | {line}")
    print()
    if run["event"] == "triage_ok":
        u = (run["data"].get("usage") or [{}])[-1]
        print("  [AI] gui goi bang chung + doan tai lieu tren toi mo hinh ngon ngu")
        print(f"    Mo hinh : {u.get('model')} tai {s['llm_base_url']}")
        print(f"    Token   : gui {u.get('input_tokens')}, nhan {u.get('output_tokens')}, "
              f"mat {round((u.get('latency_ms') or 0) / 1000, 1)} giay")
    else:
        print("  [AI] khong dung duoc, ket qua duoi day do BO LUAT du phong viet")
    h, r = t["attack_hypothesis"], t["recommended_response"]
    print(f"    Nhan    : {h['label']}   Muc do: {t['severity']['level']}   MITRE: {h['mitre_attack']['technique_id']}")
    print("    Tom tat :")
    say(t["summary"], 6)
    print("    Lap luan:")
    say(h["rationale"], 6)
    print(f"    De xuat : {r['action']}")
    rule = [e["data"] for e in events("rule_proposal") if e["data"].get("alert_id") == b["alert"]["internal_id"]]
    if rule:
        print(f"\n  [LUAT] AI khong de xuat chan. Luat co dinh ket luan '{rule[-1]['rule_label']}' va de xuat thay.")
    label = rule[-1]["rule_label"] if rule else h["label"]
    folder = f"{APP}/config/policies"
    for name in sorted(os.listdir(folder)):
        with open(f"{folder}/{name}", encoding="utf-8") as f:
            text = f.read()
        if re.search(rf"attack_label:\s*{re.escape(label)}\s*$", text, re.M):
            print(f"\n  [POLICY] {folder}/{name}")
            for line in text.split("\n"):
                if line.strip() and not line.startswith("#"):
                    print(f"      | {line}")


if __name__ == "__main__":
    if sys.argv[1:] == ["nguon"]:
        nguon()
    elif len(sys.argv) == 3 and sys.argv[1] in ("bang-chung", "ai"):
        (bang_chung if sys.argv[1] == "bang-chung" else ai)(sys.argv[2])
    else:
        sys.exit(__doc__)
