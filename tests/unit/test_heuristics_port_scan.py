"""UC01 port-scan heuristic: positives and benign negative controls."""

from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any

from soar.common.compat import UTC
from soar.common.models import NormalizedAlert, OriginalRef
from soar.integration.evidence import EvidenceBuilder
from soar.integration.heuristics import ZeekHeuristics
from soar.integration.pcap import NoPcapProvider
from soar.integration.zeek_store import ZeekStore
from tests.unit.test_service import _make_settings

T0 = 1_800_000_000.0


def _conn(i: int, port: int, state: str, src: str = "10.10.10.10", ts: float | None = None) -> dict[str, Any]:
    return {
        "log": "conn.log",
        "ts": T0 + (i * 0.01 if ts is None else ts),
        "uid": f"C{i}",
        "id.orig_h": src,
        "id.resp_h": "10.10.10.20",
        "id.resp_p": port,
        "conn_state": state,
    }


def _run(recs: list[dict[str, Any]]) -> list[Any]:
    h = ZeekHeuristics(sqlite3.connect(":memory:", isolation_level=None))
    h._conn.row_factory = sqlite3.Row
    for r in recs:
        h.add_record(r)
    return h.flush_closed(now=T0 + 1000)


def test_port_scan_many_distinct_refused_ports_alerts() -> None:
    alerts = _run([_conn(i, 1 + i, "REJ") for i in range(1024)])
    scan = [a for a in alerts if a.original_ref.sid_or_uid.startswith("heuristic:port_scan:")]
    assert len(scan) == 1 and scan[0].dst_port is None and str(scan[0].attacker_ip) == "10.10.10.10"


def test_negative_controls_do_not_alert() -> None:
    web = [_conn(i, p, "SF") for i, p in enumerate([80, 443, 8080, 80, 443] * 10)]
    one_port_flood = [_conn(i, 21, "REJ") for i in range(500)]  # brute force / repeated refusal: 1 port
    below = [_conn(i, 1 + i, "REJ") for i in range(19)]  # just under threshold
    slow = [_conn(i, 1 + i, "REJ", ts=i * 40.0) for i in range(60)]  # distinct ports but spread over >30 s windows
    for recs in (web, one_port_flood, below, slow):
        assert not [a for a in _run(recs) if "port_scan" in a.original_ref.sid_or_uid]


# ---- UC03 / UC04 / UC06 / UC07 ----
def _mk(log: str, i: int, ts: float | None = None, **kw: Any) -> dict[str, Any]:
    return {"log": f"{log}.log", "ts": T0 + (i * 2.0 if ts is None else ts), "uid": f"U{log}{i}",
            "id.orig_h": "10.10.10.10", "id.resp_h": "10.10.10.20", **kw}


def _kinds(recs: list[dict[str, Any]], now: float = T0 + 400) -> list[str]:
    h = ZeekHeuristics(sqlite3.connect(":memory:", isolation_level=None))
    h._conn.row_factory = sqlite3.Row
    for r in recs:
        h.add_record(r)
    return [a.original_ref.sid_or_uid.split(":")[1] for a in h.flush_closed(now=now)]


def test_uc03_ftp_transfers_positive_and_negative() -> None:
    cmds = ["STOR", "RETR", "RETR"]
    xfer = [_mk("ftp", i, **{"id.resp_p": 21}, command=c, reply_code=226) for i, c in enumerate(cmds)]
    assert _kinds(xfer) == ["ftp_xfer"]
    listing = [_mk("ftp", i, **{"id.resp_p": 21}, command="LIST", reply_code=226) for i in range(10)]
    failed = [_mk("ftp", i, **{"id.resp_p": 21}, command="RETR", reply_code=550) for i in range(10)]
    assert _kinds(listing) == [] and _kinds(failed) == [] and _kinds(xfer[:2]) == []


def test_uc04_sqli_uri_positive_and_negative() -> None:
    uri = "/DVWA/sqli/?id=1%27+UNION+SELECT+NULL%2CNULL--+-&Submit=Submit"
    bad = _mk("http", 0, **{"id.resp_p": 80}, method="GET", uri=uri)
    assert _kinds([bad]) == ["http_sqli"]
    ok1 = _mk("http", 0, **{"id.resp_p": 80}, method="GET", uri="/DVWA/vulnerabilities/sqli/?id=1&Submit=Submit")
    ok2 = _mk("http", 1, **{"id.resp_p": 80}, method="GET", uri="/search?q=how+to+select+a+union+rep")
    assert _kinds([ok1, ok2]) == []


def test_uc06_large_posts_positive_and_negative() -> None:
    big = [_mk("http", i, **{"id.resp_p": 8080}, method="POST", request_body_len=4096) for i in range(3)]
    assert _kinds(big) == ["http_post"]
    small = [_mk("http", i, **{"id.resp_p": 80}, method="POST", request_body_len=200) for i in range(20)]
    assert _kinds(small) == [] and _kinds(big[:2]) == []


def _beacon(gaps: list[float], port: int = 8000, body: int = 100) -> list[dict[str, Any]]:
    t, out = 0.0, []
    for i, g in enumerate([0.0, *gaps]):
        t += g
        out.append(_mk("conn", i, ts=t, **{"id.resp_p": port}, conn_state="SF", orig_bytes=body))
    return out


def test_uc07_beacon_positive_and_negative() -> None:
    assert _kinds(_beacon([20.0, 21.0, 19.5, 20.0, 20.5, 19.0, 20.0])) == ["beacon"]
    assert _kinds(_beacon([3.0, 61.0, 8.0, 90.0, 5.0, 40.0, 12.0])) == []  # irregular (human-like)
    assert _kinds(_beacon([20.0] * 4)) == []  # too few events
    assert _kinds(_beacon([0.2] * 10)) == []  # burst of asset fetches, not a beacon
    assert _kinds(_beacon([20.0] * 8, body=50_000)) == []  # large bodies are transfers


def test_uc07_beacon_alerts_once_across_later_flushes() -> None:
    h = ZeekHeuristics(sqlite3.connect(":memory:", isolation_level=None), late_window_seconds=120)
    h._conn.row_factory = sqlite3.Row
    for r in _beacon([20.0] * 9):
        h.add_record(r)
    n = 0
    for later in (400, 500, 900, 1500, 2500):  # purge cutoff moves past the early events
        n += len([a for a in h.flush_closed(now=T0 + later) if "beacon" in a.original_ref.sid_or_uid])
    assert n == 1


async def test_beacon_bundle_covers_the_whole_series_not_just_60s_after_the_first(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path / "nsm", tmp_path / "work")
    store = ZeekStore(tmp_path / "zeek.db")
    h = ZeekHeuristics(tmp_path / "h.db", late_window_seconds=120)
    for i in range(10):
        rec = {"log": "conn", "ts": 1_800_000_000.0 + 20 * i, "uid": f"C{i}", "id.orig_h": "10.10.10.20",
               "id.resp_h": "10.10.10.10", "id.resp_p": 8000, "conn_state": "SF", "orig_bytes": 100}
        store.add(rec)
        h.add_record(rec)
    [alert] = h.flush_closed(now=1_800_000_000.0 + 180 + 300)
    builder = EvidenceBuilder(settings, store, NoPcapProvider(), b"k" * 32)
    bundle = await builder.build(alert)
    [summary] = [i for i in bundle.evidence_items if i.type == "zeek_conn_summary"]
    assert summary.count_total == 10
    assert isinstance(summary.data, dict) and summary.data["start_offsets_s"] == [20.0 * i for i in range(10)]
    assert not [i for i in bundle.evidence_items if i.type == "zeek_conn_log"]  # would read as S0 flood evidence


def test_beacon_is_found_after_an_off_rhythm_download_to_the_same_port() -> None:
    h = ZeekHeuristics(sqlite3.connect(":memory:", isolation_level=None), late_window_seconds=120)
    h.conn.row_factory = sqlite3.Row
    for i, t in enumerate([0.0] + [90.0 + 20 * n for n in range(10)]):  # .bin download, then the beacon
        h.add_record(_conn(i, 8000, "SF", ts=t))
    [alert] = h.flush_closed(now=T0 + 270 + 130)
    assert alert.original_ref.sid_or_uid == "heuristic:beacon:C1" and '"count":10' in alert.raw_excerpt
    assert h.flush_closed(now=T0 + 5000) == []


async def test_file_hashes_reach_the_bundle_even_when_the_victim_is_the_downloader(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path / "nsm", tmp_path / "work")
    store = ZeekStore(tmp_path / "zeek.db")
    base = 1_800_000_000.0
    for orig, resp, md5 in (("10.10.10.20", "10.10.10.10", "a" * 32), ("10.10.10.30", "10.10.10.10", "b" * 32)):
        store.add({"log": "files", "ts": base + 1, "uid": "C1", "fuid": "F1", "id.orig_h": orig, "id.resp_h": resp,
                   "id.resp_p": 8000, "md5": md5, "mime_type": "application/octet-stream", "analyzers": ["MD5"]})
    alert = NormalizedAlert(
        internal_id="evt-f", source="suricata", original_ref=OriginalRef(sid_or_uid="2018752", index_or_file="eve"),
        event_time=datetime.fromtimestamp(base, tz=UTC), src_ip="10.10.10.20", dst_ip="10.10.10.10",
        dst_port=8000, protocol="tcp", signature="x", attacker_ip="10.10.10.10", victim_ip="10.10.10.20",
        victim_port=None, direction_basis="alert_src_assumed",
    )
    bundle = await EvidenceBuilder(settings, store, NoPcapProvider(), b"k" * 32).build(alert)
    [files] = [i for i in bundle.evidence_items if i.type == "zeek_files_log"]
    assert files.count_total == 1 and isinstance(files.data, list)
    assert files.data[0]["md5"] == "a" * 32 and "analyzers" not in files.data[0]
