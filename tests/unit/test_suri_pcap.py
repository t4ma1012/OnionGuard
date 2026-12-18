"""SuriPcapProvider on synthetic so-pcap files (layout verified on the real SO free build 2026-12-18)."""

from __future__ import annotations

import asyncio
import socket
import struct
from datetime import datetime, timezone
from pathlib import Path

from soar.integration.pcap import SuriPcapProvider
from soar.integration.transport import LocalFileTransport

T0 = 1_800_000_000


def _rec(ts: int, src: str, dst: str, sport: int, dport: int, proto: int = 6) -> bytes:
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 24, 0, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    frame = b"\0" * 12 + b"\x08\x00" + ip + struct.pack("!HH", sport, dport)
    return struct.pack("<IIII", ts, 0, len(frame), len(frame)) + frame


def _pcap(path: Path, recs: list[bytes]) -> None:
    path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1) + b"".join(recs))


def _key(offset: int = 0, **kw: object) -> dict[str, object]:
    iso = lambda s: datetime.fromtimestamp(T0 + s, tz=timezone.utc).isoformat()  # noqa: E731
    return {
        "time_from": iso(offset - 60),
        "time_to": iso(offset + 60),
        "src_ip": "10.10.10.10",
        "dst_ip": "10.10.10.20",
        "src_port": None,
        "dst_port": 21,
        "protocol": "tcp",
        **kw,
    }


def _fetch(d: Path, key: dict[str, object]):  # type: ignore[no-untyped-def]
    return asyncio.run(SuriPcapProvider(LocalFileTransport(), str(d)).fetch(key))


def test_matches_both_directions_inside_window_only(tmp_path: Path) -> None:
    _pcap(
        tmp_path / f"so-pcap.{T0 - 100}",
        [
            _rec(T0 + 1, "10.10.10.10", "10.10.10.20", 40000, 21),  # attacker -> victim
            _rec(T0 + 2, "10.10.10.20", "10.10.10.10", 21, 40000),  # reply
            _rec(T0 + 3, "10.10.10.10", "10.10.10.20", 40000, 80),  # other port
            _rec(T0 + 4, "10.10.10.99", "10.10.10.20", 40000, 21),  # other host
            _rec(T0 + 500, "10.10.10.10", "10.10.10.20", 40000, 21),  # outside window
        ],
    )
    res = _fetch(tmp_path, _key())
    assert res.status == "available" and res.packets == 2 and res.data[:4] == b"\xd4\xc3\xb2\xa1"


def test_missing_with_reason_not_exception(tmp_path: Path) -> None:
    assert _fetch(tmp_path, _key()).reason == "no_pcap_in_window"  # no files
    _pcap(tmp_path / f"so-pcap.{T0 + 9000}", [])  # starts after the window
    assert _fetch(tmp_path, _key()).reason == "no_pcap_in_window"
    _pcap(tmp_path / f"so-pcap.{T0 - 100}", [_rec(T0, "1.1.1.1", "2.2.2.2", 1, 2)])
    assert _fetch(tmp_path, _key()).reason == "no_matching_packets"
    (tmp_path / f"so-pcap.{T0 - 50}").write_bytes(b"garbage")
    res = _fetch(tmp_path, _key())
    assert res.status == "missing" and (res.reason or "").startswith("pcap_error")


def test_oversize_file_is_reported_partial_not_silently_skipped(tmp_path: Path) -> None:
    _pcap(tmp_path / f"so-pcap.{T0 - 100}", [_rec(T0, "10.10.10.10", "10.10.10.20", 1, 21)])
    res = asyncio.run(SuriPcapProvider(LocalFileTransport(), str(tmp_path), max_file_bytes=10).fetch(_key()))
    assert res.status == "missing" and "size cap" in (res.reason or "")
