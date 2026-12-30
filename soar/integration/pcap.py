"""PCAP retrieval interfaces, flow key builder, and static/no-op providers (§6.5)."""

from __future__ import annotations

import ipaddress
import re
import struct
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal, Protocol, runtime_checkable

from soar.common.models import NormalizedAlert
from soar.integration.transport import Transport

PcapStatus = Literal["available", "missing", "partial", "truncated", "ambiguous"]


@dataclass(frozen=True)
class PcapResult:
    """Result returned by a PcapProvider for a normalized flow query."""

    status: PcapStatus
    data: bytes = b""
    packets: int | None = None
    candidates: list[dict[str, Any]] = field(default_factory=list)
    reason: str | None = None


@runtime_checkable
class PcapProvider(Protocol):
    """Async interface for fetching PCAP payload excerpts matching a flow key."""

    async def fetch(self, flow_key: dict[str, Any]) -> PcapResult:
        """Fetch PCAP bytes or status metadata for *flow_key*."""
        ...


def flow_key(alert: NormalizedAlert, window_seconds: int = 300) -> dict[str, Any]:
    """Build a flow lookup key from *alert* with an event_time +- *window_seconds* range."""
    delta = timedelta(seconds=window_seconds)
    src_ip = str(alert.attacker_ip or alert.src_ip)
    dst_ip = str(alert.victim_ip or alert.dst_ip)
    dst_port = alert.victim_port if alert.victim_port is not None else alert.dst_port
    if alert.direction_basis == "zeek_conn_resp_h":  # the victim opened the flow: look it up as it was sent
        src_ip, dst_ip, src_port, dst_port = str(alert.src_ip), str(alert.dst_ip), alert.src_port, alert.dst_port
    elif (
        alert.attacker_ip is not None
        and alert.victim_ip is not None
        and alert.attacker_ip == alert.dst_ip
        and alert.victim_ip == alert.src_ip
    ):
        src_port = alert.dst_port
    else:
        src_port = alert.src_port
    return {
        "event_time": alert.event_time.isoformat(),
        "window_seconds": window_seconds,
        "time_from": (alert.event_time - delta).isoformat(),
        "time_to": (alert.event_time + delta).isoformat(),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "attacker_ip": str(alert.attacker_ip) if alert.attacker_ip is not None else None,
        "victim_ip": str(alert.victim_ip) if alert.victim_ip is not None else None,
        "victim_port": alert.victim_port,
        "protocol": alert.protocol,
        "community_id": alert.community_id,
    }


class NoPcapProvider:
    """Default fail-closed PCAP provider when programmatic PCAP retrieval is unavailable."""

    async def fetch(self, flow_key: dict[str, Any]) -> PcapResult:
        """Always return a missing PcapResult with reason='no_pcap'."""
        # TODO(CONFIRM): cách lấy PCAP programmatic trên SO free (/nsm/suripcap?)
        _ = flow_key
        return PcapResult(
            status="missing",
            data=b"",
            packets=None,
            candidates=[],
            reason="no_pcap",
        )


class StaticPcapProvider:
    """In-memory deterministic PCAP provider mapping flow identifiers to PcapResult for tests/demo."""

    def __init__(
        self,
        flows: Mapping[Any, PcapResult] | None = None,
        default: PcapResult | None = None,
    ) -> None:
        self._flows: dict[Any, PcapResult] = dict(flows) if flows is not None else {}
        self._default = default

    async def fetch(self, flow_key: dict[str, Any]) -> PcapResult:
        """Look up a matching PcapResult by community_id, tuple, or formatted flow key."""
        community_id = flow_key.get("community_id")
        src_ip = flow_key.get("src_ip")
        dst_ip = flow_key.get("dst_ip")
        src_port = flow_key.get("src_port")
        dst_port = flow_key.get("dst_port")
        protocol = flow_key.get("protocol")

        candidates: list[Any] = []
        if community_id is not None:
            candidates.append(community_id)
        candidates.extend(
            [
                (src_ip, dst_ip, src_port, dst_port, protocol),
                (src_ip, dst_ip, dst_port, protocol),
                (src_ip, dst_ip, dst_port),
                f"{src_ip}+{dst_ip}+{dst_port}",
                f"{src_ip}->{dst_ip}:{dst_port}",
                (src_ip, dst_ip),
                "*",
            ]
        )

        for key in candidates:
            if key in self._flows:
                return self._flows[key]

        if self._default is not None:
            return self._default

        return PcapResult(
            status="missing",
            data=b"",
            packets=None,
            candidates=[],
            reason="no_pcap",
        )


_NAME_RE = re.compile(r"so-pcap\.(\d+)$")
_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
_PROTOS = {"tcp": 6, "udp": 17}


def _packets(blob: bytes) -> list[tuple[float, bytes]]:
    """Classic pcap -> [(ts, record bytes incl. header)]. A cut-off last record is dropped, never guessed."""
    if len(blob) < 24 or blob[:4] not in _MAGICS:
        raise ValueError("not a classic pcap file")
    end, res = _MAGICS[blob[:4]]
    out, pos = [], 24
    while pos + 16 <= len(blob):
        sec, frac, caplen, _ = struct.unpack_from(end + "IIII", blob, pos)
        if pos + 16 + caplen > len(blob):
            break
        out.append((sec + frac * res, blob[pos : pos + 16 + caplen]))
        pos += 16 + caplen
    return out


def _tuple(rec: bytes) -> tuple[str, str, int, int | None, int | None] | None:
    """(src, dst, proto, sport, dport) of an Ethernet/IPv4 record (one VLAN tag allowed), else None."""
    f, off = rec[16:], 12
    if len(f) < 34:
        return None
    if f[off : off + 2] == b"\x81\x00":
        off += 4
    if f[off : off + 2] != b"\x08\x00":
        return None
    ip = f[off + 2 :]
    ihl = (ip[0] & 15) * 4
    if ip[0] >> 4 != 4 or len(ip) < ihl + 4:
        return None
    proto = ip[9]
    ports = struct.unpack_from("!HH", ip, ihl) if proto in (6, 17) else (None, None)
    return str(ipaddress.IPv4Address(ip[12:16])), str(ipaddress.IPv4Address(ip[16:20])), proto, ports[0], ports[1]


class SuriPcapProvider:
    """Reads Suricata PCAP files (``so-pcap.<start-epoch>``, SO free build) through the read-only transport.

    shortcut: whole-file read per candidate (capped by ``max_file_bytes``) and pure-python match, because SO free has no
    PCAP API; upgrade to ranged reads or a pcap index if files grow beyond a few MB. Fail-closed: every problem is a
    ``missing`` result with a reason, never an exception into the bundle builder."""

    def __init__(self, transport: Transport, directory: str, *, max_file_bytes: int = 64 * 1024 * 1024) -> None:
        self._t, self._dir, self._max = transport, directory, max_file_bytes

    async def fetch(self, flow_key: dict[str, Any]) -> PcapResult:
        try:
            return await self._fetch(flow_key)
        except Exception as exc:  # noqa: BLE001 - PCAP is optional evidence; the bundle must still be built
            return PcapResult(status="missing", reason=f"pcap_error:{type(exc).__name__}")

    async def _fetch(self, k: dict[str, Any]) -> PcapResult:
        t0, t1 = datetime.fromisoformat(k["time_from"]).timestamp(), datetime.fromisoformat(k["time_to"]).timestamp()
        files = sorted(
            (int(m.group(1)), f)
            for f in await self._t.list_files(self._dir, "so-pcap.*")
            if (m := _NAME_RE.search(f.path))
        )
        # a file spans [its epoch, next file's epoch); the newest one is open-ended
        picked = [
            f for i, (start, f) in enumerate(files) if start <= t1 and (i + 1 == len(files) or files[i + 1][0] >= t0)
        ]
        if not picked:
            return PcapResult(status="missing", reason="no_pcap_in_window")
        a, b, dport, sport = k["src_ip"], k["dst_ip"], k.get("dst_port"), k.get("src_port")
        proto = _PROTOS.get(str(k.get("protocol") or "").lower())
        header, matched, skipped = b"", [], 0
        for f in picked:
            if f.size > self._max:
                skipped += 1
                continue
            blob = await self._t.read_all(f.path)
            header = header or blob[:24]
            for ts, rec in _packets(blob):
                tp = _tuple(rec)
                if tp is None or not t0 <= ts <= t1 or (proto is not None and tp[2] != proto):
                    continue
                fwd = (
                    (tp[0], tp[1]) == (a, b) and (dport is None or tp[4] == dport) and (sport is None or tp[3] == sport)
                )
                rev = (
                    (tp[1], tp[0]) == (a, b) and (dport is None or tp[3] == dport) and (sport is None or tp[4] == sport)
                )
                if fwd or rev:
                    matched.append((ts, rec))
        if not matched:
            return PcapResult(
                status="missing",
                reason="no_matching_packets" + (f" ({skipped} file(s) over size cap)" if skipped else ""),
            )
        matched.sort(key=lambda x: x[0])
        reason = f"{skipped} file(s) over size cap, not scanned" if skipped else None
        return PcapResult(
            status="partial" if skipped else "available",
            data=header + b"".join(r for _, r in matched),
            packets=len(matched),
            reason=reason,
        )
