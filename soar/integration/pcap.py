"""PCAP retrieval interfaces, flow key builder, and static/no-op providers (§6.5)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Literal, Protocol, runtime_checkable

from soar.common.models import NormalizedAlert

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
    if (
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
