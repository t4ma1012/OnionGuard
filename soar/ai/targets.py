"""Inventory target resolution and lab/management IP classification helpers."""

from __future__ import annotations

import ipaddress

from pydantic import IPvAnyAddress

from soar.common.config import Settings

IpLike = str | IPvAnyAddress | ipaddress.IPv4Address | ipaddress.IPv6Address


def _parse_ip(ip: IpLike) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(str(ip))
    except ValueError:
        return None


def _in_cidr(ip: IpLike, cidr: str) -> bool:
    addr = _parse_ip(ip)
    if addr is None:
        return False
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    if addr.version != net.version:
        return False
    return addr in net


def resolve_target(settings: Settings, lab_ip: IpLike) -> dict[str, str] | None:
    """Resolve *lab_ip* against ``settings.inventory``; return target fields or None (fail-closed)."""
    target_addr = _parse_ip(lab_ip)
    if target_addr is None:
        return None
    for host in settings.inventory:
        host_lab = _parse_ip(host.lab_ip)
        if host_lab is not None and host_lab == target_addr:
            return {
                "target_host_id": host.target_host_id,
                "management_ip": str(host.management_ip),
                "lab_ip": str(host.lab_ip),
            }
    return None


def is_lab_ip(ip: IpLike, settings: Settings) -> bool:
    """Return True if *ip* falls within ``settings.lab_cidr``."""
    return _in_cidr(ip, settings.lab_cidr)


def is_mgmt_ip(ip: IpLike, settings: Settings) -> bool:
    """Return True if *ip* falls within ``settings.mgmt_cidr``."""
    return _in_cidr(ip, settings.mgmt_cidr)
