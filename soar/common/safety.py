"""Shared fail-closed check for "may this IP be the object of a DROP rule?".

Used by the AI validator, rule-based fallback and (Phase 6) the Policy Engine, so all three
apply exactly the same constraints (spec §10.2 items 1-4 + verified lab facts).
"""

from __future__ import annotations

import ipaddress
from typing import Any

from soar.common.config import Settings


def block_target_violation(ip: Any, settings: Settings, victim_ip: Any = None) -> str | None:
    """Return why *ip* must not be blocked, or None if it is an allowed block target."""
    if ip is None:
        return "block_src_ip unresolved"
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return f"block_src_ip {ip!r} is not an IP"
    if addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_link_local or addr.is_reserved:
        return f"block_src_ip {addr} is a special-purpose address"
    for cidr in settings.protected_networks:
        if addr in ipaddress.ip_network(cidr):
            return f"block_src_ip {addr} in protected network {cidr}"
    lab = ipaddress.ip_network(settings.lab_cidr)
    if addr in (lab.network_address, lab.broadcast_address):
        return f"block_src_ip {addr} is the lab network/broadcast address"
    if addr not in lab:
        return f"block_src_ip {addr} not in lab_cidr {settings.lab_cidr}"
    if addr in ipaddress.ip_network(settings.mgmt_cidr):
        return f"block_src_ip {addr} in protected mgmt_cidr {settings.mgmt_cidr}"
    protected = {str(p) for p in settings.protected_assets}
    for h in settings.inventory:
        protected |= {str(h.lab_ip), str(h.management_ip)}
    if str(addr) in protected:
        return f"block_src_ip {addr} is a protected asset"
    if victim_ip is not None and str(addr) == str(victim_ip):
        return f"block_src_ip {addr} equals the victim"
    return None
