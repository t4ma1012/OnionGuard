"""Decide which side of an alert is the attacker.

Verified on lab: sid 2002383 "ET SCAN Potential FTP Brute-Force attempt response" fires on the
server's reply, so src_ip is the VICTIM. Never take src_ip as the attacker blindly.
Priority: Zeek conn id.orig_h joined by community_id > response-rule list > port direction > src_ip.
"""

from __future__ import annotations

from typing import Any

from soar.common.config import Settings
from soar.common.models import NormalizedAlert


def resolve_static(alert: NormalizedAlert, settings: Settings) -> NormalizedAlert:
    """Direction from the alert alone (no Zeek). Returns an updated copy."""
    src, dst, sp, dp = alert.src_ip, alert.dst_ip, alert.src_port, alert.dst_port
    sid = alert.original_ref.sid_or_uid
    if alert.source == "suricata" and sid.isdigit() and int(sid) in settings.response_signature_ids:
        upd: dict[str, Any] = dict(attacker_ip=dst, victim_ip=src, victim_port=sp,
                                   direction_basis="signature_response_rule")
    elif sp is not None and sp < 1024 and (dp is None or dp >= 1024):
        # Server port on the source side: this packet is a reply from the server.
        upd = dict(attacker_ip=dst, victim_ip=src, victim_port=sp, direction_basis="port_direction")
    else:
        upd = dict(attacker_ip=src, victim_ip=dst, victim_port=dp, direction_basis="alert_src_assumed")
    return _with(alert, upd)


def confirm_with_conn(alert: NormalizedAlert, conn: dict[str, Any] | None) -> NormalizedAlert:
    """Confirm/override with the Zeek conn record that shares the alert's community_id.

    Zeek's id.orig_h is the connection originator (the client = attacker for these use cases).
    If a signature-based direction disagrees with Zeek, the direction is set to unresolved
    (fail-closed: no containment can be proposed) instead of guessing.
    """
    if conn is None or not alert.community_id or conn.get("community_id") != alert.community_id:
        return alert
    orig, resp, rport = conn.get("id.orig_h"), conn.get("id.resp_h"), conn.get("id.resp_p")
    if orig is None or resp is None:
        return alert
    if alert.direction_basis == "signature_response_rule" and str(alert.attacker_ip) != str(orig):
        return _with(alert, dict(attacker_ip=None, victim_ip=None, victim_port=None, direction_basis="unresolved"))
    return _with(alert, dict(attacker_ip=orig, victim_ip=resp, victim_port=rport, direction_basis="zeek_conn_orig_h"))


def _with(alert: NormalizedAlert, upd: dict[str, Any]) -> NormalizedAlert:
    return NormalizedAlert.model_validate({**alert.model_dump(), **upd})  # re-validate IPs/ports
