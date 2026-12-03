"""Repeated warnings (same rule, attacker, victim) become ONE bundle, so the LLM is asked once."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from soar.common.audit import AuditLog, verify_chain
from soar.common.compat import UTC
from soar.common.models import EvidenceBundle, NormalizedAlert, OriginalRef
from soar.integration.evidence import EvidenceBuilder, verify_bundle
from soar.integration.pcap import NoPcapProvider
from soar.integration.service import IntegrationService
from soar.integration.zeek_store import ZeekStore
from soar.telegram import render
from tests.unit.test_service import _TEST_KEY, _make_settings, _StaticAlertsSource

BASE = datetime(2026, 12, 3, 15, 33, 12, tzinfo=UTC)
KALI, VIC, OTHER = "10.10.10.10", "10.10.10.20", "10.10.10.11"


def alert(n: int, at: float, attacker: str = KALI, sid: str = "2002383", victim: str = VIC) -> NormalizedAlert:
    """A "response" rule as seen on the lab: the packet goes victim:21 -> attacker."""
    return NormalizedAlert(
        internal_id=f"evt-{n}",
        source="suricata",
        original_ref=OriginalRef(sid_or_uid=sid, index_or_file="eve.json"),
        event_time=BASE + timedelta(seconds=at),
        src_ip=victim,
        dst_ip=attacker,
        src_port=21,
        dst_port=53000 + n,
        protocol="tcp",
        signature="ET SCAN Potential FTP Brute-Force attempt response",
        community_id=f"1:flow{n}=",
        attacker_ip=attacker,
        victim_ip=victim,
        victim_port=21,
        direction_basis="signature_response_rule",
    )


class Rig:
    def __init__(self, tmp: Path, alerts: list[NormalizedAlert], window: int = 120) -> None:
        (tmp / "nsm").mkdir()
        self.settings = _make_settings(tmp / "nsm", tmp / "work").model_copy(
            update={"zeek_delay_seconds": 300, "alert_merge_window_seconds": window}
        )
        self.audit = AuditLog(self.settings.audit_path)
        self.zeek = ZeekStore(tmp / "zeek.db")
        self.now = BASE
        self.queue: asyncio.Queue[EvidenceBundle] = asyncio.Queue()
        self.service = IntegrationService(
            _StaticAlertsSource(alerts),
            EvidenceBuilder(self.settings, self.zeek, NoPcapProvider(), _TEST_KEY),
            self.audit,
            self.queue,
            db=tmp / "service.db",
            clock=lambda: self.now,
        )

    async def at(self, seconds: float) -> list[EvidenceBundle]:
        self.now = BASE + timedelta(seconds=seconds)
        return await self.service.run_once()

    def events(self, name: str) -> list[dict[str, Any]]:
        assert verify_chain(self.settings.audit_path)[0]
        lines = Path(self.settings.audit_path).read_text(encoding="utf-8").splitlines()
        return [r["data"] for r in map(json.loads, lines) if r["event"] == name]


def group_of(bundle: EvidenceBundle) -> dict[str, Any] | None:
    found = [i for i in bundle.evidence_items if i.type == "alert_group"]
    if not found:
        return None
    assert len(found) == 1 and isinstance(found[0].data, dict)
    return found[0].data


async def test_repeated_alerts_become_one_bundle_with_summed_evidence(tmp_path: Path) -> None:
    times = [0, 3, 7, 11, 16, 22, 27, 100]
    rig = Rig(tmp_path, [alert(n, t) for n, t in enumerate(times)])
    # a session after "first alert + 60 s" counts only because the window now reaches the last alert
    rig.zeek.add({"log": "conn", "ts": (BASE + timedelta(seconds=130)).timestamp(), "uid": "Clate",
                  "id.orig_h": KALI, "id.resp_h": VIC, "id.resp_p": 21, "conn_state": "SF"})
    assert await rig.at(40) == []
    assert await rig.at(330) == []  # the first is due, the last has not had its Zeek delay yet
    assert rig.service.pending_count() == 8

    [bundle] = await rig.at(401)
    assert rig.queue.qsize() == 1 and rig.service.pending_count() == 0
    assert verify_bundle(bundle, _TEST_KEY)
    assert bundle.alert.internal_id == "evt-0"
    group = group_of(bundle)
    assert group is not None
    assert group["alert_count"] == 8 and group["signature_id"] == "2002383"
    assert group["first_event_time"] == BASE.isoformat()
    assert group["last_event_time"] == (BASE + timedelta(seconds=100)).isoformat()
    assert group["community_ids"] == [f"1:flow{n}=" for n in range(8)]
    [conn] = [i for i in bundle.evidence_items if i.type == "zeek_conn_summary"]
    assert conn.count_total == 1
    [built] = rig.events("bundle_built")
    assert built["merged_alerts"] == 8 and built["merged_alert_ids"] == [f"evt-{n}" for n in range(8)]
    assert "8 cảnh báo giống nhau đã gộp" in render.alert_message(bundle, None, None)
    assert "8 similar alerts merged" in render.alert_message(bundle, None, None, lang="en")
    assert await rig.at(900) == []


async def test_different_attacker_victim_rule_or_a_later_window_are_not_merged(tmp_path: Path) -> None:
    rig = Rig(tmp_path, [
        alert(0, 0),
        alert(1, 5, attacker=OTHER),
        alert(2, 6, sid="2002384"),
        alert(3, 7, victim="10.10.10.30"),
        alert(4, 121),  # same everything, but outside the window of evt-0
    ])
    built = await rig.at(1000)
    assert sorted(b.alert.internal_id for b in built) == [f"evt-{n}" for n in range(5)]
    assert all(group_of(b) is None for b in built)
    assert all("đã gộp" not in render.alert_message(b, None, None) for b in built)


async def test_merging_can_be_switched_off(tmp_path: Path) -> None:
    rig = Rig(tmp_path, [alert(0, 0), alert(1, 1)], window=0)
    assert len(await rig.at(1000)) == 2
