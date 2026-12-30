"""UC-C: a C2 beacon must lead to blocking the C2 server on the infected host, and nothing else must."""

from __future__ import annotations

from pathlib import Path

import pytest

from soar.ai.fallback_rules import rule_based_triage
from soar.ai.validator import validate_triage
from soar.common.audit import AuditLog
from soar.common.config import InventoryHost, Settings
from soar.common.models import EvidenceBundle, NormalizedAlert
from soar.integration.evidence import EvidenceBuilder
from soar.integration.heuristics import ZeekHeuristics
from soar.integration.pcap import NoPcapProvider, flow_key
from soar.integration.zeek_store import ZeekStore
from soar.response.policy import ContainRequest, PolicyEngine, load_policies

KEY = b"k" * 32
T0 = 1_800_000_000.0
VIC, C2 = "10.10.10.20", "10.10.10.10"


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        so_host="10.10.1.2", so_user="soar-reader", ssh_key_path="/nonexistent",
        checkpoint_db=str(tmp_path / "soar.db"), audit_path=str(tmp_path / "audit.jsonl"),
        dlq_path=str(tmp_path / "dlq.jsonl"),
        inventory=[InventoryHost(target_host_id="VIC", management_ip="10.10.1.20", lab_ip=VIC)],
    )


async def _bundle(tmp_path: Path, orig: str, resp: str) -> tuple[NormalizedAlert, EvidenceBundle, Settings]:
    settings = _settings(tmp_path)
    store = ZeekStore(tmp_path / "zeek.db")
    h = ZeekHeuristics(tmp_path / "h.db", late_window_seconds=120)
    for i in range(10):
        base = {"ts": T0 + 20 * i, "uid": f"C{i}", "id.orig_h": orig, "id.resp_h": resp, "id.resp_p": 8000}
        conn = {**base, "log": "conn", "conn_state": "SF", "orig_bytes": 100}
        store.add(conn)
        store.add({**base, "log": "http", "method": "GET", "uri": "/beacon", "status_code": 200})
        h.add_record(conn)
    [alert] = h.flush_closed(now=T0 + 180 + 300)
    return alert, await EvidenceBuilder(settings, store, NoPcapProvider(), KEY).build(alert), settings


def _engine(settings: Settings, tmp_path: Path) -> PolicyEngine:
    return PolicyEngine(settings, load_policies("config/policies"), KEY, AuditLog(str(tmp_path / "a.jsonl")))


async def test_beacon_is_contained_by_blocking_the_c2_server_on_the_victim(tmp_path: Path) -> None:
    alert, bundle, settings = await _bundle(tmp_path, VIC, C2)
    assert (str(alert.src_ip), str(alert.dst_ip)) == (VIC, C2)  # the packets are reported as they were sent
    assert (str(alert.attacker_ip), str(alert.victim_ip)) == (C2, VIC)
    data = {i.type: i.data for i in bundle.evidence_items if i.available}
    assert data["zeek_conn_summary"]["orig_h"] == VIC and data["zeek_conn_summary"]["periodic_events"] == 10  # type: ignore[index,call-overload]
    assert len(data["zeek_http_log"]) == 10  # type: ignore[arg-type]  # port 8000 is still searched for HTTP

    checked = validate_triage(rule_based_triage(bundle, settings).model_dump_json(), bundle, settings)
    assert checked.ok and checked.triage is not None, checked.errors
    rr, hyp = checked.triage.recommended_response, checked.triage.attack_hypothesis
    assert (hyp.label, hyp.mitre_attack.technique_id) == ("c2", "T1071.001")
    assert (rr.action, str(rr.block_src_ip), str(rr.lab_ip)) == ("propose_contain_ip", C2, VIC)

    request = ContainRequest("c2", rr.target_host_id, str(rr.management_ip), str(rr.lab_ip), str(rr.block_src_ip), 15)
    assert _engine(settings, tmp_path).evaluate("PCY-CONTAIN-C2", bundle, request) == []


async def test_regular_calls_into_the_victim_never_block_anything(tmp_path: Path) -> None:
    """Kali polling a service on VIC looks regular too; the caller would be VIC's "victim", so refuse."""
    _, bundle, settings = await _bundle(tmp_path, C2, VIC)
    checked = validate_triage(rule_based_triage(bundle, settings).model_dump_json(), bundle, settings)
    assert checked.triage is not None and checked.triage.recommended_response.action == "none"


async def test_c2_label_without_a_detected_beacon_is_denied_by_policy(tmp_path: Path) -> None:
    """An LLM that calls any busy traffic "c2" must not get a block approved."""
    alert, bundle, settings = await _bundle(tmp_path, VIC, C2)
    other = alert.model_copy(update={"raw_excerpt": "{}"})
    unproven = await EvidenceBuilder(settings, ZeekStore(tmp_path / "zeek.db"), NoPcapProvider(), KEY).build(other)
    reasons = _engine(settings, tmp_path).evaluate(
        "PCY-CONTAIN-C2", unproven, ContainRequest("c2", "VIC", "10.10.1.20", VIC, C2, 15)
    )
    assert len(reasons) == 1 and "periodic_events" in reasons[0]


async def test_pcap_lookup_follows_the_flow_the_victim_opened(tmp_path: Path) -> None:
    alert, _, _ = await _bundle(tmp_path, VIC, C2)
    key = flow_key(alert)
    assert (key["src_ip"], key["dst_ip"], key["dst_port"]) == (VIC, C2, 8000)


@pytest.mark.parametrize("sid", ["1234", "heuristic:conn_s0:C1"])
async def test_recon_needs_a_port_scan_alert(tmp_path: Path, sid: str) -> None:
    """A busy alert that merely has no port must not be called a scan."""
    alert, bundle, settings = await _bundle(tmp_path, VIC, C2)
    ref = alert.original_ref.model_copy(update={"sid_or_uid": sid})
    items = [
        i.model_copy(update={"data": {"resp_p": None, "sessions": 500, "conn_states": {"SF": 500}}})
        for i in bundle.evidence_items if i.type == "zeek_conn_summary"
    ]
    changed = bundle.model_copy(
        update={"alert": alert.model_copy(update={"original_ref": ref, "source": "suricata"}), "evidence_items": items}
    )
    assert rule_based_triage(changed, settings).attack_hypothesis.label == "unknown"


def test_a_beacon_that_never_stops_is_found_once_per_window(tmp_path: Path) -> None:
    h = ZeekHeuristics(tmp_path / "h.db", late_window_seconds=240)
    found = []
    for i in range(60):  # 20 minutes, one call every 20 s, polled as it happens
        now = T0 + 20 * i
        h.add_record({"log": "conn", "ts": now, "uid": f"C{i}", "id.orig_h": VIC, "id.resp_h": C2, "id.resp_p": 8000,
                      "conn_state": "SF", "orig_bytes": 100})
        found += [(i, a) for a in h.flush_closed(now=now)]
    assert 17 <= found[0][0] <= 19  # sixth call + the 4 minutes Zeek may need
    assert len(found) == 2 and len({a.original_ref.sid_or_uid for _, a in found}) == 2


def test_a_second_run_a_few_minutes_later_is_a_new_beacon(tmp_path: Path) -> None:
    h = ZeekHeuristics(tmp_path / "h.db", late_window_seconds=240)
    total = 0
    for run in range(2):
        for i in range(10):
            h.add_record({"log": "conn", "ts": T0 + run * 400 + 20 * i, "uid": f"C{run}-{i}", "id.orig_h": VIC,
                          "id.resp_h": C2, "id.resp_p": 8000, "conn_state": "SF", "orig_bytes": 100})
        for wait in range(0, 400, 15):
            total += len(h.flush_closed(now=T0 + run * 400 + wait))
    total += len(h.flush_closed(now=T0 + 2000))
    assert total == 2
