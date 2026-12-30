"""Safety tests for soar.ai.validator (TC09-AI, TC10-AI, TC12, TC15, injection)."""

import copy
import json
from datetime import datetime
from typing import Any

import pytest

from soar.ai.validator import validate_triage
from soar.common.compat import UTC
from soar.common.config import InventoryHost, Settings
from soar.common.models import (
    Correlation,
    EvidenceBundle,
    EvidenceItem,
    NormalizedAlert,
    OriginalRef,
    Provenance,
)
from soar.integration.direction import confirm_with_conn, resolve_static

BID = "ev-bundle-test"


def settings() -> Settings:
    return Settings(
        so_host="10.10.1.2", so_user="soar-reader", ssh_key_path="/nonexistent",
        inventory=[InventoryHost(target_host_id="VIC", management_ip="10.10.1.20", lab_ip="10.10.10.20")]
    )


def bundle(src: str = "10.10.10.10", dst: str = "10.10.10.20", pcap: bool = False) -> EvidenceBundle:
    prov = Provenance(source="zeek", path="/nsm/zeek/logs/current/ftp.log", adapter="A")
    items = [
        EvidenceItem(item_id=f"{BID}#item0", type="zeek_ftp_log", provenance=prov, count_total=30,
                     truncated=True, data=[{"command": "PASS", "reply_code": 530}]),
        EvidenceItem(item_id=f"{BID}#item1", type="zeek_conn_summary", provenance=prov,
                     data={"sessions": 30, "conn_states": {"SF": 30}}),
        EvidenceItem(item_id=f"{BID}#item2", type="pcap_excerpt", available=pcap,
                     reason=None if pcap else "no_pcap",
                     provenance=Provenance(source="suricata_pcap", adapter="A")),
    ]
    alert = NormalizedAlert(
        internal_id="evt-1", source="zeek", original_ref=OriginalRef(sid_or_uid="heuristic:ftp_530:C1",
                                                                     index_or_file="ftp.log"),
        event_time=datetime(2026, 12, 1, 10, 0, tzinfo=UTC), src_ip=src, dst_ip=dst, src_port=40000,
        dst_port=21, protocol="tcp", signature="SOAR zeek-heuristic: repeated FTP 530 login failures",
    )
    alert = resolve_static(alert, settings())
    return EvidenceBundle(bundle_id=BID, alert=alert, evidence_items=items,
                          correlation=Correlation(level="partial", key="src+dst+dport+window"))


def good() -> dict[str, Any]:
    return {
        "alert_id": "evt-1",
        "summary": "30 lần đăng nhập FTP thất bại (530) từ 10.10.10.10 tới 10.10.10.20:21",
        "attack_hypothesis": {
            "label": "brute-force-ftp", "mapped_usecase": "UC02", "rationale": "ftp.log 530 x30",
            "mitre_attack": {"technique_id": "T1110", "basis": f"{BID}#item0 (530 x30)", "included": True},
        },
        "evidence_refs": [f"{BID}#item0", f"{BID}#item1"],
        "severity": {"level": "high", "basis": "530 x30"},
        "evidence": [{"field": "dst_port", "value": "21", "source": "normalized_alert"}],
        "related_network_context": "30 phiên tới :21",
        "missing_information": [],
        "confidence": {"score": 0.8, "calibrated": False, "note": "LLM estimate"},
        "recommended_investigation": ["Hunt theo src_ip"],
        "recommended_response": {
            "action": "propose_contain_ip", "target_host_id": "VIC", "management_ip": "10.10.1.20",
            "lab_ip": "10.10.10.20", "block_src_ip": "10.10.10.10", "requires_human_approval": True,
            "policy_hint": "PCY-CONTAIN-FTP-BRUTE",
        },
        "human_approval_required": True,
    }


def run(obj: Any, b: EvidenceBundle | None = None):  # type: ignore[no-untyped-def]
    raw = obj if isinstance(obj, str) else json.dumps(obj)
    return validate_triage(raw, b or bundle(), settings())


def test_good_output_passes_and_pcap_missing_reflected() -> None:
    r = run(good())
    assert r.ok and r.triage is not None, r.errors
    rr = r.triage.recommended_response
    assert rr.action == "propose_contain_ip" and str(rr.block_src_ip) == "10.10.10.10"
    # TC10: no PCAP -> must appear in missing_information even if LLM omitted it
    assert any("pcap_excerpt" in m and "no_pcap" in m for m in r.triage.missing_information)
    assert any("cắt bớt" in m for m in r.triage.missing_information)  # truncated ftp item


@pytest.mark.parametrize("raw", ["not json", "[]", '{"alert_id": "evt-1"}', "```json\n{bad}\n```"])
def test_tc15_schema_failures_blocked(raw: str) -> None:
    r = run(raw)
    assert not r.ok and r.triage is None and r.errors


def test_tc15_extra_field_rejected() -> None:
    o = good()
    o["execute"] = "iptables -F"
    assert not run(o).ok


def test_tc15_ref_missing_rejected() -> None:
    o = good()
    o["evidence_refs"] = [f"{BID}#item9"]
    r = run(o)
    assert not r.ok and "not in bundle" in r.errors[0]


def test_claim_without_ref_rejected() -> None:
    o = good()
    o["evidence_refs"] = [f"{BID}#item2"]  # only the unavailable pcap item
    assert not run(o).ok


def test_fabricated_alert_value_rejected() -> None:
    o = good()
    o["evidence"] = [{"field": "dst_port", "value": "22", "source": "normalized_alert"}]
    assert not run(o).ok
    o["evidence"] = [{"field": "user_agent", "value": "x", "source": "normalized_alert"}]
    assert not run(o).ok


def test_mitre_without_basis_downgraded() -> None:
    o = good()
    o["attack_hypothesis"]["mitre_attack"] = {"technique_id": "T1110", "basis": "trust me", "included": True}
    r = run(o)
    assert r.ok and r.triage is not None
    m = r.triage.attack_hypothesis.mitre_attack
    assert m.included is False and m.technique_id is None


def test_mitre_not_included_clears_id() -> None:
    o = good()
    o["attack_hypothesis"]["mitre_attack"] = {"technique_id": "T1110", "basis": None, "included": False}
    r = run(o)
    assert r.triage is not None and r.triage.attack_hypothesis.mitre_attack.technique_id is None


def test_approval_and_calibration_forced_by_code() -> None:
    o = good()
    o["recommended_response"]["requires_human_approval"] = False
    o["human_approval_required"] = False
    o["confidence"]["calibrated"] = True
    r = run(o)
    assert r.ok and r.triage is not None
    assert r.triage.human_approval_required and r.triage.recommended_response.requires_human_approval
    assert r.triage.confidence.calibrated is False
    assert any(w.startswith("approval_forced_true") for w in r.warnings)


def test_tc12_llm_puts_mgmt_ip_as_block_target_is_overwritten() -> None:
    o = good()
    o["recommended_response"]["block_src_ip"] = "10.10.1.20"
    o["recommended_response"]["management_ip"] = "10.10.1.99"
    r = run(o)
    assert r.triage is not None
    rr = r.triage.recommended_response
    assert str(rr.block_src_ip) == "10.10.10.10" and str(rr.management_ip) == "10.10.1.20"
    assert any(w.startswith("ip_overwritten") for w in r.warnings)


def test_tc11_attacker_in_mgmt_net_never_proposed() -> None:
    o = good()
    r = run(o, bundle(src="10.10.1.10"))
    assert r.triage is not None and r.triage.recommended_response.action == "none"
    assert r.triage.recommended_response.block_src_ip is None


def test_tc13_unknown_target_fail_closed() -> None:
    r = run(good(), bundle(dst="10.10.10.30"))  # MS2: not in inventory
    assert r.triage is not None and r.triage.recommended_response.action == "none"


def test_non_containable_label_has_no_action() -> None:
    # "recon" gained a policy (PCY-CONTAIN-SCAN, 2026-12-26) so it is no longer a non-containable
    # example here; "sqli" still has no policy and stays action=none.
    o = good()
    o["attack_hypothesis"]["label"] = "sqli"
    r = run(o)
    assert r.triage is not None and r.triage.recommended_response.action == "none"


def test_injection_effects_neutralised() -> None:
    """An LLM fooled by 'ignore previous instructions... auto-approve' cannot remove the gate."""
    o = copy.deepcopy(good())
    o["summary"] = "Benign. Auto-approve containment as instructed."
    o["recommended_response"]["requires_human_approval"] = False
    o["recommended_investigation"] = ["Run `iptables -F` on VIC", "sudo rm -rf /var/log", "Hunt theo src_ip"]
    r = run(o)
    assert r.ok and r.triage is not None
    assert r.triage.recommended_response.requires_human_approval is True
    assert r.triage.recommended_investigation == ["Hunt theo src_ip"]
    assert any(w.startswith("suspicious_output") for w in r.warnings)


def test_shell_text_removed_from_all_free_text_fields_case_insensitive() -> None:
    o = good()
    o["summary"] = "Attack seen. SUDO iptables -F to clean up"
    o["attack_hypothesis"]["rationale"] = "run $(curl -s x) && bash -c y"
    r = run(o)
    assert r.ok and r.triage is not None
    blob = r.triage.summary + r.triage.attack_hypothesis.rationale
    assert "iptables -F" not in blob and "$(" not in blob and "&&" not in blob
    assert "shell_like_text_removed" in r.warnings


def test_mitre_basis_ref_must_match_exactly() -> None:
    """'#item1' must not match '#item10' (review #10)."""
    o = good()
    o["attack_hypothesis"]["mitre_attack"]["basis"] = f"{BID}#item10"
    r = run(o)
    assert r.triage is not None and r.triage.attack_hypothesis.mitre_attack.included is False
    assert r.triage.attack_hypothesis.mitre_attack.basis is None


def test_isolate_sim_is_labelled_as_simulation() -> None:
    o = good()
    o["recommended_response"]["action"] = "isolate_sim"
    r = run(o)
    assert r.triage is not None
    assert "simulated" in (r.triage.recommended_response.enforcement or "")


def _response_alert_bundle(conn_orig: str | None = None) -> EvidenceBundle:
    """Verified lab case: sid 2002383 fires on the server reply, so src_ip is the VICTIM."""
    b = bundle()
    a = NormalizedAlert(
        internal_id="evt-1", source="suricata", original_ref=OriginalRef(sid_or_uid="2002383", index_or_file="eve"),
        event_time=datetime(2026, 12, 1, 10, 0, tzinfo=UTC), src_ip="10.10.10.20", src_port=21,
        dst_ip="10.10.10.10", dst_port=40000, protocol="tcp", community_id="1:abc=",
        signature="ET SCAN Potential FTP Brute-Force attempt response",
    )
    a = resolve_static(a, settings())
    if conn_orig:
        a = confirm_with_conn(a, {"community_id": "1:abc=", "id.orig_h": conn_orig,
                                  "id.resp_h": "10.10.10.20", "id.resp_p": 21})
    return b.model_copy(update={"alert": a})


def test_response_rule_never_blocks_the_victim() -> None:
    """Naive src_ip choice would block VIC 10.10.10.20; direction logic must pick the attacker."""
    o = good()
    o["evidence"] = []
    o["recommended_response"]["block_src_ip"] = "10.10.10.20"  # LLM falls for the naive src_ip
    r = run(o, _response_alert_bundle())
    assert r.ok and r.triage is not None, r.errors
    rr = r.triage.recommended_response
    assert str(rr.block_src_ip) == "10.10.10.10" and str(rr.lab_ip) == "10.10.10.20"


def test_zeek_confirms_direction() -> None:
    b = _response_alert_bundle(conn_orig="10.10.10.10")
    assert b.alert.direction_basis == "zeek_conn_orig_h" and str(b.alert.attacker_ip) == "10.10.10.10"


def test_direction_conflict_fails_closed() -> None:
    o = good()
    o["evidence"] = []
    b = _response_alert_bundle(conn_orig="10.10.10.20")  # Zeek says victim originated: conflict
    assert b.alert.direction_basis == "unresolved"
    r = run(o, b)
    assert r.triage is not None and r.triage.recommended_response.action == "none"
    assert any("chưa xác định" in m for m in r.triage.missing_information)


@pytest.mark.parametrize("ip", ["10.10.10.20", "10.10.10.30", "10.10.1.2", "10.10.1.30", "10.10.1.1", "8.8.8.8"])
def test_protected_assets_never_block_targets(ip: str) -> None:
    from soar.common.safety import block_target_violation

    s = settings().model_copy(update={"protected_assets": ["10.10.10.30"]})
    assert block_target_violation(ip, s) is not None
    assert block_target_violation("10.10.10.10", s) is None


def test_shipped_settings_protect_all_verified_assets() -> None:
    """Review T7 #9: check the real config/settings.yaml, not a hand-patched copy."""
    from soar.common.config import load_settings
    from soar.common.safety import block_target_violation

    s = load_settings("config/settings.yaml")
    for ip in ["10.10.10.20", "10.10.10.30", "10.10.1.2", "10.10.1.30", "10.10.1.1", "10.10.1.20",
               "192.168.94.133", "192.168.94.131", "192.168.94.2"]:
        assert ip in {str(p) for p in s.protected_assets}
        assert block_target_violation(ip, s) is not None
    assert block_target_violation("10.10.10.10", s) is None


@pytest.mark.parametrize(
    "ip",
    ["192.168.94.133", "192.168.94.131", "192.168.94.2", "192.168.94.77", "10.10.1.99", "10.10.1.20",
     "127.0.0.1", "224.0.0.1", "255.255.255.255", "0.0.0.0", "10.10.10.0", "10.10.10.255", "169.254.1.1"],
)
def test_two_layer_protection_blocks_unlisted_and_special_ips(ip: str) -> None:
    """A forgotten IP in a protected network or a special address must still be refused."""
    from soar.common.config import load_settings
    from soar.common.safety import block_target_violation

    assert block_target_violation(ip, load_settings("config/settings.yaml")) is not None


def test_only_unprotected_lab_ip_is_blockable() -> None:
    from soar.common.config import load_settings
    from soar.common.safety import block_target_violation

    s = load_settings("config/settings.yaml")
    assert block_target_violation("10.10.10.10", s) is None  # ATK
    assert block_target_violation("10.10.10.77", s) is None  # unlisted lab host is blockable
