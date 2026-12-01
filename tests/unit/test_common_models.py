"""Unit tests for soar.common.models."""

from __future__ import annotations

from datetime import datetime
from ipaddress import IPv4Address

import pytest
from pydantic import ValidationError

from soar.common.compat import UTC
from soar.common.models import (
    ActionParamsSchema,
    ActionRecord,
    ActionState,
    AttackHypothesis,
    Confidence,
    Correlation,
    EvidenceBundle,
    EvidenceItem,
    Integrity,
    MitreAttack,
    NormalizedAlert,
    OriginalRef,
    Policy,
    PolicyConstraints,
    PolicyMatch,
    Predicate,
    Provenance,
    RecommendedResponse,
    Severity,
    Triage,
    TriageEvidence,
)


def _sample_alert() -> NormalizedAlert:
    return NormalizedAlert(
        source="zeek",
        original_ref=OriginalRef(sid_or_uid="C12345", index_or_file="ftp.log"),
        event_time=datetime(2026, 11, 8, 6, 59, 50, tzinfo=UTC),
        ingest_time=datetime(2026, 11, 8, 7, 0, 0, tzinfo=UTC),
        src_ip="10.10.10.10",
        dst_ip="10.10.10.20",
        src_port=44444,
        dst_port=21,
        protocol="tcp",
        signature="Zeek FTP 530 burst",
        severity_raw="medium",
        related_logs=["ftp.log:C12345", "conn.log:C12345"],
        pcap_ref=None,
        raw_excerpt="USER admin -> 530",
        community_id="1:abc",
        flow_id="f1",
    )


def test_normalized_alert_validation_and_extra_forbidden() -> None:
    alert = _sample_alert()
    assert alert.src_ip == IPv4Address("10.10.10.10")
    assert alert.internal_id.startswith("evt-")

    with pytest.raises(ValidationError):
        NormalizedAlert(
            source="zeek",
            original_ref=OriginalRef(sid_or_uid="C1", index_or_file="ftp.log"),
            event_time=datetime(2026, 11, 8, 6, 59, 50),  # naive datetime rejected
            src_ip="10.10.10.10",
            dst_ip="10.10.10.20",
            protocol="tcp",
            signature="sig",
        )

    with pytest.raises(ValidationError):
        NormalizedAlert(
            source="zeek",
            original_ref=OriginalRef(sid_or_uid="C1", index_or_file="ftp.log"),
            event_time=datetime(2026, 11, 8, 6, 59, 50, tzinfo=UTC),
            src_ip="10.10.10.10",
            dst_ip="10.10.10.20",
            protocol="tcp",
            signature="sig",
            raw_excerpt="x" * 4097,
        )

    with pytest.raises(ValidationError):
        NormalizedAlert.model_validate({**alert.model_dump(), "unexpected": 1})


def test_evidence_bundle_and_extra_forbidden() -> None:
    alert = _sample_alert()
    item = EvidenceItem(
        item_id="ev-bundle-1#item0",
        type="zeek_ftp_log",
        data=[{"reply_code": 530}],
        count_total=48,
        truncated=True,
        provenance=Provenance(source="zeek", path="/nsm/zeek/logs/current/ftp.log", adapter="A"),
    )
    bundle = EvidenceBundle(
        bundle_id="ev-bundle-1",
        alert=alert,
        evidence_items=[item],
        correlation=Correlation(level="partial", key="10.10.10.10->10.10.10.20:21"),
        integrity=Integrity(sha256_bundle="a" * 64, hmac_sha256="b" * 64),
    )
    assert bundle.evidence_items[0].item_id == "ev-bundle-1#item0"

    with pytest.raises(ValidationError):
        EvidenceItem.model_validate({**item.model_dump(), "extra_field": True})


def test_triage_defaults_action_none_and_forbids_extra() -> None:
    triage = Triage(
        alert_id="evt-1",
        summary="Multiple failed FTP logins from 10.10.10.10",
        attack_hypothesis=AttackHypothesis(
            label="brute-force-ftp",
            mapped_usecase="UC02",
            rationale="48 FTP 530 responses in ftp.log",
            mitre_attack=MitreAttack(technique_id="T1110", basis="ev-bundle-1#item0", included=True),
        ),
        evidence_refs=["ev-bundle-1#item0"],
        severity=Severity(level="medium", basis="48 failed FTP attempts"),
        evidence=[TriageEvidence(field="dst_port", value="21", source="normalized_alert")],
        related_network_context="conn.log shows 50 sessions to port 21",
        missing_information=["No PCAP available"],
        confidence=Confidence(score=0.72, calibrated=False, note="LLM estimate"),
        recommended_investigation=["Inspect VIC auth logs"],
    )
    assert triage.recommended_response.action == "none"
    assert triage.recommended_response.requires_human_approval is True
    assert triage.human_approval_required is True
    assert RecommendedResponse().action == "none"

    with pytest.raises(ValidationError):
        Triage.model_validate({**triage.model_dump(), "auto_approve": True})


def test_policy_model_and_constraints() -> None:
    policy = Policy(
        policy_id="PCY-CONTAIN-FTP-BRUTE",
        match=PolicyMatch(
            attack_label="brute-force-ftp",
            min_evidence=[
                Predicate(
                    field="zeek.ftp.reply_code",
                    operator="count_eq_ge",
                    match_value=530,
                    value=20,
                    time_window_seconds=60,
                    evidence_source="ev_bundle.evidence_items[zeek_ftp_log]",
                )
            ],
        ),
        allow_action="endpoint_contain_ip",
        action_params_schema=ActionParamsSchema(
            target_host_id="string",
            management_ip="ip",
            lab_ip="ip",
            block_src_ip="ip",
            enforce_interface="lab",
        ),
        constraints=PolicyConstraints(
            block_scope=["10.10.10.0/24"],
            protected_networks=["10.10.1.0/24"],
            max_action_duration_minutes=30,
            approval_required=True,
            approver_min_role="senior_analyst",
        ),
        rollback="auto_unblock_on_expiry",
    )
    assert policy.constraints.max_action_duration_minutes == 30

    with pytest.raises(ValidationError):
        PolicyConstraints(
            block_scope=["10.10.10.0/24"],
            protected_networks=["10.10.1.0/24"],
            max_action_duration_minutes=45,
            approval_required=True,
            approver_min_role="senior_analyst",
        )


def test_action_record_rejects_block_src_eq_mgmt_and_sets_rule_ref() -> None:
    rec = ActionRecord(
        action_id="ACT-20261108-0001",
        target_host_id="VIC",
        management_ip="10.10.1.20",
        lab_ip="10.10.10.20",
        block_src_ip="10.10.10.10",
        enforce_interface="lab",
        evidence_bundle_id="ev-bundle-1",
    )
    assert rec.rule_ref == "SOAR-ACT-20261108-0001"
    assert rec.state == ActionState.PENDING

    with pytest.raises(ValidationError, match="block_src_ip must not equal management_ip"):
        ActionRecord(
            action_id="ACT-20261108-0002",
            target_host_id="VIC",
            management_ip="10.10.1.20",
            lab_ip="10.10.10.20",
            block_src_ip="10.10.1.20",
            enforce_interface="lab",
            evidence_bundle_id="ev-bundle-1",
        )

    with pytest.raises(ValidationError):
        ActionRecord.model_validate({**rec.model_dump(), "extra_col": "nope"})


def test_action_record_rejects_block_src_eq_lab_ip() -> None:
    import pytest
    from pydantic import ValidationError

    from soar.common.models import ActionRecord

    with pytest.raises(ValidationError):
        ActionRecord(action_id="A1", target_host_id="VIC", management_ip="10.10.1.20", lab_ip="10.10.10.20",
                     block_src_ip="10.10.10.20", evidence_bundle_id="ev-bundle-x")


def test_fromisoformat_accepts_formats_python_310_rejects() -> None:
    """Suricata uses '+0000', Zeek/others 'Z'; Python 3.10's datetime.fromisoformat rejects both."""
    from soar.common.compat import UTC, fromisoformat

    expected = [
        ("2026-12-01T10:00:05+0000", 0),
        ("2026-12-01T10:00:05Z", 0),
        ("2026-12-01T10:00:05.123+00:00", 123000),
        ("2026-12-01T10:00:05.1234567Z", 123456),
        ("2026-12-01T17:00:05.5+0700", 500000),
    ]
    for text, micro in expected:
        dt = fromisoformat(text)
        assert dt.microsecond == micro and dt.utcoffset() is not None
        assert dt.astimezone(UTC).hour == 10
