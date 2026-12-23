"""Pre-LLM noise suppression (exact SID, lab-internal only) and LLM quota/pacing, with negative controls."""

from __future__ import annotations

import asyncio
import json
from datetime import timedelta
from pathlib import Path

import httpx
import pytest

from soar.ai.llm.base import LLMOverloaded, LLMRateLimited
from soar.ai.llm.openai_compat import OpenAICompatClient
from soar.common.audit import AuditLog
from soar.common.config import NoiseRule
from soar.common.models import NormalizedAlert, OriginalRef
from soar.integration.adapter_a_file import FileEveZeekAdapter
from soar.integration.checkpoint import CheckpointStore
from soar.integration.dedup import DedupStore
from soar.integration.dlq import DeadLetterQueue
from soar.integration.evidence import EvidenceBuilder
from soar.integration.pcap import NoPcapProvider
from soar.integration.service import IntegrationService
from soar.integration.transport import LocalFileTransport
from soar.integration.zeek_store import ZeekStore
from tests.unit.test_alert_merge import BASE, KALI, VIC, Rig, alert
from tests.unit.test_service import _TEST_KEY, _make_settings

NOISE = [NoiseRule(sid=2034567, reason="curl"), NoiseRule(sid=2034635, reason="banner"),
         NoiseRule(sid=2034636, reason="banner")]


def _zeek(n: int, uid: str, src: str = KALI, dst: str = VIC) -> NormalizedAlert:
    return NormalizedAlert(
        internal_id=f"evt-z{n}", source="zeek", original_ref=OriginalRef(sid_or_uid=uid, index_or_file="conn.log"),
        event_time=BASE + timedelta(seconds=n), src_ip=src, dst_ip=dst, dst_port=21, protocol="tcp",
        signature="SOAR zeek-heuristic: x",
        attacker_ip=src, victim_ip=dst, victim_port=21, direction_basis="zeek_conn_orig_h",
    )


async def test_noise_suppressed_only_exact_sid_inside_lab_and_audited(tmp_path: Path) -> None:
    noisy = [alert(1, 0, sid="2034567"), alert(2, 1, sid="2034635"), alert(3, 2, sid="2034636"),
             alert(4, 3, sid="2034567")]
    # negative controls: every other UC pathway / look-alike must still reach the pipeline
    keep = [
        alert(10, 5, sid="2002383"),                                  # UC02 FTP brute-force
        alert(11, 6, sid="2018752"),                                  # UC07 .bin download from dotted quad
        alert(12, 7, sid="2034567", victim="8.8.8.8"),                # same SID but not lab-internal
        alert(13, 8, sid="2034568"),                                  # neighbouring SID
        _zeek(1, "heuristic:port_scan:C1"), _zeek(2, "heuristic:ftp_xfer:C2"), _zeek(3, "heuristic:http_sqli:C3"),
        _zeek(4, "heuristic:conn_s0:C4"), _zeek(5, "heuristic:http_post:C5"), _zeek(6, "heuristic:beacon:C6"),
        _zeek(7, "2034567"),                                          # a zeek-sourced alert is never matched by SID
    ]
    rig = Rig(tmp_path, [*noisy, *keep])
    rig.service._noise = {r.sid: r.reason for r in NOISE}
    await rig.at(1)
    sup = rig.events("alert_suppressed")
    assert [e["alert_id"] for e in sup] == ["evt-1", "evt-2", "evt-3", "evt-4"]
    assert [e["count_for_sid"] for e in sup if e["sid"] == 2034567] == [1, 2]
    assert sup[0]["reason"] == "curl" and sup[0]["src_ip"] == VIC and sup[0]["signature"]
    assert rig.service.pending_count() == len(keep)  # nothing else was dropped


async def test_noise_never_queued_through_the_real_adapter_sharing_the_db(tmp_path: Path) -> None:
    """Regression: on_commit stored noise in pending_alerts before it was filtered (the app.py wiring)."""
    nsm = tmp_path / "nsm"
    (nsm / "suricata").mkdir(parents=True)
    (nsm / "zeek" / "logs" / "current").mkdir(parents=True)
    lines = [
        {"timestamp": BASE.isoformat(), "event_type": "alert", "flow_id": i, "src_ip": KALI, "src_port": 40000 + i,
         "dest_ip": VIC, "dest_port": 80, "proto": "TCP",
         "alert": {"signature_id": sid, "signature": f"sig {sid}", "severity": 2}}
        for i, sid in enumerate((2034567, 2018752))
    ]
    (nsm / "suricata" / "eve-2026-12-03.json").write_text("".join(json.dumps(x) + "\n" for x in lines))
    settings = _make_settings(nsm, tmp_path / "work").model_copy(update={"noise_suppress": NOISE})
    ckpt = CheckpointStore(settings.checkpoint_db)
    zeek = ZeekStore(ckpt.conn)
    audit = AuditLog(settings.audit_path)
    adapter = FileEveZeekAdapter(settings, LocalFileTransport(), ckpt, DedupStore(ckpt.conn), zeek,
                                 DeadLetterQueue(settings.dlq_path), audit)
    service = IntegrationService(adapter, EvidenceBuilder(settings, zeek, NoPcapProvider(), _TEST_KEY), audit,
                                 asyncio.Queue(), db=ckpt.conn, clock=lambda: BASE + timedelta(seconds=600))
    try:
        [bundle] = await service.run_once()
        assert bundle.alert.original_ref.sid_or_uid == "2018752"
        assert service.pending_count() == 0 and service.suppressed == {2034567: 1}
    finally:
        await adapter.close()
        ckpt.close()


async def test_suppression_off_by_default(tmp_path: Path) -> None:
    rig = Rig(tmp_path, [alert(1, 0, sid="2034567")])
    await rig.at(1)
    assert rig.events("alert_suppressed") == [] and rig.service.pending_count() == 1


def _client(handler: httpx.MockTransport, now: list[float], sleeps: list[float], **kw: float) -> OpenAICompatClient:
    async def sleep(s: float) -> None:
        sleeps.append(s)
        now[0] += s

    return OpenAICompatClient("https://x/v1", "m", "K", transport=handler, sleep=sleep, clock=lambda: now[0], **kw)


def _ok() -> httpx.Response:
    return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}], "usage": {}})


async def test_429_pauses_for_retry_after_without_hammering(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("K", "k")
    calls, now, sleeps = [], [1000.0], []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(429, headers={"retry-after": "3600"}, text="TPD")

    c = _client(httpx.MockTransport(handler), now, sleeps, max_retries=3)
    with pytest.raises(LLMRateLimited):
        await c.complete("s", "u")
    assert len(calls) == 1 and sleeps == []  # 3600 s is beyond the retry cap: no wait, no second request
    for _ in range(5):  # a burst of alerts: no HTTP request at all, message says why
        with pytest.raises(LLMOverloaded, match="hết hạn mức"):
            await c.complete("s", "u")
    assert len(calls) == 1
    now[0] += 3601  # after Retry-After: exactly one probe
    with pytest.raises(LLMRateLimited):
        await c.complete("s", "u")
    assert len(calls) == 2


async def test_pacing_spaces_real_calls_and_unpaced_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("K", "k")
    now, sleeps = [0.0], []
    c = _client(httpx.MockTransport(lambda r: _ok()), now, sleeps, min_interval_seconds=60.0)
    for _ in range(3):
        await c.complete("s", "u")
    assert sleeps == [60.0, 60.0]  # first call immediate, then 60 s apart
    now2, sleeps2 = [0.0], []
    c2 = _client(httpx.MockTransport(lambda r: _ok()), now2, sleeps2)
    for _ in range(3):
        await c2.complete("s", "u")
    assert sleeps2 == []


def test_shipped_config_suppresses_only_the_recorded_noise() -> None:
    from soar.common.config import load_settings

    ids = {r.sid for r in load_settings("config/settings.yaml").noise_suppress}
    assert ids == {2034567, 2034635, 2034636}
    assert not ids & {2002383, 2018752}  # FTP brute-force and the UC07 .bin download stay actionable


async def test_telegram_message_states_whether_ai_or_rules(tmp_path: Path) -> None:
    from soar.ai.fallback_rules import rule_based_triage
    from soar.telegram import render

    rig = Rig(tmp_path, [alert(1, 0)])
    await rig.at(1)
    [bundle] = await rig.at(500)
    triage = rule_based_triage(bundle, rig.settings)
    assert "LUẬT dự phòng" in render.alert_message(bundle, triage, None)
    assert "rule-based FALLBACK" in render.alert_message(bundle, triage, None, lang="en")
    llm = triage.model_copy(update={"confidence": triage.confidence.model_copy(update={"note": ""})})
    assert "Nguồn phân tích: LLM" in render.alert_message(bundle, llm, None)
