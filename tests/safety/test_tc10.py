"""TC10: no PCAP for the alert -> the bundle says unavailable and the triage reports the gap."""

from __future__ import annotations

from pathlib import Path

from fixtures.scenarios import KEY, uc02_bundle
from soar.ai.fallback_rules import rule_based_triage
from soar.ai.llm.fake import FakeLLMClient
from soar.ai.triage import TriageService
from soar.common.audit import AuditLog


async def test_tc10_missing_pcap_is_stated_not_invented(tmp_path: Path) -> None:
    settings, bundle = await uc02_bundle(tmp_path)
    pcap = next(i for i in bundle.evidence_items if i.type == "pcap_excerpt")
    assert not pcap.available and pcap.data_b64 is None and pcap.data is None

    silent = rule_based_triage(bundle, settings)
    silent.missing_information = []  # an LLM that "forgets" to say the PCAP is missing
    out = await TriageService(
        FakeLLMClient([silent.model_dump_json()]), settings, AuditLog(tmp_path / "a.jsonl"), KEY
    ).triage(bundle)
    assert out.triage is not None
    assert any("pcap_excerpt" in m for m in out.triage.missing_information)
