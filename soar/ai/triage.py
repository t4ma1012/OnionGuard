"""AI triage pipeline: verify bundle -> prompt -> LLM -> validate (1 repair) -> audit.

Fallback to rule-based triage only when the LLM is unavailable (§12.2). Invalid LLM output
after one repair is `triage_failed` and is never forwarded. Nothing here executes actions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from soar.ai.fallback_rules import rule_based_triage
from soar.ai.llm.base import LLMClient, LLMResponse, LLMUnavailable
from soar.ai.prompt import build_prompt, build_repair_prompt
from soar.ai.validator import ValidationResult, validate_triage
from soar.common.audit import AuditLog
from soar.common.config import Settings
from soar.common.crypto import sha256_hex
from soar.common.models import EvidenceBundle, Triage
from soar.integration.evidence import verify_bundle

NO_KB_CONTEXT = "Không có ngữ cảnh KB: RAG không trả về tài liệu phù hợp"


@dataclass
class TriageOutcome:
    status: Literal["ok", "fallback", "triage_failed"]
    triage: Triage | None
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    attempts: int = 0
    usage: list[dict[str, Any]] = field(default_factory=list)


class TriageService:
    def __init__(
        self, llm: LLMClient, settings: Settings, audit: AuditLog, hmac_key: bytes, max_tokens: int = 2000
    ) -> None:
        self.llm, self.settings, self.audit = llm, settings, audit
        self.hmac_key, self.max_tokens = hmac_key, max_tokens

    async def triage(self, bundle: EvidenceBundle, rag_chunks: list[dict[str, Any]] | None = None) -> TriageOutcome:
        if bundle.integrity is None or not verify_bundle(bundle, self.hmac_key):
            return self._finish(bundle, TriageOutcome("triage_failed", None, ["bundle integrity/HMAC check failed"]))

        parts = build_prompt(bundle, rag_chunks, self.settings)
        out = TriageOutcome("triage_failed", None)
        user = parts.user
        for attempt in (1, 2):  # first try + exactly one repair
            out.attempts = attempt
            try:
                resp = await self.llm.complete(parts.system, user, max_tokens=self.max_tokens)
            except LLMUnavailable as e:
                if attempt == 2:
                    out.errors.append(f"LLM unavailable during repair: {e}")
                    return self._finish(bundle, out)
                return self._finish(bundle, self._fallback(bundle, rag_chunks, str(e)))
            out.usage.append(_usage(resp))
            res = validate_triage(resp.text, bundle, self.settings)
            if res.ok:
                return self._finish(bundle, self._ok("ok", res, rag_chunks, out))
            out.errors = [f"attempt {attempt}: {e}" for e in res.errors]
            out.usage[-1]["output_sha256"] = sha256_hex(resp.text)
            user = parts.user + "\n\n" + build_repair_prompt(resp.text, res.errors, parts.nonce)
        return self._finish(bundle, out)

    def _fallback(self, bundle: EvidenceBundle, rag_chunks: list[dict[str, Any]] | None, why: str) -> TriageOutcome:
        t = rule_based_triage(bundle, self.settings)
        res = validate_triage(t.model_dump_json(), bundle, self.settings)
        out = TriageOutcome("fallback", None, warnings=[f"llm_unavailable: {why}"])
        if not res.ok:  # rule-based output must pass the same gate
            out.status, out.errors = "triage_failed", res.errors
            return out
        return self._ok("fallback", res, rag_chunks, out)

    @staticmethod
    def _ok(
        status: Literal["ok", "fallback"],
        res: ValidationResult,
        rag_chunks: list[dict[str, Any]] | None,
        out: TriageOutcome,
    ) -> TriageOutcome:
        assert res.triage is not None
        if rag_chunks is not None and not rag_chunks and NO_KB_CONTEXT not in res.triage.missing_information:
            res.triage.missing_information.append(NO_KB_CONTEXT)
        out.status, out.triage, out.errors = status, res.triage, []
        out.warnings = [*out.warnings, *res.warnings]
        return out

    def _finish(self, bundle: EvidenceBundle, out: TriageOutcome) -> TriageOutcome:
        t = out.triage
        self.audit.append(
            "triage_failed" if out.status == "triage_failed" else f"triage_{out.status}",
            {
                "alert_id": bundle.alert.internal_id,
                "bundle_id": bundle.bundle_id,
                "label": t.attack_hypothesis.label if t else None,
                "action": t.recommended_response.action if t else None,
                "attempts": out.attempts,
                "errors": out.errors,
                "warnings": out.warnings,
                "usage": out.usage,
            },
        )
        return out


def _usage(resp: LLMResponse) -> dict[str, Any]:
    return {
        "model": resp.model,
        "input_tokens": resp.input_tokens,
        "output_tokens": resp.output_tokens,
        "latency_ms": resp.latency_ms,
    }
