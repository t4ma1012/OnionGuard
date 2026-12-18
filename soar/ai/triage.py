"""AI triage pipeline: verify bundle -> prompt -> LLM -> validate (1 repair) -> audit.

Fallback to rule-based triage only when the LLM is unavailable (§12.2), also when that happens at the
repair. Two invalid LLM outputs are `triage_failed`; invalid output is never forwarded. Nothing here executes actions.
A first answer the provider itself rejected as invalid JSON gets the repair turn; if that fails too, the
rule-based fallback is used as before the repair existed (it used to go straight to the fallback).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from soar.ai.fallback_rules import rule_based_triage
from soar.ai.llm.base import LLMClient, LLMResponse, LLMUnavailable
from soar.ai.llm.openai_compat import LLMInvalidOutput
from soar.ai.prompt import build_prompt, build_repair_prompt
from soar.ai.validator import ValidationResult, validate_triage
from soar.common.audit import AuditLog
from soar.common.config import Settings
from soar.common.crypto import sha256_hex
from soar.common.models import EvidenceBundle, Triage
from soar.integration.evidence import verify_bundle
from soar.rag.store import KnowledgeBase

NO_KB_CONTEXT = "Không có ngữ cảnh KB: RAG không trả về tài liệu phù hợp"
PROVIDER_REJECTED = "provider rejected the output: not valid JSON (json_validate_failed)"


@dataclass
class TriageOutcome:
    status: Literal["ok", "fallback", "triage_failed"]
    triage: Triage | None
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    attempts: int = 0
    usage: list[dict[str, Any]] = field(default_factory=list)
    # Filled by code from the retrieved passages (not by the LLM): the KB context given for this answer.
    citations: list[dict[str, str]] = field(default_factory=list)


class TriageService:
    def __init__(
        self,
        llm: LLMClient,
        settings: Settings,
        audit: AuditLog,
        hmac_key: bytes,
        max_tokens: int = 2000,
        kb: KnowledgeBase | None = None,
    ) -> None:
        self.llm, self.settings, self.audit, self.kb = llm, settings, audit, kb
        self.hmac_key, self.max_tokens = hmac_key, max_tokens

    async def triage(self, bundle: EvidenceBundle, rag_chunks: list[dict[str, Any]] | None = None) -> TriageOutcome:
        if bundle.integrity is None or not verify_bundle(bundle, self.hmac_key):
            return self._finish(bundle, TriageOutcome("triage_failed", None, ["bundle integrity/HMAC check failed"]))

        if rag_chunks is None and self.kb is not None:
            rag_chunks = self._retrieve(bundle, self.kb)
        parts = build_prompt(bundle, rag_chunks, self.settings)
        kb_ids = frozenset(str(c.get("doc_id")) for c in rag_chunks or [])
        out = TriageOutcome("triage_failed", None)
        if parts.trimmed or parts.kb_dropped:
            out.warnings.append(
                f"prompt_trimmed: {len(parts.trimmed)} evidence item(s) thinned {list(parts.trimmed)}, "
                f"{parts.kb_dropped} KB passage(s) dropped (llm_prompt_budget_chars)"
            )
        user = parts.user
        rejected = False
        for attempt in (1, 2):  # first try + exactly one repair
            out.attempts = attempt
            try:
                resp = await self.llm.complete(parts.system, user, max_tokens=self.max_tokens)
            except LLMUnavailable as e:
                if isinstance(e, LLMInvalidOutput) and attempt == 1:
                    rejected = True
                    out.errors.append(f"attempt 1: {PROVIDER_REJECTED}")
                    out.usage.append({"provider_rejected": True, "output_sha256": sha256_hex(e.generation)})
                    user = parts.user + "\n\n" + build_repair_prompt(e.generation, [PROVIDER_REJECTED], parts.nonce)
                    continue
                return self._finish(bundle, self._late_fallback(bundle, rag_chunks, str(e), out))
            out.usage.append(_usage(resp))
            res = validate_triage(resp.text, bundle, self.settings, kb_ids)
            if res.ok:
                return self._finish(bundle, self._ok("ok", res, rag_chunks, out))
            out.errors += [f"attempt {attempt}: {e}" for e in res.errors]
            out.usage[-1]["output_sha256"] = sha256_hex(resp.text)
            user = parts.user + "\n\n" + build_repair_prompt(resp.text, res.errors, parts.nonce)
        if rejected:  # never worse than before the repair turn existed: rules, not silence
            fallback = self._late_fallback(bundle, rag_chunks, "repair after json_validate_failed failed", out)
            return self._finish(bundle, fallback)
        return self._finish(bundle, out)

    def _late_fallback(
        self, bundle: EvidenceBundle, rag_chunks: list[dict[str, Any]] | None, why: str, out: TriageOutcome
    ) -> TriageOutcome:
        fallback = self._fallback(bundle, rag_chunks, why)
        if out.attempts == 2:  # no repair to be had (e.g. quota): the alert still goes out, on rules alone
            fallback.attempts, fallback.usage = out.attempts, out.usage
            fallback.warnings += out.errors
        return fallback

    def _retrieve(self, bundle: EvidenceBundle, kb: KnowledgeBase) -> list[dict[str, Any]]:
        """Query from the deterministic rule-based reading of the bundle, never from LLM output."""
        hint = rule_based_triage(bundle, self.settings).attack_hypothesis
        query = f"{hint.mapped_usecase or ''} {hint.label} {bundle.alert.signature}"
        return [dict(c) for c in kb.answer(query, hint.label)]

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
        if not rag_chunks and NO_KB_CONTEXT not in res.triage.missing_information:
            res.triage.missing_information.append(NO_KB_CONTEXT)
        out.status, out.triage, out.errors = status, res.triage, []
        out.citations = [
            {k: str(c[k]) for k in ("doc_id", "source_url", "heading", "sha256") if k in c} for c in rag_chunks or []
        ]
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
                "kb_citations": [c.get("doc_id") for c in out.citations],
                "kb_backend": self.kb.info() if self.kb else None,  # which retrieval backend, and why (fallback)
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
