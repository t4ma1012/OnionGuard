"""Pick the LLM backend from configuration. Anything missing means the offline fake, never an error."""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass

import httpx

from soar.ai.llm.anthropic import AnthropicClient
from soar.ai.llm.base import LLMClient
from soar.ai.llm.fake import FakeLLMClient
from soar.ai.llm.openai_compat import OpenAICompatClient
from soar.common.config import Settings


@dataclass(frozen=True)
class LLMChoice:
    client: LLMClient
    real: bool
    description: str  # safe to log and to show to the approver: no key, no URL credentials


def _why_fake(settings: Settings, env: Mapping[str, str], key_env: str) -> str | None:
    if settings.llm_provider not in ("openai_compat", "anthropic"):
        return f"llm_provider={settings.llm_provider!r}"
    if not settings.llm_model.strip() or settings.llm_model.startswith("TODO"):
        return "llm_model chưa được điền"
    if settings.llm_provider == "openai_compat" and not (settings.llm_base_url or "").startswith("https://"):
        return "llm_base_url phải là https://"
    if not env.get(key_env, "").strip():
        return f"thiếu biến môi trường {key_env}"
    return None


def select_llm(
    settings: Settings,
    fake: Callable[[str, str], str],
    env: Mapping[str, str] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> LLMChoice:
    """``fake`` answers for the offline client (normally the rule-based triage of the current bundle)."""
    env = os.environ if env is None else env
    default_env = "ANTHROPIC_API_KEY" if settings.llm_provider == "anthropic" else "OPENAI_API_KEY"
    key_env = settings.llm_api_key_env or default_env
    why = _why_fake(settings, env, key_env)
    if why is not None:
        return LLMChoice(FakeLLMClient(fake), False, f"FakeLLM ({why})")
    client: LLMClient
    if settings.llm_provider == "anthropic":
        client = AnthropicClient(settings.llm_model, key_env, settings.llm_timeout_seconds)
    else:
        client = OpenAICompatClient(
            str(settings.llm_base_url),
            settings.llm_model,
            key_env,
            settings.llm_timeout_seconds,
            transport=transport,
            max_retries=settings.llm_max_retries,
            retry_base_seconds=settings.llm_retry_base_seconds,
            retry_max_seconds=settings.llm_retry_max_seconds,
            cooldown_seconds=settings.llm_overload_cooldown_seconds,
            min_interval_seconds=settings.llm_min_interval_seconds,
        )
    return LLMChoice(client, True, f"{settings.llm_provider}:{settings.llm_model}")
