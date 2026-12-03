"""LLM selection from configuration and bounded retry on HTTP 429 (Gemini OpenAI-compatible endpoint)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from fixtures.scenarios import KEY, uc02_bundle
from soar.ai.fallback_rules import rule_based_triage
from soar.ai.llm.base import LLMUnavailable
from soar.ai.llm.factory import select_llm
from soar.ai.llm.openai_compat import OpenAICompatClient
from soar.ai.triage import TriageService
from soar.common.audit import AuditLog
from soar.common.config import Settings, load_settings

BASE = "https://generativelanguage.googleapis.com/v1beta/openai/"


def configured(**changes: Any) -> Settings:
    return load_settings("config/settings.yaml").model_copy(update={"llm_model": "some-model", **changes})


def test_shipped_settings_use_the_fake_until_the_model_is_filled_in() -> None:
    settings = load_settings("config/settings.yaml")
    assert settings.llm_base_url == BASE and settings.llm_api_key_env == "GEMINI_API_KEY"
    choice = select_llm(settings, lambda s, u: "{}", {"GEMINI_API_KEY": "k"})
    assert not choice.real and "llm_model" in choice.description


@pytest.mark.parametrize(
    ("changes", "env"),
    [
        ({}, {}),
        ({}, {"GEMINI_API_KEY": "  "}),
        ({}, {"OPENAI_API_KEY": "k"}),
        ({"llm_base_url": None}, {"GEMINI_API_KEY": "k"}),
        ({"llm_base_url": "http://example.invalid/v1"}, {"GEMINI_API_KEY": "k"}),
        ({"llm_provider": "fake"}, {"GEMINI_API_KEY": "k"}),
        ({"llm_model": ""}, {"GEMINI_API_KEY": "k"}),
    ],
)
def test_anything_missing_means_fake(changes: dict[str, Any], env: dict[str, str]) -> None:
    assert not select_llm(configured(**changes), lambda s, u: "{}", env).real


def test_complete_configuration_selects_the_real_client_without_leaking_the_key() -> None:
    choice = select_llm(configured(), lambda s, u: "{}", {"GEMINI_API_KEY": "sekret-value"})
    assert choice.real and isinstance(choice.client, OpenAICompatClient)
    assert "sekret-value" not in choice.description


def client(statuses: list[int], body: str, waits: list[float], retries: int = 3,
           headers: dict[str, str] | None = None) -> OpenAICompatClient:
    def handle(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == BASE + "chat/completions"
        status = statuses.pop(0)
        if status != 200:
            return httpx.Response(status, headers=headers or {})
        return httpx.Response(200, json={"choices": [{"message": {"content": body}}]})

    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    return OpenAICompatClient(BASE, "m", "GEMINI_API_KEY", transport=httpx.MockTransport(handle),
                              max_retries=retries, retry_base_seconds=2.0, retry_max_seconds=5.0, sleep=sleep)


@pytest.fixture(autouse=True)
def _key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")


async def test_429_is_retried_with_backoff() -> None:
    waits: list[float] = []
    assert (await client([429, 429, 429, 200], "ok", waits).complete("s", "u")).text == "ok"
    assert waits == [2.0, 4.0, 5.0]  # exponential, capped


@pytest.mark.parametrize(("header", "expected"), [("1", 1.0), ("3600", 5.0), ("soon", 2.0), ("nan", 5.0)])
async def test_retry_after_is_honoured_but_capped(header: str, expected: float) -> None:
    waits: list[float] = []
    await client([429, 200], "ok", waits, headers={"retry-after": header}).complete("s", "u")
    assert waits == [expected]


async def test_retries_are_bounded_and_other_errors_are_not_retried() -> None:
    waits: list[float] = []
    with pytest.raises(LLMUnavailable, match="429"):
        await client([429] * 3, "", waits, retries=2).complete("s", "u")
    assert len(waits) == 2
    with pytest.raises(LLMUnavailable, match="400"):
        await client([400], "", waits).complete("s", "u")
    assert len(waits) == 2


async def test_answer_after_a_retry_still_goes_through_the_validator(tmp_path: Path) -> None:
    settings, bundle = await uc02_bundle(tmp_path)
    audit = AuditLog(tmp_path / "a.jsonl")
    good = rule_based_triage(bundle, settings).model_dump_json()
    out = await TriageService(client([429, 200], good, []), settings, audit, KEY).triage(bundle)
    assert out.status == "ok"
    bad = await TriageService(client([429, 200, 200], "{}", []), settings, audit, KEY).triage(bundle)
    assert bad.status == "triage_failed" and bad.triage is None
    limited = await TriageService(client([429] * 4, "", []), settings, audit, KEY).triage(bundle)
    assert limited.status == "fallback"  # rate limit exhausted: rule-based, and says so
