"""LLM selection from configuration; 503 (overload) backs off, 429 (quota) is not hammered."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from fixtures.scenarios import KEY, uc02_bundle
from soar.ai.fallback_rules import rule_based_triage
from soar.ai.llm.base import LLMOverloaded, LLMRateLimited, LLMUnavailable
from soar.ai.llm.factory import select_llm
from soar.ai.llm.openai_compat import OpenAICompatClient
from soar.ai.triage import TriageService
from soar.common.audit import AuditLog
from soar.common.config import Settings, load_settings

BASE = "https://generativelanguage.googleapis.com/v1beta/openai/"


def configured(**changes: Any) -> Settings:
    return load_settings("config/settings.yaml").model_copy(update={"llm_model": "some-model", **changes})


def test_shipped_settings_and_the_fake_while_the_model_is_not_filled_in() -> None:
    settings = load_settings("config/settings.yaml")
    assert settings.llm_base_url == BASE and settings.llm_api_key_env == "GEMINI_API_KEY"
    assert settings.llm_model == "gemini-3.5-flash-lite"
    assert settings.llm_overload_cooldown_seconds == 45 and settings.alert_merge_window_seconds == 120
    settings = settings.model_copy(update={"llm_model": "TODO(CONFIRM)"})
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
           headers: dict[str, str] | None = None, cap: float = 30.0) -> OpenAICompatClient:
    def handle(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == BASE + "chat/completions"
        status = statuses.pop(0)
        if status != 200:
            return httpx.Response(status, headers=headers or {}, text=f"upstream says no\x1b[31m test-key {'x' * 900}")
        return httpx.Response(200, json={"choices": [{"message": {"content": body}}]})

    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    return OpenAICompatClient(BASE, "m", "GEMINI_API_KEY", transport=httpx.MockTransport(handle),
                              max_retries=retries, retry_base_seconds=2.0, retry_max_seconds=cap, sleep=sleep)


@pytest.fixture(autouse=True)
def _key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")


async def test_503_backs_off_2_5_15_seconds() -> None:
    waits: list[float] = []
    assert (await client([503, 503, 503, 200], "ok", waits).complete("s", "u")).text == "ok"
    assert waits == [2.0, 5.0, 15.0]


@pytest.mark.parametrize(("header", "expected"), [("1", 1.0), ("3600", 30.0), ("soon", 2.0), ("nan", 2.0)])
async def test_503_retry_after_is_honoured_but_capped(header: str, expected: float) -> None:
    waits: list[float] = []
    await client([503, 200], "ok", waits, headers={"retry-after": header}).complete("s", "u")
    assert waits == [expected]


async def test_429_without_a_named_wait_is_not_retried() -> None:
    waits: list[float] = []
    for header in ({}, {"retry-after": "3600"}, {"retry-after": "nan"}):
        with pytest.raises(LLMRateLimited, match="429 hết hạn mức"):
            await client([429], "", waits, headers=header).complete("s", "u")
    assert waits == []


async def test_429_with_a_short_wait_is_retried_exactly_once() -> None:
    waits: list[float] = []
    short = {"retry-after": "7"}
    assert (await client([429, 200], "ok", waits, headers=short).complete("s", "u")).text == "ok"
    with pytest.raises(LLMRateLimited):
        await client([429, 429], "", waits, headers=short).complete("s", "u")
    assert waits == [7.0, 7.0]


async def test_retries_are_bounded_and_the_error_text_is_safe_to_log() -> None:
    waits: list[float] = []
    with pytest.raises(LLMOverloaded, match="503 máy chủ quá tải") as overloaded:
        await client([503] * 3, "", waits, retries=2).complete("s", "u")
    message = str(overloaded.value)
    assert len(waits) == 2 and "upstream says no" in message
    assert "test-key" not in message and "\x1b" not in message and len(message) < 450
    with pytest.raises(LLMUnavailable, match="status=400") as other:
        await client([400], "", waits).complete("s", "u")
    assert not isinstance(other.value, (LLMOverloaded, LLMRateLimited)) and len(waits) == 2


async def test_answer_after_a_retry_still_goes_through_the_validator(tmp_path: Path) -> None:
    settings, bundle = await uc02_bundle(tmp_path)
    audit = AuditLog(tmp_path / "a.jsonl")
    good = rule_based_triage(bundle, settings).model_dump_json()
    out = await TriageService(client([503, 200], good, []), settings, audit, KEY).triage(bundle)
    assert out.status == "ok"
    bad = await TriageService(client([503, 200, 200], "{}", []), settings, audit, KEY).triage(bundle)
    assert bad.status == "triage_failed" and bad.triage is None
    limited = await TriageService(client([429], "", []), settings, audit, KEY).triage(bundle)
    assert limited.status == "fallback" and "429 hết hạn mức" in limited.warnings[0]
