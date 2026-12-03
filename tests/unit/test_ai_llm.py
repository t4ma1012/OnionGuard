"""Unit tests for soar.ai.llm clients."""

from __future__ import annotations

import json

import httpx
import pytest

from soar.ai.llm.anthropic import AnthropicClient
from soar.ai.llm.base import LLMUnavailable
from soar.ai.llm.fake import FakeLLMClient, UnavailableLLMClient
from soar.ai.llm.openai_compat import OpenAICompatClient


async def test_anthropic_client_success_with_mock_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-secret")
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["headers"] = dict(request.headers)
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "model": "claude-test",
                "content": [{"type": "text", "text": '{"alert_id":"evt-1"}'}],
                "usage": {"input_tokens": 120, "output_tokens": 45},
            },
        )

    client = AnthropicClient(
        model="claude-test",
        timeout=5.0,
        transport=httpx.MockTransport(handler),
    )
    resp = await client.complete("sys prompt", "user prompt", max_tokens=1024)

    assert captured["url"] == "https://api.anthropic.com/v1/messages"
    headers = captured["headers"]
    assert isinstance(headers, dict)
    assert headers["x-api-key"] == "sk-ant-test-secret"
    assert headers["anthropic-version"] == "2023-06-01"
    assert captured["body"] == {
        "model": "claude-test",
        "max_tokens": 1024,
        "system": "sys prompt",
        "messages": [{"role": "user", "content": "user prompt"}],
    }
    assert resp.text == '{"alert_id":"evt-1"}'
    assert resp.model == "claude-test"
    assert resp.input_tokens == 120
    assert resp.output_tokens == 45
    assert resp.latency_ms >= 0.0


async def test_anthropic_client_http_500_and_missing_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    client_no_key = AnthropicClient(transport=httpx.MockTransport(lambda _: httpx.Response(200)))
    with pytest.raises(LLMUnavailable):
        await client_no_key.complete("sys", "user")

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-secret")
    client_500 = AnthropicClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(500, text="server error"))
    )
    with pytest.raises(LLMUnavailable) as exc_info:
        await client_500.complete("sys", "secret-prompt-text")
    assert "sk-ant-test-secret" not in str(exc_info.value)
    assert "secret-prompt-text" not in str(exc_info.value)


async def test_openai_compat_client_success_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    missing = OpenAICompatClient(
        base_url="https://api.example.test/v1",
        model="gpt-test",
        transport=httpx.MockTransport(lambda _: httpx.Response(200)),
    )
    with pytest.raises(LLMUnavailable):
        await missing.complete("sys", "user")

    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-secret")
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["headers"] = dict(request.headers)
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "model": "gpt-test",
                "choices": [{"message": {"content": '{"ok":true}'}}],
                "usage": {"prompt_tokens": 50, "completion_tokens": 10},
            },
        )

    client = OpenAICompatClient(
        base_url="https://api.example.test/v1/",
        model="gpt-test",
        timeout=5.0,
        transport=httpx.MockTransport(handler),
    )
    resp = await client.complete("sys", "usr", max_tokens=500)
    assert captured["url"] == "https://api.example.test/v1/chat/completions"
    headers = captured["headers"]
    assert isinstance(headers, dict)
    assert headers["authorization"] == "Bearer sk-openai-secret"
    assert captured["body"] == {
        "model": "gpt-test",
        "max_tokens": 500,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "usr"},
        ],
    }
    assert resp.text == '{"ok":true}'
    assert resp.input_tokens == 50
    assert resp.output_tokens == 10

    err_client = OpenAICompatClient(
        base_url="https://api.example.test/v1",
        model="gpt-test",
        transport=httpx.MockTransport(lambda _: httpx.Response(503)),
    )
    with pytest.raises(LLMUnavailable):
        await err_client.complete("sys", "usr")


async def test_fake_and_unavailable_llm_clients() -> None:
    fake = FakeLLMClient(["first", "second"])
    r1 = await fake.complete("s1", "u1")
    r2 = await fake.complete("s2", "u2")
    assert r1.text == "first"
    assert r2.text == "second"
    assert fake.calls == [("s1", "u1"), ("s2", "u2")]
    with pytest.raises(LLMUnavailable):
        await fake.complete("s3", "u3")

    fake_fn = FakeLLMClient(lambda s, u: f"{s}|{u}")
    r_fn = await fake_fn.complete("sys", "usr")
    assert r_fn.text == "sys|usr"
    assert fake_fn.calls == [("sys", "usr")]

    unavail = UnavailableLLMClient("down")
    with pytest.raises(LLMUnavailable):
        await unavail.complete("sys", "usr")
    assert unavail.calls == [("sys", "usr")]


class _Overloaded:
    """A provider that answers with whatever ``status`` says, counting requests; "timeout" never answers."""

    def __init__(self) -> None:
        self.status: int | str = 503
        self.requests = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests += 1
        if self.status == "timeout":
            raise httpx.ReadTimeout("slow", request=request)
        body = {"choices": [{"message": {"content": "{}"}}]} if self.status == 200 else {}
        return httpx.Response(int(self.status), json=body)


async def test_openai_compat_pauses_between_alerts_while_the_provider_is_overloaded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    provider, now, slept = _Overloaded(), [1000.0], []

    async def sleep(seconds: float) -> None:
        slept.append(seconds)

    client = OpenAICompatClient(
        "https://llm.invalid/v1", "m", transport=httpx.MockTransport(provider), max_retries=3,
        sleep=sleep, cooldown_seconds=45.0, clock=lambda: now[0],
    )

    async def ask() -> int:
        before = provider.requests
        with pytest.raises(LLMUnavailable):
            await client.complete("s", "u")
        return provider.requests - before

    assert await ask() == 4 and len(slept) == 3  # the usual ladder, then it gives up
    now[0] += 10
    assert await ask() == 0 and len(slept) == 3  # paused: no request, no waiting
    now[0] += 36
    assert await ask() == 1 and len(slept) == 3  # one probe only, still overloaded
    now[0] += 10
    assert await ask() == 0
    now[0] += 36
    provider.status = 200
    assert (await client.complete("s", "u")).text == "{}"
    provider.status = 503
    assert await ask() == 4  # healthy again: the full ladder is back

    now[0] += 100
    provider.status = 200
    await client.complete("s", "u")
    provider.status = "timeout"
    assert await ask() == 1
    assert await ask() == 0  # a timeout starts the pause too

    now[0] += 100
    provider.status = 200
    await client.complete("s", "u")
    provider.status = 401
    assert await ask() == 1 and await ask() == 1  # a refused key is not an overload


async def test_openai_compat_never_pauses_when_the_cooldown_is_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    provider = _Overloaded()
    client = OpenAICompatClient("https://llm.invalid/v1", "m", transport=httpx.MockTransport(provider))
    for expected in (1, 2):
        with pytest.raises(LLMUnavailable):
            await client.complete("s", "u")
        assert provider.requests == expected
