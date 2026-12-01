"""Anthropic Messages API client over httpx (no SDK dependency)."""

from __future__ import annotations

import os
import time
from typing import Any

import httpx

from soar.ai.llm.base import LLMResponse, LLMUnavailable

# TODO(CONFIRM): model id cuối cùng
DEFAULT_ANTHROPIC_MODEL = "claude-sonnet-4-20250514"
_ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
_ANTHROPIC_VERSION = "2023-06-01"


class AnthropicClient:
    """Async client calling Anthropic ``/v1/messages`` via ``httpx.AsyncClient``."""

    def __init__(
        self,
        model: str = DEFAULT_ANTHROPIC_MODEL,
        api_key_env: str = "ANTHROPIC_API_KEY",
        timeout: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
        endpoint_url: str = _ANTHROPIC_URL,
    ) -> None:
        self._model = model
        self._api_key_env = api_key_env
        self._timeout = timeout
        self._transport = transport
        self._endpoint_url = endpoint_url

    async def complete(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int = 2000,
    ) -> LLMResponse:
        """Call Anthropic Messages API; raise ``LLMUnavailable`` on missing key or network/HTTP errors."""
        api_key = os.environ.get(self._api_key_env, "").strip()
        if not api_key:
            raise LLMUnavailable(f"Missing API key in environment variable {self._api_key_env}")

        headers = {
            "x-api-key": api_key,
            "anthropic-version": _ANTHROPIC_VERSION,
            "content-type": "application/json",
        }
        payload: dict[str, Any] = {
            "model": self._model,
            "max_tokens": max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }

        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=self._timeout, transport=self._transport) as client:
                resp = await client.post(self._endpoint_url, headers=headers, json=payload)
        except httpx.HTTPError as exc:
            raise LLMUnavailable(f"Anthropic request failed: {type(exc).__name__}") from exc
        latency_ms = (time.perf_counter() - start) * 1000.0

        if resp.status_code >= 400:
            raise LLMUnavailable(f"Anthropic HTTP error: status={resp.status_code}")

        try:
            data = resp.json()
        except ValueError as exc:
            raise LLMUnavailable("Anthropic response is not valid JSON") from exc

        if not isinstance(data, dict):
            raise LLMUnavailable("Anthropic response JSON must be an object")

        content = data.get("content")
        if not isinstance(content, list) or not content or not isinstance(content[0], dict):
            raise LLMUnavailable("Anthropic response missing content[0]")
        text = content[0].get("text")
        if not isinstance(text, str):
            raise LLMUnavailable("Anthropic response missing content[0].text")

        usage = data.get("usage")
        input_tokens: int | None = None
        output_tokens: int | None = None
        if isinstance(usage, dict):
            raw_in = usage.get("input_tokens")
            raw_out = usage.get("output_tokens")
            if isinstance(raw_in, int) and not isinstance(raw_in, bool):
                input_tokens = raw_in
            if isinstance(raw_out, int) and not isinstance(raw_out, bool):
                output_tokens = raw_out

        resp_model = data.get("model")
        model_name = resp_model if isinstance(resp_model, str) and resp_model else self._model
        return LLMResponse(
            text=text,
            model=model_name,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            latency_ms=latency_ms,
        )
