"""OpenAI-compatible Chat Completions API client over httpx."""

from __future__ import annotations

import os
import time
from typing import Any

import httpx

from soar.ai.llm.base import LLMResponse, LLMUnavailable


class OpenAICompatClient:
    """Async client calling ``{base_url}/chat/completions`` with JSON object output."""

    def __init__(
        self,
        base_url: str,
        model: str,
        api_key_env: str = "OPENAI_API_KEY",
        timeout: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._api_key_env = api_key_env
        self._timeout = timeout
        self._transport = transport

    async def complete(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int = 2000,
    ) -> LLMResponse:
        """Call ``/chat/completions``; raise ``LLMUnavailable`` on missing key or network/HTTP errors."""
        api_key = os.environ.get(self._api_key_env, "").strip()
        if not api_key:
            raise LLMUnavailable(f"Missing API key in environment variable {self._api_key_env}")

        url = f"{self._base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        payload: dict[str, Any] = {
            "model": self._model,
            "max_tokens": max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }

        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=self._timeout, transport=self._transport) as client:
                resp = await client.post(url, headers=headers, json=payload)
        except httpx.HTTPError as exc:
            raise LLMUnavailable(f"OpenAI-compatible request failed: {type(exc).__name__}") from exc
        latency_ms = (time.perf_counter() - start) * 1000.0

        if resp.status_code >= 400:
            raise LLMUnavailable(f"OpenAI-compatible HTTP error: status={resp.status_code}")

        try:
            data = resp.json()
        except ValueError as exc:
            raise LLMUnavailable("OpenAI-compatible response is not valid JSON") from exc

        if not isinstance(data, dict):
            raise LLMUnavailable("OpenAI-compatible response JSON must be an object")

        choices = data.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise LLMUnavailable("OpenAI-compatible response missing choices[0]")
        message = choices[0].get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise LLMUnavailable("OpenAI-compatible response missing choices[0].message.content")
        text = message["content"]

        usage = data.get("usage")
        input_tokens: int | None = None
        output_tokens: int | None = None
        if isinstance(usage, dict):
            raw_in = usage.get("prompt_tokens")
            raw_out = usage.get("completion_tokens")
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
