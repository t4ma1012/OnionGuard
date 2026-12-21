"""OpenAI-compatible Chat Completions API client over httpx."""

from __future__ import annotations

import asyncio
import os
import time
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import structlog

from soar.ai.llm.base import LLMOverloaded, LLMRateLimited, LLMResponse, LLMUnavailable
from soar.ai.redact import redact_text
from soar.ai.sanitize import cap, strip_control

_LOGGER = structlog.get_logger(__name__)
# 503 back-off as multiples of retry_base_seconds: with the default 2 s that is 2 s, 5 s, 15 s.
_OVERLOAD_STEPS = (1.0, 2.5, 7.5)
_MAX_QUOTA_PAUSE = 6 * 3600.0  # honour Retry-After (even a daily-quota one) but never sleep unboundedly


class LLMInvalidOutput(LLMUnavailable):
    """The provider refused its own answer as invalid JSON (Groq: HTTP 400 ``json_validate_failed``).

    ``generation`` is that answer, key-masked, redacted, control-stripped and capped: UNTRUSTED DATA,
    only ever shown back to the model inside the repair turn, never forwarded anywhere else.
    """

    def __init__(self, message: str, generation: str) -> None:
        super().__init__(message)
        self.generation = generation


def _failed_generation(resp: httpx.Response) -> str | None:
    """``error.failed_generation`` of a 400 ``json_validate_failed`` (seen from Groq, not in its docs)."""
    if resp.status_code != 400:
        return None
    try:
        err = resp.json().get("error")
    except (ValueError, AttributeError):
        return None
    if not isinstance(err, dict) or err.get("code") != "json_validate_failed":
        return None
    generation = err.get("failed_generation")
    return generation if isinstance(generation, str) else None


class OpenAICompatClient:
    """Async client calling ``{base_url}/chat/completions`` with JSON object output."""

    def __init__(
        self,
        base_url: str,
        model: str,
        api_key_env: str = "OPENAI_API_KEY",
        timeout: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
        max_retries: int = 0,
        retry_base_seconds: float = 2.0,
        retry_max_seconds: float = 30.0,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        cooldown_seconds: float = 0.0,
        clock: Callable[[], float] = time.monotonic,
        min_interval_seconds: float = 0.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._api_key_env = api_key_env
        self._timeout = timeout
        self._transport = transport
        self._max_retries = max_retries
        self._retry_base, self._retry_max = retry_base_seconds, retry_max_seconds
        self._sleep = sleep
        self._cooldown, self._clock = cooldown_seconds, clock
        self._min_interval = min_interval_seconds
        self._last_start = float("-inf")
        self._pace_lock = asyncio.Lock()
        self._quiet_why = "quá tải/quá hạn"
        self._quiet_until = 0.0  # non-zero: the last call gave up on an overload and none has succeeded since

    def _retry_after(self, resp: httpx.Response) -> float | None:
        """Seconds from ``Retry-After``, or None when absent or not a usable number."""
        try:
            wait = float(resp.headers.get("retry-after", ""))
        except ValueError:
            return None
        return max(wait, 0.0) if wait == wait else None  # NaN is unusable

    def _pause_quota(self, resp: httpx.Response) -> None:
        """A 429 we will not retry: stay quiet for the server's Retry-After (else the cooldown), never hammer."""
        wait = self._retry_after(resp)
        wait = min(wait if wait is not None else self._cooldown, _MAX_QUOTA_PAUSE)
        if wait > 0:
            self._quiet_until, self._quiet_why = self._clock() + wait, "hết hạn mức (Retry-After)"
            _LOGGER.warning("llm_quota_pause", model=self._model, seconds=wait)

    def _pause(self) -> None:
        """A call gave up on an overload: let the next alerts go by without waiting for the provider."""
        if self._cooldown > 0:
            self._quiet_until, self._quiet_why = self._clock() + self._cooldown, "quá tải/quá hạn"
            _LOGGER.warning("llm_cooldown", model=self._model, seconds=self._cooldown)

    def _wait(self, resp: httpx.Response, overloads: int, limits: int, retries: int) -> float | None:
        """How long to wait before asking again, or None to give up.

        503 (overloaded) backs off up to ``max_retries`` times. 429 (quota) is asked again at most
        once, and only when the server itself names a wait that fits inside the cap.
        """
        asked = self._retry_after(resp)
        if resp.status_code == 503 and overloads < retries:
            if asked is None:
                asked = self._retry_base * _OVERLOAD_STEPS[min(overloads, len(_OVERLOAD_STEPS) - 1)]
            return min(asked, self._retry_max)
        if resp.status_code == 429 and limits == 0 and retries > 0:
            return asked if asked is not None and asked <= self._retry_max else None
        return None

    @staticmethod
    def _error(resp: httpx.Response, api_key: str) -> LLMUnavailable:
        """Status plus the provider's own words: untrusted text, so key-masked, cleaned and capped."""
        body = cap(" ".join(strip_control(resp.text.replace(api_key, "***")).split()), 300)
        generation = _failed_generation(resp)
        if generation is not None:
            clean = cap(strip_control(redact_text(generation.replace(api_key, "***"))[0]), 4096)
            return LLMInvalidOutput(f"OpenAI-compatible HTTP error: status=400 json_validate_failed body={body}", clean)
        kind, what = {429: (LLMRateLimited, " hết hạn mức"), 503: (LLMOverloaded, " máy chủ quá tải")}.get(
            resp.status_code, (LLMUnavailable, "")
        )
        return kind(f"OpenAI-compatible HTTP error: status={resp.status_code}{what} body={body}")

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

        left = self._quiet_until - self._clock()
        if left > 0:
            raise LLMOverloaded(f"tạm nghỉ gọi LLM sau lỗi {self._quiet_why}, thử lại sau {left:.0f} s")
        if self._min_interval > 0:  # pacing: real calls start at least min_interval apart (free-tier TPM)
            async with self._pace_lock:
                gap = self._last_start + self._min_interval - self._clock()
                if gap > 0:
                    await self._sleep(gap)
                self._last_start = self._clock()
        retries = 0 if self._quiet_until else self._max_retries  # right after a pause: one probe, no ladder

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
                overloads = limits = 0
                while True:
                    resp = await client.post(url, headers=headers, json=payload)
                    wait = self._wait(resp, overloads, limits, retries)
                    if wait is None:
                        break
                    limited = resp.status_code == 429
                    limits += limited
                    overloads += not limited
                    _LOGGER.warning(
                        "llm_rate_limited" if limited else "llm_overloaded",
                        status=resp.status_code, model=self._model, wait_seconds=wait,
                    )
                    await self._sleep(wait)
        except httpx.HTTPError as exc:
            if isinstance(exc, httpx.TimeoutException):
                self._pause()
            raise LLMUnavailable(f"OpenAI-compatible request failed: {type(exc).__name__}") from exc
        latency_ms = (time.perf_counter() - start) * 1000.0

        if resp.status_code == 503:
            self._pause()
        elif resp.status_code == 429:
            self._pause_quota(resp)
        if resp.status_code >= 400:
            raise self._error(resp, api_key)
        self._quiet_until = 0.0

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
