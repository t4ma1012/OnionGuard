"""Deterministic fake and unavailable LLM clients for offline tests and demos."""

from __future__ import annotations

from collections.abc import Callable, Sequence

from soar.ai.llm.base import LLMResponse, LLMUnavailable


class FakeLLMClient:
    """Deterministic LLMClient returning scripted responses or invoking a callback."""

    def __init__(
        self,
        responses: Sequence[str] | Callable[[str, str], str],
        model: str = "fake-llm",
    ) -> None:
        self._fn: Callable[[str, str], str] | None = responses if callable(responses) else None
        self._responses: list[str] = [] if callable(responses) else list(responses)
        self._index = 0
        self._model = model
        self.calls: list[tuple[str, str]] = []

    async def complete(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int = 2000,
    ) -> LLMResponse:
        """Record ``(system, user)`` and return the next scripted response."""
        _ = max_tokens
        self.calls.append((system, user))
        if self._fn is not None:
            text = self._fn(system, user)
            return LLMResponse(
                text=text,
                model=self._model,
                input_tokens=0,
                output_tokens=0,
                latency_ms=0.0,
            )
        if self._index >= len(self._responses):
            raise LLMUnavailable("FakeLLMClient exhausted all scripted responses")
        text = self._responses[self._index]
        self._index += 1
        return LLMResponse(
            text=text,
            model=self._model,
            input_tokens=0,
            output_tokens=0,
            latency_ms=0.0,
        )


class UnavailableLLMClient:
    """LLMClient stub that always raises ``LLMUnavailable`` (for fallback testing)."""

    def __init__(self, reason: str = "LLM client unavailable") -> None:
        self._reason = reason
        self.calls: list[tuple[str, str]] = []

    async def complete(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int = 2000,
    ) -> LLMResponse:
        """Record the call and immediately raise ``LLMUnavailable``."""
        _ = max_tokens
        self.calls.append((system, user))
        raise LLMUnavailable(self._reason)
