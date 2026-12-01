"""Base LLM client protocol, response dataclass, and availability exception."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable


class LLMUnavailable(Exception):
    """Raised when an LLM backend cannot be reached, lacks credentials, or errors."""


@dataclass(frozen=True)
class LLMResponse:
    """Normalized response returned by an LLMClient implementation."""

    text: str
    model: str
    input_tokens: int | None = None
    output_tokens: int | None = None
    latency_ms: float = 0.0


@runtime_checkable
class LLMClient(Protocol):
    """Async interface implemented by all LLM providers and test doubles."""

    async def complete(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int = 2000,
    ) -> LLMResponse:
        """Complete a prompt using *system* and *user* messages."""
        ...
