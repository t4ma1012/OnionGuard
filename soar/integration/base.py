"""Abstract alert source interface for SOAR integration adapters (§6.1)."""

from __future__ import annotations

from abc import ABC, abstractmethod

from soar.common.models import NormalizedAlert


class IAlertSource(ABC):
    """Abstract interface implemented by Integration Adapters (A, B, C)."""

    @abstractmethod
    async def poll(self) -> list[NormalizedAlert]:
        """Poll for new alerts since the last checkpoint and return normalized alerts."""

    @abstractmethod
    async def close(self) -> None:
        """Close transport and storage resources held by the alert source."""
