"""Adapter C stub: Security Onion Connect API (Pro paid feature) adapter."""

from __future__ import annotations

from soar.common.config import Settings
from soar.common.models import NormalizedAlert
from soar.integration.base import IAlertSource


class ConnectApiAdapter(IAlertSource):
    """Adapter C stub for Security Onion Connect API (Pro paid enterprise feature).

    Security Onion Connect API uses OAuth 2.0 client credentials flow and requires
    a paid Security Onion Pro license; it is unavailable on Security Onion free.
    """

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings

    async def poll(self) -> list[NormalizedAlert]:
        """Raise NotImplementedError because Connect API requires Security Onion Pro."""
        # TODO(CONFIRM): endpoint REST, OAuth2 token URL và scope của Connect API khi có license SO Pro.
        raise NotImplementedError(
            "ConnectApiAdapter (Adapter C) is a stub; Connect API requires a paid Security Onion Pro license"
        )

    async def close(self) -> None:
        """No-op close for stub adapter."""
        return None
