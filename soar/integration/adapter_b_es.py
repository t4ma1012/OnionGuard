"""Adapter B stub: internal Elasticsearch query adapter for Security Onion."""

from __future__ import annotations

from soar.common.config import Settings
from soar.common.models import NormalizedAlert
from soar.integration.base import IAlertSource


class ElasticQueryAdapter(IAlertSource):
    """Adapter B stub querying Security Onion's internal Elasticsearch (not used by Adapter A).

    Security Onion free indexes Suricata/Zeek events into internal Elasticsearch,
    requiring separate ES authentication and schema isolation because internal
    indices/fields are not an externally supported API and may change across builds.
    """

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings

    async def poll(self) -> list[NormalizedAlert]:
        """Raise NotImplementedError until ES endpoint, indices, and auth are verified."""
        # TODO(CONFIRM): endpoint Elasticsearch, index pattern và xác thực riêng trên SO build thực tế.
        raise NotImplementedError(
            "ElasticQueryAdapter (Adapter B) is a stub; verify SO Elasticsearch endpoint and auth first"
        )

    async def close(self) -> None:
        """No-op close for stub adapter."""
        return None
