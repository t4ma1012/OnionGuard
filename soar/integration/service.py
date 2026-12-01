"""Integration Service loop: poll source, build/persist/audit bundles, and enqueue."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

import structlog

from soar.common.audit import AuditLog
from soar.common.crypto import canonical_json
from soar.common.db import connect, transaction
from soar.common.models import EvidenceBundle
from soar.integration.base import IAlertSource
from soar.integration.evidence import EvidenceBuilder

_LOGGER = structlog.get_logger(__name__)

_BUNDLES_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS bundles (
    bundle_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    json TEXT NOT NULL,
    created_at TEXT NOT NULL
)
"""

_BUNDLES_ALERT_INDEX_SQL = "CREATE INDEX IF NOT EXISTS idx_bundles_alert_id ON bundles (alert_id)"


class IntegrationService:
    """Orchestrates alert polling, evidence bundle building, persistence, auditing, and queuing."""

    def __init__(
        self,
        source: IAlertSource,
        builder: EvidenceBuilder,
        audit: AuditLog,
        queue: asyncio.Queue[EvidenceBundle],
        db: str | Path | sqlite3.Connection | None = None,
    ) -> None:
        self._source = source
        self._builder = builder
        self._audit = audit
        self._queue = queue

        if isinstance(db, sqlite3.Connection):
            self._conn = db
            self._owns_conn = False
        elif db is not None:
            self._conn = connect(db)
            self._owns_conn = True
        else:
            existing_conn = getattr(getattr(builder, "_zeek_store", None), "_conn", None)
            if isinstance(existing_conn, sqlite3.Connection):
                self._conn = existing_conn
                self._owns_conn = False
            else:
                settings_db = getattr(getattr(builder, "_settings", None), "checkpoint_db", None)
                self._conn = connect(settings_db if settings_db is not None else ":memory:")
                self._owns_conn = True

        with transaction(self._conn):
            self._conn.execute(_BUNDLES_SCHEMA_SQL)
            self._conn.execute(_BUNDLES_ALERT_INDEX_SQL)

    def get_bundle(self, bundle_id: str) -> EvidenceBundle | None:
        """Load a persisted EvidenceBundle by *bundle_id*, or None if not found."""
        row = self._conn.execute(
            "SELECT json FROM bundles WHERE bundle_id = ?",
            (bundle_id,),
        ).fetchone()
        if row is None:
            return None
        return EvidenceBundle.model_validate_json(str(row["json"]))

    async def run_once(self) -> list[EvidenceBundle]:
        """Poll alerts once, build and persist EvidenceBundles, audit, and enqueue them."""
        alerts = await self._source.poll()
        built: list[EvidenceBundle] = []

        for alert in alerts:
            bundle = await self._builder.build(alert)
            bundle_json = canonical_json(bundle.model_dump(mode="json"))
            sha256_val = bundle.integrity.sha256_bundle if bundle.integrity is not None else ""

            with transaction(self._conn):
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO bundles (bundle_id, alert_id, json, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        bundle.bundle_id,
                        alert.internal_id,
                        bundle_json,
                        bundle.collected_at.isoformat(),
                    ),
                )

            self._audit.append(
                "bundle_built",
                {
                    "bundle_id": bundle.bundle_id,
                    "alert_id": alert.internal_id,
                    "sha256": sha256_val,
                    "item_count": len(bundle.evidence_items),
                },
            )
            await self._queue.put(bundle)
            built.append(bundle)

        return built

    async def run_forever(
        self,
        interval: float = 5.0,
        *,
        max_backoff: float = 60.0,
        stop_event: asyncio.Event | None = None,
    ) -> None:
        """Run integration polling continuously with error auditing and exponential backoff."""
        consecutive_errors = 0
        while stop_event is None or not stop_event.is_set():
            try:
                await self.run_once()
                consecutive_errors = 0
                wait_seconds = max(0.0, interval)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                consecutive_errors += 1
                base = max(interval, 0.05)
                wait_seconds = min(max_backoff, base * (2 ** (consecutive_errors - 1)))
                try:
                    self._audit.append(
                        "integration_service_error",
                        {
                            "error": str(exc),
                            "error_type": type(exc).__name__,
                            "consecutive_errors": consecutive_errors,
                            "backoff_seconds": wait_seconds,
                        },
                    )
                except Exception:
                    _LOGGER.warning("integration_service_audit_failed", error=str(exc))

            if stop_event is not None:
                if stop_event.is_set():
                    break
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=wait_seconds)
                    break
                except TimeoutError:
                    continue
            else:
                await asyncio.sleep(wait_seconds)

    def close(self) -> None:
        """Close the SQLite connection if owned by this service."""
        if self._owns_conn:
            self._conn.close()
