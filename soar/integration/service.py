"""Integration Service loop: poll source, build/persist/audit bundles, and enqueue."""

from __future__ import annotations

import asyncio
import ipaddress
import sqlite3
from collections import Counter
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from pathlib import Path

import structlog

from soar.common.audit import AuditLog
from soar.common.compat import UTC
from soar.common.crypto import canonical_json
from soar.common.db import connect, transaction
from soar.common.models import EvidenceBundle, NormalizedAlert
from soar.integration.adapter_a_file import FileEveZeekAdapter
from soar.integration.base import IAlertSource
from soar.integration.evidence import EvidenceBuilder

_LOGGER = structlog.get_logger(__name__)

_BUNDLES_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS bundles (
    bundle_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    forwarded INTEGER NOT NULL DEFAULT 0
)
"""

_BUNDLES_ALERT_INDEX_SQL = "CREATE INDEX IF NOT EXISTS idx_bundles_alert_id ON bundles (alert_id)"
_BUNDLES_FORWARDED_INDEX_SQL = (
    "CREATE INDEX IF NOT EXISTS idx_bundles_forwarded ON bundles (forwarded, created_at)"
)

_PENDING_ALERTS_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS pending_alerts (
    alert_id TEXT PRIMARY KEY,
    ready_at REAL NOT NULL,
    alert_json TEXT NOT NULL,
    enqueued_at TEXT NOT NULL
)
"""

_PENDING_ALERTS_READY_INDEX_SQL = (
    "CREATE INDEX IF NOT EXISTS idx_pending_alerts_ready_at ON pending_alerts (ready_at)"
)


def _merge_key(alert: NormalizedAlert) -> tuple[str, ...]:
    """Equal keys mean "the same warning again": one rule, one attacker, one victim service."""
    # Zeek heuristics carry a per-event uid in sid_or_uid; their rule is the signature text.
    kind = alert.signature if alert.source == "zeek" else alert.original_ref.sid_or_uid
    who: tuple[str, ...]
    if alert.attacker_ip is not None and alert.victim_ip is not None:
        port = alert.victim_port if alert.victim_port is not None else alert.dst_port
        who = (str(alert.attacker_ip), str(alert.victim_ip), str(port))
    else:
        who = ("flow", alert.community_id or alert.internal_id)
    return (alert.source, kind, *who)


def _group(alerts: Sequence[NormalizedAlert], window: timedelta) -> list[list[NormalizedAlert]]:
    """Split into groups of equal key whose members are at most *window* after the group's first one."""
    groups: list[list[NormalizedAlert]] = []
    latest: dict[tuple[str, ...], list[NormalizedAlert]] = {}
    for alert in sorted(alerts, key=lambda a: a.event_time):
        key = _merge_key(alert)
        group = latest.get(key)
        if window and group is not None and alert.event_time - group[0].event_time <= window:
            group.append(alert)
        else:
            latest[key] = [alert]
            groups.append(latest[key])
    return groups


class IntegrationService:
    """Orchestrates alert polling, evidence bundle building, persistence, auditing, and queuing."""

    def __init__(
        self,
        source: IAlertSource,
        builder: EvidenceBuilder,
        audit: AuditLog,
        queue: asyncio.Queue[EvidenceBundle],
        db: str | Path | sqlite3.Connection | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._source = source
        self._builder = builder
        self._audit = audit
        self._queue = queue
        self._clock: Callable[[], datetime] = clock if clock is not None else lambda: datetime.now(UTC)
        self._zeek_delay_seconds = max(
            0,
            int(getattr(getattr(builder, "_settings", None), "zeek_delay_seconds", 0)),
        )
        cfg = getattr(builder, "_settings", None)
        self._noise = {r.sid: r.reason for r in getattr(cfg, "noise_suppress", [])}
        self._lab_net = ipaddress.ip_network(getattr(cfg, "lab_cidr", "10.10.10.0/24"))
        self.suppressed: Counter[int] = Counter()  # per-SID running count since start (audit has every one)
        self._merge_window = timedelta(
            seconds=int(getattr(getattr(builder, "_settings", None), "alert_merge_window_seconds", 0))
        )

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
            bundle_cols = {
                str(row["name"])
                for row in self._conn.execute("PRAGMA table_info(bundles)").fetchall()
            }
            if "forwarded" not in bundle_cols:
                self._conn.execute(
                    "ALTER TABLE bundles ADD COLUMN forwarded INTEGER NOT NULL DEFAULT 0"
                )
            self._conn.execute(_BUNDLES_ALERT_INDEX_SQL)
            self._conn.execute(_BUNDLES_FORWARDED_INDEX_SQL)
            self._conn.execute(_PENDING_ALERTS_SCHEMA_SQL)
            self._conn.execute(_PENDING_ALERTS_READY_INDEX_SQL)

        self._queued_bundle_ids: set[str] = set()
        self._reload_unforwarded_sync()
        # A file adapter sharing this database stores alerts in the transaction that marks them read.
        if isinstance(source, FileEveZeekAdapter) and source.db_conn is self._conn:
            source.on_commit = self._persist_pending

    def _persist_pending(self, alerts: Sequence[NormalizedAlert]) -> None:
        """Durably queue *alerts* (idempotent). The caller holds the transaction."""
        for alert in alerts:
            if self._noise_reason(alert) is not None:
                continue  # never queued; run_once audits it from the list poll() returns
            delay = 0 if alert.source == "zeek" else self._zeek_delay_seconds
            self._conn.execute(
                """
                INSERT OR IGNORE INTO pending_alerts (alert_id, ready_at, alert_json, enqueued_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    alert.internal_id,
                    alert.event_time.timestamp() + delay,
                    canonical_json(alert.model_dump(mode="json")),
                    self._clock().isoformat(),
                ),
            )

    def _reload_unforwarded_sync(self) -> int:
        rows = self._conn.execute(
            """
            SELECT bundle_id, json
            FROM bundles
            WHERE forwarded = 0
            ORDER BY created_at ASC, bundle_id ASC
            """
        ).fetchall()
        reloaded = 0
        for row in rows:
            bundle_id = str(row["bundle_id"])
            if bundle_id in self._queued_bundle_ids:
                continue
            bundle = EvidenceBundle.model_validate_json(str(row["json"]))
            try:
                self._queue.put_nowait(bundle)
            except asyncio.QueueFull:
                break
            self._queued_bundle_ids.add(bundle_id)
            reloaded += 1
        return reloaded

    async def _reload_unforwarded_async(self) -> None:
        rows = self._conn.execute(
            """
            SELECT bundle_id, json
            FROM bundles
            WHERE forwarded = 0
            ORDER BY created_at ASC, bundle_id ASC
            """
        ).fetchall()
        for row in rows:
            bundle_id = str(row["bundle_id"])
            if bundle_id in self._queued_bundle_ids:
                continue
            bundle = EvidenceBundle.model_validate_json(str(row["json"]))
            await self._queue.put(bundle)
            self._queued_bundle_ids.add(bundle_id)

    def _noise_reason(self, a: NormalizedAlert) -> str | None:
        """Why *a* is suppressed: exact Suricata SID with both ends inside the lab; else None."""
        sid = a.original_ref.sid_or_uid
        reason = self._noise.get(int(sid)) if a.source == "suricata" and sid.isdigit() else None
        return reason if a.src_ip in self._lab_net and a.dst_ip in self._lab_net else None

    def _drop_noise(self, alerts: list[NormalizedAlert]) -> list[NormalizedAlert]:
        """Exact-SID, lab-internal-only suppression before bundle/LLM/Telegram; every drop is audited."""
        kept: list[NormalizedAlert] = []
        for a in alerts:
            reason = self._noise_reason(a)
            if reason is None:
                kept.append(a)
                continue
            sid = a.original_ref.sid_or_uid
            self.suppressed[int(sid)] += 1
            self._audit.append(
                "alert_suppressed",
                {
                    "alert_id": a.internal_id, "sid": int(sid), "signature": a.signature, "reason": reason,
                    "src_ip": str(a.src_ip), "dst_ip": str(a.dst_ip), "dst_port": a.dst_port,
                    "count_for_sid": self.suppressed[int(sid)],
                },
            )
        return kept

    def mark_forwarded(self, bundle_id: str) -> bool:
        """Mark *bundle_id* as forwarded (forwarded=1) so it is not re-queued on restart."""
        with transaction(self._conn):
            cur = self._conn.execute(
                "UPDATE bundles SET forwarded = 1 WHERE bundle_id = ?",
                (bundle_id,),
            )
        self._queued_bundle_ids.discard(bundle_id)
        return cur.rowcount > 0

    def pending_count(self) -> int:
        """Return the number of alerts currently waiting in the durable pending_alerts queue."""
        row = self._conn.execute("SELECT COUNT(*) AS cnt FROM pending_alerts").fetchone()
        return int(row["cnt"]) if row is not None else 0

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
        """Poll alerts, defer non-Zeek until zeek_delay_seconds elapses, build bundles, and enqueue."""
        await self._reload_unforwarded_async()
        alerts = self._drop_noise(await self._source.poll())
        now_dt = self._clock()
        if now_dt.tzinfo is None or now_dt.utcoffset() is None:
            now_dt = now_dt.replace(tzinfo=UTC)
        else:
            now_dt = now_dt.astimezone(UTC)

        delay = timedelta(seconds=self._zeek_delay_seconds)
        if alerts:
            deferred: list[tuple[str, float]] = []
            with transaction(self._conn):
                for alert in alerts:
                    alert_delay = timedelta(0) if alert.source == "zeek" else delay
                    ready_dt = alert.event_time + alert_delay
                    ready_epoch = ready_dt.timestamp()
                    alert_json = canonical_json(alert.model_dump(mode="json"))
                    self._conn.execute(
                        """
                        INSERT OR IGNORE INTO pending_alerts (alert_id, ready_at, alert_json, enqueued_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (alert.internal_id, ready_epoch, alert_json, now_dt.isoformat()),
                    )
                    if now_dt < ready_dt:
                        deferred.append((alert.internal_id, ready_epoch))
            for alert_id, ready_epoch in deferred:
                self._audit.append(
                    "alert_deferred",
                    {
                        "alert_id": alert_id,
                        "ready_at": datetime.fromtimestamp(ready_epoch, tz=UTC).isoformat(),
                        "zeek_delay_seconds": self._zeek_delay_seconds,
                    },
                )

        # Also look one merge window ahead: those rows may belong to a group whose first alert is due.
        # shortcut: waiting rows are parsed again on every poll; store key and time columns if floods make it slow.
        rows = self._conn.execute(
            """
            SELECT alert_json, ready_at
            FROM pending_alerts
            WHERE ready_at <= ?
            ORDER BY ready_at ASC, alert_id ASC
            """,
            (now_dt.timestamp() + self._merge_window.total_seconds(),),
        ).fetchall()
        waiting: set[str] = set()
        alerts_waiting: list[NormalizedAlert] = []
        for row in rows:
            alert = NormalizedAlert.model_validate_json(str(row["alert_json"]))
            alert_delay = timedelta(0) if alert.source == "zeek" else delay
            if float(row["ready_at"]) > now_dt.timestamp() or now_dt < alert.event_time + alert_delay:
                waiting.add(alert.internal_id)
            alerts_waiting.append(alert)

        built: list[EvidenceBundle] = []
        for group in _group(alerts_waiting, self._merge_window):
            # A group is built once, when every member has had its Zeek delay (at most one window later).
            if any(a.internal_id in waiting for a in group):
                continue
            alert, repeats = group[0], group[1:]
            bundle = await self._builder.build(alert, repeats)
            bundle_json = canonical_json(bundle.model_dump(mode="json"))
            sha256_val = bundle.integrity.sha256_bundle if bundle.integrity is not None else ""

            with transaction(self._conn):
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO bundles (bundle_id, alert_id, json, created_at, forwarded)
                    VALUES (?, ?, ?, ?, 0)
                    """,
                    (
                        bundle.bundle_id,
                        alert.internal_id,
                        bundle_json,
                        bundle.collected_at.isoformat(),
                    ),
                )
                self._conn.executemany(
                    "DELETE FROM pending_alerts WHERE alert_id = ?",
                    [(a.internal_id,) for a in group],
                )

            record = {
                "bundle_id": bundle.bundle_id,
                "alert_id": alert.internal_id,
                "sha256": sha256_val,
                "item_count": len(bundle.evidence_items),
                "event_time": alert.event_time.isoformat(),  # for alert->Telegram latency (soar.evaluation ops)
            }
            if repeats:
                record["merged_alerts"] = len(group)
                record["merged_alert_ids"] = [a.internal_id for a in group[:100]]
            self._audit.append("bundle_built", record)
            await self._queue.put(bundle)
            self._queued_bundle_ids.add(bundle.bundle_id)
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
                except asyncio.TimeoutError:  # builtin TimeoutError only aliases it from 3.11
                    continue
            else:
                await asyncio.sleep(wait_seconds)

    def close(self) -> None:
        """Close the SQLite connection if owned by this service."""
        if self._owns_conn:
            self._conn.close()
