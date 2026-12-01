"""Unit tests for IntegrationService (run_once, SQLite bundles, audit chain, run_forever)."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path

from fixtures.build import build_so_tree
from soar.common.audit import AuditLog, verify_chain
from soar.common.config import Settings
from soar.common.models import EvidenceBundle, NormalizedAlert
from soar.integration.adapter_a_file import FileEveZeekAdapter
from soar.integration.base import IAlertSource
from soar.integration.checkpoint import CheckpointStore
from soar.integration.dedup import DedupStore
from soar.integration.dlq import DeadLetterQueue
from soar.integration.evidence import EvidenceBuilder, verify_bundle
from soar.integration.pcap import NoPcapProvider
from soar.integration.service import IntegrationService
from soar.integration.transport import LocalFileTransport
from soar.integration.zeek_store import ZeekStore

_TEST_KEY = b"service-test-hmac-key-32-bytes!!"


def _make_settings(nsm_root: Path, work_dir: Path) -> Settings:
    return Settings(
        so_host="10.10.1.2",
        so_user="soar-reader",
        ssh_key_path=str(work_dir / "fake_key"),
        ssh_known_hosts_path=str(work_dir / "known_hosts"),
        eve_dir=str(nsm_root / "suricata"),
        eve_glob="eve-*.json",
        zeek_dir=str(nsm_root / "zeek" / "logs" / "current"),
        zeek_logs=["conn.log", "ftp.log", "http.log", "dns.log"],
        checkpoint_db=str(work_dir / "soar.db"),
        audit_path=str(work_dir / "audit.jsonl"),
        dlq_path=str(work_dir / "dlq.jsonl"),
        start_from="oldest",
        late_window_seconds=120,
        ftp_window_seconds=60,
        ftp_530_threshold=10,
        s0_window_seconds=10,
        s0_threshold=100,
        transport_max_retries=1,
        transport_retry_base_seconds=0.0,
        transport_retry_max_seconds=0.0,
    )


class _FailOnceSource(IAlertSource):
    """Wraps a real IAlertSource, raising RuntimeError on the first poll only."""

    def __init__(self, inner: IAlertSource) -> None:
        self._inner = inner
        self.calls = 0

    async def poll(self) -> list[NormalizedAlert]:
        self.calls += 1
        if self.calls == 1:
            raise RuntimeError("simulated transient failure")
        return await self._inner.poll()

    async def close(self) -> None:
        await self._inner.close()


async def test_service_run_once_persists_bundles_audits_and_enqueues(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    build_so_tree(nsm, base)

    settings = _make_settings(nsm, work)
    ckpt = CheckpointStore(settings.checkpoint_db)
    dedup = DedupStore(ckpt.conn)
    zeek_store = ZeekStore(ckpt.conn)
    dlq = DeadLetterQueue(settings.dlq_path)
    audit = AuditLog(settings.audit_path)
    adapter = FileEveZeekAdapter(settings, LocalFileTransport(), ckpt, dedup, zeek_store, dlq, audit)
    builder = EvidenceBuilder(settings, zeek_store, NoPcapProvider(), _TEST_KEY)
    queue: asyncio.Queue[EvidenceBundle] = asyncio.Queue()
    service = IntegrationService(adapter, builder, audit, queue)

    try:
        built = await service.run_once()
        assert len(built) == 4
        assert queue.qsize() == 4

        queued: list[EvidenceBundle] = []
        while not queue.empty():
            queued.append(queue.get_nowait())

        assert [b.bundle_id for b in queued] == [b.bundle_id for b in built]
        for bundle in queued:
            assert verify_bundle(bundle, _TEST_KEY) is True
            persisted = service.get_bundle(bundle.bundle_id)
            assert persisted is not None
            assert persisted.bundle_id == bundle.bundle_id
            assert verify_bundle(persisted, _TEST_KEY) is True

        rows = ckpt.conn.execute("SELECT bundle_id, alert_id, json, created_at FROM bundles").fetchall()
        assert len(rows) == 4

        audit_records = [
            json.loads(line)
            for line in Path(settings.audit_path).read_text(encoding="utf-8").splitlines()
        ]
        built_events = [r for r in audit_records if r["event"] == "bundle_built"]
        assert len(built_events) == 4
        for ev in built_events:
            assert {"bundle_id", "alert_id", "sha256", "item_count"} <= ev["data"].keys()
            assert ev["data"]["item_count"] >= 2

        ok, bad_seq, reason = verify_chain(settings.audit_path)
        assert (ok, bad_seq, reason) == (True, None, "ok")

        # Second run_once finds no new alerts and leaves checkpoints intact
        assert await service.run_once() == []
        assert queue.empty()
    finally:
        service.close()
        await adapter.close()
        ckpt.close()


async def test_service_run_forever_catches_errors_audits_and_keeps_checkpoint(tmp_path: Path) -> None:
    nsm = tmp_path / "nsm"
    work = tmp_path / "work"
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    build_so_tree(nsm, base)

    settings = _make_settings(nsm, work)
    ckpt = CheckpointStore(settings.checkpoint_db)
    dedup = DedupStore(ckpt.conn)
    zeek_store = ZeekStore(ckpt.conn)
    dlq = DeadLetterQueue(settings.dlq_path)
    audit = AuditLog(settings.audit_path)
    real_adapter = FileEveZeekAdapter(settings, LocalFileTransport(), ckpt, dedup, zeek_store, dlq, audit)
    flaky_source = _FailOnceSource(real_adapter)
    builder = EvidenceBuilder(settings, zeek_store, NoPcapProvider(), _TEST_KEY)
    queue: asyncio.Queue[EvidenceBundle] = asyncio.Queue()
    service = IntegrationService(flaky_source, builder, audit, queue)
    stop_event = asyncio.Event()

    async def _stop_after_bundles() -> None:
        while queue.qsize() < 4:
            await asyncio.sleep(0.01)
        stop_event.set()

    try:
        stopper = asyncio.create_task(_stop_after_bundles())
        await asyncio.wait_for(
            service.run_forever(interval=0.01, max_backoff=0.05, stop_event=stop_event),
            timeout=5.0,
        )
        await stopper

        assert flaky_source.calls >= 2
        assert queue.qsize() == 4
        assert ckpt.get("suricata:eve") is not None

        audit_records = [
            json.loads(line)
            for line in Path(settings.audit_path).read_text(encoding="utf-8").splitlines()
        ]
        err_events = [r for r in audit_records if r["event"] == "integration_service_error"]
        assert len(err_events) == 1
        assert "simulated transient failure" in err_events[0]["data"]["error"]

        ok, bad_seq, reason = verify_chain(settings.audit_path)
        assert (ok, bad_seq, reason) == (True, None, "ok")
    finally:
        service.close()
        await real_adapter.close()
        ckpt.close()
