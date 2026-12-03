"""Signed UC02/UC05 Evidence Bundles built by the real pipeline from a synthetic /nsm tree.

Used by the safety tests and the evaluation runner. Everything here is fixture data, not lab data.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from fixtures.build import append_lines, build_lab_verified_tree
from soar.common.audit import AuditLog
from soar.common.compat import UTC
from soar.common.config import Settings, load_settings
from soar.common.models import EvidenceBundle
from soar.integration.adapter_a_file import FileEveZeekAdapter
from soar.integration.checkpoint import CheckpointStore
from soar.integration.dedup import DedupStore
from soar.integration.dlq import DeadLetterQueue
from soar.integration.evidence import EvidenceBuilder
from soar.integration.pcap import NoPcapProvider
from soar.integration.transport import LocalFileTransport
from soar.integration.zeek_store import ZeekStore

KEY = b"fixture-hmac-key-material"
BASE = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)


def _conn(i: int, ts: float, port: int, state: str) -> str:
    rec: dict[str, Any] = {
        "ts": ts, "uid": f"Cfix{port}{i:04d}", "id.orig_h": "10.10.10.10", "id.orig_p": 40000 + i,
        "id.resp_h": "10.10.10.20", "id.resp_p": port, "proto": "tcp", "conn_state": state,
    }
    return json.dumps(rec, separators=(",", ":"))


def settings_for(root: Path, work: Path) -> Settings:
    """The shipped configuration with every path redirected to temporary directories."""
    return load_settings("config/settings.yaml").model_copy(
        update={
            "eve_dir": str(root / "suricata"),
            "zeek_dir": str(root / "zeek" / "logs" / "current"),
            "zeek_archive_dir": str(root / "zeek" / "logs"),
            "checkpoint_db": str(work / "soar.db"),
            "audit_path": str(work / "audit.jsonl"),
            "dlq_path": str(work / "dlq.jsonl"),
            "zeek_delay_seconds": 0,
        }
    )


async def uc02_bundle(tmp: Path) -> tuple[Settings, EvidenceBundle]:
    """Lab-shaped sid 2002383 response alert (src = victim) with its 15 FTP connections."""
    root, work = tmp / "nsm", tmp / "work"
    work.mkdir(parents=True, exist_ok=True)
    build_lab_verified_tree(root, BASE)
    settings = settings_for(root, work)
    return settings, await _build(settings, lambda a: a.original_ref.sid_or_uid == "2002383")


async def uc05_bundle(tmp: Path, syns: int = 150) -> tuple[Settings, EvidenceBundle]:
    """Single-source S0 flood on port 80, detected by the Zeek heuristic (no Suricata alert)."""
    root, work = tmp / "nsm", tmp / "work"
    work.mkdir(parents=True, exist_ok=True)
    paths = build_lab_verified_tree(root, BASE)
    for eve in (root / "suricata").glob("eve-*"):
        eve.write_text("", encoding="utf-8")
    append_lines(
        paths["spool_conn_log"],
        [_conn(i, BASE.timestamp() + 20 + i * 0.02, 80, "S0") for i in range(syns)],
    )
    settings = settings_for(root, work)
    return settings, await _build(settings, lambda a: "conn_s0" in a.original_ref.sid_or_uid)


async def _build(settings: Settings, wanted: Any) -> EvidenceBundle:
    ckpt = CheckpointStore(settings.checkpoint_db)
    zeek = ZeekStore(ckpt.conn)
    adapter = FileEveZeekAdapter(
        settings, LocalFileTransport(), ckpt, DedupStore(ckpt.conn), zeek,
        DeadLetterQueue(settings.dlq_path), AuditLog(settings.audit_path),
        clock=lambda: BASE + timedelta(hours=1),
    )
    try:
        alerts = [*await adapter.poll(), *await adapter.poll()]
        alert = next(a for a in alerts if wanted(a))
        return await EvidenceBuilder(settings, zeek, NoPcapProvider(), KEY).build(alert)
    finally:
        await adapter.close()
        ckpt.close()
