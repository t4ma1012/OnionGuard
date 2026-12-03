"""Read-only run of Phase 2+3 against the real SO: read logs -> bundle -> triage (FakeLLM) -> print.

    python -m soar.cli_readonly --config config/settings.yaml [--once] [--no-delay] [--local]

No token or Internet needed. Nothing is executed or enforced: this module does not import any
response/executor code; a proposed containment is only printed. The LLM comes from the settings;
without a model and key it is the FakeLLM, which answers with the rule-based triage but still goes
through the real prompt builder and validator.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import date
from pathlib import Path

from soar.ai.fallback_rules import rule_based_triage
from soar.ai.llm.factory import select_llm
from soar.ai.triage import TriageService
from soar.common.audit import AuditLog
from soar.common.config import load_settings
from soar.common.crypto import load_hmac_key
from soar.common.logging import setup_logging
from soar.common.models import EvidenceBundle
from soar.integration.adapter_a_file import FileEveZeekAdapter
from soar.integration.checkpoint import CheckpointStore
from soar.integration.dedup import DedupStore
from soar.integration.dlq import DeadLetterQueue
from soar.integration.evidence import EvidenceBuilder
from soar.integration.pcap import NoPcapProvider
from soar.integration.service import IntegrationService
from soar.integration.transport import LocalFileTransport, SshSftpTransport
from soar.integration.zeek_store import ZeekStore


async def run(args: argparse.Namespace) -> int:
    settings = load_settings(args.config)
    if args.no_delay:
        settings = settings.model_copy(update={"zeek_delay_seconds": 0})
    setup_logging("INFO")
    key = load_hmac_key()  # fail-closed: SOAR_HMAC_KEY_FILE (0600) required
    for p in (settings.checkpoint_db, settings.audit_path, settings.dlq_path):
        Path(p).parent.mkdir(parents=True, exist_ok=True)

    transport = (
        LocalFileTransport()
        if args.local
        else SshSftpTransport(
            host=settings.so_host,
            username=settings.so_user,
            client_keys=settings.ssh_key_path,
            known_hosts=settings.ssh_known_hosts_path,
        )
    )
    ckpt = CheckpointStore(settings.checkpoint_db)
    zeek = ZeekStore(ckpt.conn)
    audit = AuditLog(settings.audit_path)
    adapter = FileEveZeekAdapter(
        settings,
        transport,
        ckpt,
        DedupStore(ckpt.conn),
        zeek,
        DeadLetterQueue(settings.dlq_path),
        audit,
        backfill_since=args.backfill_since,
    )
    queue: asyncio.Queue[EvidenceBundle] = asyncio.Queue()
    service = IntegrationService(
        adapter, EvidenceBuilder(settings, zeek, NoPcapProvider(), key), audit, queue, db=ckpt.conn
    )

    current: list[EvidenceBundle] = []  # the bundle being triaged, read by the fake LLM
    llm = select_llm(settings, lambda _system, _user: rule_based_triage(current[0], settings).model_dump_json())
    print(f"LLM: {llm.description}", file=sys.stderr)
    triage = TriageService(llm.client, settings, audit, key, max_tokens=settings.llm_max_tokens)

    try:
        while True:
            for bundle in await service.run_once():
                current[:] = [bundle]
                out = await triage.triage(bundle)
                t = out.triage
                cid = bundle.alert.community_id
                conns = zeek.query_by_community_id(cid, log="conn") if cid else []
                print(
                    json.dumps(
                        {
                            "alert_id": bundle.alert.internal_id,
                            "sid": bundle.alert.original_ref.sid_or_uid,
                            "event_time": bundle.alert.event_time.isoformat(),
                            "community_id": cid,
                            # conn.log rows joined by community_id; [] means Zeek did not confirm this alert
                            "zeek_conns": [
                                {k: r.get(k) for k in ("uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p")}
                                for r in conns
                            ],
                            "bundle_id": bundle.bundle_id,
                            "status": out.status,
                            "direction": bundle.alert.direction_basis,
                            "attacker_ip": str(bundle.alert.attacker_ip),
                            "victim_ip": str(bundle.alert.victim_ip),
                            "label": t.attack_hypothesis.label if t else None,
                            "proposed_action": t.recommended_response.action if t else None,
                            "block_src_ip": str(t.recommended_response.block_src_ip) if t else None,
                            "warnings": out.warnings,
                            "errors": out.errors,
                            "executed": False,  # read-only: nothing is ever executed here
                        },
                        ensure_ascii=False,
                    ),
                    flush=True,
                )
            if args.once:
                return 0
            await asyncio.sleep(args.interval)
    finally:
        service.close()
        await adapter.close()
        ckpt.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="soar.cli_readonly", description=__doc__)
    ap.add_argument("--config", default="config/settings.yaml")
    ap.add_argument("--once", action="store_true", help="one poll then exit (default: loop)")
    ap.add_argument("--interval", type=float, default=15.0, help="seconds between polls")
    ap.add_argument("--no-delay", action="store_true", help="do not wait zeek_delay_seconds (demo)")
    ap.add_argument("--local", action="store_true", help="read the paths in settings from local disk, not SO")
    ap.add_argument(
        "--backfill-since",
        type=date.fromisoformat,
        metavar="YYYY-MM-DD",
        help="first poll also reads rotated .gz logs from this UTC date (read-only, safe to repeat)",
    )
    args = ap.parse_args(argv)
    try:
        return asyncio.run(run(args))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
