"""Read-only catch-up of rotated .gz logs, and no alert loss when a poll fails half-way."""

from __future__ import annotations

import gzip
import json
from datetime import date, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from fixtures.build import build_lab_verified_tree
from soar.cli_readonly import main
from soar.common.audit import AuditLog
from soar.common.compat import UTC
from soar.common.config import Settings, load_settings
from soar.common.models import NormalizedAlert
from soar.integration.adapter_a_file import FileEveZeekAdapter
from soar.integration.checkpoint import CheckpointStore
from soar.integration.dedup import DedupStore
from soar.integration.dlq import DeadLetterQueue
from soar.integration.transport import FileInfo, LocalFileTransport, Transport
from soar.integration.zeek_store import ZeekStore

_BASE = datetime(2026, 12, 1, 18, 0, 0, tzinfo=UTC)
_SINCE = date(2026, 12, 1)


class _FailOnce:
    """Fails every call of *method* on paths ending in *suffix* until ``healed`` is set."""

    def __init__(self, method: str, suffix: str) -> None:
        self._inner = LocalFileTransport()
        self.method, self.suffix, self.healed = method, suffix, False

    def _check(self, method: str, path: str) -> None:
        if not self.healed and method == self.method and path.endswith(self.suffix):
            raise OSError("simulated SFTP failure")

    async def list_files(self, directory: str, glob: str) -> list[FileInfo]:
        return await self._inner.list_files(directory, glob)

    async def stat(self, path: str) -> FileInfo | None:
        self._check("stat", path)
        return await self._inner.stat(path)

    async def read(self, path: str, offset: int, max_bytes: int) -> bytes:
        return await self._inner.read(path, offset, max_bytes)

    async def read_all(self, path: str) -> bytes:
        self._check("read_all", path)
        return await self._inner.read_all(path)

    async def realpath(self, path: str) -> str:
        return await self._inner.realpath(path)

    async def close(self) -> None:
        await self._inner.close()


def _compressed_tree(root: Path, base: datetime) -> dict[str, str]:
    """Lab tree after rotation: the alert and its conn rows now exist only inside .gz files."""
    paths = build_lab_verified_tree(root, base)
    eve_live = paths["eve_live"]
    Path(f"{eve_live}.gz").write_bytes(gzip.compress(eve_live.read_bytes()))
    eve_live.unlink()
    (eve_live.parent / f"eve-{base + timedelta(days=1):%Y-%m-%d-%H}:00.json").write_bytes(b"")
    span = f"{base:%H}:00:00-{base + timedelta(hours=1):%H}:00:00"
    archive = root / "zeek" / "logs" / f"{base:%Y-%m-%d}" / f"conn.{span}.log.gz"
    archive.write_bytes(gzip.compress(paths["spool_conn_log"].read_bytes()))
    paths["spool_conn_log"].write_bytes(b"")
    return {
        "eve_dir": str(eve_live.parent),
        "zeek_dir": str(root / "zeek" / "logs" / "current"),
        "zeek_archive_dir": str(root / "zeek" / "logs"),
    }


def _settings(dirs: dict[str, str], work: Path) -> Settings:
    work.mkdir(parents=True, exist_ok=True)
    return load_settings("config/settings.yaml").model_copy(
        update={
            **dirs,
            "checkpoint_db": str(work / "soar.db"),
            "audit_path": str(work / "audit.jsonl"),
            "dlq_path": str(work / "dlq.jsonl"),
            "transport_max_retries": 0,
        }
    )


async def _poll(
    settings: Settings, transport: Transport | None = None, since: date | None = _SINCE, polls: int = 1
) -> tuple[list[list[NormalizedAlert]], int]:
    """Open a fresh adapter on the same database, poll, and return (alerts per poll, stored conn rows)."""
    ckpt = CheckpointStore(settings.checkpoint_db)
    zeek = ZeekStore(ckpt.conn)
    adapter = FileEveZeekAdapter(
        settings,
        transport or LocalFileTransport(),
        ckpt,
        DedupStore(ckpt.conn),
        zeek,
        DeadLetterQueue(settings.dlq_path),
        AuditLog(settings.audit_path),
        clock=lambda: _BASE + timedelta(days=1),
        backfill_since=since,
    )
    try:
        results = []
        for _ in range(polls):
            results.append(await adapter.poll())
            if isinstance(transport, _FailOnce):
                transport.healed = True
        return results, zeek.query("conn", limit=500)[1]
    finally:
        await adapter.close()
        ckpt.close()


def _suricata(alerts: list[NormalizedAlert]) -> list[NormalizedAlert]:
    return [a for a in alerts if a.source == "suricata"]


async def test_without_backfill_compressed_logs_are_not_read(tmp_path: Path) -> None:
    settings = _settings(_compressed_tree(tmp_path / "nsm", _BASE), tmp_path / "work")
    [alerts], conns = await _poll(settings, since=None)
    assert _suricata(alerts) == [] and conns == 0


async def test_backfill_reads_compressed_logs_once(tmp_path: Path) -> None:
    dirs = _compressed_tree(tmp_path / "nsm", _BASE)
    eve_dir = Path(dirs["eve_dir"])
    # Entirely before `since`: must not even be decompressed (it is not valid gzip).
    (eve_dir / "eve-2026-11-20-10:00.json.gz").write_bytes(b"not gzip")
    (eve_dir / "eve-2026-11-24-10:00.json.gz").write_bytes(gzip.compress(b""))
    settings = _settings(dirs, tmp_path / "work")

    [first], conns = await _poll(settings)
    [alert] = _suricata(first)
    assert alert.original_ref.sid_or_uid == "2002383" and str(alert.attacker_ip) == "10.10.10.10"
    assert conns > 0
    audit = Path(settings.audit_path).read_text(encoding="utf-8")
    assert '"files_failed":[]' in audit.replace(" ", "")

    [again], conns_again = await _poll(settings)  # restart with the same flag
    assert again == [] and conns_again == conns


async def test_backfill_retries_after_transport_failure(tmp_path: Path) -> None:
    settings = _settings(_compressed_tree(tmp_path / "nsm", _BASE), tmp_path / "work")
    [failed, retried, after], _ = await _poll(settings, _FailOnce("read_all", ".json.gz"), polls=3)
    assert _suricata(failed) == []
    assert len(_suricata(retried)) == 1
    assert _suricata(after) == []


@pytest.mark.parametrize("since", [None, _SINCE])
async def test_alert_survives_zeek_failure_in_same_poll(tmp_path: Path, since: date | None) -> None:
    """EVE is committed before Zeek is read; a later SFTP error must not swallow the alert."""
    if since is None:
        build_lab_verified_tree(tmp_path / "nsm", _BASE)
        nsm = tmp_path / "nsm"
        dirs = {
            "eve_dir": str(nsm / "suricata"),
            "zeek_dir": str(nsm / "zeek" / "logs" / "current"),
            "zeek_archive_dir": str(nsm / "zeek" / "logs"),
        }
    else:
        dirs = _compressed_tree(tmp_path / "nsm", _BASE)
    settings = _settings(dirs, tmp_path / "work")
    [failed, healthy], _ = await _poll(settings, _FailOnce("stat", "conn.log"), since=since, polls=2)
    assert len(_suricata(failed)) == 1
    assert _suricata(healthy) == []


async def test_backfill_records_corrupt_archive(tmp_path: Path) -> None:
    dirs = _compressed_tree(tmp_path / "nsm", _BASE)
    (Path(dirs["eve_dir"]) / "eve-2026-12-01-20:00.json.gz").write_bytes(b"not gzip")
    settings = _settings(dirs, tmp_path / "work")
    [alerts], _ = await _poll(settings)
    assert len(_suricata(alerts)) == 1
    records = [json.loads(x) for x in Path(settings.audit_path).read_text(encoding="utf-8").splitlines()]
    assert "eve-2026-12-01-20:00.json.gz" in json.dumps([r for r in records if "integration_backfill" in json.dumps(r)])


async def test_backfill_rejects_a_date_beyond_the_archive_window(tmp_path: Path) -> None:
    settings = _settings(_compressed_tree(tmp_path / "nsm", _BASE), tmp_path / "work")
    with pytest.raises(ValueError, match="backfill_since"):
        await _poll(settings, since=date(2026, 1, 1))


def test_cli_backfill_joins_compressed_alert_to_conn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = (datetime.now(UTC) - timedelta(days=1)).replace(hour=10, minute=0, second=0, microsecond=0)
    settings = _settings(_compressed_tree(tmp_path / "nsm", base), tmp_path / "work")
    cfg = tmp_path / "settings.yaml"
    cfg.write_text(yaml.safe_dump(settings.model_dump(mode="json")), encoding="utf-8")
    monkeypatch.setenv("SOAR_HMAC_KEY", "test-key-material")
    argv = ["--config", str(cfg), "--once", "--no-delay", "--local", "--backfill-since", f"{base:%Y-%m-%d}"]
    assert main(argv) == 0
    lines = [json.loads(x) for x in capsys.readouterr().out.splitlines() if x.startswith("{")]
    [hit] = [x for x in lines if x.get("sid") == "2002383"]
    assert hit["attacker_ip"] == "10.10.10.10" and hit["executed"] is False
    assert [c["id.resp_p"] for c in hit["zeek_conns"]] == [21]
