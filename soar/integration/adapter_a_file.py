"""Adapter A: read-only file-based Suricata EVE + Zeek log ingestion."""

from __future__ import annotations

import asyncio
import gzip
import json
import posixpath
import re
import sqlite3
import zlib
from collections.abc import Awaitable, Callable, Iterator, Sequence
from contextlib import contextmanager
from datetime import date, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, TypeVar

import asyncssh

from soar.common.audit import AuditLog
from soar.common.compat import UTC
from soar.common.config import Settings
from soar.common.crypto import canonical_json, sha256_hex
from soar.common.db import transaction
from soar.common.models import NormalizedAlert
from soar.integration.base import IAlertSource
from soar.integration.checkpoint import Checkpoint, CheckpointStore
from soar.integration.dedup import DedupStore, dedup_key
from soar.integration.dlq import DeadLetterQueue
from soar.integration.heuristics import ZeekHeuristics
from soar.integration.normalize import parse_zeek_line, suricata_alert_to_normalized, zeek_record
from soar.integration.transport import (
    _FINGERPRINT_BYTES,
    _TAIL_CHECK_BYTES,
    FileInfo,
    Transport,
    file_id,
    parse_fingerprint,
)
from soar.integration.zeek_store import ZeekStore

_T = TypeVar("_T")
_EVE_STREAM = "suricata:eve"
_READ_CHUNK_BYTES = 1_048_576
_MAX_ZEEK_ARCHIVE_DAYS = 90

_ZEEK_ROTATION_STATE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS zeek_rotation_state (
    stream TEXT PRIMARY KEY,
    pending_since REAL,
    known_archives_json TEXT NOT NULL DEFAULT '{}'
)
"""


@contextmanager
def _maybe_transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    if conn.in_transaction:
        yield conn
    else:
        with transaction(conn):
            yield conn


def _extract_zeek_lines(decompressed: bytes, start_offset: int) -> list[tuple[int, bytes]]:
    if len(decompressed) <= start_offset:
        return []
    remaining = decompressed[start_offset:]
    consumed_len, lines = _split_complete_lines(remaining, start_offset)
    if consumed_len < len(remaining):
        tail = remaining[consumed_len:]
        if tail.endswith(b"\r"):
            tail = tail[:-1]
        if tail.strip():
            lines.append((start_offset + consumed_len, tail))
    return lines


class _TransportExhaustedError(Exception):
    """Raised internally when a transport call exceeds configured retries."""

    def __init__(self, op: str, cause: BaseException) -> None:
        super().__init__(str(cause))
        self.op = op
        self.cause = cause


def _split_complete_lines(data: bytes, base_offset: int) -> tuple[int, list[tuple[int, bytes]]]:
    """Split *data* up to its last newline into ``(consumed_len, [(line_offset, raw_line), ...])``."""
    last_nl = data.rfind(b"\n")
    if last_nl < 0:
        return (0, [])
    consumable = data[: last_nl + 1]
    lines: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(consumable):
        nl_idx = consumable.find(b"\n", pos)
        if nl_idx < 0:
            break
        raw_line = consumable[pos:nl_idx]
        if raw_line.endswith(b"\r"):
            raw_line = raw_line[:-1]
        lines.append((base_offset + pos, raw_line))
        pos = nl_idx + 1
    return (last_nl + 1, lines)


class FileEveZeekAdapter(IAlertSource):
    """Read-only file-based adapter reading Suricata EVE and Zeek JSON logs (Adapter A)."""

    def __init__(
        self,
        settings: Settings,
        transport: Transport,
        checkpoint_store: CheckpointStore,
        dedup_store: DedupStore,
        zeek_store: ZeekStore,
        dlq: DeadLetterQueue,
        audit: AuditLog,
        heuristics: ZeekHeuristics | None = None,
        clock: Callable[[], datetime] | None = None,
        backfill_since: date | None = None,
    ) -> None:
        self._settings = settings
        self._transport = transport
        self._checkpoint = checkpoint_store
        self._dedup = dedup_store
        self._zeek_store = zeek_store
        self._dlq = dlq
        self._audit = audit
        self._clock: Callable[[], datetime] = clock if clock is not None else lambda: datetime.now(UTC)
        self._heuristics = (
            heuristics
            if heuristics is not None
            else ZeekHeuristics(
                checkpoint_store.conn,
                ftp_window_seconds=settings.ftp_window_seconds,
                ftp_530_threshold=settings.ftp_530_threshold,
                ftp_conn_threshold=settings.ftp_conn_threshold,
                s0_window_seconds=settings.s0_window_seconds,
                s0_threshold=settings.s0_threshold,
                scan_window_seconds=settings.scan_window_seconds,
                scan_ports_threshold=settings.scan_ports_threshold,
                late_window_seconds=settings.late_window_seconds,
                malware_hashes=[m.hash for m in settings.malware_hashes],
                dlq=dlq,
            )
        )
        with _maybe_transaction(self._checkpoint.conn):
            self._checkpoint.conn.execute(_ZEEK_ROTATION_STATE_SCHEMA_SQL)
        if backfill_since is not None and (self._now_utc().date() - backfill_since).days > _MAX_ZEEK_ARCHIVE_DAYS:
            raise ValueError(f"backfill_since is more than {_MAX_ZEEK_ARCHIVE_DAYS} days ago")
        self._backfill_since = backfill_since  # cleared once a catch-up has completed
        # Alerts already marked seen during the current poll: they must be returned even if the poll fails later.
        self._committed: list[NormalizedAlert] = []
        # Called inside the same transaction that marks alerts as read, so a power cut cannot lose them.
        self.on_commit: Callable[[Sequence[NormalizedAlert]], None] | None = None

    @property
    def db_conn(self) -> sqlite3.Connection:
        return self._checkpoint.conn

    def _persist(self, alerts: Sequence[NormalizedAlert]) -> None:
        if self.on_commit is not None and alerts:
            self.on_commit(alerts)

    def _now_utc(self) -> datetime:
        now_dt = self._clock()
        if now_dt.tzinfo is None or now_dt.utcoffset() is None:
            return now_dt.replace(tzinfo=UTC)
        return now_dt.astimezone(UTC)

    def _get_rotation_state(self, stream: str) -> tuple[float | None, dict[str, int] | None]:
        row = self._checkpoint.conn.execute(
            "SELECT pending_since, known_archives_json FROM zeek_rotation_state WHERE stream = ?",
            (stream,),
        ).fetchone()
        if row is None:
            return (None, None)
        pending = float(row["pending_since"]) if row["pending_since"] is not None else None
        raw_known = json.loads(str(row["known_archives_json"]))
        known = {str(k): int(v) for k, v in raw_known.items()} if isinstance(raw_known, dict) else {}
        return (pending, known)

    def _save_rotation_state(
        self,
        stream: str,
        pending_since: float | None,
        known_archives: dict[str, int],
    ) -> None:
        known_json = canonical_json(known_archives)
        with _maybe_transaction(self._checkpoint.conn):
            self._checkpoint.conn.execute(
                """
                INSERT INTO zeek_rotation_state (stream, pending_since, known_archives_json)
                VALUES (?, ?, ?)
                ON CONFLICT(stream) DO UPDATE SET
                    pending_since = excluded.pending_since,
                    known_archives_json = excluded.known_archives_json
                """,
                (stream, pending_since, known_json),
            )

    async def _with_retry(self, op_name: str, fn: Callable[[], Awaitable[_T]]) -> _T:
        max_retries = self._settings.transport_max_retries
        base = self._settings.transport_retry_base_seconds
        cap = self._settings.transport_retry_max_seconds
        attempt = 0
        while True:
            try:
                return await fn()
            except (OSError, asyncssh.Error) as exc:
                if attempt >= max_retries:
                    raise _TransportExhaustedError(op_name, exc) from exc
                delay = min(cap, base * (2**attempt)) if base > 0 else 0.0
                if delay > 0:
                    await asyncio.sleep(delay)
                attempt += 1

    async def _read_lines_from_file(
        self,
        stream: str,
        path: str,
        start_offset: int,
        file_size: int,
    ) -> tuple[int, list[tuple[int, bytes]]]:
        if file_size <= start_offset:
            return (start_offset, [])

        read_pos = start_offset
        consumed_offset = start_offset
        pending = b""
        all_lines: list[tuple[int, bytes]] = []

        while read_pos < file_size:
            to_read = min(_READ_CHUNK_BYTES, file_size - read_pos)
            chunk = await self._with_retry(
                f"read:{stream}",
                partial(self._transport.read, path, read_pos, to_read),
            )
            if not chunk:
                break
            combined = pending + chunk
            consumed_len, chunk_lines = _split_complete_lines(combined, consumed_offset)
            all_lines.extend(chunk_lines)
            consumed_offset += consumed_len
            pending = combined[consumed_len:]
            read_pos += len(chunk)

        return (consumed_offset, all_lines)

    async def _compute_tail_hash(self, stream: str, path: str, offset: int) -> str | None:
        if offset <= 0:
            return None
        start = max(0, offset - _TAIL_CHECK_BYTES)
        length = offset - start
        chunk = await self._with_retry(
            f"tail_hash:{stream}",
            partial(self._transport.read, path, start, length),
        )
        if len(chunk) != length:
            return None
        return sha256_hex(chunk)

    async def _is_same_file(
        self,
        stream: str,
        info: FileInfo,
        fid: str,
        ckpt: Checkpoint,
        log_name: str | None = None,
    ) -> bool:
        if ckpt.file_id == "fp:empty" and ckpt.offset == 0:
            if stream.startswith("zeek:"):
                resolved_log = log_name if log_name is not None else stream.removeprefix("zeek:")
                if await self._has_new_zeek_archive(stream, resolved_log, ckpt):
                    return False
            return True
        if info.size < ckpt.offset:
            return False

        if info.inode is None:
            parsed_fp = parse_fingerprint(ckpt.file_id)
            if parsed_fp is not None:
                prefix_len, old_hash = parsed_fp
                if prefix_len < _FINGERPRINT_BYTES:
                    if info.size < prefix_len:
                        return False
                    head_n = await self._with_retry(
                        f"fp_prefix:{stream}",
                        partial(self._transport.read, info.path, 0, prefix_len),
                    )
                    if len(head_n) != prefix_len or sha256_hex(head_n) != old_hash:
                        return False
                elif fid != ckpt.file_id:
                    return False
            elif fid != ckpt.file_id:
                return False
        elif fid != ckpt.file_id:
            return False

        if ckpt.offset > 0 and ckpt.tail_hash is not None:
            cur_tail = await self._compute_tail_hash(stream, info.path, ckpt.offset)
            if cur_tail != ckpt.tail_hash:
                return False

        return True

    def _zeek_store_add_many_in_tx(
        self,
        conn: sqlite3.Connection,
        records: list[dict[str, Any]],
    ) -> None:
        if (
            conn.in_transaction
            and getattr(self._zeek_store, "_conn", None) is conn
            and "add_many" not in getattr(self._zeek_store, "__dict__", {})
            and type(self._zeek_store).add_many is ZeekStore.add_many
        ):
            rows: list[tuple[str, str | None, float, str | None, str | None, int | None, str | None, str]] = []
            for rec in records:
                clean = dict(rec)
                clean.pop("password", None)
                raw_log = str(clean["log"])
                log_name = raw_log[:-4] if raw_log.endswith(".log") else raw_log
                uid_val = clean.get("uid")
                orig_h = clean.get("id.orig_h")
                resp_h = clean.get("id.resp_h")
                resp_p_raw = clean.get("id.resp_p")
                resp_p = (
                    int(resp_p_raw)
                    if resp_p_raw is not None and not isinstance(resp_p_raw, bool)
                    else None
                )
                comm_id = clean.get("community_id")
                rows.append(
                    (
                        log_name,
                        str(uid_val) if uid_val is not None else None,
                        float(clean["ts"]),
                        str(orig_h) if orig_h is not None else None,
                        str(resp_h) if resp_h is not None else None,
                        resp_p,
                        str(comm_id) if comm_id is not None else None,
                        canonical_json(clean),
                    )
                )
            conn.executemany(
                """
                INSERT INTO zeek_records (log, uid, ts, orig_h, resp_h, resp_p, community_id, json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            return
        self._zeek_store.add_many(records)

    def _commit_eve_batch(
        self,
        *,
        path: str,
        file_id_val: str,
        offset: int,
        last_ts: float | None,
        tail_hash_val: str | None,
        dedup_entries: list[tuple[str, float]],
        prev_ckpt: Checkpoint | None,
        alerts: Sequence[NormalizedAlert],
    ) -> Checkpoint:
        if prev_ckpt is not None and Path(path).name < Path(prev_ckpt.path).name:
            raise ValueError(
                f"Refusing to move EVE checkpoint backwards from {prev_ckpt.path} to {path}"
            )
        conn = self._checkpoint.conn
        dedup_shared = getattr(self._dedup, "_conn", None) is conn
        with transaction(conn):
            self._persist(alerts)
            if dedup_entries and dedup_shared:
                self._dedup.mark_seen_many(dedup_entries)
            saved = self._checkpoint.set(
                _EVE_STREAM,
                path,
                file_id_val,
                offset,
                last_ts,
                tail_hash=tail_hash_val,
            )
        if dedup_entries and not dedup_shared:
            self._dedup.mark_seen_many(dedup_entries)
        self._committed.extend(alerts)
        return saved

    def _process_eve_lines(
        self,
        path: str,
        lines: list[tuple[int, bytes]],
    ) -> tuple[list[NormalizedAlert], int, int, float | None, list[tuple[str, float]]]:
        alerts: list[NormalizedAlert] = []
        dedup_entries: list[tuple[str, float]] = []
        batch_seen: set[str] = set()
        lines_read = 0
        dlq_count = 0
        last_ts: float | None = None

        for line_offset, raw_line in lines:
            lines_read += 1
            if not raw_line.strip():
                continue
            try:
                text = raw_line.decode("utf-8", errors="strict")
                rec = json.loads(text)
                if not isinstance(rec, dict):
                    raise ValueError("EVE line JSON must be an object")
                norm = suricata_alert_to_normalized(rec, path, self._settings)
            except Exception as exc:
                self._dlq.write(_EVE_STREAM, path, line_offset, str(exc), raw_line)
                dlq_count += 1
                continue

            if norm is None:
                continue

            ts_epoch = norm.event_time.timestamp()
            last_ts = ts_epoch if last_ts is None else max(last_ts, ts_epoch)
            key = dedup_key(
                norm.source,
                norm.original_ref.sid_or_uid,
                norm.event_time,
                norm.flow_id or norm.community_id,
            )
            if key not in batch_seen and not self._dedup.is_seen(key):
                batch_seen.add(key)
                dedup_entries.append((key, ts_epoch))
                alerts.append(norm)

        return (alerts, lines_read, dlq_count, last_ts, dedup_entries)

    async def _recover_eve_gz(
        self,
        ckpt: Checkpoint,
        last_ts: float | None,
        stream_positions: dict[str, dict[str, Any]],
    ) -> tuple[bool, Checkpoint, list[NormalizedAlert], int, int, float | None]:
        gz_path = f"{ckpt.path}.gz"
        gz_info = await self._with_retry(
            "stat:eve_gz",
            partial(self._transport.stat, gz_path),
        )
        if gz_info is None:
            self._audit.append("eve_file_missing", {"path": ckpt.path})
            stream_positions[_EVE_STREAM] = {"path": ckpt.path, "offset": ckpt.offset}
            return (True, ckpt, [], 0, 0, last_ts)

        raw_gz = await self._with_retry(
            "read_all:eve_gz",
            partial(self._transport.read_all, gz_path),
        )
        try:
            decompressed = gzip.decompress(raw_gz)
        except (OSError, EOFError, zlib.error) as exc:
            self._audit.append(
                "eve_gzip_error",
                {"path": gz_path, "offset": ckpt.offset, "error": str(exc)},
            )
            stream_positions[_EVE_STREAM] = {"path": ckpt.path, "offset": ckpt.offset}
            return (False, ckpt, [], 0, 0, last_ts)

        alerts: list[NormalizedAlert] = []
        lines_read = 0
        dlq_count = 0
        dedup_entries: list[tuple[str, float]] = []
        if len(decompressed) > ckpt.offset:
            remaining = decompressed[ckpt.offset :]
            consumed_len, lines = _split_complete_lines(remaining, ckpt.offset)
            # If the finished gzipped file has a trailing line without '\n', process it too.
            if consumed_len < len(remaining):
                tail = remaining[consumed_len:]
                if tail.endswith(b"\r"):
                    tail = tail[:-1]
                if tail.strip():
                    lines.append((ckpt.offset + consumed_len, tail))
            alerts, lines_read, dlq_count, file_last_ts, dedup_entries = self._process_eve_lines(
                gz_path, lines
            )
            if file_last_ts is not None:
                last_ts = file_last_ts if last_ts is None else max(last_ts, file_last_ts)

        new_offset = max(ckpt.offset, len(decompressed))
        tail_slice = decompressed[max(0, new_offset - _TAIL_CHECK_BYTES) : new_offset]
        tail_hash_val = sha256_hex(tail_slice) if tail_slice else ckpt.tail_hash
        updated_ckpt = self._commit_eve_batch(
            path=ckpt.path,
            file_id_val=ckpt.file_id,
            offset=new_offset,
            last_ts=last_ts,
            tail_hash_val=tail_hash_val,
            dedup_entries=dedup_entries,
            prev_ckpt=ckpt,
            alerts=alerts,
        )
        stream_positions[_EVE_STREAM] = {"path": gz_path, "offset": new_offset}
        return (True, updated_ckpt, alerts, lines_read, dlq_count, last_ts)

    async def _finish_rotated_eve_file(
        self,
        cur_info: FileInfo,
        fid: str,
        new_offset: int,
        ckpt: Checkpoint,
        last_ts: float | None,
        stream_positions: dict[str, dict[str, Any]],
    ) -> tuple[bool, Checkpoint, list[NormalizedAlert], int, int, float | None]:
        """Re-stat an old EVE file 1 time before rotating to a newer file."""
        alerts: list[NormalizedAlert] = []
        lines_read = 0
        dlq_count = 0

        re_info = await self._with_retry(
            "stat:eve_restat",
            partial(self._transport.stat, cur_info.path),
        )
        if re_info is None:
            return await self._recover_eve_gz(ckpt, last_ts, stream_positions)

        if re_info.size > cur_info.size:
            re_fid = await self._with_retry(
                "file_id:eve",
                partial(file_id, self._transport, re_info),
            )
            extra_offset, extra_lines = await self._read_lines_from_file(
                _EVE_STREAM, re_info.path, new_offset, re_info.size
            )
            e_alerts, e_lines, e_dlq, e_last_ts, e_dedup = self._process_eve_lines(
                re_info.path, extra_lines
            )
            alerts.extend(e_alerts)
            lines_read += e_lines
            dlq_count += e_dlq
            if e_last_ts is not None:
                last_ts = e_last_ts if last_ts is None else max(last_ts, e_last_ts)
            th = await self._compute_tail_hash(_EVE_STREAM, re_info.path, extra_offset)
            ckpt = self._commit_eve_batch(
                path=re_info.path,
                file_id_val=re_fid,
                offset=extra_offset,
                last_ts=last_ts,
                tail_hash_val=th,
                dedup_entries=e_dedup,
                prev_ckpt=ckpt,
                alerts=e_alerts,
            )
            stream_positions[_EVE_STREAM] = {"path": re_info.path, "offset": extra_offset}
            if extra_offset < re_info.size:
                return (False, ckpt, alerts, lines_read, dlq_count, last_ts)
            return (True, ckpt, alerts, lines_read, dlq_count, last_ts)

        if new_offset < re_info.size:
            tail_len = re_info.size - new_offset
            tail_raw = await self._with_retry(
                "read:eve_tail",
                partial(self._transport.read, re_info.path, new_offset, tail_len),
            )
            if tail_raw.strip():
                self._dlq.write(
                    _EVE_STREAM,
                    re_info.path,
                    new_offset,
                    "truncated_tail_after_rotation",
                    tail_raw,
                )
                dlq_count += 1
            th = await self._compute_tail_hash(_EVE_STREAM, re_info.path, re_info.size)
            ckpt = self._commit_eve_batch(
                path=re_info.path,
                file_id_val=fid,
                offset=re_info.size,
                last_ts=last_ts,
                tail_hash_val=th,
                dedup_entries=[],
                prev_ckpt=ckpt,
                alerts=[],
            )
            stream_positions[_EVE_STREAM] = {"path": re_info.path, "offset": re_info.size}

        return (True, ckpt, alerts, lines_read, dlq_count, last_ts)

    async def _poll_eve(
        self,
        stream_positions: dict[str, dict[str, Any]],
    ) -> tuple[list[NormalizedAlert], int, int]:
        raw_files = await self._with_retry(
            "list_eve",
            lambda: self._transport.list_files(self._settings.eve_dir, self._settings.eve_glob),
        )
        uncompressed = sorted(
            (f for f in raw_files if not f.path.endswith(".gz")),
            key=lambda f: Path(f.path).name,
        )
        ckpt = self._checkpoint.get(_EVE_STREAM)
        alerts: list[NormalizedAlert] = []
        lines_read = 0
        dlq_count = 0

        if ckpt is None:
            if not uncompressed:
                return (alerts, 0, 0)
            if self._settings.start_from == "live_end":
                live = uncompressed[-1]
                fid = await self._with_retry(
                    "file_id:eve",
                    partial(file_id, self._transport, live),
                )
                th = await self._compute_tail_hash(_EVE_STREAM, live.path, live.size)
                self._checkpoint.set(_EVE_STREAM, live.path, fid, live.size, None, tail_hash=th)
                stream_positions[_EVE_STREAM] = {"path": live.path, "offset": live.size}
                return (alerts, 0, 0)
            start_offset = 0
            last_ts: float | None = None
            target_files = uncompressed
        else:
            last_ts = ckpt.last_ts
            cur_info = await self._with_retry(
                "stat:eve_ckpt",
                partial(self._transport.stat, ckpt.path),
            )
            ckpt_name = Path(ckpt.path).name

            if cur_info is not None:
                fid = await self._with_retry(
                    "file_id:eve",
                    partial(file_id, self._transport, cur_info),
                )
                same_file = await self._is_same_file(_EVE_STREAM, cur_info, fid, ckpt)
                if not same_file:
                    self._audit.append(
                        "eve_file_replaced",
                        {
                            "path": ckpt.path,
                            "old_file_id": ckpt.file_id,
                            "new_file_id": fid,
                            "old_offset": ckpt.offset,
                            "new_size": cur_info.size,
                        },
                    )
                    start_offset = 0
                else:
                    start_offset = ckpt.offset

                new_offset, lines = await self._read_lines_from_file(
                    _EVE_STREAM, cur_info.path, start_offset, cur_info.size
                )
                file_alerts, file_lines, file_dlq, file_last_ts, file_dedup = self._process_eve_lines(
                    cur_info.path, lines
                )
                alerts.extend(file_alerts)
                lines_read += file_lines
                dlq_count += file_dlq
                if file_last_ts is not None:
                    last_ts = file_last_ts if last_ts is None else max(last_ts, file_last_ts)

                th = await self._compute_tail_hash(_EVE_STREAM, cur_info.path, new_offset)
                ckpt = self._commit_eve_batch(
                    path=cur_info.path,
                    file_id_val=fid,
                    offset=new_offset,
                    last_ts=last_ts,
                    tail_hash_val=th,
                    dedup_entries=file_dedup,
                    prev_ckpt=ckpt,
                    alerts=file_alerts,
                )
                stream_positions[_EVE_STREAM] = {"path": cur_info.path, "offset": new_offset}

                newer = [f for f in uncompressed if Path(f.path).name > ckpt_name]
                if not newer:
                    return (alerts, lines_read, dlq_count)

                ok_rot, ckpt, r_alerts, r_lines, r_dlq, last_ts = await self._finish_rotated_eve_file(
                    cur_info, fid, new_offset, ckpt, last_ts, stream_positions
                )
                alerts.extend(r_alerts)
                lines_read += r_lines
                dlq_count += r_dlq
                if not ok_rot:
                    return (alerts, lines_read, dlq_count)
                target_files = newer
                start_offset = 0
            else:
                ok_gz, ckpt, gz_alerts, gz_lines, gz_dlq, last_ts = await self._recover_eve_gz(
                    ckpt, last_ts, stream_positions
                )
                alerts.extend(gz_alerts)
                lines_read += gz_lines
                dlq_count += gz_dlq
                if not ok_gz:
                    return (alerts, lines_read, dlq_count)

                newer = [f for f in uncompressed if Path(f.path).name > ckpt_name]
                target_files = newer
                start_offset = 0

        for idx, finfo in enumerate(target_files):
            if ckpt is not None and Path(finfo.path).name < Path(ckpt.path).name:
                continue
            file_offset = start_offset if idx == 0 else 0
            fid = await self._with_retry(
                "file_id:eve",
                partial(file_id, self._transport, finfo),
            )
            new_offset, lines = await self._read_lines_from_file(
                _EVE_STREAM, finfo.path, file_offset, finfo.size
            )
            file_alerts, file_lines, file_dlq, file_last_ts, file_dedup = self._process_eve_lines(
                finfo.path, lines
            )
            alerts.extend(file_alerts)
            lines_read += file_lines
            dlq_count += file_dlq
            if file_last_ts is not None:
                last_ts = file_last_ts if last_ts is None else max(last_ts, file_last_ts)

            th = await self._compute_tail_hash(_EVE_STREAM, finfo.path, new_offset)
            ckpt = self._commit_eve_batch(
                path=finfo.path,
                file_id_val=fid,
                offset=new_offset,
                last_ts=last_ts,
                tail_hash_val=th,
                dedup_entries=file_dedup,
                prev_ckpt=ckpt,
                alerts=file_alerts,
            )
            stream_positions[_EVE_STREAM] = {"path": finfo.path, "offset": new_offset}

            if new_offset < finfo.size:
                if idx + 1 < len(target_files):
                    ok_rot, ckpt, r_alerts, r_lines, r_dlq, last_ts = await self._finish_rotated_eve_file(
                        finfo, fid, new_offset, ckpt, last_ts, stream_positions
                    )
                    alerts.extend(r_alerts)
                    lines_read += r_lines
                    dlq_count += r_dlq
                    if not ok_rot:
                        break
                else:
                    break

        return (alerts, lines_read, dlq_count)

    async def _resolve_zeek_dir(self) -> str:
        raw = self._settings.zeek_dir
        if hasattr(self._transport, "realpath"):
            return await self._with_retry(
                "realpath:zeek_dir",
                partial(self._transport.realpath, raw),
            )
        return raw

    def _zeek_archive_root(self) -> str:
        configured = self._settings.zeek_archive_dir
        if configured != "/nsm/zeek/logs" or "zeek_archive_dir" in self._settings.model_fields_set:
            return configured
        zeek_dir_clean = self._settings.zeek_dir.rstrip("/") or "/"
        if zeek_dir_clean != "/nsm/zeek/logs/current" and posixpath.basename(zeek_dir_clean) == "current":
            return posixpath.dirname(zeek_dir_clean) or "/"
        return configured

    def _parse_zeek_lines(
        self,
        stream: str,
        log_name: str,
        source_path: str,
        lines: list[tuple[int, bytes]],
        last_ts: float | None,
        batch_seen: set[str],
    ) -> tuple[list[dict[str, Any]], list[tuple[str, float]], int, int, float | None]:
        records: list[dict[str, Any]] = []
        dedup_entries: list[tuple[str, float]] = []
        lines_read = 0
        dlq_count = 0

        for line_offset, raw_line in lines:
            lines_read += 1
            try:
                parsed = parse_zeek_line(raw_line)
            except Exception as exc:
                self._dlq.write(stream, source_path, line_offset, str(exc), raw_line)
                dlq_count += 1
                continue

            if parsed is None:
                continue

            try:
                norm_rec = zeek_record(log_name, parsed)
            except Exception as exc:
                self._dlq.write(stream, source_path, line_offset, str(exc), raw_line)
                dlq_count += 1
                continue

            ts_val = float(norm_rec["ts"])
            last_ts = ts_val if last_ts is None else max(last_ts, ts_val)
            uid_or_loc = str(norm_rec.get("uid") or f"{norm_rec['log']}:{line_offset}")
            raw_hash = sha256_hex(raw_line)
            dkey = dedup_key(
                f"zeek:{norm_rec['log']}",
                f"{uid_or_loc}:{raw_hash}",
                ts_val,
                norm_rec.get("community_id"),
            )
            if dkey not in batch_seen and not self._dedup.is_seen(dkey):
                batch_seen.add(dkey)
                dedup_entries.append((dkey, ts_val))
                records.append(norm_rec)

        return (records, dedup_entries, lines_read, dlq_count, last_ts)

    @staticmethod
    def _parse_zeek_archive_span(
        filename: str,
        log_type: str,
        dir_date: datetime,
    ) -> tuple[datetime, datetime] | None:
        pattern = (
            rf"^{re.escape(log_type)}\."
            r"(\d{2}):(\d{2}):(\d{2})-(\d{2}):(\d{2}):(\d{2})\.log\.gz$"
        )
        match = re.match(pattern, filename)
        if match is None:
            return None
        h1, m1, s1, h2, m2, s2 = (int(g) for g in match.groups())
        if not (0 <= h1 <= 23 and 0 <= m1 <= 59 and 0 <= s1 <= 59):
            return None
        if h2 == 24 and m2 == 0 and s2 == 0:
            end_dt = datetime(dir_date.year, dir_date.month, dir_date.day, 0, 0, 0, tzinfo=UTC) + timedelta(days=1)
        elif 0 <= h2 <= 23 and 0 <= m2 <= 59 and 0 <= s2 <= 59:
            end_dt = datetime(dir_date.year, dir_date.month, dir_date.day, h2, m2, s2, tzinfo=UTC)
        else:
            return None
        start_dt = datetime(dir_date.year, dir_date.month, dir_date.day, h1, m1, s1, tzinfo=UTC)
        if end_dt <= start_dt:
            end_dt += timedelta(days=1)
        return (start_dt, end_dt)

    @classmethod
    def _match_zeek_archive_range(
        cls,
        filename: str,
        log_type: str,
        dir_date: datetime,
        last_ts: float | None,
        allow_prev_day_wrap: bool,
    ) -> tuple[float, float] | None:
        span = cls._parse_zeek_archive_span(filename, log_type, dir_date)
        if span is None:
            return None
        start_dt, end_dt = span
        start_ts = start_dt.timestamp()
        end_ts = end_dt.timestamp()
        if last_ts is None:
            return (start_ts, end_ts)
        if start_ts <= last_ts < end_ts:
            return (start_ts, end_ts)
        if allow_prev_day_wrap and end_dt.date() > start_dt.date():
            prev_start = (start_dt - timedelta(days=1)).timestamp()
            prev_end = (end_dt - timedelta(days=1)).timestamp()
            if prev_start <= last_ts < prev_end:
                return (prev_start, prev_end)
        return None

    async def _list_zeek_archives(
        self,
        stream: str,
        log_name: str,
        last_ts: float | None,
    ) -> list[tuple[float, float, str, FileInfo]]:
        log_type = log_name[:-4] if log_name.endswith(".log") else log_name
        archive_root = self._zeek_archive_root()
        now_dt = self._now_utc()
        if last_ts is not None:
            ref_dt = datetime.fromtimestamp(last_ts, tz=UTC)
            start_day = min(ref_dt.date(), now_dt.date())
            end_day = max(ref_dt.date() + timedelta(days=1), now_dt.date())
        else:
            start_day = now_dt.date() - timedelta(days=1)
            end_day = now_dt.date() + timedelta(days=1)

        if (end_day - start_day).days > _MAX_ZEEK_ARCHIVE_DAYS:
            start_day = end_day - timedelta(days=_MAX_ZEEK_ARCHIVE_DAYS)

        search_dates: list[datetime] = []
        cur_day = start_day
        while cur_day <= end_day:
            search_dates.append(datetime(cur_day.year, cur_day.month, cur_day.day, tzinfo=UTC))
            cur_day += timedelta(days=1)

        glob_pat = f"{log_type}.*.log.gz"
        dir_listings: list[tuple[datetime, list[FileInfo]]] = []
        for d in search_dates:
            dated_dir = posixpath.join(archive_root.rstrip("/") or "/", d.strftime("%Y-%m-%d"))
            listed = await self._with_retry(
                f"list_zeek_archive:{stream}",
                partial(self._transport.list_files, dated_dir, glob_pat),
            )
            dir_listings.append((d, listed))

        archives: list[tuple[float, float, str, FileInfo]] = []
        for idx, (d, listed) in enumerate(dir_listings):
            prev_names = (
                {posixpath.basename(f.path) for f in dir_listings[idx - 1][1]} if idx > 0 else set()
            )
            parsed_in_dir: list[tuple[str, FileInfo, datetime, datetime]] = []
            has_evening_pre_wrap = False
            for finfo in listed:
                fname = posixpath.basename(finfo.path)
                span_dt = self._parse_zeek_archive_span(fname, log_type, d)
                if span_dt is None:
                    continue
                s_dt, e_dt = span_dt
                if e_dt.date() == s_dt.date() and s_dt.hour >= 22:
                    has_evening_pre_wrap = True
                parsed_in_dir.append((fname, finfo, s_dt, e_dt))

            for fname, finfo, start_dt, end_dt in parsed_in_dir:
                use_start = start_dt.timestamp()
                use_end = end_dt.timestamp()
                if end_dt.date() > start_dt.date() and idx > 0:
                    prev_start = (start_dt - timedelta(days=1)).timestamp()
                    prev_end = (end_dt - timedelta(days=1)).timestamp()
                    if last_ts is not None and prev_start <= last_ts < prev_end:
                        use_start, use_end = prev_start, prev_end
                    elif fname not in prev_names and (
                        start_dt > now_dt
                        or (last_ts is not None and prev_end > last_ts and not has_evening_pre_wrap)
                    ):
                        use_start, use_end = prev_start, prev_end
                archives.append((use_start, use_end, fname, finfo))

        archives.sort(key=lambda item: (item[0], item[1], item[3].path))
        return archives

    async def _has_new_zeek_archive(
        self,
        stream: str,
        log_name: str,
        ckpt: Checkpoint,
    ) -> bool:
        _, known_archives = self._get_rotation_state(stream)
        archives = await self._list_zeek_archives(stream, log_name, ckpt.last_ts)
        for _, end_ts, _, finfo in archives:
            if ckpt.last_ts is not None and end_ts <= ckpt.last_ts:
                continue
            if known_archives is None:
                return True
            if finfo.path not in known_archives or known_archives[finfo.path] != finfo.size:
                return True
        return False

    async def _read_zeek_archive(
        self,
        stream: str,
        archive_path: str,
        cache: dict[str, bytes],
    ) -> bytes | None:
        if archive_path in cache:
            return cache[archive_path]
        raw_gz = await self._with_retry(
            f"read_all:{stream}:archive",
            partial(self._transport.read_all, archive_path),
        )
        try:
            decompressed = gzip.decompress(raw_gz)
        except (OSError, EOFError, zlib.error):
            return None
        cache[archive_path] = decompressed
        return decompressed

    def _handle_zeek_rotation_wait(
        self,
        stream: str,
        path: str,
        new_fid: str,
        new_size: int,
        ckpt: Checkpoint,
        pending_since: float | None,
        known_archives: dict[str, int] | None,
        current_archive_map: dict[str, int],
    ) -> bool:
        """Return True if wait timed out (gap recorded), False if still waiting (keep old ckpt)."""
        now_epoch = self._now_utc().timestamp()
        start_wait = now_epoch if pending_since is None else pending_since
        elapsed = max(0.0, now_epoch - start_wait)
        wait_limit = float(self._settings.zeek_rotation_wait_seconds)
        if elapsed < wait_limit:
            self._save_rotation_state(
                stream,
                start_wait,
                known_archives if known_archives is not None else {},
            )
            return False

        self._save_rotation_state(stream, None, current_archive_map)
        self._audit.append(
            "zeek_rotation_gap",
            {
                "stream": stream,
                "path": path,
                "old_file_id": ckpt.file_id,
                "new_file_id": new_fid,
                "old_offset": ckpt.offset,
                "new_size": new_size,
                "last_ts": ckpt.last_ts,
                "waited_seconds": elapsed,
            },
        )
        return True

    async def _recover_zeek_rotated_tail(
        self,
        stream: str,
        log_name: str,
        path: str,
        new_fid: str,
        new_size: int,
        ckpt: Checkpoint,
        last_ts: float | None,
        batch_seen: set[str],
    ) -> tuple[
        bool,
        list[dict[str, Any]],
        list[tuple[str, float]],
        int,
        int,
        float | None,
        list[dict[str, Any]],
        dict[str, int],
    ]:
        all_archives = await self._list_zeek_archives(stream, log_name, ckpt.last_ts)
        pending_since, known_archives = self._get_rotation_state(stream)
        current_archive_map = {item[3].path: item[3].size for item in all_archives}
        decompressed_cache: dict[str, bytes] = {}
        to_read: list[tuple[int, bytes, str]] = []

        if ckpt.offset > 0:
            if ckpt.last_ts is not None:
                in_span = [
                    i
                    for i, (s_ts, e_ts, _, _) in enumerate(all_archives)
                    if s_ts <= ckpt.last_ts < e_ts
                ]
                after_span = [
                    i
                    for i, (_, e_ts, _, _) in enumerate(all_archives)
                    if i not in in_span and e_ts > ckpt.last_ts
                ]
                before_span = [
                    i
                    for i in range(len(all_archives) - 1, -1, -1)
                    if i not in in_span and i not in after_span
                ]
                probe_order = in_span + after_span + before_span
            else:
                probe_order = list(range(len(all_archives) - 1, -1, -1))

            anchor_idx: int | None = None
            for idx in probe_order:
                arc_path = all_archives[idx][3].path
                decompressed = await self._read_zeek_archive(stream, arc_path, decompressed_cache)
                if decompressed is None or len(decompressed) < ckpt.offset:
                    continue
                if ckpt.tail_hash is not None:
                    start = max(0, ckpt.offset - _TAIL_CHECK_BYTES)
                    if sha256_hex(decompressed[start : ckpt.offset]) != ckpt.tail_hash:
                        continue
                anchor_idx = idx
                break

            if anchor_idx is None:
                timed_out = self._handle_zeek_rotation_wait(
                    stream, path, new_fid, new_size, ckpt,
                    pending_since, known_archives, current_archive_map,
                )
                return (timed_out, [], [], 0, 0, last_ts, [], current_archive_map)

            anchor_path = all_archives[anchor_idx][3].path
            to_read.append((ckpt.offset, decompressed_cache[anchor_path], anchor_path))
            for j in range(anchor_idx + 1, len(all_archives)):
                next_path = all_archives[j][3].path
                dec_j = await self._read_zeek_archive(stream, next_path, decompressed_cache)
                if dec_j is None:
                    timed_out = self._handle_zeek_rotation_wait(
                        stream, path, new_fid, new_size, ckpt,
                        pending_since, known_archives, current_archive_map,
                    )
                    return (timed_out, [], [], 0, 0, last_ts, [], current_archive_map)
                to_read.append((0, dec_j, next_path))
        else:
            selected_indices = [
                i
                for i, (_, end_ts, _, finfo) in enumerate(all_archives)
                if (ckpt.last_ts is None or end_ts > ckpt.last_ts)
                and (
                    known_archives is None
                    or finfo.path not in known_archives
                    or known_archives[finfo.path] != finfo.size
                )
            ]
            if not selected_indices:
                timed_out = self._handle_zeek_rotation_wait(
                    stream, path, new_fid, new_size, ckpt,
                    pending_since, known_archives, current_archive_map,
                )
                return (timed_out, [], [], 0, 0, last_ts, [], current_archive_map)

            for idx in selected_indices:
                arc_path = all_archives[idx][3].path
                dec = await self._read_zeek_archive(stream, arc_path, decompressed_cache)
                if dec is None:
                    timed_out = self._handle_zeek_rotation_wait(
                        stream, path, new_fid, new_size, ckpt,
                        pending_since, known_archives, current_archive_map,
                    )
                    return (timed_out, [], [], 0, 0, last_ts, [], current_archive_map)
                to_read.append((0, dec, arc_path))

        all_records: list[dict[str, Any]] = []
        all_dedup: list[tuple[str, float]] = []
        total_lines = 0
        total_dlq = 0
        updated_ts = last_ts
        recovery_audits: list[dict[str, Any]] = []

        for start_off, decompressed, arc_path in to_read:
            lines = _extract_zeek_lines(decompressed, start_off)
            recs, d_entries, l_read, dlq_cnt, updated_ts = self._parse_zeek_lines(
                stream, log_name, arc_path, lines, updated_ts, batch_seen
            )
            all_records.extend(recs)
            all_dedup.extend(d_entries)
            total_lines += l_read
            total_dlq += dlq_cnt
            recovery_audits.append(
                {
                    "stream": stream,
                    "archive_path": arc_path,
                    "old_offset": start_off,
                    "archive_size": len(decompressed),
                    "lines_recovered": l_read,
                }
            )

        return (
            True,
            all_records,
            all_dedup,
            total_lines,
            total_dlq,
            updated_ts,
            recovery_audits,
            current_archive_map,
        )

    def _commit_zeek_batch(
        self,
        path: str,
        records: list[dict[str, Any]],
        dedup_entries: list[tuple[str, float]],
        save_position: Callable[[], None] | None = None,
    ) -> None:
        conn = self._checkpoint.conn
        dedup_shared = getattr(self._dedup, "_conn", None) is conn
        with transaction(conn):
            if dedup_entries and dedup_shared:
                self._dedup.mark_seen_many(dedup_entries)
            if records:
                self._zeek_store_add_many_in_tx(conn, records)
                for rec in records:
                    self._heuristics.add_record(rec, dlq=self._dlq, path=path)
            if save_position is not None:
                save_position()
        if dedup_entries and not dedup_shared:
            self._dedup.mark_seen_many(dedup_entries)

    async def _backfill_compressed(self, since: date) -> tuple[list[NormalizedAlert], int, int]:
        """Read-only catch-up of rotated ``.gz`` logs from *since* (UTC).

        Checkpoints are not touched, so live tailing is unaffected, and dedup makes a repeat harmless.
        Uncompressed EVE files and ``current/`` Zeek logs are left to the normal poll.
        """
        since_ts = datetime(since.year, since.month, since.day, tzinfo=UTC).timestamp()
        alerts: list[NormalizedAlert] = []
        lines_read = 0
        dlq_count = 0
        files: list[str] = []
        failed: list[str] = []

        # Zeek first, so conn rows are stored before any bundle for a backfilled alert is built.
        for log_name in self._settings.zeek_logs:
            stream = f"zeek:{log_name}"
            for _, _, _, finfo in await self._list_zeek_archives(stream, log_name, since_ts):
                data = await self._read_zeek_archive(stream, finfo.path, {})
                if data is None:
                    failed.append(finfo.path)
                    continue
                records, dedup_entries, n_lines, n_dlq, _ = self._parse_zeek_lines(
                    stream, log_name, finfo.path, _extract_zeek_lines(data, 0), None, set()
                )
                self._commit_zeek_batch(finfo.path, records, dedup_entries)
                files.append(finfo.path)
                lines_read += n_lines
                dlq_count += n_dlq

        found: dict[str, FileInfo] = {}
        for pattern in (self._settings.eve_glob, f"{self._settings.eve_glob}.gz"):
            for finfo in await self._with_retry(
                "list_eve:backfill",
                partial(self._transport.list_files, self._settings.eve_dir, pattern),
            ):
                found[finfo.path] = finfo
        ordered = sorted(found.values(), key=lambda f: Path(f.path).name)
        for idx, finfo in enumerate(ordered):
            if not finfo.path.endswith(".gz"):
                continue
            # A file covers the time until the next one starts (names carry the start date).
            if idx + 1 < len(ordered):
                next_day = re.search(r"\d{4}-\d{2}-\d{2}", Path(ordered[idx + 1].path).name)
                if next_day is not None and next_day.group(0) < since.isoformat():
                    continue
            raw = await self._with_retry("read_all:eve_backfill", partial(self._transport.read_all, finfo.path))
            try:
                data = gzip.decompress(raw)
            except (OSError, EOFError, zlib.error):
                failed.append(finfo.path)
                continue
            file_alerts, n_lines, n_dlq, _, file_dedup = self._process_eve_lines(
                finfo.path, _extract_zeek_lines(data, 0)
            )
            wanted = [(a, d) for a, d in zip(file_alerts, file_dedup, strict=True) if d[1] >= since_ts]
            with _maybe_transaction(self._checkpoint.conn):
                self._persist([a for a, _ in wanted])
                self._dedup.mark_seen_many([d for _, d in wanted])
            self._committed.extend(a for a, _ in wanted)
            alerts.extend(a for a, _ in wanted)
            files.append(finfo.path)
            lines_read += n_lines
            dlq_count += n_dlq

        self._audit.append(
            "integration_backfill",
            {
                "since": since.isoformat(),
                "files_read": files,
                "files_failed": failed,
                "lines_read": lines_read,
                "alerts_emitted": len(alerts),
                "dlq_count": dlq_count,
            },
        )
        return (alerts, lines_read, dlq_count)

    async def _poll_single_zeek_log(
        self,
        log_name: str,
        zeek_dir: str,
        stream_positions: dict[str, dict[str, Any]],
    ) -> tuple[int, int]:
        stream = f"zeek:{log_name}"
        path = posixpath.join(zeek_dir.rstrip("/") or "/", log_name)
        info: FileInfo | None = await self._with_retry(
            f"stat:{stream}",
            partial(self._transport.stat, path),
        )
        if info is None:
            return (0, 0)

        fid = await self._with_retry(
            f"file_id:{stream}",
            partial(file_id, self._transport, info),
        )
        ckpt = self._checkpoint.get(stream)
        last_ts = ckpt.last_ts if ckpt is not None else None
        batch_records: list[dict[str, Any]] = []
        dedup_entries: list[tuple[str, float]] = []
        batch_seen: set[str] = set()
        lines_read = 0
        dlq_count = 0
        recovery_audits: list[dict[str, Any]] = []
        did_rotate = False
        archive_snapshot: dict[str, int] | None = None

        if ckpt is None:
            offset = 0
        elif await self._is_same_file(stream, info, fid, ckpt, log_name=log_name):
            offset = ckpt.offset
        else:
            did_rotate = True
            (
                proceed,
                rot_recs,
                rot_dedup,
                rot_lines,
                rot_dlq,
                last_ts,
                recovery_audits,
                archive_snapshot,
            ) = await self._recover_zeek_rotated_tail(
                stream, log_name, path, fid, info.size, ckpt, last_ts, batch_seen
            )
            if not proceed:
                stream_positions[stream] = {"path": ckpt.path, "offset": ckpt.offset}
                return (0, 0)
            batch_records.extend(rot_recs)
            dedup_entries.extend(rot_dedup)
            lines_read += rot_lines
            dlq_count += rot_dlq
            offset = 0

        new_offset, lines = await self._read_lines_from_file(stream, path, offset, info.size)
        cur_recs, cur_dedup, cur_lines, cur_dlq, last_ts = self._parse_zeek_lines(
            stream, log_name, path, lines, last_ts, batch_seen
        )
        batch_records.extend(cur_recs)
        dedup_entries.extend(cur_dedup)
        lines_read += cur_lines
        dlq_count += cur_dlq

        if archive_snapshot is None and fid == "fp:empty" and new_offset == 0:
            _, existing_known = self._get_rotation_state(stream)
            if existing_known is None:
                listed_archives = await self._list_zeek_archives(stream, log_name, last_ts)
                archive_snapshot = {item[3].path: item[3].size for item in listed_archives}

        new_tail_hash = await self._compute_tail_hash(stream, path, new_offset)

        def save_position() -> None:
            self._checkpoint.set(stream, path, fid, new_offset, last_ts, tail_hash=new_tail_hash)
            if did_rotate or archive_snapshot is not None:
                self._save_rotation_state(
                    stream,
                    None,
                    archive_snapshot if archive_snapshot is not None else {},
                )

        self._commit_zeek_batch(path, batch_records, dedup_entries, save_position)

        for audit_payload in recovery_audits:
            self._audit.append("zeek_rotation_recovered", audit_payload)

        stream_positions[stream] = {"path": path, "offset": new_offset}
        return (lines_read, dlq_count)

    async def poll(self) -> list[NormalizedAlert]:
        """Poll Suricata EVE and Zeek logs, returning deduplicated NormalizedAlerts."""
        alerts: list[NormalizedAlert] = []
        lines_read = 0
        dlq_count = 0
        stream_positions: dict[str, dict[str, Any]] = {}
        self._committed = []

        try:
            if self._backfill_since is not None:
                old_alerts, old_lines, old_dlq = await self._backfill_compressed(self._backfill_since)
                self._backfill_since = None
                alerts.extend(old_alerts)
                lines_read += old_lines
                dlq_count += old_dlq

            eve_alerts, eve_lines, eve_dlq = await self._poll_eve(stream_positions)
            alerts.extend(eve_alerts)
            lines_read += eve_lines
            dlq_count += eve_dlq

            resolved_zeek_dir = await self._resolve_zeek_dir()
            for log_name in self._settings.zeek_logs:
                z_lines, z_dlq = await self._poll_single_zeek_log(
                    log_name, resolved_zeek_dir, stream_positions
                )
                lines_read += z_lines
                dlq_count += z_dlq

            now_dt = self._clock()
            conn = self._checkpoint.conn
            heur_shared = getattr(self._heuristics, "_conn", None) is conn
            dedup_shared = getattr(self._dedup, "_conn", None) is conn
            if heur_shared and dedup_shared:
                with transaction(conn):
                    for h_alert in self._heuristics.flush_closed(now=now_dt):
                        h_key = dedup_key(
                            h_alert.source,
                            h_alert.original_ref.sid_or_uid,
                            h_alert.event_time,
                            h_alert.community_id or h_alert.flow_id,
                        )
                        if self._dedup.check_and_add(h_key, seen_at=h_alert.event_time):
                            self._persist([h_alert])
                            alerts.append(h_alert)
            else:
                for h_alert in self._heuristics.flush_closed(now=now_dt):
                    h_key = dedup_key(
                        h_alert.source,
                        h_alert.original_ref.sid_or_uid,
                        h_alert.event_time,
                        h_alert.community_id or h_alert.flow_id,
                    )
                    if self._dedup.check_and_add(h_key, seen_at=h_alert.event_time):
                        self._persist([h_alert])
                        alerts.append(h_alert)
        except _TransportExhaustedError as exc:
            self._audit.append(
                "integration_transport_error",
                {"op": exc.op, "error": str(exc.cause), "alerts_kept": len(self._committed)},
            )
            return list(self._committed)

        self._audit.append(
            "integration_poll",
            {
                "lines_read": lines_read,
                "alerts_emitted": len(alerts),
                "dlq_count": dlq_count,
                "streams": stream_positions,
            },
        )
        return alerts

    async def close(self) -> None:
        """Close underlying transport."""
        await self._transport.close()
