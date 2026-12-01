"""Adapter A: read-only file-based Suricata EVE + Zeek log ingestion."""

from __future__ import annotations

import asyncio
import gzip
import json
import posixpath
import re
import sqlite3
import zlib
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, TypeVar

import asyncssh

from soar.common.audit import AuditLog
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
                late_window_seconds=settings.late_window_seconds,
                dlq=dlq,
            )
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
                lambda p=path, o=read_pos, n=to_read: self._transport.read(p, o, n),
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
            lambda p=path, s=start, n=length: self._transport.read(p, s, n),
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
    ) -> bool:
        if ckpt.file_id == "fp:empty" and ckpt.offset == 0:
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
                        lambda p=info.path, n=prefix_len: self._transport.read(p, 0, n),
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
    ) -> Checkpoint:
        if prev_ckpt is not None and Path(path).name < Path(prev_ckpt.path).name:
            raise ValueError(
                f"Refusing to move EVE checkpoint backwards from {prev_ckpt.path} to {path}"
            )
        conn = self._checkpoint.conn
        dedup_shared = getattr(self._dedup, "_conn", None) is conn
        with transaction(conn):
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
            lambda p=gz_path: self._transport.stat(p),
        )
        if gz_info is None:
            self._audit.append("eve_file_missing", {"path": ckpt.path})
            stream_positions[_EVE_STREAM] = {"path": ckpt.path, "offset": ckpt.offset}
            return (True, ckpt, [], 0, 0, last_ts)

        raw_gz = await self._with_retry(
            "read_all:eve_gz",
            lambda p=gz_path: self._transport.read_all(p),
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
            lambda p=cur_info.path: self._transport.stat(p),
        )
        if re_info is None:
            return await self._recover_eve_gz(ckpt, last_ts, stream_positions)

        if re_info.size > cur_info.size:
            re_fid = await self._with_retry(
                "file_id:eve",
                lambda f=re_info: file_id(self._transport, f),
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
            )
            stream_positions[_EVE_STREAM] = {"path": re_info.path, "offset": extra_offset}
            if extra_offset < re_info.size:
                return (False, ckpt, alerts, lines_read, dlq_count, last_ts)
            return (True, ckpt, alerts, lines_read, dlq_count, last_ts)

        if new_offset < re_info.size:
            tail_len = re_info.size - new_offset
            tail_raw = await self._with_retry(
                "read:eve_tail",
                lambda p=re_info.path, o=new_offset, n=tail_len: self._transport.read(p, o, n),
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
                    lambda f=live: file_id(self._transport, f),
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
                lambda p=ckpt.path: self._transport.stat(p),
            )
            ckpt_name = Path(ckpt.path).name

            if cur_info is not None:
                fid = await self._with_retry(
                    "file_id:eve",
                    lambda f=cur_info: file_id(self._transport, f),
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
                lambda f=finfo: file_id(self._transport, f),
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
                lambda p=raw: self._transport.realpath(p),
            )
        return raw

    def _zeek_archive_root(self) -> str:
        configured = self._settings.zeek_archive_dir
        if configured != "/nsm/zeek/logs":
            return configured
        zeek_dir_clean = self._settings.zeek_dir.rstrip("/") or "/"
        if zeek_dir_clean != "/nsm/zeek/logs/current":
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
    def _match_zeek_archive_range(
        filename: str,
        log_type: str,
        dir_date: datetime,
        last_ts: float | None,
        allow_prev_day_wrap: bool,
    ) -> tuple[float, float] | None:
        pattern = rf"^{re.escape(log_type)}\.(\d{{2}}):(\d{{2}}):(\d{{2}})-(\d{{2}}):(\d{{2}}):(\d{{2}})\.log\.gz$"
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

        start_ts = start_dt.timestamp()
        end_ts = end_dt.timestamp()
        if last_ts is None:
            return (start_ts, end_ts)
        if start_ts <= last_ts <= end_ts:
            return (start_ts, end_ts)
        if allow_prev_day_wrap and end_dt.date() > start_dt.date():
            prev_start = (start_dt - timedelta(days=1)).timestamp()
            prev_end = (end_dt - timedelta(days=1)).timestamp()
            if prev_start <= last_ts <= prev_end:
                return (prev_start, prev_end)
        return None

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
    ) -> tuple[list[dict[str, Any]], list[tuple[str, float]], int, int, float | None]:
        log_type = log_name[:-4] if log_name.endswith(".log") else log_name
        archive_root = self._zeek_archive_root()
        if ckpt.last_ts is not None:
            ref_dt = datetime.fromtimestamp(ckpt.last_ts, tz=UTC)
            search_dates = [ref_dt, ref_dt + timedelta(days=1)]
        else:
            ref_dt = self._clock().astimezone(UTC)
            search_dates = [ref_dt, ref_dt - timedelta(days=1)]

        candidates: list[tuple[float, float, str, FileInfo]] = []
        glob_pat = f"{log_type}.*.log.gz"
        for idx, d in enumerate(search_dates):
            dated_dir = posixpath.join(archive_root.rstrip("/") or "/", d.strftime("%Y-%m-%d"))
            listed = await self._with_retry(
                f"list_zeek_archive:{stream}",
                lambda dd=dated_dir, pat=glob_pat: self._transport.list_files(dd, pat),
            )
            allow_wrap = ckpt.last_ts is not None and idx > 0
            for finfo in listed:
                fname = posixpath.basename(finfo.path)
                span = self._match_zeek_archive_range(fname, log_type, d, ckpt.last_ts, allow_wrap)
                if span is not None:
                    candidates.append((span[1], span[0], fname, finfo))

        candidates.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)

        for _, _, _, archive_info in candidates:
            raw_gz = await self._with_retry(
                f"read_all:{stream}:archive",
                lambda p=archive_info.path: self._transport.read_all(p),
            )
            try:
                decompressed = gzip.decompress(raw_gz)
            except (OSError, EOFError, zlib.error):
                continue

            if len(decompressed) < ckpt.offset:
                continue
            if ckpt.offset > 0 and ckpt.tail_hash is not None:
                start = max(0, ckpt.offset - _TAIL_CHECK_BYTES)
                if sha256_hex(decompressed[start : ckpt.offset]) != ckpt.tail_hash:
                    continue

            lines: list[tuple[int, bytes]] = []
            if len(decompressed) > ckpt.offset:
                remaining = decompressed[ckpt.offset :]
                consumed_len, lines = _split_complete_lines(remaining, ckpt.offset)
                if consumed_len < len(remaining):
                    tail = remaining[consumed_len:]
                    if tail.endswith(b"\r"):
                        tail = tail[:-1]
                    if tail.strip():
                        lines.append((ckpt.offset + consumed_len, tail))

            records, dedup_entries, lines_read, dlq_count, updated_ts = self._parse_zeek_lines(
                stream, log_name, archive_info.path, lines, last_ts, batch_seen
            )
            self._audit.append(
                "zeek_rotation_recovered",
                {
                    "stream": stream,
                    "archive_path": archive_info.path,
                    "old_offset": ckpt.offset,
                    "archive_size": len(decompressed),
                    "lines_recovered": lines_read,
                },
            )
            return (records, dedup_entries, lines_read, dlq_count, updated_ts)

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
            },
        )
        return ([], [], 0, 0, last_ts)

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
            lambda p=path: self._transport.stat(p),
        )
        if info is None:
            return (0, 0)

        fid = await self._with_retry(
            f"file_id:{stream}",
            lambda f=info: file_id(self._transport, f),
        )
        ckpt = self._checkpoint.get(stream)
        last_ts = ckpt.last_ts if ckpt is not None else None
        batch_records: list[dict[str, Any]] = []
        dedup_entries: list[tuple[str, float]] = []
        batch_seen: set[str] = set()
        lines_read = 0
        dlq_count = 0

        if ckpt is None:
            offset = 0
        elif await self._is_same_file(stream, info, fid, ckpt):
            offset = ckpt.offset
        else:
            rot_recs, rot_dedup, rot_lines, rot_dlq, last_ts = await self._recover_zeek_rotated_tail(
                stream, log_name, path, fid, info.size, ckpt, last_ts, batch_seen
            )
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

        new_tail_hash = await self._compute_tail_hash(stream, path, new_offset)
        conn = self._checkpoint.conn
        dedup_shared = getattr(self._dedup, "_conn", None) is conn
        with transaction(conn):
            if dedup_entries and dedup_shared:
                self._dedup.mark_seen_many(dedup_entries)
            if batch_records:
                self._zeek_store_add_many_in_tx(conn, batch_records)
                for rec in batch_records:
                    self._heuristics.add_record(rec, dlq=self._dlq, path=path)
            self._checkpoint.set(stream, path, fid, new_offset, last_ts, tail_hash=new_tail_hash)

        if dedup_entries and not dedup_shared:
            self._dedup.mark_seen_many(dedup_entries)

        stream_positions[stream] = {"path": path, "offset": new_offset}
        return (lines_read, dlq_count)

    async def poll(self) -> list[NormalizedAlert]:
        """Poll Suricata EVE and Zeek logs, returning deduplicated NormalizedAlerts."""
        alerts: list[NormalizedAlert] = []
        lines_read = 0
        dlq_count = 0
        stream_positions: dict[str, dict[str, Any]] = {}

        try:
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
                        alerts.append(h_alert)
        except _TransportExhaustedError as exc:
            self._audit.append(
                "integration_transport_error",
                {"op": exc.op, "error": str(exc.cause)},
            )
            return []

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
