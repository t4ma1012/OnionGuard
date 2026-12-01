"""Adapter A: read-only file-based Suricata EVE + Zeek log ingestion."""

from __future__ import annotations

import asyncio
import gzip
import json
import posixpath
import sqlite3
import zlib
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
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
                norm = suricata_alert_to_normalized(rec, path)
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

    async def _poll_single_zeek_log(
        self,
        log_name: str,
        stream_positions: dict[str, dict[str, Any]],
    ) -> tuple[int, int]:
        stream = f"zeek:{log_name}"
        path = posixpath.join(self._settings.zeek_dir.rstrip("/") or "/", log_name)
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

        if ckpt is None:
            offset = 0
        elif await self._is_same_file(stream, info, fid, ckpt):
            offset = ckpt.offset
        else:
            # TODO(CONFIRM): đọc nốt phần cuối file đã xoay trong thư mục ngày.
            self._audit.append(
                "zeek_rotation_possible_gap",
                {
                    "stream": stream,
                    "path": path,
                    "old_file_id": ckpt.file_id,
                    "new_file_id": fid,
                    "old_offset": ckpt.offset,
                    "new_size": info.size,
                },
            )
            offset = 0

        new_offset, lines = await self._read_lines_from_file(stream, path, offset, info.size)
        lines_read = 0
        dlq_count = 0
        batch_records: list[dict[str, Any]] = []
        dedup_entries: list[tuple[str, float]] = []
        batch_seen: set[str] = set()

        for line_offset, raw_line in lines:
            lines_read += 1
            try:
                parsed = parse_zeek_line(raw_line)
            except Exception as exc:
                self._dlq.write(stream, path, line_offset, str(exc), raw_line)
                dlq_count += 1
                continue

            if parsed is None:
                continue

            try:
                norm_rec = zeek_record(log_name, parsed)
            except Exception as exc:
                self._dlq.write(stream, path, line_offset, str(exc), raw_line)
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
                batch_records.append(norm_rec)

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

            for log_name in self._settings.zeek_logs:
                z_lines, z_dlq = await self._poll_single_zeek_log(log_name, stream_positions)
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
