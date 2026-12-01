"""Adapter A: read-only file-based Suricata EVE + Zeek log ingestion."""

from __future__ import annotations

import asyncio
import gzip
import json
import posixpath
import zlib
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, TypeVar

import asyncssh

from soar.common.audit import AuditLog
from soar.common.config import Settings
from soar.common.models import NormalizedAlert
from soar.integration.base import IAlertSource
from soar.integration.checkpoint import CheckpointStore
from soar.integration.dedup import DedupStore, dedup_key
from soar.integration.dlq import DeadLetterQueue
from soar.integration.heuristics import ZeekHeuristics
from soar.integration.normalize import parse_zeek_line, suricata_alert_to_normalized, zeek_record
from soar.integration.transport import FileInfo, Transport, file_id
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
    ) -> None:
        self._settings = settings
        self._transport = transport
        self._checkpoint = checkpoint_store
        self._dedup = dedup_store
        self._zeek_store = zeek_store
        self._dlq = dlq
        self._audit = audit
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

    def _process_eve_lines(
        self,
        path: str,
        lines: list[tuple[int, bytes]],
    ) -> tuple[list[NormalizedAlert], int, int, float | None]:
        alerts: list[NormalizedAlert] = []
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
            if self._dedup.check_and_add(key, seen_at=ts_epoch):
                alerts.append(norm)

        return (alerts, lines_read, dlq_count, last_ts)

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
                self._checkpoint.set(_EVE_STREAM, live.path, fid, live.size, None)
                stream_positions[_EVE_STREAM] = {"path": live.path, "offset": live.size}
                return (alerts, 0, 0)
            start_idx = 0
            start_offset = 0
            last_ts: float | None = None
            target_files = uncompressed[start_idx:]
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
                if ckpt.file_id == "fp:empty" and ckpt.offset == 0:
                    start_offset = 0
                elif fid != ckpt.file_id or cur_info.size < ckpt.offset:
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
                file_alerts, file_lines, file_dlq, file_last_ts = self._process_eve_lines(
                    cur_info.path, lines
                )
                alerts.extend(file_alerts)
                lines_read += file_lines
                dlq_count += file_dlq
                if file_last_ts is not None:
                    last_ts = file_last_ts if last_ts is None else max(last_ts, file_last_ts)

                self._checkpoint.set(_EVE_STREAM, cur_info.path, fid, new_offset, last_ts)
                stream_positions[_EVE_STREAM] = {"path": cur_info.path, "offset": new_offset}

                newer = [f for f in uncompressed if Path(f.path).name > ckpt_name]
                if newer and new_offset >= cur_info.size:
                    target_files = newer
                    start_offset = 0
                else:
                    return (alerts, lines_read, dlq_count)
            else:
                gz_path = f"{ckpt.path}.gz"
                gz_info = await self._with_retry(
                    "stat:eve_gz",
                    lambda p=gz_path: self._transport.stat(p),
                )
                if gz_info is not None:
                    raw_gz = await self._with_retry(
                        "read_all:eve_gz",
                        lambda p=gz_path: self._transport.read_all(p),
                    )
                    try:
                        decompressed = gzip.decompress(raw_gz)
                    except (OSError, EOFError, zlib.error) as exc:
                        self._dlq.write(_EVE_STREAM, gz_path, ckpt.offset, f"gzip error: {exc}", b"")
                        dlq_count += 1
                        decompressed = b""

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
                        file_alerts, file_lines, file_dlq, file_last_ts = self._process_eve_lines(
                            gz_path, lines
                        )
                        alerts.extend(file_alerts)
                        lines_read += file_lines
                        dlq_count += file_dlq
                        if file_last_ts is not None:
                            last_ts = file_last_ts if last_ts is None else max(last_ts, file_last_ts)

                    self._checkpoint.set(_EVE_STREAM, ckpt.path, ckpt.file_id, len(decompressed), last_ts)
                    stream_positions[_EVE_STREAM] = {"path": gz_path, "offset": len(decompressed)}
                else:
                    self._audit.append("eve_file_missing", {"path": ckpt.path})

                newer = [f for f in uncompressed if Path(f.path).name > ckpt_name]
                target_files = newer if newer else uncompressed
                start_offset = 0

        for idx, finfo in enumerate(target_files):
            file_offset = start_offset if idx == 0 else 0
            fid = await self._with_retry(
                "file_id:eve",
                lambda f=finfo: file_id(self._transport, f),
            )
            new_offset, lines = await self._read_lines_from_file(
                _EVE_STREAM, finfo.path, file_offset, finfo.size
            )
            file_alerts, file_lines, file_dlq, file_last_ts = self._process_eve_lines(finfo.path, lines)
            alerts.extend(file_alerts)
            lines_read += file_lines
            dlq_count += file_dlq
            if file_last_ts is not None:
                last_ts = file_last_ts if last_ts is None else max(last_ts, file_last_ts)

            self._checkpoint.set(_EVE_STREAM, finfo.path, fid, new_offset, last_ts)
            stream_positions[_EVE_STREAM] = {"path": finfo.path, "offset": new_offset}

            # Stop if this file still has unread trailing incomplete bytes before rotating further.
            if new_offset < finfo.size:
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
        elif ckpt.file_id == "fp:empty" and ckpt.offset == 0:
            offset = 0
        elif fid != ckpt.file_id or info.size < ckpt.offset:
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
        else:
            offset = ckpt.offset

        new_offset, lines = await self._read_lines_from_file(stream, path, offset, info.size)
        lines_read = 0
        dlq_count = 0
        batch_records: list[dict[str, Any]] = []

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
            uid_or_loc = str(norm_rec.get("uid") or f"{log_name}:{line_offset}")
            dkey = dedup_key("zeek", uid_or_loc, ts_val, norm_rec.get("community_id"))
            if self._dedup.check_and_add(dkey, seen_at=ts_val):
                batch_records.append(norm_rec)

        if batch_records:
            self._zeek_store.add_many(batch_records)
            for rec in batch_records:
                self._heuristics.add_record(rec)

        self._checkpoint.set(stream, path, fid, new_offset, last_ts)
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

            for h_alert in self._heuristics.flush_closed():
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
