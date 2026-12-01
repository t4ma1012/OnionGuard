"""Dead-letter queue (JSONL) for malformed or unparseable log records."""

from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path
from typing import Any

import structlog

from soar.ai.redact import redact_text
from soar.common.compat import UTC
from soar.common.crypto import canonical_json

_LOGGER = structlog.get_logger(__name__)


class DeadLetterQueue:
    """Append-only JSONL dead-letter queue that never crashes ingestion on write failures."""

    def __init__(self, path: str | Path, max_raw_chars: int = 2048) -> None:
        self.path = Path(path)
        self._max_raw_chars = max_raw_chars

    def write(
        self,
        stream: str,
        path: str,
        offset: int,
        error: str,
        raw: str | bytes,
    ) -> dict[str, Any] | None:
        """Record an unparseable log line truncated to *max_raw_chars* without raising."""
        try:
            raw_text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
            redacted_raw, _ = redact_text(raw_text)
            record: dict[str, Any] = {
                "ts": datetime.now(UTC).isoformat(),
                "stream": stream,
                "path": path,
                "offset": offset,
                "error": error,
                "raw": redacted_raw[: self._max_raw_chars],
            }
            self.path.parent.mkdir(parents=True, exist_ok=True)
            line = canonical_json(record) + "\n"
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
            return record
        except Exception as exc:
            _LOGGER.warning("dlq_write_failed", stream=stream, path=path, error=str(exc))
            return None
