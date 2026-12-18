"""Workspace files, JSONL/CSV helpers and the strictly validated row types shared by all subcommands."""

from __future__ import annotations

import csv
import json
import os
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any

from soar.common.compat import UTC
from soar.common.crypto import canonical_json, sha256_hex

ARMS = ("baseline_manual", "llm", "llm_rag")
AI_ARMS = ("llm", "llm_rag")
FAKE_BANNER = "pipeline check — not model quality"


class EvalError(Exception):
    """Bad input or refused action; the CLI prints it and exits non-zero. Never swallowed silently."""


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def parse_ts(value: str, what: str) -> datetime:
    try:
        ts = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as e:
        raise EvalError(f"{what}: {value!r} is not an ISO-8601 timestamp") from e
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in rows), encoding="utf-8")


def read_csv(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        raise EvalError(f"file not found: {path}")
    with path.open(newline="", encoding="utf-8-sig") as fh:
        return [{(k or "").strip(): (v or "").strip() for k, v in row.items()} for row in csv.DictReader(fh)]


def write_csv(path: Path, columns: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=columns, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def file_sha256(path: str | Path) -> str:
    return sha256_hex(Path(path).read_text(encoding="utf-8"))


def data_hash(obj: Any) -> str:
    return sha256_hex(canonical_json(obj))


def git_state(cwd: str | Path = ".") -> dict[str, Any]:
    def git(*args: str) -> str | None:
        try:
            r = subprocess.run(["git", *args], capture_output=True, text=True, cwd=cwd, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
        return r.stdout.strip() if r.returncode == 0 else None

    status = git("status", "--porcelain")
    # SOAR_GIT_COMMIT: the VM5 workdir is a copy without .git; the operator states the commit it was copied from.
    commit = git("rev-parse", "HEAD") or os.environ.get("SOAR_GIT_COMMIT") or "unknown"
    return {"commit": commit, "dirty": None if status is None else bool(status)}
