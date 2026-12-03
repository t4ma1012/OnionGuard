"""Wait until a NEW approval request has really reached Telegram, then print one line. Read-only.

    python -m soar.watch_approval --audit /var/log/soar/audit.jsonl --actions-db /var/lib/soar/app/actions.db

New: an ``action_pending`` audit record written after this started (or after ``--after-seq``).
Reached: the outbox holds a Telegram message id for that action.
Exit code: 0 line printed · 1 time is up · 2 cannot read.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from soar.response.workflow import ACTION_PENDING

LINE = "đã tới lúc bạn bấm nút Duyệt"


def read_audit(path: Path) -> list[dict[str, Any]]:
    """Complete records only: the service may be in the middle of writing the last line."""
    text = path.read_text(encoding="utf-8")
    return [json.loads(line) for line in text[: text.rfind("\n") + 1].splitlines() if line]


def delivered(actions_db: Path, action_id: str) -> bool:
    db = sqlite3.connect(f"{actions_db.resolve().as_uri()}?mode=ro", uri=True)
    try:
        sql = "SELECT 1 FROM tg_threads WHERE action_id = ? AND message_id > 0"
        return db.execute(sql, (action_id,)).fetchone() is not None
    finally:
        db.close()


def wait_for_request(
    audit: Path,
    actions_db: Path,
    timeout: float,
    interval: float = 5.0,
    after_seq: int | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> str | None:
    """The id of the first new request that is on Telegram, or None when *timeout* seconds have passed."""
    if after_seq is None:
        records = read_audit(audit)
        after_seq = int(records[-1]["seq"]) if records else 0
    deadline = clock() + timeout
    while True:
        for record in read_audit(audit):
            if record["seq"] > after_seq and record["event"] == ACTION_PENDING:
                action_id = str(record["data"]["action_id"])
                if delivered(actions_db, action_id):
                    return action_id
        if clock() >= deadline:
            return None
        sleep(interval)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="soar.watch_approval", description=__doc__)
    parser.add_argument("--audit", required=True, type=Path)
    parser.add_argument("--actions-db", required=True, type=Path)
    parser.add_argument("--timeout", type=float, default=1200.0, help="giây")
    parser.add_argument("--interval", type=float, default=5.0, help="giây giữa hai lần xem")
    parser.add_argument("--after-seq", type=int, help="chỉ tính bản ghi audit sau số này (mặc định: cuối file)")
    args = parser.parse_args(argv)
    try:
        action_id = wait_for_request(args.audit, args.actions_db, args.timeout, args.interval, args.after_seq)
    except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
        print(f"không đọc được: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if action_id is None:
        print("hết giờ: chưa có yêu cầu duyệt mới nào tới được Telegram", file=sys.stderr)
        return 1
    print(LINE, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
