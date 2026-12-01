"""Python 3.10 equivalents of 3.11 features (VM5 runs Ubuntu 22.04 with Python 3.10)."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum

UTC = timezone.utc


class StrEnum(str, Enum):  # noqa: UP042 - enum.StrEnum is 3.11+
    """Like enum.StrEnum: str(member) is the value (a plain (str, Enum) would give 'Cls.MEMBER')."""

    def __str__(self) -> str:
        return str(self.value)


_ISO_TAIL = re.compile(r"^(?P<head>.*?)(?:\.(?P<frac>\d+))?(?P<tz>Z|[+-]\d{2}:?\d{2})?$")


def fromisoformat(text: str) -> datetime:
    """datetime.fromisoformat with the 3.11 leniency: trailing 'Z', '+0000', any fraction length."""
    s = text.strip()
    m = _ISO_TAIL.match(s)
    if m is None:  # pragma: no cover - the pattern matches any string
        return datetime.fromisoformat(s)
    tz = m.group("tz") or ""
    if tz == "Z":
        tz = "+00:00"
    elif tz and ":" not in tz:
        tz = f"{tz[:3]}:{tz[3:]}"
    frac = m.group("frac")
    frac_part = f".{frac[:6].ljust(6, '0')}" if frac else ""
    return datetime.fromisoformat(f"{m.group('head')}{frac_part}{tz}")
