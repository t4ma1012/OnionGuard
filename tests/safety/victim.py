"""A fake VIC: the REAL soar_contain.sh run locally against mock ``iptables`` and ``ip`` programs."""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from pathlib import Path

from soar.response.executor import VictimUnreachable

_IPTABLES = r"""#!/usr/bin/env bash
# mock: rules are lines "INPUT <args...>" in $STATE
STATE="@STATE@"; touch "$STATE"
[[ -f "$STATE.broken" ]] && exit 4
[[ "$1" == "-w" ]] && shift
op="$1"; shift
case "$op" in
  -S) echo "-P INPUT ACCEPT"; sed 's/^/-A /' "$STATE" ;;
  -C) [[ -f "$STATE.check_broken" ]] && exit 4
      grep -qxF -- "$*" "$STATE" ;;
  -I) { echo "$*"; cat "$STATE"; } > "$STATE.new"; mv "$STATE.new" "$STATE" ;;
  -D) grep -qxF -- "$*" "$STATE" || exit 1
      awk -v r="$*" '!done && $0==r {done=1; next} {print}' "$STATE" > "$STATE.new"
      mv "$STATE.new" "$STATE" ;;
  *) echo "mock iptables: unsupported $op" >&2; exit 9 ;;
esac
"""
_IP = r"""#!/usr/bin/env bash
echo "3: ${@: -1}    inet @ADDR@/24 brd 10.10.10.255 scope global ${@: -1}"
"""


class FakeVictim:
    def __init__(self, root: Path, iface: str = "ens34", addr: str = "10.10.10.20") -> None:
        root.mkdir(parents=True, exist_ok=True)
        self.state = root / "rules"
        iptables, ip = root / "iptables", root / "ip"
        iptables.write_text(_IPTABLES.replace("@STATE@", str(self.state)), encoding="utf-8")
        ip.write_text(_IP.replace("@ADDR@", addr), encoding="utf-8")
        iptables.chmod(0o755)
        ip.chmod(0o755)
        source = Path("scripts/soar_contain.sh").read_text(encoding="utf-8")
        for old, new in (
            ('LAB_IFACE="CHANGE_ME"', f'LAB_IFACE="{iface}"'),
            ('IPTABLES="/usr/sbin/iptables"', f'IPTABLES="{iptables}"'),
            ('IP_CMD="ip"', f'IP_CMD="{ip}"'),
        ):
            assert old in source
            source = source.replace(old, new)
        self.script = root / "soar_contain.sh"
        self.script.write_text(source, encoding="utf-8")
        self.calls: list[list[str]] = []
        self.unreachable = False
        self.fail_verbs: set[str] = set()
        self.drop_reply_for: set[str] = set()  # the command runs, then the connection dies

    def sh(self, *args: str) -> tuple[int, str]:
        p = subprocess.run(["bash", str(self.script), *args], capture_output=True, text=True, timeout=30)
        return p.returncode, p.stdout

    async def run(self, management_ip: str, args: Sequence[str]) -> tuple[int, str]:
        assert management_ip == "10.10.1.20"
        self.calls.append(list(args))
        if self.unreachable:
            raise VictimUnreachable("simulated: no route to host")
        if args[0] in self.fail_verbs:
            return 1, ""
        result = self.sh(*args)
        if args[0] in self.drop_reply_for:
            raise VictimUnreachable("simulated: connection lost after the command ran")
        return result

    def rules(self) -> list[str]:
        return self.state.read_text(encoding="utf-8").splitlines() if self.state.exists() else []
