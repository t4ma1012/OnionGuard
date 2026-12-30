"""A fake VIC: the REAL soar_contain.sh run locally against mock ``iptables`` and ``ip`` programs."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence
from pathlib import Path

from soar.response.executor import VictimUnreachable

_IPTABLES = r"""#!/usr/bin/env bash
# mock: rules are lines "INPUT|OUTPUT <args...>" in $STATE
STATE="@STATE@"; touch "$STATE"
[[ -f "$STATE.broken" ]] && exit 4
[[ "$1" == "-w" ]] && shift
op="$1"; shift
case "$op" in
  -S) echo "-P $1 ACCEPT"; grep "^$1 " "$STATE" | sed 's/^/-A /' ;;
  -C) [[ -f "$STATE.check_broken" ]] && exit 4
      grep -qxF -- "$*" "$STATE" ;;
  -I) { echo "$*"; cat "$STATE"; } > "$STATE.new"; mv "$STATE.new" "$STATE" ;;
  -D) grep -qxF -- "$*" "$STATE" || exit 1
      awk -v r="$*" '!done && $0==r {done=1; next} {print}' "$STATE" > "$STATE.new"
      mv "$STATE.new" "$STATE" ;;
  *) echo "mock iptables: unsupported $op" >&2; exit 9 ;;
esac
"""
_SYSTEMD_RUN = r"""#!/usr/bin/env bash
# mock: a timer is a line "<unit> <on-active> <command...>" in $TIMERS
TIMERS="@TIMERS@"; touch "$TIMERS"
[[ -f "$TIMERS.broken" ]] && exit 1
unit="" delay=""
while [[ "$1" == --* ]]; do
  case "$1" in --unit=*) unit="${1#*=}" ;; --on-active=*) delay="${1#*=}" ;; esac
  shift
done
grep -q "^$unit " "$TIMERS" && { echo "unit $unit already exists" >&2; exit 1; }
echo "$unit $delay $*" >> "$TIMERS"
"""
_SYSTEMCTL = r"""#!/usr/bin/env bash
TIMERS="@TIMERS@"; touch "$TIMERS"
[[ "$1" == "is-active" ]] && { unit="${@: -1}"; grep -q "^${unit%.timer} " "$TIMERS"; exit; }
[[ "$1" == "stop" ]] && sed -i "/^${2%.timer} /d" "$TIMERS"
exit 0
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
        self.timer_file = root / "timers"
        systemd_run, systemctl = root / "systemd-run", root / "systemctl"
        systemd_run.write_text(_SYSTEMD_RUN.replace("@TIMERS@", str(self.timer_file)), encoding="utf-8")
        systemctl.write_text(_SYSTEMCTL.replace("@TIMERS@", str(self.timer_file)), encoding="utf-8")
        sudo = root / "sudo"
        sudo.write_text(f'#!/usr/bin/env bash\nshift 2\nexec bash "{root}/soar_contain.sh" "$@"\n', encoding="utf-8")
        for program in (iptables, ip, systemd_run, systemctl, sudo):
            program.chmod(0o755)
        source = Path("scripts/soar_contain.sh").read_text(encoding="utf-8")
        for old, new in (
            ('LAB_IFACE="CHANGE_ME"', f'LAB_IFACE="{iface}"'),
            ('IPTABLES="/usr/sbin/iptables"', f'IPTABLES="{iptables}"'),
            ('IP_CMD="ip"', f'IP_CMD="{ip}"'),
            ('SYSTEMD_RUN="/usr/bin/systemd-run"', f'SYSTEMD_RUN="{systemd_run}"'),
            ('SYSTEMCTL="/usr/bin/systemctl"', f'SYSTEMCTL="{systemctl}"'),
            ('SUDO="/usr/bin/sudo"', f'SUDO="{sudo}"'),
            ('LOCKDIR="/run/soar_contain"', f'LOCKDIR="{root}/lockdir"'),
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

    def gate(self, original_command: str) -> int:
        """What sshd does for a key locked with command=: the client's wish arrives only in the environment."""
        env = {**os.environ, "SSH_ORIGINAL_COMMAND": original_command}
        return subprocess.run(["bash", str(self.script), "gate"], env=env, capture_output=True, timeout=30).returncode

    def timers(self) -> list[list[str]]:
        """``[unit, delay, script, verb, action_id, ip]`` for every pending expiry timer."""
        if not self.timer_file.exists():
            return []
        return [line.split() for line in self.timer_file.read_text(encoding="utf-8").splitlines()]

    def fire_timers(self) -> list[int]:
        """Time passes on the victim while the SOAR host is gone."""
        return [self.sh(*timer[3:])[0] for timer in self.timers()]

    def all_rules(self) -> list[str]:
        return self.state.read_text(encoding="utf-8").splitlines() if self.state.exists() else []

    def rules(self) -> list[str]:
        """The inbound chain."""
        return [r for r in self.all_rules() if r.startswith("INPUT ")]
