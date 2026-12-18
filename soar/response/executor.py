"""Executor (spec §10.3): endpoint-level containment on the victim through one whitelisted wrapper.

DRY-RUN unless the operator sets ``SOAR_EXECUTOR_LIVE=1``: without a shell nothing leaves this process.
The only remote command ever sent is ``sudo -n /usr/local/sbin/soar_contain.sh <verb> <action_id> <ip>``.
"""

from __future__ import annotations

import asyncio
import os
import re
import shlex
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import Protocol

import asyncssh

from soar.common.audit import AuditLog
from soar.common.compat import StrEnum
from soar.common.config import Settings
from soar.common.models import ActionState
from soar.common.safety import block_target_violation
from soar.response.policy import ApprovedAction
from soar.response.state_store import ActionStore, StoredAction, utcnow

LIVE_FLAG = "SOAR_EXECUTOR_LIVE"
WRAPPER = "/usr/local/sbin/soar_contain.sh"
ACTION_ID_RE = re.compile(r"^ACT-\d{8}-[0-9a-f]{8}$")
TAG_RE = re.compile(r"SOAR-(ACT-\d{8}-[0-9a-f]{8})")
RC_OK, RC_ABSENT, RC_MISMATCH = 0, 3, 4
# last_error markers; the approver's messages are chosen from them, so a claim is only made when checked.
CHECKED_ABSENT = "asked the victim: no such rule"
UNKNOWN = "cannot tell whether the rule is on the victim"
APPLIED_UNCONFIRMED = "execution was interrupted and the rule IS on the victim: please confirm"


class VictimUnreachable(Exception):
    """The victim could not be asked; nothing is known about the rule."""


class RuleStatus(StrEnum):
    PRESENT = "present"
    ABSENT = "absent"
    MISMATCH = "mismatch"


class VictimShell(Protocol):
    async def run(self, management_ip: str, args: Sequence[str]) -> tuple[int, str]:
        """Run the wrapper with *args*; return (exit code, stdout) or raise VictimUnreachable."""
        ...


class SshVictimShell:
    """Key-based SSH as ``soar-exec``. Host key must already be known; never auto-accepted."""

    def __init__(self, settings: Settings, timeout: float = 20.0) -> None:
        for path in (settings.exec_ssh_key_path, settings.exec_known_hosts_path):
            if not Path(path).is_file():
                raise FileNotFoundError(f"live execution needs the file {path}")
        self.settings, self.timeout = settings, timeout

    async def run(self, management_ip: str, args: Sequence[str]) -> tuple[int, str]:
        command = " ".join(["sudo", "-n", WRAPPER, *(shlex.quote(a) for a in args)])
        try:
            return await asyncio.wait_for(self._run(management_ip, command), self.timeout)
        except (OSError, asyncssh.Error, asyncio.TimeoutError) as exc:
            raise VictimUnreachable(f"{type(exc).__name__}: {exc}") from exc

    async def _run(self, management_ip: str, command: str) -> tuple[int, str]:
        async with asyncssh.connect(
            management_ip,
            username=self.settings.exec_ssh_user,
            client_keys=[self.settings.exec_ssh_key_path],
            known_hosts=self.settings.exec_known_hosts_path,
        ) as conn:
            result = await conn.run(command, check=False)
        if result.exit_status is None:
            raise VictimUnreachable("remote command ended without an exit status")
        return result.exit_status, str(result.stdout or "")


class Executor:
    """``shell=None`` is DRY-RUN. ``lock`` is shared with the reconciler so they never interleave."""

    def __init__(
        self,
        settings: Settings,
        store: ActionStore,
        audit: AuditLog,
        shell: VictimShell | None = None,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.settings, self.store, self.audit, self.shell, self.clock = settings, store, audit, shell, clock
        self.lock = asyncio.Lock()

    @property
    def live(self) -> bool:
        return self.shell is not None

    async def call(self, action: StoredAction, verb: str) -> int:
        """Validate every argument again, then run one wrapper verb on the victim."""
        if self.shell is None:
            raise RuntimeError("dry-run executor never contacts a victim")
        if verb not in ("add", "remove", "check") or not ACTION_ID_RE.match(action.action_id):
            raise ValueError("refusing to build a command from invalid verb/action_id")
        ip = str(action.block_src_ip)
        if verb == "add":  # check/remove must keep working if the protected list grows after the block
            stored = self.store.get(action.action_id)
            if stored is None or stored.state != ActionState.EXECUTING or str(stored.block_src_ip) != ip:
                raise PermissionError("add is only sent for the stored action while it is executing")
            why = block_target_violation(ip, self.settings, victim_ip=action.lab_ip)
            if why:
                raise ValueError(why)
        host = next((h for h in self.settings.inventory if h.target_host_id == action.target_host_id), None)
        if host is None or str(host.management_ip) != str(action.management_ip):
            raise ValueError("management_ip does not match the inventory")
        args = [verb, action.action_id, ip]
        if verb == "add":  # the victim removes the rule by itself after this long, even if we are gone
            args.append(str(action.duration_minutes))
        rc, _ = await self.shell.run(str(action.management_ip), args)
        self.audit.append("victim_command", {"action_id": action.action_id, "verb": verb, "ip": ip, "rc": rc})
        return rc

    async def list_tags(self, management_ip: str) -> set[str]:
        """Action ids of every ``SOAR-<action_id>`` rule on one inventory host (read-only)."""
        if self.shell is None:
            raise RuntimeError("dry-run executor never contacts a victim")
        if management_ip not in {str(h.management_ip) for h in self.settings.inventory}:
            raise ValueError("management_ip is not in the inventory")
        rc, out = await self.shell.run(management_ip, ["list"])
        if rc != RC_OK:
            raise VictimUnreachable(f"list failed with exit code {rc}")  # never read as "no rules"
        return {m.group(1) for m in (TAG_RE.fullmatch(w) for w in out.split()) if m}

    async def status(self, action: StoredAction) -> RuleStatus:
        rc = await self.call(action, "check")
        if rc == RC_OK:
            return RuleStatus.PRESENT
        if rc == RC_ABSENT:
            return RuleStatus.ABSENT
        if rc == RC_MISMATCH:
            return RuleStatus.MISMATCH
        raise VictimUnreachable(f"check failed with exit code {rc}")  # unknown is never "absent"

    def move(self, action_id: str, old: ActionState, event: str, **changes: object) -> StoredAction:
        updated = self.store.transition(action_id, old, **changes)
        if updated is None:
            current = self.store.get(action_id)
            assert current is not None
            return current
        self.audit.append(
            event, {"action_id": action_id, "from": old.value, "to": updated.state.value, "error": updated.last_error}
        )
        return updated

    async def execute(self, approved: ApprovedAction) -> StoredAction:
        if not isinstance(approved, ApprovedAction):
            raise PermissionError("Executor only accepts an ApprovedAction from the Policy Engine")
        async with self.lock:
            return await self._execute(approved)

    async def _execute(self, approved: ApprovedAction) -> StoredAction:
        action = self.store.get(approved.action_id)
        if action is None:
            raise KeyError(approved.action_id)
        if action.state != ActionState.APPROVED:  # duplicate delivery: report, never apply twice
            self.audit.append("execute_ignored", {"action_id": action.action_id, "state": action.state.value})
            return action
        if (str(action.block_src_ip), str(action.management_ip)) != (approved.block_src_ip, approved.management_ip):
            raise PermissionError("approved parameters differ from the stored action")
        if self.clock() >= action.approval_expires_at:
            return self.move(action.action_id, ActionState.APPROVED, "approval_expired", state=ActionState.EXPIRED)
        why = block_target_violation(action.block_src_ip, self.settings, victim_ip=action.lab_ip)
        if action.dry_run and self.live:
            why = why or "approved while shown as DRY-RUN; propose again for a real block"
        if why:
            return self.move(action.action_id, ActionState.APPROVED, "execute_refused",
                             state=ActionState.FAILED, last_error=why)
        duration = timedelta(minutes=action.duration_minutes)
        # Write-ahead: "executing" (with its expiry) is durable BEFORE anything touches the victim.
        claimed = self.store.transition(action.action_id, ActionState.APPROVED, state=ActionState.EXECUTING,
                                        dry_run=not self.live, expires_at=self.clock() + duration)
        if claimed is None:  # another worker took it: only the winner may touch the victim
            return self.store.get(action.action_id) or action
        action = claimed
        self.audit.append("action_executing", {"action_id": action.action_id, "dry_run": action.dry_run})
        if not self.live:
            self.audit.append("dry_run", {"action_id": action.action_id, "would_block": str(action.block_src_ip)})
            return self._activate(action, "dry-run: no rule was applied")
        try:
            if await self.status(action) != RuleStatus.ABSENT:
                return self.move(action.action_id, ActionState.EXECUTING, "action_needs_review",
                                 state=ActionState.NEEDS_REVIEW, last_error="rule tag already present before apply")
            rc = await self.call(action, "add")
            status = await self.status(action)
        except VictimUnreachable as exc:
            # The rule may or may not exist: stay "executing", the reconciler asks the victim later.
            return self.move(action.action_id, ActionState.EXECUTING, "execute_unconfirmed",
                             last_error=f"{UNKNOWN} ({exc})")
        if status == RuleStatus.PRESENT:
            return self._activate(action, None)
        if status == RuleStatus.ABSENT:
            return self.move(action.action_id, ActionState.EXECUTING, "action_failed",
                             state=ActionState.FAILED, last_error=f"{CHECKED_ABSENT} (add returned {rc})")
        return self.move(action.action_id, ActionState.EXECUTING, "action_needs_review",
                         state=ActionState.NEEDS_REVIEW, last_error="rule differs from what was requested")

    def _activate(self, action: StoredAction, note: str | None) -> StoredAction:
        now = self.clock()
        return self.move(action.action_id, ActionState.EXECUTING, "action_active", state=ActionState.ACTIVE,
                         applied_at=now, expires_at=now + timedelta(minutes=action.duration_minutes),
                         last_error=note)


def executor_from_env(
    settings: Settings, store: ActionStore, audit: AuditLog, environ: Mapping[str, str] | None = None
) -> Executor:
    """Live only when the operator set exactly ``SOAR_EXECUTOR_LIVE=1``; anything else is dry-run."""
    env = os.environ if environ is None else environ
    shell = SshVictimShell(settings) if env.get(LIVE_FLAG) == "1" else None
    audit.append("executor_mode", {"live": shell is not None})
    return Executor(settings, store, audit, shell)
