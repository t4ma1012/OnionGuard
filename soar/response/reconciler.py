"""Reconciler (spec §10.3b): run at start-up and periodically. Makes the store match reality.

The schedule lives in the store, so a restart loses nothing. It only ever removes the rule of a known
action, never re-creates a rule, and hands anything unexpected to a human (``needs_review``).
"""

from __future__ import annotations

from datetime import datetime, timedelta

from soar.common.models import ActionState
from soar.response.executor import (
    APPLIED_UNCONFIRMED,
    CHECKED_ABSENT,
    RC_OK,
    UNKNOWN,
    Executor,
    RuleStatus,
    VictimUnreachable,
)
from soar.response.state_store import OPEN_STATES, StoredAction

NOT_LIVE = "real action but executor is in dry-run; check the victim by hand"
# An "add" sent just before a crash may still land; must stay well above the SSH timeout.
APPLY_GRACE = timedelta(seconds=120)
ROLLBACK_FAILED = "rollback failed"
# After giving up on a rollback, keep asking the victim (never remove): its own timer may finish the job.
RECHECK_FAILED = timedelta(minutes=10)
# The victim removes a rule itself 2 minutes after our expiry; past this, a missing rule is expected.
VICTIM_TTL_SLACK = timedelta(seconds=60)
# How often every inventory host's SOAR-* rules are compared with the store (and once at start-up).
ORPHAN_SCAN_EVERY = timedelta(minutes=10)
LATE_APPLY = "an add sent earlier landed after the action was marked failed: the rule IS on the victim"


def _unknown(a: StoredAction) -> bool:
    return a.state == ActionState.EXECUTING and (a.last_error or "").startswith(UNKNOWN)


class Reconciler:
    def __init__(self, executor: Executor) -> None:
        self.executor = executor
        self._next_scan: datetime | None = None  # None: scan at the first chance (start-up)
        executor.store.conn.execute(
            "CREATE TABLE IF NOT EXISTS orphan_rules (host TEXT NOT NULL, action_id TEXT NOT NULL, "
            "PRIMARY KEY (host, action_id))"
        )

    async def scan_orphans(self) -> tuple[list[StoredAction], list[tuple[str, str]]]:
        """Compare ``soar_contain.sh list`` on every inventory host with the store (§10.3b orphan rules).

        Returns (changed actions, ``(key, text)`` notices). Never adds a rule and never removes one itself:
        a late rule of ours goes back to ``active`` so the normal rollback removes and verifies it at its
        expiry; a rule nobody can explain goes to a human; a tag with no action is never touched.
        """
        ex = self.executor
        now = ex.clock()
        if not ex.live or (self._next_scan is not None and now < self._next_scan):
            return [], []
        self._next_scan = now + ORPHAN_SCAN_EVERY
        changed: list[StoredAction] = []
        notices: list[tuple[str, str]] = []
        async with ex.lock:
            for host in ex.settings.inventory:
                try:
                    tags = await ex.list_tags(str(host.management_ip))
                except VictimUnreachable:
                    continue  # asked again at the next scan
                for action_id in sorted(tags):
                    a = ex.store.get(action_id)
                    if a is None or a.target_host_id != host.target_host_id:
                        notices += self._unknown_rule(host.target_host_id, action_id)
                    elif a.state not in OPEN_STATES:
                        after = await self._ended_with_rule(a)
                        if after.state != a.state:
                            changed.append(after)
        return changed, notices

    def _unknown_rule(self, host: str, action_id: str) -> list[tuple[str, str]]:
        """Told once per host and tag; the rule itself is never touched."""
        ex = self.executor
        new = ex.store.conn.execute("INSERT OR IGNORE INTO orphan_rules VALUES (?, ?)", (host, action_id)).rowcount
        if not new:
            return []
        ex.audit.append("orphan_rule_unknown", {"host": host, "rule_ref": f"SOAR-{action_id}"})
        return [(f"orphan:{host}:{action_id}",
                 f"🆘 {host} có rule SOAR-{action_id} mà SOAR không có action nào khớp: KHÔNG tự gỡ, "
                 f"cần người kiểm tra trên {host}.")]

    async def _ended_with_rule(self, a: StoredAction) -> StoredAction:
        ex = self.executor
        if a.state in (ActionState.EXPIRED, ActionState.REJECTED) or a.dry_run:
            return self._review(a, f"rule {a.rule_ref} is on the victim, but no add was ever sent for this "
                                   f"{a.state.value} action; not touched")
        try:
            status = await ex.status(a)
        except VictimUnreachable:
            return a
        if status == RuleStatus.ABSENT:  # gone between list and check
            return a
        if status == RuleStatus.MISMATCH:
            return self._review(a, f"rule {a.rule_ref} found after the action ended and it differs from "
                                   "the request; not touched")
        if a.state == ActionState.FAILED:  # ours, exact, late: a rollback obligation, through the normal path
            now = ex.clock()
            return ex.move(a.action_id, a.state, "late_apply_detected", state=ActionState.ACTIVE,
                           applied_at=a.applied_at or now, expires_at=a.expires_at or now,
                           rollback_attempts=0, next_retry_at=None, last_error=LATE_APPLY)
        return self._review(a, f"rule {a.rule_ref} is back after the action ended (by hand?); not removed")

    async def resolve_review(self, action_id: str, analyst: int) -> tuple[StoredAction | None, str]:
        """A senior analyst closes a ``needs_review``: ask the victim first, never add anything.

        No rule -> closed. Exact rule still there -> ``active`` with expiry now, so the normal rollback
        removes and verifies it. Changed rule, unreachable victim or a dry-run process -> stays open.
        """
        ex = self.executor
        async with ex.lock:
            a = ex.store.get(action_id)
            if a is None or a.state != ActionState.NEEDS_REVIEW:
                return a, "không còn ở needs_review: không làm gì"
            ex.audit.append("review_resolution_requested",
                            {"action_id": action_id, "analyst": analyst, "last_error": a.last_error})
            if a.dry_run:
                status: RuleStatus | None = RuleStatus.ABSENT  # no rule was ever applied for it
            elif not ex.live:
                status, why = None, "tiến trình đang DRY-RUN, không hỏi được VIC"
            else:
                try:
                    status = await ex.status(a)
                except VictimUnreachable as exc:
                    status, why = None, f"không hỏi được VIC ({exc})"
            if status == RuleStatus.MISMATCH:
                status, why = None, f"rule {a.rule_ref} trên VIC khác yêu cầu (sửa tay?): sửa trên VIC rồi bấm lại"
            if status is None:
                ex.audit.append("review_resolution_refused", {"action_id": action_id, "analyst": analyst,
                                                              "reason": why})
                return a, f"chưa đóng: {why}"
            who = f"review closed by analyst {analyst}"
            if status == RuleStatus.ABSENT:
                note = "dry-run: no rule ever existed" if a.dry_run else CHECKED_ABSENT
                after = ex.move(action_id, a.state, "review_resolved",
                                state=ActionState.ROLLED_BACK if a.applied_at else ActionState.FAILED,
                                last_error=f"{note} ({who})")
                return after, "VIC không có rule: đã đóng"
            now = ex.clock()
            after = ex.move(action_id, a.state, "review_resolved", state=ActionState.ACTIVE,
                            applied_at=a.applied_at or now, expires_at=now, rollback_attempts=0,
                            next_retry_at=None, last_error=f"rule still on the victim, removing it now ({who})")
            return after, "rule vẫn còn trên VIC: chuyển sang gỡ ngay (gỡ xong sẽ kiểm tra lại)"

    async def run_once(self, cleanup_only: bool = False) -> list[StoredAction]:
        """Return the actions worth telling the approver about.

        ``cleanup_only`` looks at nothing but real or recorded rules whose time is up.
        """
        ex = self.executor
        async with ex.lock:
            changed: list[StoredAction] = []
            stuck: list[StoredAction] = []
            if ex.live:  # reviews that still need their rule removed go back to the normal rollback path
                for a in ex.store.list(ActionState.NEEDS_REVIEW):
                    if a.last_error == NOT_LIVE or (a.last_error == APPLIED_UNCONFIRMED and self._due(a)):
                        ex.move(a.action_id, a.state, "review_resumed", state=ActionState.ACTIVE, last_error=None)
                    elif (a.last_error or "").startswith(ROLLBACK_FAILED) and (
                        a.next_retry_at is None or ex.clock() >= a.next_retry_at
                    ):
                        stuck.append(a)
            states = [ActionState.EXECUTING, ActionState.ACTIVE]
            if not cleanup_only:
                states = [ActionState.PENDING, ActionState.APPROVED, *states]
            for action in ex.store.list(*states):
                if cleanup_only and not self._due(action):
                    continue
                try:
                    after = await self._reconcile(action)
                except Exception as exc:  # one broken record must not stop other rollbacks
                    after = ex.move(action.action_id, action.state, "action_needs_review",
                                    state=ActionState.NEEDS_REVIEW, last_error=f"{type(exc).__name__}: {exc}")
                newly_unknown = _unknown(after) and not _unknown(action)
                if after.state != action.state or newly_unknown:
                    changed.append(after)
            # After the due rollbacks, and one per run: a silent victim must not delay removing other rules.
            if stuck:
                oldest = min(stuck, key=lambda a: a.next_retry_at or a.created_at)
                closed = await self._close_if_gone(oldest)
                if closed.state != oldest.state:
                    changed.append(closed)
            return changed

    def _due(self, a: StoredAction) -> bool:
        return a.expires_at is None or self.executor.clock() >= a.expires_at

    async def _close_if_gone(self, a: StoredAction) -> StoredAction:
        """An open review would block new proposals for this address long after the rule has gone."""
        ex = self.executor
        try:
            status: RuleStatus | None = await ex.status(a)
        except Exception:  # still unreachable or a broken record: stays with the human
            status = None
        if status == RuleStatus.ABSENT:
            return ex.move(a.action_id, a.state, "action_rolled_back", state=ActionState.ROLLED_BACK,
                           last_error="gone from the victim after rollback had failed (its own timer or by hand)")
        ex.store.transition(a.action_id, a.state, next_retry_at=ex.clock() + RECHECK_FAILED)
        return a

    async def _reconcile(self, a: StoredAction) -> StoredAction:
        ex, now = self.executor, self.executor.clock()
        if a.state in (ActionState.PENDING, ActionState.APPROVED):
            if now < a.approval_expires_at:
                return a
            # A stale approval is never executed after the fact.
            return ex.move(a.action_id, a.state, "approval_expired", state=ActionState.EXPIRED)
        if a.dry_run:
            if a.state == ActionState.EXECUTING:
                return ex.move(a.action_id, a.state, "action_failed", state=ActionState.FAILED,
                               last_error="dry-run interrupted")
            if a.expires_at is not None and now >= a.expires_at:
                return ex.move(a.action_id, a.state, "action_rolled_back", state=ActionState.ROLLED_BACK,
                               last_error="dry-run: nothing to remove")
            return a
        if not ex.live:
            # A real rule may exist but this process cannot look: never pretend it was removed.
            if a.expires_at is None or now >= a.expires_at:
                return ex.move(a.action_id, a.state, "action_needs_review", state=ActionState.NEEDS_REVIEW,
                               last_error=NOT_LIVE)
            if a.state == ActionState.EXECUTING and not _unknown(a):
                return ex.move(a.action_id, a.state, "verify_unreachable",
                               last_error=f"{UNKNOWN} (this process is in dry-run)")
            return a
        if a.state == ActionState.EXECUTING:
            return await self._finish_executing(a)
        if a.expires_at is None or now >= a.expires_at:
            return await self._rollback(a)
        try:
            status = await ex.status(a)
        except VictimUnreachable as exc:
            return ex.move(a.action_id, a.state, "verify_unreachable", last_error=str(exc))
        if status != RuleStatus.PRESENT:
            return self._review(a, f"rule {a.rule_ref} is {status.value} while the action is active")
        return a

    def _review(self, a: StoredAction, why: str) -> StoredAction:
        return self.executor.move(a.action_id, a.state, "action_needs_review",
                                  state=ActionState.NEEDS_REVIEW, last_error=why)

    async def _finish_executing(self, a: StoredAction) -> StoredAction:
        """Power cut or lost connection during apply: ask the victim. Never apply again by ourselves."""
        ex = self.executor
        try:
            status = await ex.status(a)
        except VictimUnreachable as exc:
            return ex.move(a.action_id, a.state, "verify_unreachable", last_error=f"{UNKNOWN} ({exc})")
        if status == RuleStatus.PRESENT:  # blocked, but nobody saw it happen: a human confirms
            return ex.move(a.action_id, a.state, "action_applied_unconfirmed", state=ActionState.NEEDS_REVIEW,
                           applied_at=a.applied_at or ex.clock(), last_error=APPLIED_UNCONFIRMED)
        if status == RuleStatus.ABSENT:
            started = None if a.expires_at is None else a.expires_at - timedelta(minutes=a.duration_minutes)
            if started is not None and ex.clock() < started + APPLY_GRACE:
                return a
            late = a.expires_at is not None and ex.clock() >= a.expires_at + VICTIM_TTL_SLACK
            note = "; it may have been applied and then expired on the victim" if late else ""
            return ex.move(a.action_id, a.state, "action_failed", state=ActionState.FAILED,
                           last_error=f"{CHECKED_ABSENT} (execution was interrupted{note})")
        return self._review(a, "rule differs from what was requested")

    async def _rollback(self, a: StoredAction) -> StoredAction:
        ex, now = self.executor, self.executor.clock()
        if a.next_retry_at is not None and now < a.next_retry_at:
            return a
        before = a.rollback_attempts
        try:
            status = await ex.status(a)
            if status == RuleStatus.ABSENT:
                if a.rollback_attempts:  # our earlier remove worked but the answer was lost
                    return ex.move(a.action_id, a.state, "action_rolled_back", state=ActionState.ROLLED_BACK,
                                   last_error=None)
                if a.expires_at is not None and now >= a.expires_at + VICTIM_TTL_SLACK:
                    return ex.move(a.action_id, a.state, "action_rolled_back", state=ActionState.ROLLED_BACK,
                                   last_error="already gone from the victim after expiry (its own timer or reboot)")
                return self._review(a, f"rule {a.rule_ref} was removed outside the system")
            if status == RuleStatus.MISMATCH:
                return self._review(a, f"rule {a.rule_ref} was changed; not removing it automatically")
            # Write-ahead: count the attempt before sending the remove.
            a = ex.move(a.action_id, a.state, "rollback_attempt", rollback_attempts=a.rollback_attempts + 1)
            rc = await ex.call(a, "remove")
            if rc == RC_OK and await ex.status(a) == RuleStatus.ABSENT:
                return ex.move(a.action_id, a.state, "action_rolled_back", state=ActionState.ROLLED_BACK,
                               last_error=None)
            error = f"remove returned {rc}, rule still there"
        except VictimUnreachable as exc:
            a = ex.store.get(a.action_id) or a
            if a.rollback_attempts == before:  # not yet counted by the write-ahead below
                a = ex.move(a.action_id, a.state, "rollback_attempt", rollback_attempts=a.rollback_attempts + 1)
            error = str(exc)
        if a.rollback_attempts >= ex.settings.rollback_max_attempts:
            return self._review(a, f"{ROLLBACK_FAILED} {a.rollback_attempts} times: {error}")
        delay = timedelta(seconds=ex.settings.rollback_retry_base_seconds * 2 ** max(0, a.rollback_attempts - 1))
        return ex.move(a.action_id, a.state, "rollback_retry_scheduled", next_retry_at=now + delay,
                       last_error=error)
