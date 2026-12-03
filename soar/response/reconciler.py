"""Reconciler (spec §10.3b): run at start-up and periodically. Makes the store match reality.

The schedule lives in the store, so a restart loses nothing. It only ever removes the rule of a known
action, never re-creates a rule, and hands anything unexpected to a human (``needs_review``).
"""

from __future__ import annotations

from datetime import timedelta

from soar.common.models import ActionState
from soar.response.executor import RC_OK, Executor, RuleStatus, VictimUnreachable
from soar.response.state_store import StoredAction

NOT_LIVE = "real action but executor is in dry-run; check the victim by hand"
# An "add" sent just before a crash may still land; must stay well above the SSH timeout.
APPLY_GRACE = timedelta(seconds=120)


class Reconciler:
    def __init__(self, executor: Executor) -> None:
        self.executor = executor

    async def run_once(self) -> list[StoredAction]:
        """Return the actions whose state changed (for notification)."""
        ex = self.executor
        async with ex.lock:
            changed: list[StoredAction] = []
            if ex.live:  # reviews raised only because we could not look: take them back and remove the rule
                for a in ex.store.list(ActionState.NEEDS_REVIEW):
                    if a.last_error == NOT_LIVE:
                        ex.move(a.action_id, a.state, "review_resumed", state=ActionState.ACTIVE, last_error=None)
            for action in ex.store.list(ActionState.PENDING, ActionState.APPROVED, ActionState.EXECUTING,
                                        ActionState.ACTIVE):
                try:
                    after = await self._reconcile(action)
                except Exception as exc:  # one broken record must not stop other rollbacks
                    after = ex.move(action.action_id, action.state, "action_needs_review",
                                    state=ActionState.NEEDS_REVIEW, last_error=f"{type(exc).__name__}: {exc}")
                if after.state != action.state:
                    changed.append(after)
            return changed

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
        """Crash or lost connection during apply: ask the victim what really happened."""
        ex = self.executor
        try:
            status = await ex.status(a)
        except VictimUnreachable as exc:
            return ex.move(a.action_id, a.state, "verify_unreachable", last_error=str(exc))
        if status == RuleStatus.PRESENT:
            applied = a.applied_at or ex.clock()
            return ex.move(a.action_id, a.state, "action_active", state=ActionState.ACTIVE,
                           applied_at=applied, last_error=None)
        if status == RuleStatus.ABSENT:
            started = None if a.expires_at is None else a.expires_at - timedelta(minutes=a.duration_minutes)
            if started is not None and ex.clock() < started + APPLY_GRACE:
                return a
            return ex.move(a.action_id, a.state, "action_failed", state=ActionState.FAILED,
                           last_error="interrupted before the rule was applied")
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
            return self._review(a, f"rollback failed {a.rollback_attempts} times: {error}")
        delay = timedelta(seconds=ex.settings.rollback_retry_base_seconds * 2 ** max(0, a.rollback_attempts - 1))
        return ex.move(a.action_id, a.state, "rollback_retry_scheduled", next_retry_at=now + delay,
                       last_error=error)
