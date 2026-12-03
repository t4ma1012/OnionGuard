"""Wiring of triage -> policy -> approval -> execution -> notification (spec §11.1)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta

from soar.ai.triage import TriageOutcome
from soar.common.models import ActionState, EvidenceBundle
from soar.response.executor import Executor
from soar.response.policy import ContainRequest, PolicyEngine
from soar.response.reconciler import Reconciler
from soar.response.state_store import StoredAction
from soar.telegram.bot import SocBot

_SCHEMA = "CREATE TABLE IF NOT EXISTS action_bundles (action_id TEXT PRIMARY KEY, bundle TEXT NOT NULL)"


class ResponseWorkflow:
    def __init__(self, engine: PolicyEngine, executor: Executor, bot: SocBot) -> None:
        self.engine, self.executor, self.bot = engine, executor, bot
        self.store, self.audit, self.settings = executor.store, executor.audit, executor.settings
        self.reconciler = Reconciler(executor)
        self.store.conn.execute(_SCHEMA)

    async def propose(self, bundle: EvidenceBundle, outcome: TriageOutcome) -> tuple[StoredAction | None, list[str]]:
        """Turn a validated triage into a pending approval, if and only if the policy would allow it now."""
        triage = outcome.triage
        if triage is None:  # TC15: invalid AI output is never forwarded
            return None, ["triage failed"]
        rr = triage.recommended_response
        if rr.action != "propose_contain_ip":
            await self.bot.notify(bundle, triage, None, outcome.citations)
            return None, []
        label = triage.attack_hypothesis.label
        policy = self.engine.policy_for(label)
        if policy is None:
            reasons = [f"no policy for label {label}"]
        else:
            request = ContainRequest(
                label,
                rr.target_host_id,
                None if rr.management_ip is None else str(rr.management_ip),
                None if rr.lab_ip is None else str(rr.lab_ip),
                None if rr.block_src_ip is None else str(rr.block_src_ip),
                policy.constraints.max_action_duration_minutes,
            )
            reasons = self.engine.evaluate(policy.policy_id, bundle, request)
        if reasons or policy is None:
            self.audit.append("proposal_denied", {"alert_id": bundle.alert.internal_id, "reasons": reasons})
            await self.bot.notify(bundle, triage, None, outcome.citations, reasons)
            return None, reasons
        action, created = self.store.create_pending(
            target_host_id=str(request.target_host_id),
            management_ip=str(request.management_ip),
            lab_ip=str(request.lab_ip),
            block_src_ip=str(request.block_src_ip),
            evidence_bundle_id=bundle.bundle_id,
            policy_id=policy.policy_id,
            approver_min_role=policy.constraints.approver_min_role,
            duration_minutes=request.duration_minutes,
            approval_ttl=timedelta(seconds=self.settings.approval_ttl_seconds),
            now=self.engine.clock(),
            dry_run=not self.executor.live,  # what the approver is shown
        )
        if not created:  # many alerts from one attacker must not become many approvals
            self.audit.append(
                "proposal_merged", {"alert_id": bundle.alert.internal_id, "action_id": action.action_id}
            )
            await self.bot.progress(action.action_id, f"➕ {bundle.alert.internal_id[:16]} (cùng nguồn)")
            return action, []
        self.store.conn.execute(
            "INSERT INTO action_bundles VALUES (?, ?)", (action.action_id, bundle.model_dump_json())
        )
        self.audit.append(
            "action_pending", {"action_id": action.action_id, "alert_id": bundle.alert.internal_id}
        )
        await self.bot.notify(bundle, triage, action, outcome.citations)
        return action, []

    async def on_approved(self, action_id: str) -> StoredAction | None:
        """Policy re-check on the stored evidence, then execution, with each step reported to the thread."""
        row = self.store.conn.execute(
            "SELECT bundle FROM action_bundles WHERE action_id = ?", (action_id,)
        ).fetchone()
        if row is None:
            self.audit.append("policy_refused", {"action_id": action_id, "reason": "no stored evidence"})
            return None
        approved = self.engine.authorize(self.store, action_id, EvidenceBundle.model_validate_json(row["bundle"]))
        if approved is None:
            await self._report([action_id])
            return self.store.get(action_id)
        await self.bot.progress(action_id, "🔎 Policy: PASSED")
        result = await self.executor.execute(approved)
        await self._report([result.action_id])
        return result

    async def process_approved(self) -> None:
        """Pick up approvals that were recorded but not yet executed (e.g. after a restart)."""
        for action in self.store.list(ActionState.APPROVED):
            await self.on_approved(action.action_id)

    async def reconcile(self) -> list[StoredAction]:
        changed = await self.reconciler.run_once()
        await self._report([a.action_id for a in changed])
        return changed

    async def _report(self, action_ids: Sequence[str]) -> None:
        for action_id in action_ids:
            a = self.store.get(action_id)
            if a is None:
                continue
            mode = "[DRY-RUN, không có rule nào được áp] " if a.dry_run and a.applied_at else ""
            until = f" → {a.expires_at:%H:%M:%S} UTC" if a.expires_at and a.state == ActionState.ACTIVE else ""
            error = f" ({a.last_error[:200]})" if a.last_error else ""
            await self.bot.progress(action_id, f"⚙️ {mode}state={a.state.value}{until}{error}")
