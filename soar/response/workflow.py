"""Wiring of triage -> policy -> approval -> execution -> notification (spec §11.1)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from uuid import uuid4

from soar.ai.fallback_rules import rule_based_triage
from soar.ai.triage import TriageOutcome
from soar.common.models import ActionState, EvidenceBundle, Policy, RecommendedResponse, Triage
from soar.response.executor import APPLIED_UNCONFIRMED, CHECKED_ABSENT, UNKNOWN, Executor
from soar.response.policy import ContainRequest, PolicyEngine
from soar.response.reconciler import LATE_APPLY, Reconciler
from soar.response.state_store import StoredAction
from soar.telegram import render
from soar.telegram.bot import SocBot

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS action_bundles (action_id TEXT PRIMARY KEY, bundle TEXT NOT NULL)",
    # Which action an alert's bundle went to: processing it again never opens a second action.
    "CREATE TABLE IF NOT EXISTS action_alerts (bundle_id TEXT PRIMARY KEY, action_id TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS action_reports (action_id TEXT PRIMARY KEY, state TEXT NOT NULL)",
)
RULE_NOTE = "⚠️ LUẬT đề xuất chặn vì đủ bằng chứng. AI KHÔNG đề xuất."
ACTION_PENDING = "action_pending"  # audit event of a new approval request; soar.watch_approval reads it
FALLBACK_NOTE = "⚠️ LLM không trả lời được: phân tích dưới đây theo luật cố định, không phải AI."


def _request(label: str, rr: RecommendedResponse, policy: Policy) -> ContainRequest:
    return ContainRequest(
        label,
        rr.target_host_id,
        None if rr.management_ip is None else str(rr.management_ip),
        None if rr.lab_ip is None else str(rr.lab_ip),
        None if rr.block_src_ip is None else str(rr.block_src_ip),
        policy.constraints.max_action_duration_minutes,
    )


class ResponseWorkflow:
    def __init__(self, engine: PolicyEngine, executor: Executor, bot: SocBot) -> None:
        self.engine, self.executor, self.bot = engine, executor, bot
        self.store, self.audit, self.settings = executor.store, executor.audit, executor.settings
        self.reconciler = Reconciler(executor)
        self.llm_note = ""  # set when the whole run uses the offline fake
        for sql in _SCHEMA:
            self.store.conn.execute(sql)

    async def propose(self, bundle: EvidenceBundle, outcome: TriageOutcome) -> tuple[StoredAction | None, list[str]]:
        """Turn a validated triage into a pending approval, if and only if the policy would allow it now.
        Safe to repeat for the same bundle after a crash."""
        triage = outcome.triage
        note = FALLBACK_NOTE if outcome.status == "fallback" else self.llm_note
        # isolate_sim is only a simulation, so like "none" it blocks nothing: the rules get their say
        ai_declined = triage is not None and triage.recommended_response.action != "propose_contain_ip"
        linked = self.store.conn.execute(
            "SELECT action_id FROM action_alerts WHERE bundle_id = ?", (bundle.bundle_id,)
        ).fetchone()
        if linked is not None:
            action = self.store.get(str(linked["action_id"]))
            assert action is not None
            await self._announce(action, bundle, outcome, f"{RULE_NOTE}\n{note}".strip() if ai_declined else note)
            return action, []
        if triage is None:  # TC15: invalid AI output is never forwarded
            return None, ["triage failed"]
        rr, label = triage.recommended_response, triage.attack_hypothesis.label
        if ai_declined and (rules := self._rule_proposal(bundle)) is not None:
            # An LLM that misjudges (or is talked out of) an attack must not hide it from the approver.
            self.audit.append(
                "rule_proposal",
                {"alert_id": bundle.alert.internal_id, "ai_label": label, "rule_label": rules.attack_hypothesis.label},
            )
            rr, label = rules.recommended_response, rules.attack_hypothesis.label
            note = f"{RULE_NOTE}\n{note}".strip()
        if rr.action != "propose_contain_ip":
            await self.bot.notify(bundle, triage, None, outcome.citations, note=note)
            return None, []
        policy = self.engine.policy_for(label)
        if policy is None:
            reasons = [f"no policy for label {label}"]
        else:
            request = _request(label, rr, policy)
            reasons = self.engine.evaluate(policy.policy_id, bundle, request)
        if reasons or policy is None:
            self.audit.append("proposal_denied", {"alert_id": bundle.alert.internal_id, "reasons": reasons})
            await self.bot.notify(bundle, triage, None, outcome.citations, reasons, note=note)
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
            link=lambda action_id: self.store.conn.execute(
                "INSERT OR IGNORE INTO action_alerts VALUES (?, ?)", (bundle.bundle_id, action_id)
            ),
        )
        event = ACTION_PENDING if created else "proposal_merged"
        self.audit.append(event, {"alert_id": bundle.alert.internal_id, "action_id": action.action_id})
        await self._announce(action, bundle, outcome, note)
        return action, []

    def _rule_proposal(self, bundle: EvidenceBundle) -> Triage | None:
        """The deterministic reading of the evidence, only if it wants containment AND the policy allows it."""
        rules = rule_based_triage(bundle, self.settings)
        label = rules.attack_hypothesis.label
        policy = self.engine.policy_for(label)
        if rules.recommended_response.action != "propose_contain_ip" or policy is None:
            return None
        request = _request(label, rules.recommended_response, policy)
        return None if self.engine.evaluate(policy.policy_id, bundle, request) else rules

    async def _announce(self, action: StoredAction, bundle: EvidenceBundle, outcome: TriageOutcome, note: str) -> None:
        """First alert of an action: store its evidence and ask for approval. Later ones: one extra line."""
        if action.evidence_bundle_id != bundle.bundle_id:  # many alerts from one attacker, one approval
            repeats = render.merged_line(bundle, self.bot.lang)
            more = f" · {repeats}" if repeats else ""
            await self.bot.progress(action.action_id, f"➕ {bundle.alert.internal_id[:16]} (cùng nguồn){more}")
            return
        self.store.conn.execute(
            "INSERT OR IGNORE INTO action_bundles VALUES (?, ?)", (action.action_id, bundle.model_dump_json())
        )
        if action.state == ActionState.PENDING and outcome.triage is not None:
            await self.bot.notify(bundle, outcome.triage, action, outcome.citations, note=note)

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

    async def scan_orphans(self) -> None:
        """SOAR-* rules on the victims that the store does not account for (§10.3b)."""
        changed, notices = await self.reconciler.scan_orphans()
        await self._report([a.action_id for a in changed])
        for key, body in notices:
            await self.bot.notice(key, body)

    async def process_resolutions(self) -> None:
        """Senior analysts' decisions to close a needs_review; safe to repeat after a crash."""
        conn = self.store.conn
        rows = conn.execute("SELECT action_id, analyst FROM review_resolutions ORDER BY requested_at").fetchall()
        for row in rows:
            action_id = str(row["action_id"])
            after, outcome = await self.reconciler.resolve_review(action_id, int(row["analyst"]))
            conn.execute("DELETE FROM review_resolutions WHERE action_id = ?", (action_id,))
            await self.bot.progress(action_id, f"🧹 {outcome}")
            await self._report([action_id])
            if after is not None and after.state == ActionState.NEEDS_REVIEW:  # the used button needs a successor
                await self.bot.notice(f"review:{uuid4().hex[:8]}:{action_id}",
                                      f"🆘 {action_id}: review chưa đóng ({outcome}).", review=after)

    async def sync_reports(self) -> None:
        """Report any state change that was committed but not yet announced (e.g. power cut in between)."""
        rows = self.store.conn.execute(
            "SELECT a.action_id FROM actions a LEFT JOIN action_reports r ON r.action_id = a.action_id "
            "WHERE a.state != ? AND (r.state IS NULL OR r.state != a.state OR a.state = ?)",
            (ActionState.PENDING.value, ActionState.EXECUTING.value),
        ).fetchall()
        await self._report([str(r[0]) for r in rows])

    async def _report(self, action_ids: Sequence[str]) -> None:
        for action_id in action_ids:
            a = self.store.get(action_id)
            if a is None:
                continue
            mode = "[DRY-RUN, không có rule nào được áp] " if a.dry_run and a.applied_at else ""
            until = f" → {a.expires_at:%H:%M:%S} UTC" if a.expires_at and a.state == ActionState.ACTIVE else ""
            error = f" ({a.last_error[:200]})" if a.last_error else ""
            await self.bot.progress(action_id, f"⚙️ {mode}state={a.state.value}{until}{error}")
            alarm = _alarm(a, error)
            if alarm is not None:
                await self.bot.notice(*alarm, review=a if a.state == ActionState.NEEDS_REVIEW else None)
            self.store.conn.execute("INSERT OR REPLACE INTO action_reports VALUES (?, ?)", (action_id, a.state.value))


def _alarm(a: StoredAction, error: str) -> tuple[str, str] | None:
    """``(key, text)`` of a message that must ring the phone. "Not blocked" is only said after asking."""
    last, ip, host = a.last_error or "", a.block_src_ip, a.target_host_id
    if a.state == ActionState.FAILED:
        what = (
            f"Đã hỏi VIC: IP {ip} hiện CHƯA bị chặn trên {host}."
            if last.startswith(CHECKED_ABSENT)
            else f"Không lệnh chặn nào được gửi tới VIC cho yêu cầu này (không kiểm tra VIC): IP {ip}, máy {host}."
        )
        return f"failed:{a.action_id}", f"⚠️ {a.action_id}: THẤT BẠI. {what} Muốn chặn cần một yêu cầu mới.{error}"
    if a.state == ActionState.ACTIVE and last == LATE_APPLY:
        until = f" Rule được gỡ khi hết hạn {a.expires_at:%H:%M:%S} UTC." if a.expires_at else ""
        return (
            f"late:{a.action_id}",
            f"🆘 {a.action_id}: IP {ip} ĐANG bị chặn trên {host} dù trước đó báo thất bại "
            f"(lệnh chặn tới VIC muộn).{until}",
        )
    if a.state == ActionState.EXECUTING and last.startswith(UNKNOWN):
        return (
            f"unknown:{a.action_id}",
            f"❓ {a.action_id}: KHÔNG XÁC ĐỊNH IP {ip} có đang bị chặn trên {host} hay không "
            f"(chưa hỏi được VIC, sẽ hỏi lại).{error}",
        )
    if a.state == ActionState.NEEDS_REVIEW and last == APPLIED_UNCONFIRMED:
        until = f" Rule được gỡ khi hết hạn {a.expires_at:%H:%M:%S} UTC." if a.expires_at else ""
        return (
            f"applied:{a.action_id}",
            f"🆘 {a.action_id}: IP {ip} ĐÃ bị chặn trên {host}, cần xác nhận "
            f"(việc thực thi bị ngắt giữa chừng).{until}",
        )
    if a.state == ActionState.NEEDS_REVIEW:
        return f"review:{a.action_id}", f"🆘 {a.action_id}: needs_review, cần người xử lý. Máy {host}, IP {ip}.{error}"
    return None
