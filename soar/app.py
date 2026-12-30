"""The long-running service: read logs -> triage -> Telegram -> policy -> executor -> reconciler.

    python -m soar.app --config config/settings.yaml [--once] [--local] [--no-delay]

Execution is DRY-RUN unless the operator sets ``SOAR_EXECUTOR_LIVE=1`` in this process's environment.
All progress lives on disk (SQLite + audit log), so a power cut loses no alert or approval and never
applies an action twice; at worst a Telegram message is repeated.
"""

from __future__ import annotations

import argparse
import asyncio
import fcntl
import os
import signal
import sys
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextlib import suppress
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import IO

import httpx
import structlog

from soar.ai.fallback_rules import rule_based_triage
from soar.ai.llm.factory import LLMChoice, select_llm
from soar.ai.llm.fake import UnavailableLLMClient
from soar.ai.qa import MAX_QUESTION, QuestionAnswerer, audit_plan
from soar.ai.triage import TriageService
from soar.common.audit import AuditLog, rotate_if_large
from soar.common.config import Settings, load_settings
from soar.common.crypto import load_hmac_key, sha256_hex
from soar.common.db import connect
from soar.common.logging import setup_logging
from soar.common.models import EvidenceBundle
from soar.integration.adapter_a_file import FileEveZeekAdapter
from soar.integration.checkpoint import CheckpointStore
from soar.integration.dedup import DedupStore
from soar.integration.dlq import DeadLetterQueue
from soar.integration.evidence import EvidenceBuilder
from soar.integration.pcap import NoPcapProvider, SuriPcapProvider
from soar.integration.service import IntegrationService
from soar.integration.transport import LocalFileTransport, SshSftpTransport, Transport
from soar.integration.zeek_store import ZeekStore
from soar.rag.store import KnowledgeBase, load_knowledge_base
from soar.response.executor import Executor, VictimShell, executor_from_env
from soar.response.policy import PolicyEngine, load_policies
from soar.response.reconciler import Reconciler
from soar.response.state_store import ActionStore, utcnow
from soar.response.workflow import ResponseWorkflow
from soar.telegram import render
from soar.telegram.api import Button, TelegramClient, TelegramError
from soar.telegram.bot import SocBot
from soar.telegram.bot_api import BotApiClient
from soar.telegram.callbacks import AnalystsFile, CallbackService, load_analysts
from soar.telegram.poller import UpdatePoller

TOKEN_ENV = "TELEGRAM_BOT_TOKEN"
FAKE_NOTE = "⚠️ LLM giả lập: phân tích theo luật cố định, không phải AI."
_LOGGER = structlog.get_logger(__name__)


class NoTelegram:
    """Used without a token: messages stay queued on disk and nothing can be approved."""

    async def send_message(self, chat_id: int, text: str, buttons: Sequence[Button] = ()) -> int:
        raise TelegramError(f"{TOKEN_ENV} is not set")

    async def edit_message(self, chat_id: int, message_id: int, text: str, buttons: Sequence[Button] = ()) -> None:
        raise TelegramError(f"{TOKEN_ENV} is not set")


def repair_torn_tail(path: str | Path) -> bytes:
    """A power cut can leave half an audit line, which would stop the service from ever starting again.

    Only an unterminated last line is cut, and it is kept in ``<path>.torn``. Returns what was cut.
    """
    p = Path(path)
    if not p.exists():
        return b""
    data = p.read_bytes()
    keep = data.rfind(b"\n") + 1
    torn = data[keep:]
    if torn:
        with Path(f"{p}.torn").open("ab") as fh:
            fh.write(torn + b"\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.truncate(p, keep)
    return torn


def single_instance(path: str | Path) -> IO[str]:
    """Two services on one database would poll the same bot and race on the same actions."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    handle = open(path, "w", encoding="utf-8")  # held for the life of the process
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        raise RuntimeError(f"another soar.app already holds {path}") from None
    return handle


def secrets_problem(settings: Settings, env: Mapping[str, str]) -> str | None:
    """Why the secrets are unusable (names only, never values), or None when the full service may run."""
    token = env.get(TOKEN_ENV, "").strip()
    if not token:
        return f"thiếu {TOKEN_ENV}"
    try:
        BotApiClient(token)
    except TelegramError:
        return f"{TOKEN_ENV} sai dạng"
    if settings.llm_provider in ("openai_compat", "anthropic"):
        default = "ANTHROPIC_API_KEY" if settings.llm_provider == "anthropic" else "OPENAI_API_KEY"
        name = settings.llm_api_key_env or default
        key = env.get(name, "").strip()
        if not key:
            return f"thiếu {name}"
        if not key.isascii() or not key.isprintable() or any(c.isspace() for c in key):
            return f"{name} sai dạng"
    return None


class RemoveOnlyShell:
    """The only way the cleanup mode can reach the victim: looking and removing. Applying is impossible."""

    def __init__(self, inner: VictimShell) -> None:
        self._inner = inner

    async def run(self, management_ip: str, args: Sequence[str]) -> tuple[int, str]:
        if not args or args[0] not in ("check", "remove"):
            raise PermissionError("cleanup mode never applies or extends a rule")
        return await self._inner.run(management_ip, args)


class CleanupApp:
    """Secrets missing or broken: remove expired SOAR-* rules and nothing else.

    No log reading, no triage, no Telegram, no policy engine, no execution of approvals.
    """

    def __init__(
        self,
        settings: Settings,
        reason: str,
        *,
        env: Mapping[str, str],
        shell: VictimShell | None = None,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.settings = settings
        self._lock = single_instance(f"{settings.actions_db}.lock")
        torn = repair_torn_tail(settings.audit_path)
        rotate_if_large(settings.audit_path, settings.audit_rotate_bytes)
        self.audit = AuditLog(settings.audit_path)
        if torn:
            self.audit.append("audit_torn_tail", {"bytes": len(torn), "sha256": sha256_hex(torn.hex())})
        self.actions = connect(settings.actions_db)
        store = ActionStore(self.actions)
        executor = (
            Executor(settings, store, self.audit, shell, clock=clock)
            if shell is not None
            else executor_from_env(settings, store, self.audit, env)  # the live flag is still required
        )
        executor.clock = clock
        if executor.shell is not None:
            executor.shell = RemoveOnlyShell(executor.shell)
        self.executor = executor
        self.reconciler = Reconciler(executor)
        self.audit.append("cleanup_mode_start", {"reason": reason, "executor_live": executor.live})

    async def run_once(self) -> None:
        await self.reconciler.run_once(cleanup_only=True)

    async def run(self, stop: asyncio.Event) -> None:
        await _repeat(self.audit, "cleanup", self.run_once, min(self.settings.poll_interval_seconds, 5.0), stop)

    async def close(self) -> None:
        self.actions.close()
        self._lock.close()


async def _repeat(
    audit: AuditLog,
    name: str,
    step: Callable[[], Awaitable[None]],
    interval: float,
    stop: asyncio.Event,
    wake: asyncio.Event | None = None,
) -> None:
    """Repeat *step*; an error is recorded and backed off, it never ends the loop or the others."""
    failures = 0
    while not stop.is_set():
        try:
            await step()
            failures = 0
        except Exception as exc:
            failures += 1
            _LOGGER.warning("loop_error", loop=name, error=f"{type(exc).__name__}: {exc}"[:300])
            if failures == 1:  # one audit line per outage, not one per retry
                audit.append("app_loop_error", {"loop": name, "error": type(exc).__name__})
        delay = min(60.0, interval * 2 ** min(failures - 1, 6)) if failures else interval
        with suppress(asyncio.TimeoutError):  # builtin TimeoutError only aliases it from 3.11
            await asyncio.wait_for((wake or stop).wait(), delay)  # new work cuts a back-off short


class App:
    def __init__(
        self,
        settings: Settings,
        hmac_key: bytes,
        analysts: AnalystsFile,
        transport: Transport,
        *,
        env: Mapping[str, str],
        telegram_http: httpx.AsyncBaseTransport | None = None,
        shell: VictimShell | None = None,
        kb: KnowledgeBase | None = None,
        backfill_since: date | None = None,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.settings, self.clock = settings, clock
        self._lock = single_instance(f"{settings.actions_db}.lock")
        torn = repair_torn_tail(settings.audit_path)
        rotate_if_large(settings.audit_path, settings.audit_rotate_bytes)
        self.audit = AuditLog(settings.audit_path)
        if torn:
            self.audit.append("audit_torn_tail", {"bytes": len(torn), "sha256": sha256_hex(torn.hex())})

        self.checkpoints = CheckpointStore(settings.checkpoint_db)
        zeek = ZeekStore(self.checkpoints.conn)
        if backfill_since is None:  # after downtime, also read what was rotated away meanwhile
            reach = max(settings.alert_max_age_seconds, 86400)
            backfill_since = (clock() - timedelta(seconds=reach)).date()
        self.adapter = FileEveZeekAdapter(
            settings,
            transport,
            self.checkpoints,
            DedupStore(self.checkpoints.conn),
            zeek,
            DeadLetterQueue(settings.dlq_path),
            self.audit,
            clock=clock,
            backfill_since=backfill_since,
        )
        self.queue: asyncio.Queue[EvidenceBundle] = asyncio.Queue()
        pcap = SuriPcapProvider(transport, settings.pcap_dir) if settings.pcap_dir else NoPcapProvider()
        self.service = IntegrationService(
            self.adapter,
            EvidenceBuilder(settings, zeek, pcap, hmac_key),
            self.audit,
            self.queue,
            db=self.checkpoints.conn,
            clock=clock,
        )

        self._current: EvidenceBundle | None = None  # what the offline fake answers about
        self.llm: LLMChoice = select_llm(settings, self._fake_answer, env)
        self.triage = TriageService(
            self.llm.client, settings, self.audit, hmac_key, max_tokens=settings.llm_max_tokens, kb=kb
        )

        self.actions = connect(settings.actions_db)
        store = ActionStore(self.actions)
        self.executor = (
            Executor(settings, store, self.audit, shell, clock=clock)
            if shell is not None
            else executor_from_env(settings, store, self.audit, env)
        )
        self.executor.clock = clock
        engine = PolicyEngine(settings, load_policies(settings.policies_dir), hmac_key, self.audit, clock=clock)
        callbacks = CallbackService(store, analysts.analysts, self.audit, clock=clock)
        token = env.get(TOKEN_ENV, "").strip()
        self.api: BotApiClient | None = None
        try:  # a bad token must not stop the service: rollbacks still have to run
            self.api = BotApiClient(token, transport=telegram_http) if token else None
        except TelegramError as exc:
            _LOGGER.error("telegram_disabled", error=str(exc))
        client: TelegramClient = self.api if self.api is not None else NoTelegram()
        self.wake = asyncio.Event()  # an approval arrived
        self.outbox = asyncio.Event()
        self.bot = SocBot(client, callbacks, self._approved, analysts.language, inline=False)
        self.flow = ResponseWorkflow(engine, self.executor, self.bot)
        self.flow.llm_note = "" if self.llm.real else FAKE_NOTE
        self.poller = None if self.api is None else UpdatePoller(
            self.api, self.bot, self.audit, on_question=self._ask if settings.qa_enabled else None
        )
        self.qa = QuestionAnswerer(
            self.llm.client if self.llm.real else UnavailableLLMClient("offline"), settings, zeek, self.actions
        )
        self.questions: asyncio.Queue[tuple[int, str]] = asyncio.Queue(maxsize=3)
        self.audit.append(
            "app_start",
            {
                "llm": self.llm.description,
                "telegram": self.api is not None,
                "analysts": len(analysts.analysts),
                "executor_live": self.executor.live,
            },
        )

    def _fake_answer(self, _system: str, _user: str) -> str:
        assert self._current is not None
        return rule_based_triage(self._current, self.settings).model_dump_json()

    def _ask(self, chat_id: int, question: str) -> None:
        with suppress(asyncio.QueueFull):  # a flood of questions must not use up the quota alerts need
            self.questions.put_nowait((chat_id, question[:MAX_QUESTION]))

    async def answer_once(self) -> None:
        """Its own loop: a slow LLM must never hold up button presses, execution or rollback."""
        while not self.questions.empty():
            chat_id, question = self.questions.get_nowait()
            text, plan = await self.qa.answer(question, self.clock())
            self.audit.append("question_answered", {"chat_id": chat_id, **audit_plan(plan)})
            await self.bot.reply(chat_id, render.fit(text))
            self.outbox.set()

    async def _approved(self, action_id: str) -> None:
        self.wake.set()  # the act loop runs the policy check and execution

    # --- one pass of each loop -----------------------------------------------------------------

    async def ingest_once(self) -> None:
        """Poll the logs, then triage and propose every bundle not yet handled."""
        try:
            await self.service.run_once()
        finally:
            await self.triage_queued()

    async def triage_queued(self) -> None:
        for _ in range(self.queue.qsize()):
            bundle = self.queue.get_nowait()
            try:
                await self._handle(bundle)
            except BaseException:
                self.queue.put_nowait(bundle)  # still unforwarded on disk too
                raise
            self.service.mark_forwarded(bundle.bundle_id)
            self.outbox.set()

    async def _handle(self, bundle: EvidenceBundle) -> None:
        age = (self.clock() - bundle.alert.event_time).total_seconds()
        if self.settings.alert_max_age_seconds and age > self.settings.alert_max_age_seconds:
            self.audit.append("alert_stale", {"alert_id": bundle.alert.internal_id, "age_seconds": int(age)})
            return
        self._current = bundle
        outcome = await self.triage.triage(bundle)
        await self.flow.propose(bundle, outcome)

    async def act_once(self) -> None:
        """Expire and roll back first (never held up by a new execution), then execute approvals."""
        self.wake.clear()
        await self.flow.reconcile()
        await self.flow.scan_orphans()
        await self.flow.process_resolutions()
        await self.flow.process_approved()
        await self.flow.sync_reports()
        self.outbox.set()

    async def deliver_once(self) -> None:
        self.outbox.clear()
        failed = await self.bot.flush()
        if failed:
            raise TelegramError(f"{failed} message(s) not delivered yet")

    async def telegram_once(self) -> None:
        assert self.poller is not None
        if await self.poller.run_once():
            self.outbox.set()

    # --- service -------------------------------------------------------------------------------

    async def run_once(self) -> None:
        await self.ingest_once()
        if self.poller is not None:
            try:
                await self.poller.run_once(0)
            except TelegramError as exc:  # execution and rollback must not depend on Telegram
                _LOGGER.warning("telegram_unreachable", error=str(exc))
            await self.answer_once()
        await self.act_once()
        await self.bot.flush()

    async def run(self, stop: asyncio.Event) -> None:
        interval = self.settings.poll_interval_seconds
        loops = [
            _repeat(self.audit, "ingest", self.ingest_once, interval, stop),
            _repeat(self.audit, "act", self.act_once, min(interval, 5.0), stop, self.wake),
            _repeat(self.audit, "deliver", self.deliver_once, 5.0, stop, self.outbox),
        ]
        if self.poller is not None:
            loops.append(_repeat(self.audit, "telegram", self.telegram_once, 1.0, stop))
            loops.append(_repeat(self.audit, "questions", self.answer_once, 1.0, stop))
        tasks = [asyncio.create_task(c) for c in loops]
        stopper = asyncio.create_task(stop.wait())
        try:
            done, _ = await asyncio.wait([stopper, *tasks], return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()  # a loop only ends early by crashing: let systemd restart us
        finally:
            for task in (stopper, *tasks):
                task.cancel()
            await asyncio.gather(stopper, *tasks, return_exceptions=True)

    async def close(self) -> None:
        self.service.close()
        await self.adapter.close()
        self.checkpoints.close()
        self.actions.close()
        self._lock.close()


async def _serve(app: App | CleanupApp, once: bool) -> int:
    try:
        if once:
            await app.run_once()
            return 0
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stop.set)
        await app.run(stop)
        return 0
    finally:
        await app.close()


async def run(args: argparse.Namespace) -> int:
    settings = load_settings(args.config)
    if args.no_delay:
        settings = settings.model_copy(update={"zeek_delay_seconds": 0})
    if args.max_alert_age is not None:
        settings = settings.model_copy(update={"alert_max_age_seconds": args.max_alert_age})
    setup_logging("INFO")
    problem = secrets_problem(settings, os.environ)
    if problem is not None:
        cleanup = CleanupApp(settings, problem, env=os.environ)
        mode = "LIVE, chỉ gỡ" if cleanup.executor.live else "DRY-RUN"
        print(
            f"soar.app: CHẾ ĐỘ DỌN DẸP ({problem}): không đọc log, không triage, không Telegram, không áp rule; "
            f"chỉ gỡ rule SOAR-* quá hạn. executor={mode}",
            file=sys.stderr,
            flush=True,
        )
        return await _serve(cleanup, args.once)
    key = load_hmac_key()  # fail-closed: SOAR_HMAC_KEY_FILE (0600) required
    analysts = load_analysts(settings.analysts_path)
    transport: Transport = (
        LocalFileTransport()
        if args.local
        else SshSftpTransport(
            host=settings.so_host,
            username=settings.so_user,
            client_keys=settings.ssh_key_path,
            known_hosts=settings.ssh_known_hosts_path,
        )
    )
    try:
        loaded = load_knowledge_base()
        _LOGGER.info("rag_backend", **loaded.info())
        kb: KnowledgeBase | None = loaded
    except (OSError, ValueError) as exc:
        _LOGGER.warning("rag_disabled", error=str(exc)[:200])
        kb = None
    app = App(settings, key, analysts, transport, env=os.environ, kb=kb, backfill_since=args.backfill_since)
    mode = "LIVE (rules WILL be applied on the victim)" if app.executor.live else "DRY-RUN"
    print(
        f"soar.app: LLM={app.llm.description}; Telegram={'on' if app.api else 'OFF'}; "
        f"analysts={len(analysts.analysts)}; executor={mode}",
        file=sys.stderr,
        flush=True,
    )
    if not analysts.analysts:
        print(f"WARNING: {settings.analysts_path} has no analyst: nobody is notified or can approve", file=sys.stderr)
    return await _serve(app, args.once)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="soar.app", description=__doc__)
    ap.add_argument("--config", default="config/settings.yaml")
    ap.add_argument("--once", action="store_true", help="one pass of every step, then exit")
    ap.add_argument("--local", action="store_true", help="read the paths in settings from local disk, not SO")
    ap.add_argument("--no-delay", action="store_true", help="do not wait zeek_delay_seconds (demo)")
    ap.add_argument("--max-alert-age", type=int, metavar="SECONDS", help="override alert_max_age_seconds; 0 = off")
    ap.add_argument(
        "--backfill-since",
        type=date.fromisoformat,
        metavar="YYYY-MM-DD",
        help="read rotated .gz logs from this UTC date on the first poll (default: about one day back)",
    )
    return asyncio.run(run(ap.parse_args(argv)))


if __name__ == "__main__":
    sys.exit(main())
