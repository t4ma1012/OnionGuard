"""Live smoke checks of the LLM and Telegram, run by the operator on the SOAR VM.

``--check-keys`` only asks both services whether they accept the keys.

``--env-file`` is parsed here: only the allow-listed names are taken, nothing is sourced, and no
value, token-bearing URL or raw exception is ever printed. ``--llm`` sends a SYNTHETIC alert only.

Exit code: 0 ok · 1 failed · 2 usage or missing secret/config · 3 no verdict (network, busy, odd reply).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import secrets
import sys
import tempfile
import time
from collections.abc import MutableMapping, Sequence
from datetime import datetime
from ipaddress import ip_address
from pathlib import Path

import httpx

from soar.ai.fallback_rules import rule_based_triage
from soar.ai.llm.factory import select_llm
from soar.ai.triage import TriageService
from soar.common.audit import AuditLog
from soar.common.compat import UTC
from soar.common.config import Settings, load_settings
from soar.common.crypto import canonical_json, hmac_sha256_hex, sha256_hex
from soar.common.models import (
    Correlation,
    EvidenceBundle,
    EvidenceItem,
    Integrity,
    NormalizedAlert,
    OriginalRef,
    Provenance,
)
from soar.rag.store import load_knowledge_base
from soar.telegram.api import Button, TelegramError
from soar.telegram.bot_api import BotApiClient
from soar.telegram.callbacks import load_analysts

LLM_KEYS = ("GEMINI_API_KEY", "GROQ_API_KEY")
ALLOWED = (*LLM_KEYS, "TELEGRAM_BOT_TOKEN")
OK, FAILED, USAGE, UNREACHABLE = 0, 1, 2, 3


def load_env_file(path: str | Path) -> dict[str, str]:
    """Return only the allow-listed ``NAME=value`` lines (systemd EnvironmentFile style)."""
    found: dict[str, str] = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        name, sep, value = line.partition("=")
        if sep and name.strip() in ALLOWED:
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            if value:
                found[name.strip()] = value
    return found


def _mask(text: str, env: MutableMapping[str, str]) -> str:
    for name in ALLOWED:
        if env.get(name):
            text = text.replace(env[name], "***")
    return text


async def list_models(
    settings: Settings,
    env: MutableMapping[str, str],
    transport: httpx.AsyncBaseTransport | None = None,
    show: bool = True,
) -> int:
    name = settings.llm_api_key_env or ""  # only the key the config names may go to the config's host
    key = env.get(name, "") if name in LLM_KEYS else ""
    if not key:
        print(f"thiếu {name or 'llm_api_key_env'} trong file env (chỉ nhận {', '.join(LLM_KEYS)})")
        return USAGE
    base = (settings.llm_base_url or "").rstrip("/")
    if not base.startswith("https://"):
        print("llm_base_url phải là https://")
        return USAGE
    try:
        async with httpx.AsyncClient(timeout=settings.llm_timeout_seconds, transport=transport) as http:
            resp = await http.get(f"{base}/models", headers={"Authorization": f"Bearer {key}"})
    except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
        print(f"không tới được host {httpx.URL(base).host}: {type(exc).__name__}")
        return UNREACHABLE
    except httpx.HTTPError as exc:
        print(f"lỗi gọi API: {type(exc).__name__}")
        return UNREACHABLE
    if resp.status_code != 200:
        print(f"HTTP {resp.status_code}: {_mask(resp.text, env)[:300]}")
        return FAILED if resp.status_code in (400, 401, 403) else UNREACHABLE  # only these judge the key
    try:
        ids = sorted(str(m["id"]) for m in resp.json()["data"])
    except (ValueError, KeyError, TypeError):
        print("trả lời không đúng dạng danh sách model")
        return UNREACHABLE
    if show:
        print(f"{len(ids)} model:")
        for model in ids:
            print(f"  {model}")
    return OK


async def check_keys(
    settings: Settings, env: MutableMapping[str, str], transport: httpx.AsyncBaseTransport | None = None
) -> int:
    """0 both accepted · 1 a key is missing or refused · 3 could not tell (network, server busy)."""
    refused = unknown = False
    llm = await list_models(settings, env, transport, show=False)
    who = f"LLM ({settings.llm_api_key_env})"
    if llm == OK:
        print(f"{who}: nhận khóa")
    elif llm != UNREACHABLE:
        refused = True
        print(f"{who}: khóa thiếu hoặc bị từ chối")
    else:
        unknown = True
        print(f"{who}: chưa xác minh được")
    try:
        await BotApiClient(env.get("TELEGRAM_BOT_TOKEN", ""), transport=transport).get_me()
        print("Telegram: nhận token")
    except TelegramError as exc:
        if re.search(r"^getMe: (401|403|404) |does not look like", str(exc)):
            refused = True
            print(f"Telegram: token thiếu hoặc bị từ chối ({_mask(str(exc), env)[:200]})")
        else:
            unknown = True
            print(f"Telegram: chưa xác minh được ({_mask(str(exc), env)[:200]})")
    return FAILED if refused else UNREACHABLE if unknown else OK


def synthetic_bundle(key: bytes) -> EvidenceBundle:
    """An invented FTP brute force between lab addresses: no real log ever leaves through this check."""
    now = datetime.now(UTC)
    attacker, victim = ip_address("10.10.10.99"), ip_address("10.10.10.20")
    alert = NormalizedAlert(
        source="suricata", original_ref=OriginalRef(sid_or_uid="smoke", index_or_file="synthetic"),
        event_time=now, src_ip=attacker, dst_ip=victim, src_port=40000, dst_port=21,
        protocol="tcp", signature="SMOKE TEST synthetic FTP brute force", attacker_ip=attacker,
        victim_ip=victim, victim_port=21, direction_basis="zeek_conn_orig_h",
    )
    bundle = EvidenceBundle(alert=alert, correlation=Correlation(level="partial", key="synthetic"))
    bundle.evidence_items.append(EvidenceItem(
        item_id=f"{bundle.bundle_id}#item0", type="zeek_ftp_log", count_total=3,
        data=[{"command": "PASS", "user": "demo", "reply_code": 530, "reply_msg": "Login incorrect."}] * 3,
        provenance=Provenance(source="synthetic", adapter="smoke"),
    ))
    payload = canonical_json(bundle.model_dump(mode="json", exclude={"integrity"}))
    bundle.integrity = Integrity(sha256_bundle=sha256_hex(payload), hmac_sha256=hmac_sha256_hex(key, payload))
    return bundle


async def _try_model(
    settings: Settings,
    env: MutableMapping[str, str],
    transport: httpx.AsyncBaseTransport | None,
    deadline: float,
) -> int:
    key = secrets.token_bytes(32)
    bundle = synthetic_bundle(key)
    fake = rule_based_triage(bundle, settings).model_dump_json()
    choice = select_llm(settings, lambda _s, _u: fake, env, transport=transport)
    print(f"LLM: {choice.description}", flush=True)
    if not choice.real:
        return USAGE
    try:
        kb = load_knowledge_base()
        print(f"RAG backend: {kb.backend} ({kb.fallback_reason or 'ok'})")
    except (OSError, ValueError):
        kb = None
        print("(không nạp được kho kiến thức RAG)")
    with tempfile.TemporaryDirectory() as tmp:
        service = TriageService(
            choice.client, settings, AuditLog(Path(tmp) / "audit.jsonl"), key, settings.llm_max_tokens, kb
        )
        try:
            out = await asyncio.wait_for(service.triage(bundle), max(deadline - time.monotonic(), 0.001))
        except asyncio.TimeoutError:  # builtin TimeoutError only aliases it from 3.11
            print("hết tổng thời gian cho phép")
            return FAILED
    print(f"trạng thái: {out.status} (số lần có trả lời: {len(out.usage)})")
    for use in out.usage:
        print(f"  model={use['model']} in={use['input_tokens']} out={use['output_tokens']} "
              f"{use['latency_ms']:.0f} ms")
    for message in (*out.errors, *out.warnings):
        print(f"  - {_mask(message, env)[:600]}")
    if out.triage is not None:
        print(f"nhãn={out.triage.attack_hypothesis.label} đề xuất={out.triage.recommended_response.action}")
    return OK if out.status == "ok" else FAILED


async def check_llm(
    settings: Settings,
    env: MutableMapping[str, str],
    models: Sequence[str],
    budget: float,
    transport: httpx.AsyncBaseTransport | None = None,
) -> int:
    """Try each model in turn until one answers with JSON the validator accepts, within *budget* seconds."""
    deadline = time.monotonic() + budget
    for model in models:
        if time.monotonic() >= deadline:
            print("hết tổng thời gian cho phép")
            break
        result = await _try_model(settings.model_copy(update={"llm_model": model}), env, transport, deadline)
        if result == OK:
            print(f"MODEL HỢP LỆ: {model}  (bạn chốt rồi điền vào llm_model)")
        if result != FAILED:
            return result
    print("không model nào trả JSON hợp lệ qua validator")
    return FAILED


def _seen_by_service(audit_path: Path, token_hash: str, users: Sequence[int]) -> int | None:
    """The analyst whose press of our button the running service has written to its audit log, if any."""
    for line in audit_path.read_text(encoding="utf-8").splitlines():
        if token_hash not in line:
            continue
        try:
            data = json.loads(line)["data"]
            if data["token_sha256"] == token_hash and data["from_id"] in users:
                return int(data["from_id"])
        except (ValueError, KeyError, TypeError):
            continue  # a line still being written
    return None


async def check_telegram(
    analysts_path: str | Path,
    env: MutableMapping[str, str],
    wait: float,
    transport: httpx.AsyncBaseTransport | None = None,
    service_audit: str | Path | None = None,
) -> int:
    """Send one test message with a button to every analyst and wait for one of them to press it."""
    token = env.get("TELEGRAM_BOT_TOKEN", "")
    if not token:
        print("thiếu TELEGRAM_BOT_TOKEN trong file env")
        return USAGE
    analysts = load_analysts(analysts_path)
    if not analysts.analysts:
        print(f"{analysts_path} chưa có người duyệt nào")
        return USAGE
    nonce = f"smoke_{secrets.token_hex(8)}"
    try:
        api = BotApiClient(token, transport=transport)
        sent: dict[int, int] = {}
        for number, analyst in enumerate(analysts.analysts, 1):
            try:
                sent[analyst.user_id] = await api.send_message(
                    analyst.chat_id, "SOAR smoke test: bấm nút bên dưới.", [Button("Đã nhận", nonce)]
                )
                print(f"đã gửi tới người duyệt #{number}")
            except TelegramError as exc:
                print(f"không gửi được tới người duyệt #{number}: {exc}")
        if not sent:
            return FAILED
        print(f"chờ bấm nút tối đa {wait:.0f} giây...", flush=True)
        chats = {a.user_id: a.chat_id for a in analysts.analysts}
        deadline = time.monotonic() + wait
        while service_audit is not None:
            # soar-app owns getUpdates (a second reader gets "409 Conflict"): watch what it records
            presser = _seen_by_service(Path(service_audit), sha256_hex(nonce)[:16], list(sent))
            if presser is not None:
                await api.edit_message(chats[presser], sent[presser], "SOAR smoke test: dịch vụ đã nhận nút bấm.")
                print("dịch vụ đang chạy đã nhận nút bấm của người duyệt: gửi, nhận và sửa tin đều chạy")
                return OK
            if time.monotonic() >= deadline:
                print("tin đã gửi nhưng audit của dịch vụ chưa ghi lượt bấm nào")
                return FAILED
            await asyncio.sleep(min(2.0, max(deadline - time.monotonic(), 0.0)))
        while True:
            remaining = max(deadline - time.monotonic(), 0.0)
            # offset 0 throughout: confirming would also swallow real presses meant for the service
            updates = await api.get_updates(0, int(min(remaining, 25)))
            for position, update in enumerate(updates):
                query = update.get("callback_query") or {}
                sender = (query.get("from") or {}).get("id")
                if query.get("data") == nonce and sender in sent:
                    await api.answer_callback(str(query.get("id", "")))
                    await api.edit_message(chats[sender], sent[sender], "SOAR smoke test: đã nhận nút bấm.")
                    if position == 0:  # nothing older is pending, so confirming drops only our own press
                        await api.get_updates(int(update.get("update_id", 0)) + 1, 0)
                    print("đã nhận nút bấm từ người duyệt: gửi, nhận và sửa tin đều chạy")
                    return OK
            if time.monotonic() >= deadline:
                break
            if updates:  # older presses stay queued, so the long poll returns at once: do not spin
                await asyncio.sleep(1)
    except TelegramError as exc:
        print(f"lỗi Telegram: {exc}")
        return UNREACHABLE if "Connect" in str(exc) else FAILED
    print("tin đã gửi nhưng không thấy ai bấm nút")
    return FAILED


def main(
    argv: Sequence[str] | None = None,
    env: MutableMapping[str, str] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> int:
    parser = argparse.ArgumentParser(prog="soar.smoke_live", description=__doc__.split("\n")[0])
    parser.add_argument("--env-file", required=True, help="chỉ đọc " + ", ".join(ALLOWED))
    parser.add_argument("--config", default="config/settings.yaml")
    parser.add_argument("--analysts", help="mặc định: analysts_path trong cấu hình")
    parser.add_argument("--model", action="append", help="model cần thử thay llm_model; lặp lại, tối đa 3")
    parser.add_argument("--budget", type=float, default=120.0, help="tổng số giây cho --llm")
    parser.add_argument("--wait", type=float, default=120.0, help="giây chờ bấm nút Telegram")
    parser.add_argument("--service-audit", help="khi soar-app đang chạy: file audit của nó, thay cho getUpdates")
    what = parser.add_mutually_exclusive_group(required=True)
    what.add_argument("--list-models", action="store_true")
    what.add_argument("--llm", action="store_true")
    what.add_argument("--telegram", action="store_true")
    what.add_argument("--check-keys", action="store_true")
    args = parser.parse_args(argv)
    if args.model and len(set(args.model)) > 3:
        parser.error("tối đa 3 model")
    env = os.environ if env is None else env
    try:
        loaded = load_env_file(args.env_file)
    except (OSError, UnicodeError) as exc:
        print(f"không đọc được file env: {type(exc).__name__}")
        return USAGE
    env.update(loaded)  # the LLM client reads its key from the process environment
    try:
        # a key check goes only where the installed file says, never to a URL left in the environment
        settings = load_settings(args.config, overrides=not args.check_keys)
        if args.list_models:
            return asyncio.run(list_models(settings, env, transport))
        if args.check_keys:
            return asyncio.run(check_keys(settings, env, transport))
        if args.llm:
            return asyncio.run(check_llm(settings, env, args.model or [settings.llm_model], args.budget, transport))
        analysts = args.analysts or settings.analysts_path
        return asyncio.run(check_telegram(analysts, env, args.wait, transport, args.service_audit))
    except Exception as exc:  # a traceback could carry a URL or a header: type and masked text only
        print(f"lỗi: {type(exc).__name__}: {_mask(str(exc), env)[:300]}", file=sys.stderr)
        return FAILED


if __name__ == "__main__":
    sys.exit(main())
