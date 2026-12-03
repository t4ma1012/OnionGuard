"""soar.smoke_live: only two names are taken from the env file and no value is ever printed."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from soar import smoke_live
from soar.ai.fallback_rules import rule_based_triage
from soar.common.audit import AuditLog
from soar.common.config import load_settings
from soar.common.crypto import sha256_hex
from tests.safety.botapi_server import TOKEN, BotServer

KEY = "gm-VERY-SECRET-0123456789"
OLD_KEY = "gm-FAKE-gemini-key-for-tests"
ENV_TEXT = (
    f"# c\nOTHER=nope\nGEMINI_API_KEY={OLD_KEY}\nGROQ_API_KEY=\"{KEY}\"\nSOAR_EXECUTOR_LIVE=1\n"
    f"TELEGRAM_BOT_TOKEN={TOKEN}\n"
)


def args(tmp_path: Path, *extra: str) -> list[str]:
    path = tmp_path / "secrets.env"
    path.write_text(ENV_TEXT, encoding="utf-8")
    return ["--env-file", str(path), *extra]


def test_only_the_allowed_names_are_loaded(tmp_path: Path) -> None:
    args(tmp_path)
    assert smoke_live.load_env_file(tmp_path / "secrets.env") == {
        "GEMINI_API_KEY": OLD_KEY, "GROQ_API_KEY": KEY, "TELEGRAM_BOT_TOKEN": TOKEN
    }


@pytest.mark.parametrize(
    ("reply", "code", "shown"),
    [
        (httpx.Response(200, json={"data": [{"id": "models/b"}, {"id": "models/a"}]}), 0, "models/a"),
        (httpx.Response(400, text=f"bad key {KEY}"), 1, "HTTP 400: bad key ***"),
        (httpx.ConnectError(f"refused {KEY}"), 3, "không tới được host api.groq.com"),
        (RuntimeError(f"boom {KEY}"), 1, "RuntimeError: boom ***"),
    ],
)
def test_list_models_never_prints_the_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], reply: object, code: int, shown: str
) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == f"Bearer {KEY}"
        if isinstance(reply, Exception):
            raise reply
        assert isinstance(reply, httpx.Response)
        return reply

    assert smoke_live.main(args(tmp_path, "--list-models"), {}, httpx.MockTransport(handle)) == code
    out = "".join(capsys.readouterr())
    assert shown in out and KEY not in out and TOKEN not in out


def test_llm_check_goes_through_the_validator_with_synthetic_data(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GROQ_API_KEY", KEY)  # OpenAICompatClient reads the real process environment
    sent: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        sent.append(request.content.decode())
        return httpx.Response(200, json={"choices": [{"message": {"content": "not json"}}]})

    code = smoke_live.main(args(tmp_path, "--llm", "--model", "m-test"), {}, httpx.MockTransport(handle))
    out = capsys.readouterr().out
    assert code == 1 and "triage_failed" in out and len(sent) == 2  # one repair, then rejected
    assert "SMOKE TEST synthetic" in sent[0] and KEY not in out + sent[0]
    assert json.loads(sent[0])["model"] == "m-test"


def test_llm_check_tries_models_in_order_and_names_the_first_valid_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GROQ_API_KEY", KEY)
    seen: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append(body["model"])
        if body["model"] == "m-busy":
            return httpx.Response(429, text=f"quota {KEY}")
        alert = body["messages"][1]["content"]
        assert "SMOKE TEST synthetic" in alert
        return httpx.Response(200, json={"choices": [{"message": {"content": answers[0]}}]})

    answers: list[str] = []
    settings = load_settings("config/settings.yaml")
    real_bundle = smoke_live.synthetic_bundle

    def remember(key: bytes) -> object:
        bundle = real_bundle(key)
        answers[:] = [rule_based_triage(bundle, settings).model_dump_json()]
        return bundle

    monkeypatch.setattr(smoke_live, "synthetic_bundle", remember)
    argv = args(tmp_path, "--llm", "--model", "m-busy", "--model", "m-good", "--model", "m-unused")
    assert smoke_live.main(argv, {}, httpx.MockTransport(handle)) == 0
    out = capsys.readouterr().out
    assert seen == ["m-busy", "m-good"] and "MODEL HỢP LỆ: m-good" in out
    assert "429 hết hạn mức" in out and "quota ***" in out and KEY not in out


def test_llm_check_stops_at_the_time_budget(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GROQ_API_KEY", KEY)

    async def hang(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(30)
        raise AssertionError("unreachable")

    argv = args(tmp_path, "--llm", "--model", "a", "--model", "b", "--budget", "0.2")
    assert smoke_live.main(argv, {}, httpx.MockTransport(hang)) == 1
    out = capsys.readouterr().out
    assert "hết tổng thời gian" in out and "LLM: openai_compat:b" not in out


def test_llm_check_refuses_without_a_model(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = tmp_path / "s.yaml"
    text = Path("config/settings.yaml").read_text(encoding="utf-8")
    config.write_text(text, encoding="utf-8")
    settings = load_settings(config)
    assert smoke_live.main(args(tmp_path, "--llm", "--config", str(config), "--model", "TODO"), {}) == 2
    assert "llm_model chưa được điền" in capsys.readouterr().out and settings.llm_base_url


def test_telegram_check_leaves_other_presses_queued_for_the_service(tmp_path: Path) -> None:
    analysts = tmp_path / "analysts.yaml"
    analysts.write_text("analysts:\n  - {user_id: 111, chat_id: 111, role: senior_analyst}\n", encoding="utf-8")

    class Presses(BotServer):
        def handle(self, request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/getUpdates") and self.messages and not self.updates:
                self.press("cbk_real_decision", 111)
                self.press(self.button(1, 0), 111)
            return super().handle(request)

    server = Presses()
    argv = args(tmp_path, "--telegram", "--analysts", str(analysts), "--wait", "0")
    assert smoke_live.main(argv, {}, server.transport()) == 0
    assert [body["offset"] for method, body in server.calls if method == "getUpdates"] == [0]


@pytest.mark.parametrize(("presser", "code"), [(111, 0), (999, 1)])
def test_telegram_check_accepts_only_a_configured_analyst(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], presser: int, code: int
) -> None:
    analysts = tmp_path / "analysts.yaml"
    analysts.write_text("analysts:\n  - {user_id: 111, chat_id: 111, role: senior_analyst}\n", encoding="utf-8")

    class Presses(BotServer):
        def handle(self, request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/getUpdates") and self.messages and not self.updates:
                self.press(self.button(1, 0), presser)
            return super().handle(request)

    server = Presses()
    argv = args(tmp_path, "--telegram", "--analysts", str(analysts), "--wait", "0")
    assert smoke_live.main(argv, {}, server.transport()) == code
    assert TOKEN not in "".join(capsys.readouterr())


@pytest.mark.parametrize(("presser", "code"), [(111, 0), (999, 1)])
def test_telegram_check_beside_a_running_service_never_reads_updates(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], presser: int, code: int
) -> None:
    analysts = tmp_path / "analysts.yaml"
    analysts.write_text("analysts:\n  - {user_id: 111, chat_id: 111, role: senior_analyst}\n", encoding="utf-8")
    log = AuditLog(tmp_path / "audit.jsonl")
    log.append("app_start", {})

    class Service(BotServer):
        def handle(self, request: httpx.Request) -> httpx.Response:
            reply = super().handle(request)
            if request.url.path.endswith("/sendMessage"):  # what the service records for an unknown button
                token = sha256_hex(self.button(1, 0))[:16]
                log.append("callback_rejected", {"code": "token_unknown", "from_id": presser, "token_sha256": token})
            return reply

    server = Service()
    argv = args(tmp_path, "--telegram", "--analysts", str(analysts), "--wait", "0",
                "--service-audit", str(tmp_path / "audit.jsonl"))
    assert smoke_live.main(argv, {}, server.transport()) == code
    methods = [method for method, _body in server.calls]
    assert "getUpdates" not in methods and ("editMessageText" in methods) == (code == 0)
    assert TOKEN not in "".join(capsys.readouterr())


@pytest.mark.parametrize(
    ("gemini", "telegram", "code"),
    [
        (200, 200, 0), (400, 200, 1), (200, 401, 1), (503, 200, 3), (429, 200, 3), (200, 502, 3), (503, 401, 1),
        (404, 200, 3),
    ],
)
def test_check_keys_tells_a_refused_key_from_a_busy_server(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], gemini: int, telegram: int, code: int
) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.telegram.org":
            assert request.url.path.endswith("/getMe")
            body = {"ok": True, "result": {}} if telegram == 200 else {"ok": False, "error_code": telegram}
            return httpx.Response(telegram, json=body)
        return httpx.Response(gemini, json={"data": [{"id": "m"}]} if gemini == 200 else {"error": KEY})

    assert smoke_live.main(args(tmp_path, "--check-keys"), {}, httpx.MockTransport(handle)) == code
    out = "".join(capsys.readouterr())
    assert KEY not in out and TOKEN not in out


def test_check_keys_ignores_an_endpoint_left_in_the_environment(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SOAR_LLM_BASE_URL", "https://proxy.invalid/v1")
    hosts: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        hosts.append(request.url.host)
        if request.url.host == "api.telegram.org":
            return httpx.Response(200, json={"ok": True, "result": {}})
        return httpx.Response(200, json={"data": []})

    assert smoke_live.main(args(tmp_path, "--check-keys"), {}, httpx.MockTransport(handle)) == 0
    assert hosts == ["api.groq.com", "api.telegram.org"]


@pytest.mark.parametrize("what", ["--list-models", "--check-keys"])
def test_only_the_key_the_config_names_goes_to_the_configured_llm_host(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], what: str
) -> None:
    groq = "gsk_FAKE-groq-key-for-tests"
    config = tmp_path / "s.yaml"
    config.write_text(Path("config/settings.yaml").read_text(encoding="utf-8") + (
        'llm_base_url: "https://api.groq.com/openai/v1"\nllm_api_key_env: "GROQ_API_KEY"\n'
    ), encoding="utf-8")
    env_file = tmp_path / "secrets.env"
    env_file.write_text(f"{ENV_TEXT}GROQ_API_KEY={groq}\n", encoding="utf-8")
    asked: list[tuple[str, str]] = []

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.telegram.org":
            return httpx.Response(200, json={"ok": True, "result": {}})
        asked.append((request.url.host, request.headers["authorization"]))
        return httpx.Response(401, text=f"refused {groq}")

    argv = ["--env-file", str(env_file), "--config", str(config), what]
    assert smoke_live.main(argv, {}, httpx.MockTransport(handle)) == 1
    out = "".join(capsys.readouterr())
    assert asked == [("api.groq.com", f"Bearer {groq}")] and not {groq, KEY, OLD_KEY} & set(out.split())
    assert groq not in out and KEY not in out and OLD_KEY not in out


@pytest.mark.parametrize("name", ["OTHER", "TELEGRAM_BOT_TOKEN"])
def test_a_name_that_is_not_an_llm_key_sends_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    config = tmp_path / "s.yaml"
    config.write_text(
        Path("config/settings.yaml").read_text(encoding="utf-8") + f'llm_api_key_env: "{name}"\n', encoding="utf-8"
    )

    def handle(request: httpx.Request) -> httpx.Response:
        raise AssertionError("nothing may be sent")

    argv = args(tmp_path, "--config", str(config), "--list-models")
    assert smoke_live.main(argv, {}, httpx.MockTransport(handle)) == 2
    assert name in capsys.readouterr().out
