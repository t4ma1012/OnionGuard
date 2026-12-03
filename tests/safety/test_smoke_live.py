"""soar.smoke_live: only two names are taken from the env file and no value is ever printed."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from soar import smoke_live
from soar.common.config import load_settings
from tests.safety.botapi_server import TOKEN, BotServer

KEY = "gm-VERY-SECRET-0123456789"
ENV_TEXT = f"# c\nOTHER=nope\nGEMINI_API_KEY=\"{KEY}\"\nSOAR_EXECUTOR_LIVE=1\nTELEGRAM_BOT_TOKEN={TOKEN}\n"


def args(tmp_path: Path, *extra: str) -> list[str]:
    path = tmp_path / "secrets.env"
    path.write_text(ENV_TEXT, encoding="utf-8")
    return ["--env-file", str(path), *extra]


def test_only_the_allowed_names_are_loaded(tmp_path: Path) -> None:
    args(tmp_path)
    assert smoke_live.load_env_file(tmp_path / "secrets.env") == {"GEMINI_API_KEY": KEY, "TELEGRAM_BOT_TOKEN": TOKEN}


@pytest.mark.parametrize(
    ("reply", "code", "shown"),
    [
        (httpx.Response(200, json={"data": [{"id": "models/b"}, {"id": "models/a"}]}), 0, "models/a"),
        (httpx.Response(400, text=f"bad key {KEY}"), 1, "HTTP 400: bad key ***"),
        (httpx.ConnectError(f"refused {KEY}"), 3, "không tới được host generativelanguage.googleapis.com"),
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
    monkeypatch.setenv("GEMINI_API_KEY", KEY)  # OpenAICompatClient reads the real process environment
    sent: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        sent.append(request.content.decode())
        return httpx.Response(200, json={"choices": [{"message": {"content": "not json"}}]})

    code = smoke_live.main(args(tmp_path, "--llm", "--model", "m-test"), {}, httpx.MockTransport(handle))
    out = capsys.readouterr().out
    assert code == 1 and "triage_failed" in out and len(sent) == 2  # one repair, then rejected
    assert "SMOKE TEST synthetic" in sent[0] and KEY not in out + sent[0]
    assert json.loads(sent[0])["model"] == "m-test"


def test_llm_check_refuses_without_a_model(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = tmp_path / "s.yaml"
    text = Path("config/settings.yaml").read_text(encoding="utf-8")
    config.write_text(text, encoding="utf-8")
    settings = load_settings(config)
    assert smoke_live.main(args(tmp_path, "--llm", "--config", str(config), "--model", "TODO"), {}) == 2
    assert "llm_model chưa được điền" in capsys.readouterr().out and settings.llm_base_url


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
