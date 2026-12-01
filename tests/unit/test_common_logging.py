"""Unit tests for soar.common.logging secret redaction."""

from __future__ import annotations

import io
import json
from contextlib import redirect_stdout

import structlog

from soar.common.logging import setup_logging


def test_logging_redacts_passwd_authorization_cookie_credential() -> None:
    buf = io.StringIO()
    with redirect_stdout(buf):
        setup_logging("INFO")
        log = structlog.get_logger("test_logging")
        log.info(
            "auth_event",
            passwd="p1",
            authorization="Bearer secret-jwt",
            cookie="sid=abc123",
            credential="cred-xyz",
            nested={
                "user_passwd": "p2",
                "Authorization": "Basic ZHVtbXk=",
                "session_cookie": "s=1",
                "db_credential": "c=1",
                "safe_field": "ok",
            },
            safe="visible",
        )

    record = json.loads(buf.getvalue().strip())
    assert record["passwd"] == "***"
    assert record["authorization"] == "***"
    assert record["cookie"] == "***"
    assert record["credential"] == "***"
    assert record["safe"] == "visible"
    assert record["nested"]["user_passwd"] == "***"
    assert record["nested"]["Authorization"] == "***"
    assert record["nested"]["session_cookie"] == "***"
    assert record["nested"]["db_credential"] == "***"
    assert record["nested"]["safe_field"] == "ok"
