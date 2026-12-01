"""Unit tests for soar.ai.redact."""

from __future__ import annotations

import copy

from soar.ai.redact import redact_bundle, redact_text


def test_redact_bundle_sensitive_keys_ftp_pass_and_immutability() -> None:
    original = {
        "bundle_id": "ev-bundle-1",
        "alert": {
            "raw_excerpt": '{"user":"admin"}',
            "api_key": "sk-secret-key",
            "nested": {
                "Authorization": "Bearer abc123",
                "cookie": "session=xyz",
                "token_value": "tok-999",
                "passwd": "p1",
                "client_secret": "s1",
            },
        },
        "evidence_items": [
            {
                "item_id": "ev-bundle-1#item0",
                "type": "zeek_ftp_log",
                "data": [
                    {"command": "USER", "arg": "admin", "reply_code": 331},
                    {"command": "PASS", "arg": "hunter2", "password": "hunter2", "reply_code": 530},
                ],
            },
            {
                "item_id": "ev-bundle-1#item1",
                "type": "pcap_excerpt",
                "data_b64": "AAAA" * 50,
            },
        ],
    }
    snapshot = copy.deepcopy(original)

    redacted, count = redact_bundle(original)

    assert original == snapshot
    assert count == 8
    assert redacted["alert"]["api_key"] == "[REDACTED]"
    assert redacted["alert"]["nested"]["Authorization"] == "[REDACTED]"
    assert redacted["alert"]["nested"]["cookie"] == "[REDACTED]"
    assert redacted["alert"]["nested"]["token_value"] == "[REDACTED]"
    assert redacted["alert"]["nested"]["passwd"] == "[REDACTED]"
    assert redacted["alert"]["nested"]["client_secret"] == "[REDACTED]"

    ftp_rows = redacted["evidence_items"][0]["data"]
    assert ftp_rows[0]["arg"] == "admin"
    assert ftp_rows[1]["arg"] == "[REDACTED]"
    assert ftp_rows[1]["password"] == "[REDACTED]"
    assert redacted["evidence_items"][1]["data_b64"] == "AAAA" * 50


def test_redact_bundle_drop_payload_option() -> None:
    bundle = {
        "bundle_id": "ev-bundle-2",
        "evidence_items": [
            {"item_id": "ev-bundle-2#item0", "type": "pcap_excerpt", "data_b64": "QUJDREVGRw=="},
            {"item_id": "ev-bundle-2#item1", "type": "pcap_excerpt", "data_b64": None},
        ],
    }

    kept, kept_count = redact_bundle(bundle, drop_payload=False)
    assert kept_count == 0
    assert kept["evidence_items"][0]["data_b64"] == "QUJDREVGRw=="

    dropped, drop_count = redact_bundle(bundle, drop_payload=True)
    assert drop_count == 1
    assert dropped["evidence_items"][0]["data_b64"] is None
    assert dropped["evidence_items"][1]["data_b64"] is None


def test_redact_exact_key_tokens_and_inline_string_secrets() -> None:
    bundle = {
        "bundle_id": "ev-bundle-3",
        "alert": {
            "bypass": "allow_rule_1",
            "passed": True,
            "compass_id": "cmp-9",
            "passphrase": "secret-phrase",
            "apikey": "ak-inline",
            "x-api-key": "ak-header",
            "raw_excerpt": (
                '{"uri":"/login?password=pw123&pwd=pw2&token=tok9&api_key=ak1&secret=sec1",'
                '"hdr":"Authorization: Bearer jwt.tok.123","basic":"Basic dXNlcjpwYXNz",'
                '"ftp":"PASS ftpsecret123"}'
            ),
        },
        "evidence_items": [
            {
                "item_id": "ev-bundle-3#item0",
                "type": "zeek_http_log",
                "data": [
                    {
                        "uri": "/reset?passwd=pw999&apikey=ak999",
                        "auth": "Authorization: Basic YWRtaW46c2VjcmV0",
                        "note": "user passed the bypass check",
                    }
                ],
            }
        ],
    }

    redacted, count = redact_bundle(bundle)
    assert count >= 11
    assert redacted["alert"]["bypass"] == "allow_rule_1"
    assert redacted["alert"]["passed"] is True
    assert redacted["alert"]["compass_id"] == "cmp-9"
    assert redacted["alert"]["passphrase"] == "[REDACTED]"
    assert redacted["alert"]["apikey"] == "[REDACTED]"
    assert redacted["alert"]["x-api-key"] == "[REDACTED]"

    excerpt = redacted["alert"]["raw_excerpt"]
    for leaked in ("pw123", "pw2", "tok9", "ak1", "sec1", "jwt.tok.123", "dXNlcjpwYXNz", "ftpsecret123"):
        assert leaked not in excerpt

    http_item = redacted["evidence_items"][0]["data"][0]
    assert "pw999" not in http_item["uri"]
    assert "ak999" not in http_item["uri"]
    assert "YWRtaW46c2VjcmV0" not in http_item["auth"]
    assert http_item["note"] == "user passed the bypass check"

    # Idempotent: redacting already-redacted text yields 0 more redactions
    again, again_count = redact_text(excerpt)
    assert again == excerpt
    assert again_count == 0
