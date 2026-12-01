"""Unit tests for soar.ai.redact."""

from __future__ import annotations

import copy

from soar.ai.redact import redact_bundle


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
