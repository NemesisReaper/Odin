"""Unit tests for packages/evidence secret redactor."""

import logging
import re

from odin_evidence.redaction import REDACTED, redact_dict, redact_string

from services.api.log import JsonFormatter


def test_redacts_bearer_jwt_oauth_and_api_keys() -> None:
    jwt_val = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890"
    raw = {
        "Authorization": f"Bearer {jwt_val}",
        "x-forge-oauth-system": "sys-secret-oauth-value",
        "x-forge-oauth-user": "usr-secret-oauth-value",
        "password": "super-secret-password",
        "nested": {
            "api_key": "sk-proj-1234567890abcdef1234567890",
            "note": (
                f"saw Bearer tok_abc123 and jwt {jwt_val} "
                "and ghp_1234567890abcdefghij1234567890 "
                "and ATATT3xFfGF0secret1234567890 "
                "and AKIAIOSFODNN7EXAMPLE "
                "and password=mysecretpass"
            ),
        },
        "safe": "KAN-1",
    }

    cleaned = redact_dict(raw)
    serialized = str(cleaned)

    assert cleaned["Authorization"] == REDACTED
    assert cleaned["x-forge-oauth-system"] == REDACTED
    assert cleaned["x-forge-oauth-user"] == REDACTED
    assert cleaned["password"] == REDACTED
    assert cleaned["nested"]["api_key"] == REDACTED
    assert cleaned["safe"] == "KAN-1"

    for secret in (
        jwt_val,
        "sys-secret-oauth-value",
        "usr-secret-oauth-value",
        "super-secret-password",
        "sk-proj-1234567890abcdef1234567890",
        "tok_abc123",
        "ghp_1234567890abcdefghij1234567890",
        "ATATT3xFfGF0secret1234567890",
        "AKIAIOSFODNN7EXAMPLE",
        "mysecretpass",
    ):
        assert secret not in serialized


def test_custom_extra_pattern_redaction() -> None:
    pat = re.compile(r"ODIN_CUSTOM_[A-Z0-9]{8}")
    assert redact_string("leak ODIN_CUSTOM_ABCD1234 here", [pat]) == f"leak {REDACTED} here"


def test_json_log_formatter_redacts_secrets() -> None:
    formatter = JsonFormatter()
    record = logging.LogRecord(
        name="odin.api",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="failed with Bearer secretTokenValue999 and x-forge-oauth-system: forgeOAuthVal",
        args=(),
        exc_info=None,
    )
    record.fields = {"authorization": "Bearer topsecret", "safe_key": "ok"}
    formatted = formatter.format(record)
    assert "secretTokenValue999" not in formatted
    assert "forgeOAuthVal" not in formatted
    assert "topsecret" not in formatted
    assert '"safe_key": "ok"' in formatted
