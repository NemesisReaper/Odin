"""Secret redaction applied before persisting audit_event payloads and before logging."""

import re
from collections.abc import Mapping, Sequence
from typing import Any

REDACTED = "[REDACTED]"

# Any dict key containing one of these substrings (case-insensitive) has its value replaced.
SENSITIVE_KEY_SUBSTRINGS: tuple[str, ...] = (
    "authorization",
    "x-forge-oauth",
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "api-key",
    "private_key",
    "cookie",
    "credential",
)

# Value patterns scrubbed inside free-form strings.
DEFAULT_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Bearer tokens
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"),
    # JWTs (three base64url segments starting with eyJ)
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    # Forge OAuth headers embedded in text
    re.compile(r"(?i)\bx-forge-oauth-(?:system|user)\s*[:=]\s*\S+"),
    # Common provider API keys (OpenAI/Stripe/GitHub/Atlassian/AWS/Slack/odin tokens)
    re.compile(r"\bodin_(?:exec|ing)_[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{12,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bATATT3x[A-Za-z0-9_\-=]{12,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    # Inline key=value or key: value secrets
    re.compile(
        r"(?i)\b(password|passwd|api[_-]?key|secret|access[_-]?token|private[_-]?key)"
        r"(\s*[:=]\s*)([^\s,;'\"]+)"
    ),
)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return any(part in lowered for part in SENSITIVE_KEY_SUBSTRINGS)


def redact_string(
    text: str,
    extra_patterns: Sequence[re.Pattern[str]] = (),
) -> str:
    result = text
    for pat in (*DEFAULT_SECRET_PATTERNS, *extra_patterns):
        if pat.groups >= 3:
            result = pat.sub(rf"\1\2{REDACTED}", result)
        else:
            result = pat.sub(REDACTED, result)
    return result


def redact_value(
    value: Any,
    extra_patterns: Sequence[re.Pattern[str]] = (),
) -> Any:
    if isinstance(value, str):
        return redact_string(value, extra_patterns)
    if isinstance(value, Mapping):
        return redact_dict(value, extra_patterns)
    if isinstance(value, list):
        return [redact_value(item, extra_patterns) for item in value]
    if isinstance(value, tuple):
        return [redact_value(item, extra_patterns) for item in value]
    return value


def redact_dict(
    data: Mapping[str, Any],
    extra_patterns: Sequence[re.Pattern[str]] = (),
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in data.items():
        key_str = str(k)
        if _is_sensitive_key(key_str):
            out[key_str] = REDACTED
        else:
            out[key_str] = redact_value(v, extra_patterns)
    return out
