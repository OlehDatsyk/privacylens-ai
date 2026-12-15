"""Secret redaction for logs, audit details and provider error messages.

Well-known credential formats (OpenAI/Anthropic/Google keys, bearer tokens, JWTs, AWS keys, GitHub, Slack and
Stripe tokens, URL credentials, private keys) are masked wherever they appear, and values under sensitive
dictionary keys are always masked.
"""

from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

_PATTERNS = [
    re.compile(r"sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{16,}"),
    re.compile(r"AIza[0-9A-Za-z_\-]{30,}"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{40,}"),
    re.compile(r"xox[abprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"),
    # user:password in connection strings and URLs (postgresql://user:pass@host/db)
    re.compile(r"(?<=://)[^/\s:@'\"]+:[^/\s@'\"]+(?=@)"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-~+/]{8,}=*"),
    re.compile(r"(?i)(password|passwd|secret|api[_-]?key|access[_-]?token)\s*[=:]\s*['\"]?[^\s'\",;]{4,}"),
]

SENSITIVE_KEYS = re.compile(
    r"(?i)^(password|passwd|secret|client_secret|api[_-]?key|apikey|token|access_token|refresh_token|"
    r"authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-goog-api-key|private_key|credential)$"
)

# HTTP header names whose values are credentials. Their values are never stored in history or logs.
SENSITIVE_HEADER = re.compile(
    r"(?i)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|apikey|x-auth-token|"
    r"x-access-token|x-csrf-token|x-xsrf-token|x-goog-api-key|x-amz-security-token|x-session-token|"
    r"ocp-apim-subscription-key|x-functions-key|private-token|x-vault-token)$|"
    r"(secret|token|password|api[-_]?key|session)"
)


def is_sensitive_header(name: str) -> bool:
    return bool(SENSITIVE_HEADER.search(name.strip()))


def redact_values(text: str, secrets: list[str]) -> str:
    """Replace every occurrence of known secret values (longest first) in ``text``."""
    for value in sorted({s for s in secrets if s and len(s) >= 3}, key=len, reverse=True):
        text = text.replace(value, REDACTED)
    return text


def redact_text(value: str) -> str:
    for pattern in _PATTERNS:
        value = pattern.sub(REDACTED, value)
    return value


def redact(value: Any, depth: int = 0) -> Any:
    if depth > 20:
        return REDACTED
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {
            k: REDACTED if isinstance(k, str) and SENSITIVE_KEYS.match(k) and v else redact(v, depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        return [redact(v, depth + 1) for v in value]
    return value
