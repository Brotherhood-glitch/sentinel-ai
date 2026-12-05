"""Redaction of secrets and personal data before anything is written to the audit log.

Two complementary mechanisms:

1. **Key-based** - values stored under keys that look sensitive
   (``password``, ``api_key``, ``token`` ...) are replaced entirely.
2. **Pattern-based** - well-known secret formats (API keys, bearer tokens,
   private keys, JWTs) and e-mail addresses are replaced inside any string.

Limitation: pattern matching cannot recognise every possible secret. Callers
should still avoid passing raw secrets to Sentinel's audit log at all.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

REDACTED = "[REDACTED]"

_SENSITIVE_KEY = re.compile(
    r"(pass(word|wd|phrase)?|secret|token|api[_-]?key|apikey|authorization|"
    r"credential|private[_-]?key|cookie|session[_-]?id|access[_-]?key)",
    re.IGNORECASE,
)

#: (label, compiled pattern) pairs. Order matters: longer/more specific first.
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{16,}")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{16,}")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/\-]{8,}=*")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
)

_MAX_DEPTH = 20


def redact_text(text: str) -> str:
    """Replace every known secret pattern in ``text`` with a labelled marker."""
    for label, pattern in SECRET_PATTERNS:
        text = pattern.sub(f"[REDACTED:{label}]", text)
    return text


def is_sensitive_key(key: object) -> bool:
    """True if a mapping key name suggests its value is a secret."""
    return isinstance(key, str) and bool(_SENSITIVE_KEY.search(key))


def redact(value: Any, _depth: int = 0) -> Any:
    """Return a redacted deep copy of ``value`` (dicts, lists, tuples, strings).

    Non-container, non-string values (numbers, booleans, None) pass through.
    Structures nested deeper than 20 levels are replaced with a marker rather
    than recursed into, so hostile input cannot exhaust the stack.
    """
    if _depth > _MAX_DEPTH:
        return "[REDACTED:too_deep]"
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return {
            str(k): (REDACTED if is_sensitive_key(k) else redact(v, _depth + 1))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple, set, frozenset)):
        return [redact(v, _depth + 1) for v in value]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    # Unknown objects: log their string form, redacted.
    return redact_text(str(value))
