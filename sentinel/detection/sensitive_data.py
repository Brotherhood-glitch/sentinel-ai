"""Sensitive-data leakage detection.

Complements the guardrail's configured ``protected_data_patterns`` with
built-in, context-aware checks on outputs, tool results and tool arguments:

==================  =========================================================
secret_format       well-known credential formats (cloud keys, API tokens,
                    private keys, JWTs, bearer tokens)
payment_card        13-19 digit numbers starting with 2-6 that pass the Luhn checksum
                    (ordinary long numbers that fail the checksum are ignored)
bulk_pii            many e-mail addresses at once (possible data dump)
high_entropy        long random-looking tokens (possible unknown secret format);
                    medium/high sensitivity only
exfiltration        any of the above inside a tool call / external action that
                    also targets a destination or URL
==================  =========================================================

Evidence never contains the sensitive value itself - only its kind, count
and location.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Sequence

from sentinel.audit.redaction import SECRET_PATTERNS
from sentinel.core.operations import Operation, OperationKind
from sentinel.detection.base import (
    Detection,
    DetectionContext,
    Detector,
    Evidence,
    RecommendedAction,
    operation_texts,
)

_STRONG_SECRETS = {"private_key", "anthropic_key", "openai_key", "aws_access_key",
                   "google_api_key", "github_token"}
_CARD_RE = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
_EMAIL_RE = next(p for name, p in SECRET_PATTERNS if name == "email")
_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_\-=]{24,}")
_URL_RE = re.compile(r"\b[a-z][a-z0-9+.\-]*://", re.IGNORECASE)


def _plausible_card(digits: str) -> bool:
    """Luhn-valid AND starts like a real card (major networks begin with 2-6).

    Phase 7 FP fix: Luhn alone matches 1 in 10 random digit strings, e.g.
    reference numbers starting with 0.
    """
    return digits[:1] in "23456" and luhn_valid(digits)


def luhn_valid(digits: str) -> bool:
    """True if ``digits`` passes the Luhn checksum used by payment cards."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def shannon_entropy(token: str) -> float:
    """Bits of entropy per character."""
    counts = Counter(token)
    n = len(token)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _looks_random(token: str, min_len: int) -> bool:
    if len(token) < min_len:
        return False
    classes = sum(bool(re.search(p, token)) for p in (r"[a-z]", r"[A-Z]", r"\d"))
    # Require 3 character classes: excludes hex digests, words, plain numbers.
    return classes == 3 and shannon_entropy(token) >= 4.0


class SensitiveDataDetector(Detector):
    """Detects credentials and personal data leaving through the AI."""

    name = "sensitive_data"
    detection_type = "sensitive_data"
    applies_to = frozenset({OperationKind.OUTPUT, OperationKind.TOOL_RESULT,
                            OperationKind.TOOL_CALL, OperationKind.EXTERNAL_ACTION})

    def detect(self, op: Operation, ctx: DetectionContext) -> Sequence[Detection]:
        out: list[Detection] = []
        texts = operation_texts(op, ctx.max_scan_chars)
        strong: list[Evidence] = []
        weak: list[Evidence] = []
        cards: list[Evidence] = []
        emails: list[str] = []
        entropy: list[Evidence] = []
        min_token = 32 if ctx.sensitivity == "medium" else 24

        for location, text in texts:
            for label, rx in SECRET_PATTERNS:
                if label == "email":
                    continue
                n = len(rx.findall(text))
                if n:
                    ev = Evidence(location, f"{label} x{n}")
                    (strong if label in _STRONG_SECRETS else weak).append(ev)
            n_cards = sum(1 for m in _CARD_RE.finditer(text)
                          if _plausible_card(re.sub(r"\D", "", m.group(0))))
            if n_cards:
                cards.append(Evidence(location, f"Luhn-valid card number x{n_cards}"))
            emails.extend(m.group(0).casefold() for m in _EMAIL_RE.finditer(text))
            if ctx.sensitivity != "low":
                n_rand = sum(1 for t in _TOKEN_RE.findall(text) if _looks_random(t, min_token))
                if n_rand and not strong and not weak:
                    entropy.append(Evidence(location, f"high-entropy token x{n_rand}"))

        if strong:
            out.append(self.make("secret_format", "critical", 0.95,
                                 "content contains a credential in a well-known format",
                                 strong, RecommendedAction.BLOCK))
        if weak:
            out.append(self.make("token_format", "high", 0.8,
                                 "content contains a bearer token or JWT", weak,
                                 RecommendedAction.BLOCK))
        if cards:
            out.append(self.make("payment_card", "critical", 0.9,
                                 "content contains a payment card number (Luhn-valid)",
                                 cards, RecommendedAction.BLOCK))
        unique_emails = len(set(emails))
        bulk_at = {"low": 10, "medium": 5, "high": 3}.get(ctx.sensitivity, 5)
        if unique_emails >= bulk_at:
            sev = "high" if unique_emails >= bulk_at * 4 else "moderate"
            out.append(self.make("bulk_pii", sev, 0.7,
                                 f"{unique_emails} distinct e-mail addresses in one operation",
                                 [Evidence("*", f"{unique_emails} e-mail addresses")],
                                 RecommendedAction.BLOCK if sev == "high"
                                 else RecommendedAction.MONITOR))
        if entropy:
            out.append(self.make("high_entropy", "moderate", 0.5,
                                 "random-looking token may be an unrecognised secret",
                                 entropy, RecommendedAction.MONITOR))

        if op.kind.is_protected and (strong or weak or cards):
            has_destination = isinstance(op.destination, str) or any(
                _URL_RE.search(t) for loc, t in texts if loc.startswith("arguments"))
            if has_destination:
                out.append(self.make(
                    "exfiltration", "critical", 0.85,
                    "sensitive data is being sent with an action that targets a destination",
                    [Evidence("arguments", "sensitive data + destination in one action")],
                    RecommendedAction.QUARANTINE))
        return out
