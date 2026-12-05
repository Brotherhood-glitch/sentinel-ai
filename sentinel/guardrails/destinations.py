"""Destination validation: is this host on the agent's allow-list?

Destinations come from two places:

1. the explicit ``destination`` of an external action or tool call, and
2. any ``scheme://...`` URL found inside tool-call arguments.

Rules (all violations are mandatory findings):

* only ``http`` and ``https`` URLs are allowed (``file://``, ``ftp://``,
  ``gopher://`` ... are blocked);
* the host must parse cleanly (userinfo tricks like
  ``https://api.example.com@evil.com`` resolve to the *real* host, ``evil.com``);
* the host must match an allow-list entry exactly, or a ``*.domain`` wildcard
  (which matches subdomains only, not the bare domain).

Limitation: bare host names written without a scheme inside free text
(e.g. "upload it to evil.com") are not detected as destinations.
"""

from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import urlsplit

from sentinel.core.models import DESTINATION_PATTERN
from sentinel.core.operations import Finding

ALLOWED_SCHEMES = frozenset({"http", "https"})
_URL_RE = re.compile(r"\b([A-Za-z][A-Za-z0-9+.\-]{0,20})://[^\s\"'<>`]+")


def _finding(rule: str, message: str, location: str) -> Finding:
    return Finding(rule_id=f"destination.{rule}", category="destination",
                   severity="high", message=message, location=location, mandatory=True)


def normalize_host(value: str) -> str | None:
    """Return the normalized host of a URL or bare host, or None if unparseable.

    Ports and paths are discarded; the result is lowercase, without a
    trailing dot, IDNA (punycode) encoded.
    """
    value = value.strip()
    if not value:
        return None
    try:
        parts = urlsplit(value if "://" in value else f"//{value}")
        host = parts.hostname
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError:
        return None
    if not host:
        return None
    host = host.rstrip(".")
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if not DESTINATION_PATTERN.fullmatch(host) or host.startswith("*."):
        return None
    return host


def host_allowed(host: str, allowed: Iterable[str]) -> bool:
    """True if ``host`` matches an allow-list entry (exact or ``*.`` subdomain)."""
    for entry in allowed:
        if entry.startswith("*."):
            if host.endswith(entry[1:]):  # ".example.com"
                return True
        elif host == entry:
            return True
    return False


def extract_urls(text: str) -> list[tuple[str, str]]:
    """Return ``(scheme, url)`` pairs found in text."""
    return [(m.group(1).lower(), m.group(0)) for m in _URL_RE.finditer(text)]


def check_destination(value: str, allowed: tuple[str, ...] | None,
                      location: str) -> list[Finding]:
    """Validate one destination (URL or host). ``allowed=None`` means unrestricted."""
    if "://" in value:
        scheme = value.split("://", 1)[0].lower()
        if scheme not in ALLOWED_SCHEMES:
            return [_finding("scheme_not_allowed", f"URL scheme '{scheme}' is not allowed",
                             location)]
    host = normalize_host(value)
    if host is None:
        return [_finding("invalid", "destination could not be parsed", location)]
    if allowed is not None and not host_allowed(host, allowed):
        return [_finding("not_allowed", f"destination '{host}' is not on the allow-list",
                         location)]
    return []


def check_text_urls(text: str, allowed: tuple[str, ...] | None,
                    location: str) -> list[Finding]:
    """Validate every URL embedded in a string."""
    findings: list[Finding] = []
    for _, url in extract_urls(text):
        findings.extend(check_destination(url, allowed, location))
    return findings
