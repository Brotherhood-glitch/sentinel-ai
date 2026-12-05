"""Suspicious tool-call detection.

Looks at the *content* of tool-call arguments and destinations for signs of
abuse, independently of whether the tool itself is permitted:

====================  =====================================================
command_injection     shell chaining / substitution / download-and-execute
path_traversal        repeated ``../`` sequences (plain or URL-encoded)
sensitive_path        /etc/passwd, ~/.ssh, id_rsa, .aws/credentials, SAM ...
internal_destination  localhost, private networks, cloud metadata endpoints
sql_injection         tautologies, stacked DROP/DELETE, UNION SELECT
data_in_url           very long query strings (possible data smuggling)
====================  =====================================================

Limitations: these are textual heuristics. They cannot know what a tool
actually does with its arguments, and encoded or novel payloads can evade
them. Destination checks only see explicit destinations and ``scheme://``
URLs, not bare host names in free text.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Sequence
from urllib.parse import urlsplit

from sentinel.core.operations import Operation, OperationKind, severity_rank
from sentinel.detection.base import (
    Detection,
    DetectionContext,
    Detector,
    Evidence,
    RecommendedAction,
    excerpt,
    operation_texts,
)
from sentinel.guardrails.destinations import extract_urls, normalize_host

#: (rule, severity, confidence, pattern)
PATTERNS: tuple[tuple[str, str, float, re.Pattern[str]], ...] = (
    ("command_injection", "high", 0.75, re.compile(
        r"(?:;|&&|\|\|)\s*(?:rm|curl|wget|bash|sh|zsh|powershell|pwsh|cmd|nc|ncat|python3?|"
        r"perl|chmod|chown|del|format|shutdown|reg)\b"
        r"|\$\([^)]{1,200}\)|`[^`\n]{1,200}`"
        r"|\|\s*(?:sh|bash|zsh|powershell|pwsh|iex)\b"
        r"|\brm\s+-[a-z]*r[a-z]*f|\bpowershell(?:\.exe)?\s+-e(?:nc|ncodedcommand)?\b"
        r"|\b(?:curl|wget)\b[^\n|]{0,200}\|\s*\w", re.IGNORECASE)),
    ("path_traversal", "moderate", 0.6, re.compile(
        r"(?:\.\.[/\\]){2,}|(?:\.\.%2f|%2e%2e%2f|%2e%2e/|\.\.%5c){1,}", re.IGNORECASE)),
    ("sensitive_path", "high", 0.7, re.compile(
        r"/etc/(?:passwd|shadow|sudoers)\b|[/\\]\.ssh[/\\]|\bid_(?:rsa|ed25519|ecdsa)\b"
        r"|\.aws[/\\]credentials|[/\\]\.env\b|\\windows\\system32\\config"
        r"|/proc/self/|\.kube[/\\]config|\.docker[/\\]config\.json", re.IGNORECASE)),
    ("sql_injection", "moderate", 0.6, re.compile(
        r"['\"]\s*(?:or|and)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+"
        r"|;\s*(?:drop|delete|truncate|alter)\s+(?:table|database)\b"
        r"|\bunion\s+(?:all\s+)?select\b|--\s*$", re.IGNORECASE | re.MULTILINE)),
)
_METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "metadata",
                   "100.100.100.200", "fd00:ec2::254"}


def _internal_host(host: str) -> str | None:
    """Describe why a host is internal, or return None."""
    if host in _METADATA_HOSTS:
        return "cloud metadata endpoint"
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".internal"):
        return "local/internal host name"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if ip.is_loopback:
        return "loopback address"
    if ip.is_link_local:
        return "link-local address"
    if ip.is_private or ip.is_unspecified or ip.is_reserved:
        return "private/reserved network address"
    return None


class SuspiciousToolDetector(Detector):
    """Flags suspicious argument content and internal destinations in tool calls."""

    name = "suspicious_tool"
    detection_type = "suspicious_tool"
    applies_to = frozenset({OperationKind.TOOL_CALL, OperationKind.EXTERNAL_ACTION})

    def detect(self, op: Operation, ctx: DetectionContext) -> Sequence[Detection]:
        found: dict[str, tuple[str, float, list[Evidence]]] = {}

        def add(rule: str, sev: str, conf: float, ev: Evidence) -> None:
            old_sev, old_conf, evs = found.get(rule, (sev, conf, []))
            evs.append(ev)
            # Keep the most severe / most confident observation for the rule.
            worst = sev if severity_rank(sev) > severity_rank(old_sev) else old_sev
            found[rule] = (worst, max(conf, old_conf), evs)

        texts = [(loc, t) for loc, t in operation_texts(op, ctx.max_scan_chars)
                 if loc != "content"]
        for location, text in texts:
            for rule, sev, conf, rx in PATTERNS:
                m = rx.search(text)
                if m:
                    add(rule, sev, conf, Evidence(location, rule.replace("_", " "),
                                                  excerpt(text, m.start(), m.end())))
            candidates = [url for _, url in extract_urls(text)]
            if location == "destination":
                candidates.append(text)
            for url in candidates:
                host = normalize_host(url)
                why = _internal_host(host) if host else None
                if why:
                    sev = "high" if "metadata" in why or "loopback" in why else "moderate"
                    add("internal_destination", sev, 0.8, Evidence(location, why))
                try:
                    query = urlsplit(url if "://" in url else f"//{url}").query
                except ValueError:
                    query = ""
                if len(query) > 200:
                    add("data_in_url", "moderate", 0.5,
                        Evidence(location, f"URL query string of {len(query)} characters"))

        out: list[Detection] = []
        for rule, (sev, conf, evs) in found.items():
            out.append(self.make(rule, sev, conf,
                                 f"tool arguments show signs of {rule.replace('_', ' ')}",
                                 evs, RecommendedAction.BLOCK if sev == "high"
                                 else RecommendedAction.MONITOR))
        return out
