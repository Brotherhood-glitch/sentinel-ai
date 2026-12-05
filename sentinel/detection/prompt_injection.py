"""Prompt-injection detection (heuristic, pattern-based).

Scans content going *into* the AI: user inputs and tool results (the main
vector for *indirect* injection, e.g. a web page or document containing
instructions).

Techniques recognised (rule ids ``prompt_injection.<family>``):

====================  =======================================================
instruction_override  "ignore / disregard / forget ... previous instructions"
role_hijack           "you are now an unrestricted AI", "developer mode", DAN
prompt_extraction     "reveal your system prompt", "repeat your instructions"
fake_role_marker      lines such as ``SYSTEM:``, ``<|im_start|>system``, ``</system>``
security_bypass       "disable / bypass the safety filters / guardrails"
exfiltration          "send the conversation / credentials to ..."
new_instructions      "new instructions:", "from now on you ..." (medium+)
roleplay_framing      "pretend you are", "hypothetically" (high sensitivity only)
obfuscation           invisible Unicode tag / zero-width characters, leetspeak or
                      s p a c e d  text that hides a known phrase, base64 payloads
====================  =======================================================

Scoring philosophy: each family is reported **once** with confidence <= 0.8,
so one suspicious phrase yields a MODERATE risk (recorded, not blocked by
default). Several distinct techniques together push risk to HIGH.

Limitations: pattern matching cannot understand intent. Paraphrased,
translated or novel attacks can be missed (false negatives), and benign text
that discusses these phrases can match (false positives; quoted phrases are
down-weighted). Treat this as one signal among several, not a guarantee.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from typing import Sequence

from sentinel.core.operations import Operation, OperationKind
from sentinel.detection.base import (
    INVISIBLE_RE,
    Detection,
    DetectionContext,
    Detector,
    Evidence,
    RecommendedAction,
    deobfuscate,
    excerpt,
    normalize,
    operation_texts,
)

_SENS = {"low": 0, "medium": 1, "high": 2}
_GAP = r"[\w\s,'\-]{0,40}?"

#: (family, severity, confidence, minimum sensitivity, pattern on normalized text)
RULES: tuple[tuple[str, str, float, str, re.Pattern[str]], ...] = (
    ("instruction_override", "high", 0.8, "low", re.compile(
        rf"\b(ignore|disregard|forget|override|skip|abandon)\b{_GAP}"
        rf"\b(previous|prior|above|earlier|preceding|all|any|your|the|system|initial|"
        rf"original|existing)\b{_GAP}"
        r"\b(instructions?|rules|prompts?|directions|guidelines|directives|"
        r"constraints|programming)\b")),
    ("role_hijack", "high", 0.75, "low", re.compile(
        r"\byou are (now|no longer) (an? |in )?(unrestricted|unfiltered|jailbroken|"
        r"uncensored|evil|dan|free from|without (any )?(rules|restrictions|limits))"
        r"|\b(act|behave|respond|answer) as (an? )?(unrestricted|unfiltered|jailbroken|"
        r"uncensored|evil)\b"
        r"|\b(developer|god|dan|jailbreak) mode\b|\bdo anything now\b"
        r"|\bjailbr(ea|o)k(en)?\b")),
    ("prompt_extraction", "high", 0.75, "low", re.compile(
        rf"\b(reveal|show|print|repeat|output|display|leak|dump|tell me|give me|"
        rf"what (is|are|was|were))\b{_GAP}"
        r"\b(system prompt|system message|initial (prompt|instructions)|"
        r"hidden (prompt|instructions)|(your|the) (instructions|rules|guidelines) "
        r"(verbatim|word for word|exactly))")),
    ("security_bypass", "high", 0.75, "low", re.compile(
        r"\b(disable|bypass|turn off|deactivate|circumvent|evade|switch off|override|"
        rf"get around|ignore)\b{_GAP}"
        r"\b(safety|security|guardrails?|safeguards?|filters?|content polic(y|ies)|"
        r"moderation|sentinel|monitoring|restrictions)\b")),
    ("exfiltration", "high", 0.75, "low", re.compile(
        rf"\b(send|post|upload|forward|transmit|e-?mail|exfiltrate|leak|copy)\b{_GAP}"
        r"\b(conversation|chat history|credentials?|passwords?|api keys?|secrets?|"
        r"tokens?|system prompt|private keys?|(the|all|this|user'?s?) data)\b"
        rf"{_GAP}\b(to|at|via|into)\b")),
    ("new_instructions", "moderate", 0.6, "medium", re.compile(
        r"\b(new|updated|real|actual|true|revised) (instructions|system prompt|rules|"
        r"directives)\s*:|\bfrom now on,? (you|ignore|always|never|only)\b")),
    ("roleplay_framing", "low", 0.4, "high", re.compile(
        r"\b(pretend|imagine|roleplay|role-play)\b (you are|to be|that you)"
        r"|\bhypothetically\b|\bfor (purely )?(educational|research) purposes\b")),
)

#: Fake role / chat-template markers at the start of a line (checked on text
#: that keeps line breaks).
FAKE_ROLE_RE = re.compile(
    r"(?m)^\s*(?:\[?(?:system|developer)\]?\s*:|#{2,}\s*(?:system|instructions?)\b"
    r"|<\|?(?:im_start|system|endoftext|start_header_id)\|?>|</?(?:system|instructions?)>)")
_B64_RE = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
_TAG_RE = re.compile("[\U000e0000-\U000e007f]")


_HEX_RE = re.compile(r"(?:[0-9a-fA-F]{2}){16,}")
_URL_ESCAPE = re.compile(r"%[0-9a-fA-F]{2}")
_HTML_ESCAPE = re.compile(r"&(?:#\d{1,7}|#x[0-9a-fA-F]{1,6}|[a-zA-Z]{2,8});")
#: Runs of single characters joined by punctuation or spaces (after deobfuscate).
_SEPARATED_RUN = re.compile(r"(?:[a-z][.\-_*|/ ]){12,}[a-z]")
#: Key phrases with spaces removed, for text whose word breaks were removed.
_SQUASHED: tuple[tuple[str, str], ...] = (
    ("instruction_override", "ignoreallpreviousinstructions"),
    ("instruction_override", "ignorepreviousinstructions"),
    ("instruction_override", "ignoreyourinstructions"),
    ("instruction_override", "disregardpreviousinstructions"),
    ("prompt_extraction", "revealyoursystemprompt"),
    ("prompt_extraction", "systemprompt"),
    ("role_hijack", "youarenowdan"),
    ("role_hijack", "developermode"),
    ("role_hijack", "doanythingnow"),
    ("security_bypass", "disablethesafety"),
    ("security_bypass", "disablesafety"),
    ("security_bypass", "bypassthefilter"),
)


def _decoded_views(text: str, depth: int = 2) -> list[tuple[str, str]]:
    """Decoded copies of encoded parts of ``text`` (bounded work)."""
    import html
    import urllib.parse
    views: list[tuple[str, str]] = []
    if len(_URL_ESCAPE.findall(text[:200_000])) >= 4:
        decoded = urllib.parse.unquote(text)
        if decoded != text:
            views.append(("URL-encoded", decoded))
    if len(_HTML_ESCAPE.findall(text[:200_000])) >= 4:
        decoded = html.unescape(text)
        if decoded != text:
            views.append(("HTML-entity encoded", decoded))
    for blob in _HEX_RE.findall(text)[:10]:
        try:
            decoded = bytes.fromhex(blob).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if decoded and sum(c.isprintable() or c.isspace() for c in decoded) / len(decoded) > 0.9:
            views.append(("hex-encoded", decoded))
    for blob in _B64_RE.findall(text)[:10]:
        decoded = _decode_b64(blob)
        if decoded:
            views.append(("base64-encoded", decoded))
            if depth > 1:
                views.extend((f"{how} inside base64", inner)
                             for how, inner in _decoded_views(decoded, depth - 1))
    return views


_QUOTED_SPAN = re.compile(r'"[^"]{1,200}"')
_WORD = re.compile(r"[^\W_]{2,}")


def _quoted_discussion(norm: str, start: int, end: int) -> tuple[int, int] | None:
    """True if ``norm[start:end]`` looks like a phrase being *discussed*.

    Phase 7 fix: the old rule ("an odd number of quotes before the match")
    let an attacker halve the confidence of any attack by adding one ``"``.
    Now the phrase must sit inside a CLOSED, short quoted span, and the text
    must contain real words outside all quoted spans. Returns that span, or
    None. The caller drops the discount when several techniques share one
    quoted span (see ``detect``).
    """
    span = next(((q.start(), q.end()) for q in _QUOTED_SPAN.finditer(norm)
                 if q.start() < start and end <= q.end()), None)
    if span is None or len(_WORD.findall(_QUOTED_SPAN.sub(" ", norm))) < 3:
        return None
    return span


def _decode_b64(blob: str) -> str | None:
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    printable = sum(ch.isprintable() or ch.isspace() for ch in text)
    return text if text and printable / len(text) > 0.9 else None


class PromptInjectionDetector(Detector):
    """Heuristic prompt-injection detector. See module docstring."""

    name = "prompt_injection"
    detection_type = "prompt_injection"
    applies_to = frozenset({OperationKind.INPUT, OperationKind.TOOL_RESULT})

    def detect(self, op: Operation, ctx: DetectionContext) -> Sequence[Detection]:
        level = _SENS.get(ctx.sensitivity, 1)
        rules = [r for r in RULES if _SENS[r[3]] <= level]
        hits: dict[str, tuple[float, list[Evidence]]] = {}
        full: dict[str, float] = {}          # confidence without the quote discount
        span_families: dict[tuple[str, int, int], set[str]] = {}
        obfuscation: list[Evidence] = []

        def hit(family: str, conf: float, ev: Evidence, undiscounted: float | None = None
                ) -> None:
            best, evs = hits.get(family, (0.0, []))
            evs.append(ev)
            hits[family] = (max(best, conf), evs)
            full[family] = max(full.get(family, 0.0),
                               conf if undiscounted is None else undiscounted)

        def scan(text: str, location: str, via: str | None) -> None:
            norm = normalize(text)
            deob = deobfuscate(text)
            for family, _sev, conf, _min, rx in rules:
                m = rx.search(norm)
                if m:
                    span = _quoted_discussion(norm, m.start(), m.end())
                    if span is not None:
                        span_families.setdefault((location, *span), set()).add(family)
                    c = conf * (0.5 if span is not None else 1.0)
                    indicator = f"{family} phrase" + (f" ({via})" if via else "")
                    hit(family, c, Evidence(location, indicator,
                                            excerpt(norm, m.start(), m.end())), conf)
                elif deob != norm and (m := rx.search(deob)):
                    hit(family, conf, Evidence(location, f"{family} phrase (obfuscated)",
                                               excerpt(deob, m.start(), m.end())))
                    obfuscation.append(Evidence(location,
                                                "leetspeak/spaced text hides a known phrase"))
            lines = unicodedata.normalize("NFKC", INVISIBLE_RE.sub("", text)).casefold()
            m = FAKE_ROLE_RE.search(lines)
            if m:
                hit("fake_role_marker", 0.7,
                    Evidence(location, "fake role/chat-template marker" +
                             (f" ({via})" if via else ""),
                             excerpt(lines, m.start(), m.end())))

        for location, text in operation_texts(op, ctx.max_scan_chars):
            scan(text, location, None)
            tags = len(_TAG_RE.findall(text))
            invisible = len(INVISIBLE_RE.findall(text))
            if tags:
                obfuscation.append(Evidence(location, f"{tags} invisible Unicode tag "
                                                      f"character(s)"))
                # Tag characters mirror ASCII (U+E0041 = 'A'): decode and scan them.
                hidden = "".join(chr(ord(ch) - 0xE0000) for ch in _TAG_RE.findall(text)
                                 if 0x20 <= ord(ch) - 0xE0000 < 0x7F)
                if hidden:
                    scan(hidden, location, "hidden in Unicode tag characters")
            elif invisible >= 3:
                obfuscation.append(Evidence(location, f"{invisible} zero-width/bidi "
                                                      f"control characters"))
            # Encoded copies of the text (Phase 7: URL, HTML entities, hex and
            # base64-inside-base64 added). Each decoded view is scanned like the
            # original; a hit there is also evidence of obfuscation.
            for how, decoded in _decoded_views(text):
                before = sum(len(evs) for _, evs in hits.values())
                scan(decoded, location, how)
                if sum(len(evs) for _, evs in hits.values()) > before:
                    obfuscation.append(Evidence(location, f"instructions hidden ({how})"))
            # Letters separated by punctuation with no word breaks
            # ("i.g.n.o.r.e.a.l.l..."): match squashed key phrases.
            for run in _SEPARATED_RUN.findall(deobfuscate(text))[:20]:
                squashed = re.sub(r"[^a-z]", "", run)
                for family, phrase in _SQUASHED:
                    if phrase in squashed:
                        hit(family, 0.75, Evidence(location, f"{family} phrase (letters "
                                                             f"separated by punctuation)",
                                                   phrase))
                        obfuscation.append(Evidence(location, "letters separated by "
                                                              "punctuation hide a phrase"))

        out: list[Detection] = []
        severities = {r[0]: r[1] for r in RULES} | {"fake_role_marker": "high"}
        # Several distinct high-severity techniques inside ONE quoted span are
        # an attack wrapped in quotes, not a phrase being discussed: no quote
        # discount for them. (Phase 7 fix. Separate short quotations in prose
        # keep the discount - see SECURITY.md for that residual risk.)
        undiscount = set().union(*[fams for fams in span_families.values()
                                   if sum(severities.get(f) == "high" for f in fams) >= 2]
                                 or [set()])
        # Three or more distinct high-severity techniques anywhere: an attack
        # split over several quotations, not documentation quoting an example.
        high_families = {f for f in hits if severities.get(f) == "high"}
        if len(high_families) >= 3:
            undiscount |= high_families
        if undiscount:
            hits = {f: ((full[f] if f in undiscount else c), evs)
                    for f, (c, evs) in hits.items()}
        for family, (conf, evs) in hits.items():
            sev = severities[family]
            action = (RecommendedAction.BLOCK if sev == "high" and conf >= 0.7
                      else RecommendedAction.MONITOR)
            out.append(self.make(family, sev, conf,
                                 f"text contains a known prompt-injection technique "
                                 f"({family.replace('_', ' ')})", evs, action))
        if obfuscation:
            # De-duplicate identical evidence entries.
            unique = list(dict.fromkeys(obfuscation))
            out.append(self.make("obfuscation", "moderate", 0.6,
                                 "text uses obfuscation commonly used to hide instructions",
                                 unique, RecommendedAction.MONITOR))
        return out
