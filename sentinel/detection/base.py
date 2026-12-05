"""Detection framework: the result type, the detector interface and shared helpers.

A detector looks at one operation (plus read-only context) and returns zero or
more :class:`Detection` objects. Detections are **evidence and
recommendations only**:

* they never allow or block anything (the policy engine decides);
* they never change agent state or trigger containment (detectors get no
  reference to the supervisor);
* their ``recommended_action`` is advisory, for the risk engine, the audit log
  and (from Phase 4) the containment engine's own deterministic rules.

To add a detection method, subclass :class:`Detector`, implement
:meth:`Detector.detect`, and pass an instance to ``DetectionEngine``.
"""

from __future__ import annotations

import json

import math
import re
import unicodedata
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from typing import Any, ClassVar, Iterator, Sequence

from sentinel.core.config import SEVERITY_NAMES
from sentinel.core.models import AgentState
from sentinel.core.operations import Operation, OperationKind


class RecommendedAction(str, Enum):
    """What a detection (or risk assessment) *suggests*. Never executed by detectors.

    There is deliberately no "allow" recommendation: detection can add
    suspicion, never remove it.
    """

    NONE = "none"
    MONITOR = "monitor"
    BLOCK = "block"
    QUARANTINE = "quarantine"
    EMERGENCY_CONTAINMENT = "emergency_containment"

    @property
    def rank(self) -> int:
        return list(RecommendedAction).index(self)


@dataclass(frozen=True)
class Evidence:
    """One piece of evidence behind a detection.

    Attributes:
        location: where it was found (``"content"``, ``"arguments.body"``, ...).
        indicator: what was observed, described without reproducing secrets.
        excerpt: optional short excerpt for the *caller*. Excerpts are never
            written to the audit log, and detectors never put secret values
            in them.
    """

    location: str
    indicator: str
    excerpt: str | None = None

    def to_dict(self, include_excerpt: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {"location": self.location, "indicator": self.indicator}
        if include_excerpt and self.excerpt is not None:
            out["excerpt"] = self.excerpt
        return out


@dataclass(frozen=True)
class Detection:
    """Structured output of a detector.

    Attributes:
        detection_type: category (``prompt_injection``, ``sensitive_data``,
            ``suspicious_tool``, ``abnormal_activity``, ``config_tampering`` ...).
            Signals of the same type corroborate each other only weakly; the
            risk engine needs *different* types to reach CRITICAL.
        rule_id: specific rule, e.g. ``prompt_injection.instruction_override``.
        severity: ``low | moderate | high | critical``.
        confidence: 0.0-1.0, how likely this signal is a true positive.
        evidence: what was observed and where.
        reason: human-readable explanation.
        recommended_action: advisory only.
        detector: name of the detector that produced it.

    Raises:
        ValueError: on construction with invalid values, so a buggy or
            malicious detector cannot inject malformed results.
    """

    detection_type: str
    rule_id: str
    severity: str
    confidence: float
    evidence: tuple[Evidence, ...]
    reason: str
    recommended_action: RecommendedAction
    detector: str

    def __post_init__(self) -> None:
        for name in ("detection_type", "rule_id", "reason", "detector"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value:
                raise ValueError(f"Detection.{name} must be a non-empty string")
        if self.severity not in SEVERITY_NAMES[1:]:
            raise ValueError(f"Detection.severity invalid: {self.severity!r}")
        c = self.confidence
        if isinstance(c, bool) or not isinstance(c, (int, float)) or not math.isfinite(c) \
                or not 0.0 <= c <= 1.0:
            raise ValueError(f"Detection.confidence must be in [0, 1]: {c!r}")
        object.__setattr__(self, "confidence", float(c))
        if not isinstance(self.recommended_action, RecommendedAction):
            raise ValueError("Detection.recommended_action must be a RecommendedAction")
        ev = tuple(self.evidence)
        if not all(isinstance(e, Evidence) for e in ev):
            raise ValueError("Detection.evidence must contain Evidence objects")
        object.__setattr__(self, "evidence", ev)

    def to_dict(self, include_excerpts: bool = False) -> dict[str, Any]:
        return {
            "detection_type": self.detection_type,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "confidence": round(self.confidence, 3),
            "evidence": [e.to_dict(include_excerpts) for e in self.evidence],
            "reason": self.reason,
            "recommended_action": self.recommended_action.value,
            "detector": self.detector,
        }


@dataclass(frozen=True)
class ActivityRecord:
    """One past decision for an agent (kept by the activity tracker)."""

    timestamp: float
    kind: OperationKind
    tool_name: str | None
    allowed: bool
    risk_severity: str
    rule_ids: tuple[str, ...]


@dataclass(frozen=True)
class DetectionContext:
    """Read-only information a detector may use. Contains no supervisor reference."""

    agent_id: str
    agent_state: AgentState
    sensitivity: str
    now: float
    history: tuple[ActivityRecord, ...]
    max_scan_chars: int
    max_actions_per_minute: int | None


class Detector(ABC):
    """Base class for detection rules.

    Subclasses set ``name``, ``detection_type`` and ``applies_to`` and
    implement :meth:`detect`. ``detect`` must not have side effects.
    """

    name: ClassVar[str]
    detection_type: ClassVar[str]
    applies_to: ClassVar[frozenset[OperationKind]]

    @abstractmethod
    def detect(self, op: Operation, ctx: DetectionContext) -> Sequence[Detection]:
        """Return detections for ``op`` (empty if nothing suspicious)."""

    def make(self, rule: str, severity: str, confidence: float, reason: str,
             evidence: Sequence[Evidence], action: RecommendedAction) -> Detection:
        """Convenience constructor filling in type, rule prefix and detector name."""
        return Detection(detection_type=self.detection_type,
                         rule_id=f"{self.detection_type}.{rule}", severity=severity,
                         confidence=confidence, evidence=tuple(evidence), reason=reason,
                         recommended_action=action, detector=self.name)


# --------------------------------------------------------------------------- #
# Text helpers                                                                #
# --------------------------------------------------------------------------- #
#: Invisible characters used to hide instructions: zero-width, bidi controls,
#: Unicode "tag" characters (U+E0000-U+E007F).
INVISIBLE_RE = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿"
                          "\U000e0000-\U000e007f]")
_QUOTES = str.maketrans({"“": '"', "”": '"', "‘": "'", "’": "'",
                         "«": '"', "»": '"'})
#: Common Cyrillic/Greek look-alikes of Latin letters (applied after casefold).
#: Not a complete confusables table - see SECURITY.md limitations.
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "ɡ": "g", "ο": "o", "α": "a", "ε": "e",
    "ι": "i", "ν": "v", "ρ": "p", "τ": "t", "н": "h",
    "т": "t", "м": "m", "к": "k", "в": "b",
})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
                       "@": "a", "$": "s"})
#: 4+ single characters separated by single spaces ("i g n o r e").
_SPACED = re.compile(r"(?<!\S)(?:\S ){3,}\S(?!\S)")
_WS = re.compile(r"\s+")


def normalize(text: str) -> str:
    """NFKC-normalize, drop invisible characters, unify quotes, casefold,
    collapse whitespace. Defeats full-width letters, ligatures, case tricks
    and zero-width padding."""
    text = unicodedata.normalize("NFKC", text)
    text = INVISIBLE_RE.sub("", text).translate(_QUOTES).casefold().translate(_CONFUSABLES)
    return _WS.sub(" ", text).strip()


def deobfuscate(raw: str) -> str:
    """A second view of *raw* text with leetspeak mapped back to letters and
    s p a c e d  l e t t e r s joined (runs of 2+ spaces are kept as word
    breaks, so "i g n o r e  a l l" becomes "ignore all"). Used to detect
    evasion attempts."""
    text = unicodedata.normalize("NFKC", raw)
    text = INVISIBLE_RE.sub("", text).translate(_QUOTES).casefold()
    text = text.translate(_CONFUSABLES).translate(_LEET)
    text = re.sub(r"[ \t]{2,}", "  ", text)
    text = _SPACED.sub(lambda m: m.group(0).replace(" ", ""), text)
    return _WS.sub(" ", text).strip()


def operation_texts(op: Operation, max_chars: int, *, max_items: int = 5000,
                    max_depth: int = 50) -> list[tuple[str, str]]:
    """Return ``(location, text)`` pairs to scan, safely.

    Handles malformed operations without raising: non-string content is
    skipped, nested arguments are walked iteratively with depth and item
    limits, and each text is truncated to ``max_chars``.
    """
    out: list[tuple[str, str]] = []
    stack: list[tuple[str, Any, int]] = [("arguments", op.arguments, 0)]
    if isinstance(op.content, str):
        out.append(("content", op.content[:max_chars]))
        # Structured content (e.g. a tool result serialized as JSON): also scan
        # each string value on its own. Otherwise every value sits inside JSON
        # quotes, and heuristics that discount quoted text would discount
        # attacker-controlled data. (Phase 6 fix.)
        stripped = op.content.lstrip()[:1]
        if stripped in ("{", "[") and len(op.content) <= max_chars:
            try:
                stack.append(("content", json.loads(op.content), 0))
            except (ValueError, RecursionError):
                pass
    if isinstance(op.destination, str):
        out.append(("destination", op.destination[:max_chars]))
    while stack and len(out) < max_items:
        path, value, depth = stack.pop()
        if isinstance(value, str):
            out.append((path, value[:max_chars]))
        elif depth >= max_depth:
            continue
        elif isinstance(value, dict):
            for k, v in list(value.items())[:max_items]:
                if isinstance(k, str):
                    out.append((f"{path}.<key>", k[:max_chars]))
                stack.append((f"{path}.{k}", v, depth + 1))
        elif isinstance(value, (list, tuple)):
            for i, v in enumerate(value[:max_items]):
                stack.append((f"{path}[{i}]", v, depth + 1))
    return out


def iter_argument_keys(arguments: Any, max_depth: int = 50) -> Iterator[str]:
    """Yield every mapping key in an argument structure (bounded depth)."""
    stack: list[tuple[Any, int]] = [(arguments, 0)]
    while stack:
        value, depth = stack.pop()
        if depth > max_depth:
            continue
        if isinstance(value, dict):
            for k, v in value.items():
                if isinstance(k, str):
                    yield k
                stack.append((v, depth + 1))
        elif isinstance(value, (list, tuple)):
            stack.extend((v, depth + 1) for v in value)


def excerpt(text: str, start: int, end: int, width: int = 80) -> str:
    """A short excerpt around ``text[start:end]`` for callers (never audited)."""
    snippet = text[max(0, start - 10):min(len(text), end + 10)]
    return snippet if len(snippet) <= width else snippet[:width - 3] + "..."
