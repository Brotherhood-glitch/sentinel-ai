"""Risk scoring: combine many signals into one explained 0-100 score.

Inputs: detections (from detectors) and findings (from guardrails).

Algorithm
---------
1. Each signal contributes ``points = severity_points[severity] * confidence``
   (default points: low 15, moderate 30, high 50, critical 70). Mandatory
   guardrail findings use confidence 1.0, advisory ones 0.9.
2. Signals are grouped by kind (``prompt_injection``, ``sensitive_data``,
   ``suspicious_tool``, ``abnormal_activity``, ``config_tampering`` ...).
   Guardrail findings join the matching group (protected data ->
   sensitive_data; arguments/destination/tool -> suspicious_tool).
3. Within a group and across groups, scores combine with diminishing
   returns: ``1 - (1 - a)(1 - b)...``. More evidence always raises the score,
   but never above 100, and many weak signals do not equal one strong one.
4. **Corroboration rule**: the score may only reach CRITICAL when at least
   ``risk.min_signals_for_critical`` (default 2) groups each score at least
   the LOW threshold. Otherwise it is capped just below CRITICAL. One
   suspicious phrase - or several phrases of the same kind - can therefore
   never by itself constitute a critical incident.
5. Severity comes from ``risk.thresholds``; the recommended action from
   ``enforcement.block_risk_at`` and ``containment.auto_*_at``.

The risk engine only *measures*. The policy engine decides (it blocks at
``enforcement.block_risk_at``) and, from Phase 4, the containment engine
applies its own deterministic rules. Nothing here changes agent state.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Iterable

from sentinel.core.config import SEVERITY_NAMES, Settings
from sentinel.core.operations import Finding, severity_rank
from sentinel.detection.base import Detection, RecommendedAction

#: Guardrail finding category -> risk group.
FINDING_GROUPS = {
    "protected_data": "sensitive_data",
    "arguments": "suspicious_tool",
    "destination": "suspicious_tool",
    "tool": "suspicious_tool",
    "content": "input_validation",
}


@dataclass(frozen=True)
class RiskContribution:
    """How much one signal added, and why."""

    source: str        # "detection" or "finding"
    group: str
    rule_id: str
    severity: str
    confidence: float
    points: float
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"source": self.source, "group": self.group, "rule_id": self.rule_id,
                "severity": self.severity, "confidence": round(self.confidence, 3),
                "points": round(self.points, 1), "reason": self.reason}


@dataclass(frozen=True)
class RiskAssessment:
    """The explained result of risk scoring."""

    score: float
    severity: str
    contributions: tuple[RiskContribution, ...]
    group_scores: tuple[tuple[str, float], ...]
    corroborating_groups: int
    capped: bool
    recommended_action: RecommendedAction
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "severity": self.severity,
            "corroborating_groups": self.corroborating_groups,
            "capped": self.capped,
            "recommended_action": self.recommended_action.value,
            "group_scores": {g: s for g, s in self.group_scores},
            "contributions": [c.to_dict() for c in self.contributions],
            "explanation": self.explanation,
        }


def _combine(points: Iterable[float]) -> float:
    remaining = 1.0
    for p in points:
        remaining *= 1.0 - min(max(p, 0.0), 100.0) / 100.0
    return 100.0 * (1.0 - remaining)


class RiskEngine:
    """Computes :class:`RiskAssessment` objects from configured settings."""

    def __init__(self, settings: Settings) -> None:
        self._s = settings

    def assess(self, detections: Iterable[Detection] = (),
               findings: Iterable[Finding] = ()) -> RiskAssessment:
        """Score a set of signals.

        Raises:
            TypeError: if given anything other than Detection / Finding objects
                (the interceptor treats this as an internal failure).
        """
        points_for = self._s.risk.severity_points
        contributions: list[RiskContribution] = []
        for d in detections:
            if not isinstance(d, Detection):
                raise TypeError(f"not a Detection: {type(d).__name__}")
            contributions.append(RiskContribution(
                "detection", d.detection_type, d.rule_id, d.severity, d.confidence,
                points_for[d.severity] * d.confidence, d.reason))
        for f in findings:
            if not isinstance(f, Finding):
                raise TypeError(f"not a Finding: {type(f).__name__}")
            if f.severity not in points_for:
                continue
            conf = 1.0 if f.mandatory else 0.9
            contributions.append(RiskContribution(
                "finding", FINDING_GROUPS.get(f.category, f.category), f.rule_id,
                f.severity, conf, points_for[f.severity] * conf, f.message))

        by_group: dict[str, list[float]] = defaultdict(list)
        for c in contributions:
            by_group[c.group].append(c.points)
        group_scores = {g: _combine(p) for g, p in by_group.items()}

        thresholds = self._s.risk.thresholds
        score = _combine(group_scores.values())
        meaningful = sum(1 for s in group_scores.values() if s >= thresholds.low)
        capped = False
        if meaningful < self._s.risk.min_signals_for_critical and score >= thresholds.critical:
            score = float(thresholds.critical - 1)
            capped = True
        score = round(score, 1)
        severity = thresholds.severity_for(score)
        action = self._recommend(severity)

        ordered = tuple(sorted(contributions, key=lambda c: -c.points))
        parts = [f"{c.rule_id} ({c.severity}, conf {c.confidence:.2f}, +{c.points:.1f})"
                 for c in ordered[:8]]
        explanation = (f"risk {score} ({severity}) from {len(contributions)} signal(s) in "
                       f"{len(group_scores)} group(s)")
        if parts:
            explanation += ": " + "; ".join(parts)
        if capped:
            explanation += (f". Capped below critical: {meaningful} independent signal "
                            f"group(s), {self._s.risk.min_signals_for_critical} required")
        return RiskAssessment(
            score=score, severity=severity, contributions=ordered,
            group_scores=tuple(sorted((g, round(s, 1)) for g, s in group_scores.items())),
            corroborating_groups=meaningful, capped=capped,
            recommended_action=action, explanation=explanation)

    def _recommend(self, severity: str) -> RecommendedAction:
        rank = severity_rank(severity)
        if rank >= severity_rank(self._s.containment.auto_emergency_at):
            return RecommendedAction.EMERGENCY_CONTAINMENT
        if rank >= severity_rank(self._s.containment.auto_quarantine_at):
            return RecommendedAction.QUARANTINE
        if rank >= severity_rank(self._s.enforcement.block_risk_at):
            return RecommendedAction.BLOCK
        if rank >= SEVERITY_NAMES.index("low"):
            return RecommendedAction.MONITOR
        return RecommendedAction.NONE
