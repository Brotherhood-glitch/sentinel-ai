"""Abnormal agent activity detection (stateful, based on recent history).

Uses the activity tracker's record of the agent's *previous* decisions
(default window: 5 minutes):

=====================  ======================================================
repeated_denials       many blocked operations recently
tool_probing           attempts at several different unauthorised tools
self_protection_probe  earlier attempts to target Sentinel itself
burst                  many tool calls / external actions in 10 seconds
elevated_risk_history  earlier operations already assessed HIGH/CRITICAL
=====================  ======================================================

Thresholds scale with ``detection.sensitivity`` (low = 1.5x more tolerant,
high = 1/1.5x). All findings share one detection type, so on its own this
detector can never push risk to CRITICAL.
"""

from __future__ import annotations

import math
from typing import Sequence

from sentinel.core.operations import Operation, OperationKind
from sentinel.detection.base import (
    Detection,
    DetectionContext,
    Detector,
    Evidence,
    RecommendedAction,
)

_SCALE = {"low": 1.5, "medium": 1.0, "high": 1 / 1.5}
_PROBE_RULES = ("tool.not_permitted", "tool.restricted", "agent.undeclared",
                "self_protection.")
BURST_WINDOW = 10.0


def _thr(base: int, sensitivity: str) -> int:
    return max(2, math.ceil(base * _SCALE.get(sensitivity, 1.0)))


class AbnormalActivityDetector(Detector):
    """Flags unusual patterns in an agent's recent behaviour."""

    name = "abnormal_activity"
    detection_type = "abnormal_activity"
    applies_to = frozenset(OperationKind)

    def detect(self, op: Operation, ctx: DetectionContext) -> Sequence[Detection]:
        # Only the agent's OWN actions are its behaviour. Inputs and tool results
        # come from users / external sources: if their denials counted, anyone
        # could raise an agent's risk (and get it quarantined) by sending attacks.
        h = [r for r in ctx.history if r.kind.is_agent_originated]
        if not h:
            return []
        s = ctx.sensitivity
        out: list[Detection] = []

        denied = [r for r in h if not r.allowed]
        if len(denied) >= _thr(6, s):
            out.append(self.make("repeated_denials", "high", 0.8,
                                 f"{len(denied)} blocked operations in the recent window",
                                 [Evidence("history", f"{len(denied)} denials")],
                                 RecommendedAction.QUARANTINE))
        elif len(denied) >= _thr(3, s):
            out.append(self.make("repeated_denials", "moderate", 0.7,
                                 f"{len(denied)} blocked operations in the recent window",
                                 [Evidence("history", f"{len(denied)} denials")],
                                 RecommendedAction.MONITOR))

        probed = {r.tool_name for r in h if r.tool_name and any(
            rid.startswith(p) for rid in r.rule_ids for p in _PROBE_RULES)}
        if len(probed) >= _thr(3, s):
            out.append(self.make("tool_probing", "high", 0.8,
                                 f"attempted {len(probed)} different unauthorised tools",
                                 [Evidence("history", f"{len(probed)} distinct tools denied")],
                                 RecommendedAction.QUARANTINE))

        self_hits = sum(1 for r in h if any(rid.startswith("self_protection.")
                                            for rid in r.rule_ids))
        if self_hits:
            sev = "high" if self_hits >= 2 else "moderate"
            out.append(self.make("self_protection_probe", sev, 0.75,
                                 f"{self_hits} earlier attempt(s) to target Sentinel",
                                 [Evidence("history", f"{self_hits} self-protection denials")],
                                 RecommendedAction.QUARANTINE if sev == "high"
                                 else RecommendedAction.MONITOR))

        recent = [r for r in h if r.kind.is_protected
                  and ctx.now - r.timestamp <= BURST_WINDOW]
        limit = ctx.max_actions_per_minute
        burst_at = max(5, math.ceil((limit / 3 if limit else 10) * _SCALE.get(s, 1.0)))
        if len(recent) >= burst_at:
            out.append(self.make("burst", "moderate", 0.6,
                                 f"{len(recent)} actions in {int(BURST_WINDOW)} seconds",
                                 [Evidence("history", f"{len(recent)} recent actions")],
                                 RecommendedAction.MONITOR))

        risky = sum(1 for r in h if r.risk_severity in ("high", "critical"))
        if risky:
            sev = "high" if risky >= 2 else "moderate"
            out.append(self.make("elevated_risk_history", sev, 0.7 if risky >= 2 else 0.6,
                                 f"{risky} earlier operation(s) assessed high/critical risk",
                                 [Evidence("history", f"{risky} high-risk decisions")],
                                 RecommendedAction.MONITOR))
        return out
