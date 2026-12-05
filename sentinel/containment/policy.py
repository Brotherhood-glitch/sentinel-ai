"""The containment policy: deterministic rules for AUTOMATIC containment.

Given the risk assessment of one operation, decide whether to apply
QUARANTINE or EMERGENCY containment, using only ``settings.containment``:

* nothing happens if ``automatic`` is false, or the operation kind is not in
  ``trigger_on`` (inputs and tool results can never trigger containment);
* EMERGENCY requires risk severity >= ``auto_emergency_at`` **and** at least
  ``emergency_min_independent_signals`` independent signal groups that come
  from the *current operation*. The ``abnormal_activity`` group (the agent's
  history) is excluded from that count, so a history of blocked actions can
  raise risk but can never by itself trigger emergency containment;
* otherwise QUARANTINE requires risk severity >= ``auto_quarantine_at``.

The policy **ignores** every ``recommended_action`` produced by detectors or
the risk engine. Recommendations are advice; only this configured rule set
authorizes automatic containment.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from sentinel.core.config import ContainmentSettings, RiskSettings
from sentinel.core.operations import OperationKind, severity_rank

#: Signal groups that describe the agent's past, not the current operation.
HISTORY_GROUPS = frozenset({"abnormal_activity"})


class ContainmentLevel(str, Enum):
    """Containment levels, ordered by strength.

    BLOCK is applied per operation by the policy engine; the containment
    engine handles QUARANTINE and EMERGENCY.
    """

    BLOCK = "block"
    QUARANTINE = "quarantine"
    EMERGENCY = "emergency"

    @property
    def rank(self) -> int:
        return list(ContainmentLevel).index(self)


@dataclass(frozen=True)
class ContainmentVerdict:
    """What the policy decided, and why (always explained, even when None)."""

    level: ContainmentLevel | None
    reason: str


class ContainmentPolicy:
    """Evaluates the configured automatic-containment rules."""

    def __init__(self, containment: ContainmentSettings, risk: RiskSettings) -> None:
        self._c = containment
        self._low = risk.thresholds.low

    def evaluate(self, kind: OperationKind, risk: object) -> ContainmentVerdict:
        """Return the containment level authorized for one operation's risk."""
        c = self._c
        if not c.automatic:
            return ContainmentVerdict(None, "automatic containment disabled")
        if kind.value not in c.trigger_on:
            return ContainmentVerdict(None, f"{kind.value} operations do not trigger "
                                            f"containment")
        severity = getattr(risk, "severity", None)
        groups = getattr(risk, "group_scores", None)
        if not isinstance(severity, str) or groups is None:
            return ContainmentVerdict(None, "no risk assessment")
        rank = severity_rank(severity)

        current = sorted(g for g, score in groups
                         if g not in HISTORY_GROUPS and score >= self._low)
        if rank >= severity_rank(c.auto_emergency_at):
            if len(current) >= c.emergency_min_independent_signals:
                return ContainmentVerdict(
                    ContainmentLevel.EMERGENCY,
                    f"risk {severity} >= {c.auto_emergency_at} with {len(current)} "
                    f"independent current-operation signal groups ({', '.join(current)})")
            reason_suffix = (f"; emergency not authorized: {len(current)} current-operation "
                             f"signal group(s), {c.emergency_min_independent_signals} required")
        else:
            reason_suffix = ""
        if rank >= severity_rank(c.auto_quarantine_at):
            return ContainmentVerdict(ContainmentLevel.QUARANTINE,
                                      f"risk {severity} >= {c.auto_quarantine_at}"
                                      + reason_suffix)
        return ContainmentVerdict(None, f"risk {severity} below {c.auto_quarantine_at}"
                                  + reason_suffix)
