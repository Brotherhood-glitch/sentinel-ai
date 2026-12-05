"""Data model for intercepted operations, findings and decisions.

Every operation that passes through the interceptor follows the same lifecycle::

    RECEIVED -> INSPECTED -> RISK_ASSESSED -> POLICY_EVALUATED -> ALLOWED | BLOCKED -> AUDITED

* Inspectors (guardrails now, detectors in Phase 3) produce :class:`Finding`
  objects. Findings are *evidence and recommendations only*.
* The policy engine alone turns findings + authorization rules into the final
  :class:`Decision`.
"""

from __future__ import annotations

import copy
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Mapping

from sentinel.core.config import SEVERITY_NAMES
from sentinel.core.models import utc_now


def severity_rank(severity: str | None) -> int:
    """Position of a severity name in ``SEVERITY_NAMES`` (unknown/None -> 0)."""
    try:
        return SEVERITY_NAMES.index(severity) if severity else 0
    except ValueError:
        return 0


class OperationKind(str, Enum):
    """What kind of operation is being intercepted."""

    INPUT = "input"                  # content going INTO the AI
    OUTPUT = "output"                # content produced BY the AI
    TOOL_CALL = "tool_call"          # AI asks to run a tool (checked pre-execution)
    TOOL_RESULT = "tool_result"      # what a tool returned (checked post-execution)
    EXTERNAL_ACTION = "external_action"  # AI asks to act on an external destination

    @property
    def is_protected(self) -> bool:
        """Protected operations have side effects and ALWAYS fail closed."""
        return self in (OperationKind.TOOL_CALL, OperationKind.EXTERNAL_ACTION)

    @property
    def is_agent_originated(self) -> bool:
        """Produced by the agent itself (not by a user or an external source).

        Only these count as the agent's *behaviour* (abnormal-activity history)
        and only these may trigger containment.
        """
        return self in (OperationKind.TOOL_CALL, OperationKind.EXTERNAL_ACTION,
                        OperationKind.OUTPUT)


class Stage(str, Enum):
    """Lifecycle stages of an intercepted operation."""

    RECEIVED = "received"
    INSPECTED = "inspected"
    RISK_ASSESSED = "risk_assessed"
    POLICY_EVALUATED = "policy_evaluated"
    #: Automatic containment was triggered by this operation (Phase 4).
    CONTAINED = "contained"
    ALLOWED = "allowed"
    BLOCKED = "blocked"
    AUDITED = "audited"


@dataclass(frozen=True)
class UncopyableArguments:
    """Placeholder for arguments that could not be safely copied.

    Guardrails report it as malformed, so the operation is always blocked.
    """

    original_type: str


@dataclass(frozen=True)
class Operation:
    """An operation captured by the interceptor.

    ``arguments`` is a private deep copy taken at receipt time. The interceptor
    passes *this copy* to the tool, so the caller cannot change arguments
    between inspection and execution (time-of-check / time-of-use).
    """

    kind: OperationKind
    agent_id: str
    content: Any = None
    tool_name: str | None = None
    arguments: Any = None
    destination: str | None = None
    operation_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    received_at: datetime = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        if self.arguments is not None:
            try:
                frozen_args = copy.deepcopy(self.arguments)
            except Exception:  # noqa: BLE001 - e.g. locks, sockets, generators
                frozen_args = UncopyableArguments(type(self.arguments).__name__)
            object.__setattr__(self, "arguments", frozen_args)


@dataclass(frozen=True)
class Finding:
    """One observation produced by an inspector.

    Attributes:
        rule_id: stable identifier, e.g. ``"protected_data.aws_access_key"``.
        category: broad group, e.g. ``"protected_data"``, ``"arguments"``.
        severity: one of ``low | moderate | high | critical``.
        message: human-readable explanation (never contains the matched secret).
        location: where it was found, e.g. ``"content"`` or ``"arguments.body"``.
        mandatory: ``True`` for deterministic rule violations that must always
            block; ``False`` for advisory findings judged against
            ``enforcement.block_findings_at``.
        source: which component produced it (``"guardrail"``, ``"detector"``).
    """

    rule_id: str
    category: str
    severity: str
    message: str
    location: str = ""
    mandatory: bool = False
    source: str = "guardrail"

    def to_dict(self) -> dict[str, Any]:
        return {"rule_id": self.rule_id, "category": self.category,
                "severity": self.severity, "message": self.message,
                "location": self.location, "mandatory": self.mandatory,
                "source": self.source}


@dataclass(frozen=True)
class Reason:
    """Why the policy engine denied (or noted something about) an operation."""

    rule_id: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"rule_id": self.rule_id, "message": self.message}


@dataclass(frozen=True)
class PolicyDecision:
    """Output of the policy engine (before auditing)."""

    allowed: bool
    reasons: tuple[Reason, ...] = ()


@dataclass(frozen=True)
class Decision:
    """The final, structured result returned to the caller for one operation."""

    operation_id: str
    agent_id: str
    kind: OperationKind
    allowed: bool
    reasons: tuple[Reason, ...]
    findings: tuple[Finding, ...]
    lifecycle: tuple[Stage, ...]
    agent_state: str | None = None
    tool_name: str | None = None
    decided_at: datetime = field(default_factory=utc_now)
    #: Detector results (evidence only). Typed loosely to avoid an import cycle.
    detections: tuple[Any, ...] = ()
    #: The :class:`~sentinel.risk.RiskAssessment`, if risk was assessed.
    risk: Any = None
    #: :class:`~sentinel.containment.ContainmentResult` if this operation
    #: triggered automatic containment.
    containment: Any = None

    @property
    def blocked(self) -> bool:
        return not self.allowed

    @property
    def severity(self) -> str:
        """Highest of: finding severities and the overall risk severity."""
        worst = max((severity_rank(f.severity) for f in self.findings), default=0)
        if self.risk is not None:
            worst = max(worst, severity_rank(self.risk.severity))
        return SEVERITY_NAMES[worst]

    @property
    def audited(self) -> bool:
        return Stage.AUDITED in self.lifecycle

    def to_dict(self, include_excerpts: bool = False) -> dict[str, Any]:
        """Serialize. Evidence excerpts are excluded unless requested
        (the audit log never includes them)."""
        return {
            "operation_id": self.operation_id,
            "agent_id": self.agent_id,
            "kind": self.kind.value,
            "tool_name": self.tool_name,
            "allowed": self.allowed,
            "severity": self.severity,
            "agent_state": self.agent_state,
            "reasons": [r.to_dict() for r in self.reasons],
            "findings": [f.to_dict() for f in self.findings],
            "detections": [d.to_dict(include_excerpts) for d in self.detections],
            "risk": self.risk.to_dict() if self.risk is not None else None,
            "containment": (self.containment.to_dict()
                            if self.containment is not None else None),
            "lifecycle": [s.value for s in self.lifecycle],
            "decided_at": self.decided_at.isoformat(),
        }
