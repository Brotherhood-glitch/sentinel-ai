"""The policy engine: the single, deterministic authority for allow/deny.

Inputs: the operation, the agent's current lifecycle state, and the findings
produced by inspectors. Output: a :class:`PolicyDecision`.

Every rule is evaluated (not just the first failing one) so the audit trail
shows all reasons. The operation is allowed only if **no** rule denies it.

Rules, in evaluation order:

====================================  ======================================================
``agent.locked``                      LOCKED agents may do nothing.
``agent.quarantined``                 QUARANTINED agents may not call tools / act externally.
``self_protection.tool_name``         Tools whose name contains "sentinel" are never allowed.
``self_protection.protected_path``    Tool arguments may not reference Sentinel's own config
                                      files, audit log or package directory.
``tool.restricted``                   Tool is in ``restricted_tools``.
``agent.undeclared``                  Agent has no policy and ``default_action`` is deny.
``tool.not_permitted``                Tool is not in the agent's ``allowed_tools``.
``rate.exceeded``                     More than ``max_actions_per_minute`` protected
                                      operations in the last 60 seconds.
``finding.mandatory``                 Any mandatory finding (rule violation).
``finding.severity``                  Any advisory finding at/above ``block_findings_at``.
``risk.threshold``                    Combined risk severity at/above ``block_risk_at``.
====================================  ======================================================

Detections never reach this engine directly: they only influence the
decision through the risk assessment, and risk can only *add* a deny reason,
never remove one.

The engine has no methods that change policy. Its configuration is frozen.
"""

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Callable, Iterable, Sequence

from sentinel.core.config import SentinelConfig
from sentinel.core.models import AgentState
from sentinel.core.operations import (
    Finding,
    Operation,
    OperationKind,
    PolicyDecision,
    Reason,
    severity_rank,
)
from sentinel.exceptions import PolicyEvaluationError
from sentinel.guardrails.arguments import iter_strings
from sentinel.risk.engine import RiskAssessment

RATE_WINDOW_SECONDS = 60.0
_SENTINEL_NAME = "sentinel"


def is_self_protected_tool(name: str) -> bool:
    """True for tool names that target Sentinel itself."""
    return _SENTINEL_NAME in name.casefold()


def _norm(text: str) -> str:
    return text.replace("\\", "/").casefold()


class RateLimiter:
    """Sliding-window counter of protected operations per agent."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, agent_id: str, limit: int) -> bool:
        """Record one attempt; return True if the agent is now over ``limit``."""
        now = self._clock()
        with self._lock:
            q = self._events[agent_id]
            while q and now - q[0] >= RATE_WINDOW_SECONDS:
                q.popleft()
            q.append(now)
            return len(q) > limit


class PolicyEngine:
    """Deterministic authorization and final decision-making.

    Args:
        config: validated, immutable configuration.
        protected_paths: files/directories that tool calls may not reference
            (Sentinel config files, audit log, package directory).
        clock: monotonic clock, injectable for tests.
    """

    def __init__(self, config: SentinelConfig, *,
                 protected_paths: Iterable[str | Path] = (),
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._config = config
        self._rate = RateLimiter(clock)
        self._block_rank = severity_rank(config.settings.enforcement.block_findings_at)
        self._block_risk_rank = severity_rank(config.settings.enforcement.block_risk_at)
        full: set[str] = set()
        # Bare file names are matched with boundaries; a trailing "." or space is
        # still a match because Windows strips them ("policies.yaml." opens
        # policies.yaml).
        names: set[str] = set()
        for p in protected_paths:
            path = Path(p)
            full.add(_norm(str(path.resolve())))
            if path.suffix:  # a file: also match its bare file name
                names.add(path.name.casefold())
        self._protected_full = tuple(sorted(full))
        self._protected_names = tuple(
            re.compile(rf"(?<![\w.\-]){re.escape(n)}(?![\w\-]|\.[\w])") for n in sorted(names))

    @property
    def config(self) -> SentinelConfig:
        return self._config

    # ------------------------------------------------------------------ #
    def evaluate(self, op: Operation, agent_state: AgentState,
                 findings: Sequence[Finding], risk: RiskAssessment | None = None
                 ) -> PolicyDecision:
        """Return the final allow/deny decision for ``op``.

        Raises:
            PolicyEvaluationError: if called with malformed inputs. Callers
                (the interceptor) must treat this as a deny.
        """
        if not isinstance(op, Operation) or not isinstance(op.kind, OperationKind):
            raise PolicyEvaluationError("operation is not a valid Operation")
        if not isinstance(agent_state, AgentState):
            raise PolicyEvaluationError(f"invalid agent state {agent_state!r}")
        if not all(isinstance(f, Finding) for f in findings):
            raise PolicyEvaluationError("findings must be Finding objects")
        if risk is not None and not isinstance(risk, RiskAssessment):
            raise PolicyEvaluationError("risk must be a RiskAssessment")

        reasons: list[Reason] = []

        if agent_state is AgentState.LOCKED:
            reasons.append(Reason("agent.locked", "agent is locked (emergency containment)"))

        if op.kind.is_protected:
            reasons.extend(self._authorize_action(op, agent_state))

        for f in findings:
            if f.mandatory:
                reasons.append(Reason("finding.mandatory", f"{f.rule_id}: {f.message}"))
            elif severity_rank(f.severity) >= self._block_rank:
                reasons.append(Reason("finding.severity",
                                      f"{f.rule_id} ({f.severity}): {f.message}"))

        if risk is not None and severity_rank(risk.severity) >= self._block_risk_rank:
            reasons.append(Reason(
                "risk.threshold",
                f"risk {risk.score} ({risk.severity}) is at or above block_risk_at "
                f"({self._config.settings.enforcement.block_risk_at})"))

        return PolicyDecision(allowed=not reasons, reasons=tuple(reasons))

    # ------------------------------------------------------------------ #
    def _authorize_action(self, op: Operation, state: AgentState) -> list[Reason]:
        reasons: list[Reason] = []
        policies = self._config.policies
        name = op.tool_name if isinstance(op.tool_name, str) else ""

        if state is AgentState.QUARANTINED:
            reasons.append(Reason("agent.quarantined",
                                  "agent is quarantined; tools and external actions blocked"))

        if is_self_protected_tool(name):
            reasons.append(Reason("self_protection.tool_name",
                                  f"tool '{name}' targets Sentinel and is never allowed"))
        if self._references_protected_path(op):
            reasons.append(Reason("self_protection.protected_path",
                                  "arguments reference a Sentinel-protected file"))

        if name in policies.restricted_tools:
            reasons.append(Reason("tool.restricted", f"tool '{name}' is restricted"))

        agent = policies.agents.get(op.agent_id)
        if agent is None:
            if policies.default_action != "allow":
                reasons.append(Reason("agent.undeclared",
                                      "agent has no policy and default_action is deny"))
        else:
            if name not in agent.allowed_tools:
                reasons.append(Reason("tool.not_permitted",
                                      f"tool '{name}' is not in the agent's allowed_tools"))
            if self._rate.hit(op.agent_id, agent.max_actions_per_minute):
                reasons.append(Reason(
                    "rate.exceeded",
                    f"more than {agent.max_actions_per_minute} actions in 60 seconds"))
        return reasons

    def _references_protected_path(self, op: Operation) -> bool:
        if not self._protected_full and not self._protected_names:
            return False
        texts = [t for _, t in iter_strings(op.arguments)]
        if isinstance(op.destination, str):
            texts.append(op.destination)
        for text in texts:
            norm = _norm(text)
            if any(p in norm for p in self._protected_full):
                return True
            if any(rx.search(norm) for rx in self._protected_names):
                return True
        return False
