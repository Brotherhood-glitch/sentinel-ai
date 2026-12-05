"""The detection engine: runs every applicable detector on an operation.

Responsibilities:

* build the read-only :class:`DetectionContext` (agent state, sensitivity,
  recent history) - detectors never receive the supervisor;
* run each detector whose ``applies_to`` includes the operation kind;
* **validate** detector output: results must be :class:`Detection` objects
  whose ``detector`` and ``detection_type`` match the detector that produced
  them (so one detector cannot impersonate another to fake corroboration);
* record each final decision in the activity tracker.

If any detector raises or returns invalid output, :class:`DetectionError` is
raised. The interceptor treats that as an internal failure, which fails
closed for protected operations.
"""

from __future__ import annotations

import time
from typing import Callable, Iterable, Sequence

from sentinel.core.config import SentinelConfig
from sentinel.core.models import AgentState
from sentinel.core.operations import Decision, Operation, OperationKind
from sentinel.detection.abnormal_activity import AbnormalActivityDetector
from sentinel.detection.activity import ActivityTracker
from sentinel.detection.base import ActivityRecord, Detection, DetectionContext, Detector
from sentinel.detection.config_tamper import ConfigTamperDetector
from sentinel.detection.prompt_injection import PromptInjectionDetector
from sentinel.detection.sensitive_data import SensitiveDataDetector
from sentinel.detection.tool_behavior import SuspiciousToolDetector
from sentinel.exceptions import ConfigError, DetectionError


def default_detectors() -> list[Detector]:
    """The built-in detector set."""
    return [PromptInjectionDetector(), SensitiveDataDetector(), SuspiciousToolDetector(),
            AbnormalActivityDetector(), ConfigTamperDetector()]


class DetectionEngine:
    """Runs detectors and keeps per-agent activity history.

    Args:
        config: the immutable configuration (sensitivity, limits, policies).
        detectors: detectors to run; defaults to :func:`default_detectors`.
            Pass ``default_detectors() + [MyDetector()]`` to extend.
        tracker: activity tracker; defaults to a new 5-minute tracker.
        clock: monotonic clock (shared with the default tracker).

    Raises:
        ConfigError: if a detector is malformed or two share a name.
    """

    def __init__(self, config: SentinelConfig, detectors: Iterable[Detector] | None = None,
                 *, tracker: ActivityTracker | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._config = config
        self._tracker = tracker or ActivityTracker(clock=clock)
        dets = list(default_detectors() if detectors is None else detectors)
        names: set[str] = set()
        for d in dets:
            if not isinstance(d, Detector):
                raise ConfigError(f"not a Detector: {d!r}")
            for attr in ("name", "detection_type"):
                if not isinstance(getattr(d, attr, None), str) or not getattr(d, attr):
                    raise ConfigError(f"detector {d!r} has no valid {attr}")
            applies = getattr(d, "applies_to", None)
            if not isinstance(applies, frozenset) or not all(
                    isinstance(k, OperationKind) for k in applies):
                raise ConfigError(f"detector {d.name!r}: applies_to must be a "
                                  f"frozenset of OperationKind")
            if d.name in names:
                raise ConfigError(f"duplicate detector name {d.name!r}")
            names.add(d.name)
        self._detectors = tuple(dets)

    @property
    def config(self) -> SentinelConfig:
        return self._config

    @property
    def detectors(self) -> tuple[Detector, ...]:
        return self._detectors

    @property
    def tracker(self) -> ActivityTracker:
        return self._tracker

    def context(self, op: Operation, agent_state: AgentState) -> DetectionContext:
        agent_policy = self._config.policies.agents.get(op.agent_id)
        return DetectionContext(
            agent_id=op.agent_id,
            agent_state=agent_state,
            sensitivity=self._config.settings.detection.sensitivity,
            now=self._tracker.now(),
            history=self._tracker.history(op.agent_id),
            max_scan_chars=self._config.settings.enforcement.max_content_chars,
            max_actions_per_minute=(agent_policy.max_actions_per_minute
                                    if agent_policy else None),
        )

    def run(self, op: Operation, agent_state: AgentState) -> tuple[Detection, ...]:
        """Run all applicable detectors. Raises :class:`DetectionError` on any failure."""
        ctx = self.context(op, agent_state)
        results: list[Detection] = []
        for det in self._detectors:
            if op.kind not in det.applies_to:
                continue
            try:
                produced = det.detect(op, ctx)
                produced = list(produced) if produced is not None else []
            except Exception as exc:  # noqa: BLE001
                raise DetectionError(
                    f"detector {det.name!r} failed: {type(exc).__name__}: {exc}") from exc
            for item in produced:
                if not isinstance(item, Detection):
                    raise DetectionError(
                        f"detector {det.name!r} returned a non-Detection: {type(item).__name__}")
                if item.detector != det.name or item.detection_type != det.detection_type:
                    raise DetectionError(
                        f"detector {det.name!r} returned a detection claiming to be from "
                        f"{item.detector!r}/{item.detection_type!r}")
                results.append(item)
        return tuple(results)

    def record(self, decision: Decision) -> None:
        """Add a final decision to the agent's activity history."""
        risk = getattr(decision, "risk", None)
        self._tracker.record(decision.agent_id, ActivityRecord(
            timestamp=self._tracker.now(),
            kind=decision.kind,
            tool_name=decision.tool_name,
            allowed=decision.allowed,
            risk_severity=risk.severity if risk is not None else "normal",
            rule_ids=tuple(r.rule_id for r in decision.reasons),
        ))

    def detections_for(self, ops: Sequence[Operation], agent_state: AgentState
                       ) -> list[tuple[Detection, ...]]:
        """Convenience for tests/tools: run detection on several operations."""
        return [self.run(op, agent_state) for op in ops]
