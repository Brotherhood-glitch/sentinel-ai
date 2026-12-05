"""Containment: BLOCK / QUARANTINE / EMERGENCY enforcement (Phase 4).

See :mod:`sentinel.containment.engine` for the safety properties.
"""

from sentinel.containment.engine import (
    ActionResult,
    ContainmentEngine,
    ContainmentResult,
)
from sentinel.containment.integrations import ContainmentIntegration, InMemoryCredentialStore
from sentinel.containment.pending import CancellationToken, current_cancellation_token
from sentinel.containment.policy import ContainmentLevel, ContainmentPolicy, ContainmentVerdict
from sentinel.containment.processes import ProcessSupervisor, SupervisedProcess

__all__ = [
    "ActionResult", "CancellationToken", "ContainmentEngine", "ContainmentIntegration",
    "ContainmentLevel", "ContainmentPolicy", "ContainmentResult", "ContainmentVerdict",
    "InMemoryCredentialStore", "ProcessSupervisor", "SupervisedProcess",
    "current_cancellation_token",
]
