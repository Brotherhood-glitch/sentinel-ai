"""Sentinel AI - an independent, deterministic security supervisor for AI agents.

"Every AI needs a supervisor."

Public API so far: :class:`Supervisor`, :class:`Interceptor`, :func:`load_config`,
:class:`AuditLogger`, :class:`ContainmentEngine`, :class:`RecoveryManager`, and the
:class:`Decision` / :class:`Finding` result types.
Most applications only need :class:`Sentinel` (``Sentinel().inspect(...)``,
``check_tool_call``, ``execute_tool``); see API_REFERENCE.md.
"""

from sentinel.audit.logger import AuditLogger, VerificationResult
from sentinel.containment import ContainmentEngine, ContainmentLevel, ContainmentResult
from sentinel.core.config import SentinelConfig, load_config
from sentinel.core.models import AgentRecord, AgentState, Event, EventType
from sentinel.core.operations import Decision, Finding, OperationKind
from sentinel.core.supervisor import Supervisor
from sentinel.interceptor import Interceptor
from sentinel.recovery import RecoveryManager
from sentinel.api import Sentinel

__version__ = "0.1.0.dev0"

__all__ = [
    "AgentRecord",
    "AgentState",
    "AuditLogger",
    "ContainmentEngine",
    "ContainmentLevel",
    "ContainmentResult",
    "Decision",
    "Event",
    "EventType",
    "Finding",
    "Interceptor",
    "OperationKind",
    "RecoveryManager",
    "Sentinel",
    "SentinelConfig",
    "Supervisor",
    "VerificationResult",
    "load_config",
    "__version__",
]
