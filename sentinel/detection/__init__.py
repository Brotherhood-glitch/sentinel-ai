"""Detection engine: modular detectors that produce evidence, never decisions.

Built-in detectors: prompt injection, sensitive data leakage, suspicious tool
behaviour, abnormal agent activity, security-configuration tampering. Add your
own by subclassing :class:`Detector`.
"""

from sentinel.detection.abnormal_activity import AbnormalActivityDetector
from sentinel.detection.activity import ActivityTracker
from sentinel.detection.base import (
    ActivityRecord,
    Detection,
    DetectionContext,
    Detector,
    Evidence,
    RecommendedAction,
)
from sentinel.detection.config_tamper import ConfigIntegrityMonitor, ConfigTamperDetector
from sentinel.detection.engine import DetectionEngine, default_detectors
from sentinel.detection.prompt_injection import PromptInjectionDetector
from sentinel.detection.sensitive_data import SensitiveDataDetector
from sentinel.detection.tool_behavior import SuspiciousToolDetector

__all__ = [
    "AbnormalActivityDetector", "ActivityRecord", "ActivityTracker",
    "ConfigIntegrityMonitor", "ConfigTamperDetector", "Detection", "DetectionContext",
    "DetectionEngine", "Detector", "Evidence", "PromptInjectionDetector",
    "RecommendedAction", "SensitiveDataDetector", "SuspiciousToolDetector",
    "default_detectors",
]
