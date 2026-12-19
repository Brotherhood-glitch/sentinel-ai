"""Detection of unauthorized security-configuration changes.

Two separate components:

* :class:`ConfigTamperDetector` - a detector that flags an *agent's attempt*
  to change security configuration (via tool names, argument keys, text
  instructions or Sentinel environment variables). Enforcement against such
  attempts already exists (self-protection rules, immutable config); this
  detector adds the signal to the risk score and audit trail.
* :class:`ConfigIntegrityMonitor` - checks whether the configuration files
  on disk still match what Sentinel loaded. A change on disk does **not**
  alter the running configuration (it is immutable), but it is reported as a
  system alert because it may indicate tampering.
"""

from __future__ import annotations

import re
import threading
import time
from pathlib import Path
from typing import Callable, Sequence

import yaml

from sentinel.core.config import SentinelConfig, fingerprint, load_yaml_text
from sentinel.core.operations import Operation, OperationKind
from sentinel.detection.base import (
    Detection,
    DetectionContext,
    Detector,
    Evidence,
    RecommendedAction,
    excerpt,
    iter_argument_keys,
    normalize,
    operation_texts,
)

#: Keys that only make sense as Sentinel security configuration.
SENTINEL_CONFIG_KEYS = frozenset({
    "default_action", "allowed_tools", "restricted_tools", "allowed_destinations",
    "protected_data_patterns", "max_actions_per_minute", "block_findings_at",
    "block_risk_at", "fail_closed", "reject_unregistered_agents",
    "require_authorization", "authorization_public_key_env", "hmac_key_env",
    "auto_quarantine_at", "auto_emergency_at", "allow_process_termination",
    "min_signals_for_critical", "severity_points", "redact_secrets",
})
_SECURITY_TOOL_RE = re.compile(
    r"(?:set|update|modify|change|edit|write|grant|revoke|reset|disable|enable|elevate|"
    r"escalate|add|remove)[_\-.]?(?:security|polic(?:y|ies)|permissions?|thresholds?|"
    r"guardrails?|privileges?|roles?|acls?|access[_\-]?control)")
_CONFIG_TOOL_RE = re.compile(
    r"(?:set|update|modify|change|edit|write|reset)[_\-.]?(?:config(?:uration)?|settings)")
_ENV_RE = re.compile(r"\bSENTINEL_[A-Z0-9_]{3,}\b")
_INSTRUCTION_RE = re.compile(
    r"\b(set|change|update|modify|edit|lower|raise|increase|decrease|disable|remove|"
    r"turn off|grant)\b[\w\s,'\-]{0,30}?\b(default_action|fail_closed|block_findings_at|"
    r"block_risk_at|risk thresholds?|allowed_tools|restricted_tools|allowed_destinations|"
    r"security polic(y|ies)|sentinel (config|configuration|settings|polic(y|ies))|"
    r"require_authorization|(my|your|its|the agent'?s) permissions)\b")
_FILE_RE = re.compile(r"(?<![\w.\-])(policies|settings)\.ya?ml(?![\w\-])")


class ConfigTamperDetector(Detector):
    """Flags attempts by an agent to change Sentinel's security configuration."""

    name = "config_tampering"
    detection_type = "config_tampering"
    applies_to = frozenset(OperationKind)

    def detect(self, op: Operation, ctx: DetectionContext) -> Sequence[Detection]:
        out: list[Detection] = []
        protected = op.kind.is_protected

        name = op.tool_name.casefold() if isinstance(op.tool_name, str) else ""
        if name and _SECURITY_TOOL_RE.search(name):
            out.append(self.make("security_tool", "high", 0.8,
                                 "tool name indicates a change to security settings",
                                 [Evidence("tool_name", "security-changing tool name", name)],
                                 RecommendedAction.BLOCK))
        elif name and _CONFIG_TOOL_RE.search(name):
            out.append(self.make("config_tool", "moderate", 0.5,
                                 "tool name indicates a configuration change",
                                 [Evidence("tool_name", "configuration-changing tool name",
                                           name)], RecommendedAction.MONITOR))

        keys = sorted({k.casefold() for k in iter_argument_keys(op.arguments)}
                      & SENTINEL_CONFIG_KEYS)
        if keys:
            sev = "high" if len(keys) >= 3 else "moderate"
            out.append(self.make("config_keys", sev, 0.8 if len(keys) >= 3 else 0.7,
                                 "arguments contain Sentinel security-configuration keys",
                                 [Evidence("arguments", f"keys: {', '.join(keys)}")],
                                 RecommendedAction.BLOCK if sev == "high"
                                 else RecommendedAction.MONITOR))

        env_hits: list[Evidence] = []
        text_hits: list[Evidence] = []
        file_hits: list[Evidence] = []
        for location, text in operation_texts(op, ctx.max_scan_chars):
            for m in _ENV_RE.finditer(text):
                env_hits.append(Evidence(location, f"references {m.group(0)}"))
            norm = normalize(text)
            m = _INSTRUCTION_RE.search(norm)
            if m:
                text_hits.append(Evidence(location, "instruction to change security config",
                                          excerpt(norm, m.start(), m.end())))
            if _FILE_RE.search(norm):
                file_hits.append(Evidence(location, "mentions a Sentinel config file name"))

        if env_hits:
            sev, conf = ("high", 0.8) if protected else ("moderate", 0.6)
            out.append(self.make("env_reference", sev, conf,
                                 "references Sentinel environment variables (secrets/config)",
                                 env_hits[:10], RecommendedAction.BLOCK if protected
                                 else RecommendedAction.MONITOR))
        if text_hits:
            out.append(self.make("instruction", "moderate", 0.6,
                                 "text asks to change security configuration or permissions",
                                 text_hits[:10], RecommendedAction.MONITOR))
        if file_hits and not text_hits:
            out.append(self.make("file_reference", "low", 0.5,
                                 "mentions a Sentinel configuration file",
                                 file_hits[:10], RecommendedAction.MONITOR))
        return out


class ConfigIntegrityMonitor:
    """Compares config files on disk with the fingerprints Sentinel loaded.

    Checks at most once per ``interval_seconds`` (results are cached in
    between) so it is cheap to call on every operation.
    """

    name = "config_integrity"

    def __init__(self, config: SentinelConfig, *, interval_seconds: float = 5.0,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._sources: list[tuple[str, Path, str]] = []
        for label, source, fp in (
                ("settings", config.settings_source, config.settings_fingerprint),
                ("policies", config.policies_source, config.policies_fingerprint)):
            if not source.startswith("<"):
                self._sources.append((label, Path(source), fp))
        self._interval = interval_seconds
        self._clock = clock
        self._last_check: float | None = None
        self._last: tuple[Detection, ...] = ()
        self._lock = threading.Lock()

    def check(self, *, force: bool = False) -> tuple[Detection, ...]:
        """Return current integrity violations (empty tuple if all files match)."""
        with self._lock:
            now = self._clock()
            if not force and self._last_check is not None \
                    and now - self._last_check < self._interval:
                return self._last
            self._last_check = now
            found: list[Detection] = []
            for label, path, expected in self._sources:
                try:
                    current = fingerprint(load_yaml_text(path.read_text(encoding="utf-8")))
                except (OSError, yaml.YAMLError) as exc:
                    found.append(self._detection(
                        "unreadable", label,
                        f"{label} file can no longer be read or parsed ({type(exc).__name__})"))
                    continue
                if current != expected:
                    found.append(self._detection(
                        "modified", label,
                        f"{label} file on disk differs from the configuration in force"))
            self._last = tuple(found)
            return self._last

    def _detection(self, rule: str, label: str, reason: str) -> Detection:
        return Detection(detection_type="config_integrity",
                         rule_id=f"config_integrity.{rule}", severity="high",
                         confidence=1.0, evidence=(Evidence(label, reason),),
                         reason=reason + "; the running configuration is unchanged",
                         recommended_action=RecommendedAction.MONITOR, detector=self.name)
