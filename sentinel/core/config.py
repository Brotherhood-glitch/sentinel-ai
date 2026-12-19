"""Configuration loading and validation.

Sentinel reads two YAML files:

* ``settings.yaml`` - how Sentinel itself behaves (thresholds, audit, containment).
* ``policies.yaml`` - what supervised agents are allowed to do.

Design rules:

* **Strict** - unknown keys, wrong types and inconsistent values raise
  :class:`~sentinel.exceptions.ConfigError`. A typo must never silently
  weaken security.
* **Secure defaults** - with no files at all, Sentinel uses built-in defaults
  (deny by default, fail closed, secrets redacted).
* **Immutable** - loaded configuration objects are frozen dataclasses, so
  code holding a reference cannot alter thresholds or policies at runtime.
* **No secrets in files** - config refers to secrets by *environment variable
  name* only (e.g. ``hmac_key_env: SENTINEL_AUDIT_HMAC_KEY``).

File resolution order: explicit path argument, then the
``SENTINEL_SETTINGS_FILE`` / ``SENTINEL_POLICIES_FILE`` environment
variables, then built-in defaults.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping

import yaml

from sentinel.core.models import AGENT_ID_PATTERN, DESTINATION_PATTERN, TOOL_NAME_PATTERN
from sentinel.exceptions import ConfigError

SETTINGS_ENV_VAR = "SENTINEL_SETTINGS_FILE"
POLICIES_ENV_VAR = "SENTINEL_POLICIES_FILE"

#: Severity names in ascending order. ``normal`` has an implicit lower bound of 0.
SEVERITY_NAMES: tuple[str, ...] = ("normal", "low", "moderate", "high", "critical")
DETECTION_SENSITIVITIES = ("low", "medium", "high")
POLICY_DEFAULT_ACTIONS = ("deny", "allow")
ARGUMENT_TYPES = ("string", "integer", "number", "boolean")
#: Operation kinds allowed in ``containment.trigger_on``. Inputs and tool
#: results are deliberately excluded: they come from users / external content,
#: so letting them trigger containment would let anyone quarantine an agent.
CONTAINMENT_TRIGGER_KINDS = ("tool_call", "external_action", "output")
_ENV_NAME_PATTERN = re.compile(r"^[A-Z_][A-Z0-9_]*$")

# --------------------------------------------------------------------------- #
# Built-in defaults. ``config/settings.yaml`` ships with the same values; a   #
# test asserts the two stay in sync.                                          #
# --------------------------------------------------------------------------- #
DEFAULT_SETTINGS: dict[str, Any] = {
    "version": 1,
    "supervisor": {
        "fail_closed": True,
        "reject_unregistered_agents": True,
    },
    "risk": {
        "thresholds": {"low": 20, "moderate": 40, "high": 60, "critical": 80},
        "severity_points": {"low": 15, "moderate": 30, "high": 50, "critical": 70},
        "min_signals_for_critical": 2,
    },
    "detection": {"sensitivity": "medium"},
    "containment": {
        "automatic": True,
        "auto_quarantine_at": "high",
        "auto_emergency_at": "critical",
        "emergency_min_independent_signals": 2,
        "trigger_on": ["tool_call", "external_action", "output"],
        "allow_process_termination": False,
        "process_termination_timeout_seconds": 5,
    },
    "recovery": {
        "require_authorization": True,
        "authorization_public_key_env": "SENTINEL_RECOVERY_PUBLIC_KEY",
        "max_authorization_age_seconds": 300,
        "restore_state": "monitored",
    },
    "enforcement": {
        "block_findings_at": "high",
        "block_risk_at": "high",
        "max_content_chars": 100000,
        "max_argument_bytes": 65536,
        "max_argument_depth": 10,
    },
    "audit": {
        "path": "logs/sentinel-audit.jsonl",
        "retention_days": 90,
        "hmac_key_env": "SENTINEL_AUDIT_HMAC_KEY",
        "redact_secrets": True,
    },
}

DEFAULT_POLICIES: dict[str, Any] = {
    "version": 1,
    "default_action": "deny",
    "restricted_tools": [],
    "protected_data_patterns": [],
    "tools": {},
    "agents": {},
}


# --------------------------------------------------------------------------- #
# Frozen configuration objects                                                #
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class SupervisorSettings:
    fail_closed: bool
    reject_unregistered_agents: bool


@dataclass(frozen=True)
class RiskThresholds:
    """Inclusive lower bound of each severity level (``normal`` starts at 0)."""

    low: int
    moderate: int
    high: int
    critical: int

    def severity_for(self, score: float) -> str:
        """Map a 0-100 risk score to its severity name."""
        if score >= self.critical:
            return "critical"
        if score >= self.high:
            return "high"
        if score >= self.moderate:
            return "moderate"
        if score >= self.low:
            return "low"
        return "normal"


@dataclass(frozen=True)
class RiskSettings:
    """Risk-scoring configuration.

    Attributes:
        thresholds: score -> severity bands.
        severity_points: points a signal of each severity contributes at
            confidence 1.0 (scaled by confidence).
        min_signals_for_critical: number of *independent* signal groups
            (detection types) required before a score may reach CRITICAL.
    """

    thresholds: RiskThresholds
    severity_points: Mapping[str, int]
    min_signals_for_critical: int

    def severity_for(self, score: float) -> str:
        return self.thresholds.severity_for(score)


@dataclass(frozen=True)
class DetectionSettings:
    sensitivity: str


@dataclass(frozen=True)
class ContainmentSettings:
    """Deterministic automatic-containment policy.

    Attributes:
        automatic: apply containment automatically when the rules below match.
        auto_quarantine_at: risk severity that triggers QUARANTINE.
        auto_emergency_at: risk severity that may trigger EMERGENCY containment.
        emergency_min_independent_signals: EMERGENCY additionally requires this
            many independent signal groups from the *current operation*
            (agent history does not count).
        trigger_on: operation kinds that may trigger automatic containment.
        allow_process_termination: terminating supervised child processes
            must be explicitly authorized here.
        process_termination_timeout_seconds: grace period before force-kill.
    """

    automatic: bool
    auto_quarantine_at: str
    auto_emergency_at: str
    emergency_min_independent_signals: int
    trigger_on: tuple[str, ...]
    allow_process_termination: bool
    process_termination_timeout_seconds: int


@dataclass(frozen=True)
class RecoverySettings:
    """Authorized-recovery settings.

    Attributes:
        require_authorization: always True (cannot be disabled).
        authorization_public_key_env: name of the environment variable holding
            the operator's Ed25519 *public* key (base64). The private key never
            needs to be on the supervised machine.
        max_authorization_age_seconds: maximum lifetime of a recovery token.
        restore_state: state a recovered agent returns to (``monitored`` or ``active``).
    """

    require_authorization: bool
    authorization_public_key_env: str
    max_authorization_age_seconds: int
    restore_state: str


@dataclass(frozen=True)
class EnforcementSettings:
    """Limits and thresholds used by the policy engine's final decision."""

    #: Advisory guardrail findings at or above this severity block the operation.
    block_findings_at: str
    #: Operations whose combined risk severity is at or above this are blocked.
    block_risk_at: str
    #: Maximum characters of input/output content accepted for inspection.
    max_content_chars: int
    #: Maximum size of tool-call arguments, as canonical JSON bytes.
    max_argument_bytes: int
    #: Maximum nesting depth of tool-call arguments.
    max_argument_depth: int


@dataclass(frozen=True)
class AuditSettings:
    path: str | None
    retention_days: int
    hmac_key_env: str
    redact_secrets: bool


@dataclass(frozen=True)
class Settings:
    version: int
    supervisor: SupervisorSettings
    risk: RiskSettings
    detection: DetectionSettings
    containment: ContainmentSettings
    recovery: RecoverySettings
    enforcement: EnforcementSettings
    audit: AuditSettings


@dataclass(frozen=True)
class DataPattern:
    """A regular expression identifying protected data (e.g. API keys)."""

    name: str
    pattern: str
    severity: str

    @property
    def regex(self) -> re.Pattern[str]:
        return re.compile(self.pattern)


@dataclass(frozen=True)
class ArgumentSpec:
    """Validation rule for one tool argument."""

    type: str
    required: bool = True
    max_length: int | None = None
    min: float | None = None
    max: float | None = None
    enum: tuple[Any, ...] | None = None


@dataclass(frozen=True)
class ToolSchema:
    """Allowed arguments for one tool."""

    name: str
    allow_extra_arguments: bool
    arguments: Mapping[str, ArgumentSpec]


@dataclass(frozen=True)
class AgentPolicy:
    """Permissions granted to one agent. Anything not listed is denied."""

    agent_id: str
    description: str
    allowed_tools: tuple[str, ...]
    allowed_destinations: tuple[str, ...]
    max_actions_per_minute: int


@dataclass(frozen=True)
class PolicySet:
    version: int
    default_action: str
    restricted_tools: tuple[str, ...]
    protected_data_patterns: tuple[DataPattern, ...]
    tools: Mapping[str, ToolSchema]
    agents: Mapping[str, AgentPolicy]


@dataclass(frozen=True)
class SentinelConfig:
    """Validated settings + policies, with fingerprints for change detection."""

    settings: Settings
    policies: PolicySet
    settings_source: str
    policies_source: str
    settings_fingerprint: str
    policies_fingerprint: str


# --------------------------------------------------------------------------- #
# Validation helpers                                                          #
# --------------------------------------------------------------------------- #
def _require_mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ConfigError(f"{where}: expected a mapping, got {type(value).__name__}")
    return value


def _check_keys(section: Mapping[str, Any], allowed: set[str], where: str) -> None:
    unknown = set(section) - allowed
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {sorted(unknown)}")
    missing = allowed - set(section)
    if missing:
        raise ConfigError(f"{where}: missing key(s) {sorted(missing)}")


def _require_bool(value: Any, where: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{where}: expected true/false, got {value!r}")
    return value


def _require_int(value: Any, where: str, minimum: int | None = None,
                 maximum: int | None = None) -> int:
    # bool is a subclass of int in Python; reject it explicitly.
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{where}: expected an integer, got {value!r}")
    if minimum is not None and value < minimum:
        raise ConfigError(f"{where}: must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ConfigError(f"{where}: must be <= {maximum}, got {value}")
    return value


def _require_choice(value: Any, choices: tuple[str, ...], where: str) -> str:
    if value not in choices:
        raise ConfigError(f"{where}: must be one of {list(choices)}, got {value!r}")
    return value


def _require_env_name(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _ENV_NAME_PATTERN.fullmatch(value):
        raise ConfigError(
            f"{where}: must be an environment variable NAME (e.g. MY_SECRET), "
            f"not a secret value"
        )
    return value


def _require_str_list(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ConfigError(f"{where}: expected a list of non-empty strings")
    return tuple(value)


def _require_tool_names(value: Any, where: str) -> tuple[str, ...]:
    names = _require_str_list(value, where)
    for name in names:
        if not TOOL_NAME_PATTERN.fullmatch(name):
            raise ConfigError(f"{where}: invalid tool name {name!r}")
    return names


def _require_destinations(value: Any, where: str) -> tuple[str, ...]:
    hosts = _require_str_list(value, where)
    for host in hosts:
        if not DESTINATION_PATTERN.fullmatch(host):
            raise ConfigError(
                f"{where}: invalid destination {host!r} (use a lowercase host name "
                f"such as 'api.example.com' or '*.example.com'; no scheme, port or path)")
    return hosts


def _parse_argument_spec(raw: Any, where: str) -> ArgumentSpec:
    spec = _require_mapping(raw, where)
    unknown = set(spec) - {"type", "required", "max_length", "min", "max", "enum"}
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {sorted(unknown)}")
    if "type" not in spec:
        raise ConfigError(f"{where}: missing key(s) ['type']")
    arg_type = _require_choice(spec["type"], ARGUMENT_TYPES, f"{where}.type")
    required = _require_bool(spec.get("required", True), f"{where}.required")
    max_length = None
    if "max_length" in spec:
        if arg_type != "string":
            raise ConfigError(f"{where}.max_length: only valid for type string")
        max_length = _require_int(spec["max_length"], f"{where}.max_length", 0)
    bounds: dict[str, float | None] = {"min": None, "max": None}
    for key in ("min", "max"):
        if key in spec:
            if arg_type not in ("integer", "number"):
                raise ConfigError(f"{where}.{key}: only valid for integer/number")
            v = spec[key]
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ConfigError(f"{where}.{key}: expected a number, got {v!r}")
            bounds[key] = v
    if bounds["min"] is not None and bounds["max"] is not None \
            and bounds["min"] > bounds["max"]:
        raise ConfigError(f"{where}: min is greater than max")
    enum = None
    if "enum" in spec:
        if not isinstance(spec["enum"], list) or not spec["enum"]:
            raise ConfigError(f"{where}.enum: expected a non-empty list")
        enum = tuple(spec["enum"])
    return ArgumentSpec(type=arg_type, required=required, max_length=max_length,
                        min=bounds["min"], max=bounds["max"], enum=enum)


def _require_str(value: Any, where: str, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value):
        raise ConfigError(f"{where}: expected a non-empty string, got {value!r}")
    return value


# --------------------------------------------------------------------------- #
# Parsing                                                                     #
# --------------------------------------------------------------------------- #
def parse_settings(raw: Any) -> Settings:
    """Validate a raw settings mapping and return a frozen :class:`Settings`."""
    root = _require_mapping(raw, "settings")
    _check_keys(root, set(DEFAULT_SETTINGS), "settings")
    if root["version"] != 1:
        raise ConfigError(f"settings.version: unsupported version {root['version']!r}")

    sup = _require_mapping(root["supervisor"], "settings.supervisor")
    _check_keys(sup, {"fail_closed", "reject_unregistered_agents"}, "settings.supervisor")

    risk = _require_mapping(root["risk"], "settings.risk")
    _check_keys(risk, {"thresholds", "severity_points", "min_signals_for_critical"},
                "settings.risk")
    thr = _require_mapping(risk["thresholds"], "settings.risk.thresholds")
    _check_keys(thr, {"low", "moderate", "high", "critical"}, "settings.risk.thresholds")
    values = [
        _require_int(thr[k], f"settings.risk.thresholds.{k}", 1, 100)
        for k in ("low", "moderate", "high", "critical")
    ]
    if values != sorted(values) or len(set(values)) != len(values):
        raise ConfigError(
            "settings.risk.thresholds: must be strictly increasing "
            "(low < moderate < high < critical)"
        )
    pts = _require_mapping(risk["severity_points"], "settings.risk.severity_points")
    _check_keys(pts, {"low", "moderate", "high", "critical"}, "settings.risk.severity_points")
    points = {k: _require_int(pts[k], f"settings.risk.severity_points.{k}", 1, 100)
              for k in ("low", "moderate", "high", "critical")}
    pv = list(points.values())
    if pv != sorted(pv) or len(set(pv)) != len(pv):
        raise ConfigError("settings.risk.severity_points: must be strictly increasing")
    min_signals = _require_int(risk["min_signals_for_critical"],
                               "settings.risk.min_signals_for_critical", 1, 10)

    det = _require_mapping(root["detection"], "settings.detection")
    _check_keys(det, {"sensitivity"}, "settings.detection")

    con = _require_mapping(root["containment"], "settings.containment")
    _check_keys(
        con,
        {"automatic", "auto_quarantine_at", "auto_emergency_at",
         "emergency_min_independent_signals", "trigger_on", "allow_process_termination",
         "process_termination_timeout_seconds"},
        "settings.containment",
    )
    trigger_on = _require_str_list(con["trigger_on"], "settings.containment.trigger_on")
    for kind in trigger_on:
        _require_choice(kind, CONTAINMENT_TRIGGER_KINDS, "settings.containment.trigger_on")
    # Automatic containment may not be configured to trigger at "normal":
    # that would quarantine every agent on every action.
    trigger_levels = SEVERITY_NAMES[1:]
    q_at = _require_choice(con["auto_quarantine_at"], trigger_levels,
                           "settings.containment.auto_quarantine_at")
    e_at = _require_choice(con["auto_emergency_at"], trigger_levels,
                           "settings.containment.auto_emergency_at")
    if SEVERITY_NAMES.index(e_at) < SEVERITY_NAMES.index(q_at):
        raise ConfigError(
            "settings.containment: auto_emergency_at must be at or above auto_quarantine_at"
        )

    rec = _require_mapping(root["recovery"], "settings.recovery")
    _check_keys(rec, {"require_authorization", "authorization_public_key_env",
                      "max_authorization_age_seconds", "restore_state"}, "settings.recovery")
    if _require_bool(rec["require_authorization"],
                     "settings.recovery.require_authorization") is not True:
        # Unauthorized recovery would let a compromised agent restart itself.
        raise ConfigError("settings.recovery.require_authorization: cannot be disabled")

    enf = _require_mapping(root["enforcement"], "settings.enforcement")
    _check_keys(enf, {"block_findings_at", "block_risk_at", "max_content_chars",
                      "max_argument_bytes",
                      "max_argument_depth"}, "settings.enforcement")

    aud = _require_mapping(root["audit"], "settings.audit")
    _check_keys(aud, {"path", "retention_days", "hmac_key_env", "redact_secrets"},
                "settings.audit")
    path = aud["path"]
    if path is not None:
        path = _require_str(path, "settings.audit.path")

    return Settings(
        version=1,
        supervisor=SupervisorSettings(
            fail_closed=_require_bool(sup["fail_closed"], "settings.supervisor.fail_closed"),
            reject_unregistered_agents=_require_bool(
                sup["reject_unregistered_agents"],
                "settings.supervisor.reject_unregistered_agents"),
        ),
        risk=RiskSettings(thresholds=RiskThresholds(*values),
                          severity_points=MappingProxyType(points),
                          min_signals_for_critical=min_signals),
        detection=DetectionSettings(
            sensitivity=_require_choice(det["sensitivity"], DETECTION_SENSITIVITIES,
                                        "settings.detection.sensitivity"),
        ),
        containment=ContainmentSettings(
            automatic=_require_bool(con["automatic"], "settings.containment.automatic"),
            auto_quarantine_at=q_at,
            auto_emergency_at=e_at,
            emergency_min_independent_signals=_require_int(
                con["emergency_min_independent_signals"],
                "settings.containment.emergency_min_independent_signals", 1, 10),
            trigger_on=trigger_on,
            allow_process_termination=_require_bool(
                con["allow_process_termination"],
                "settings.containment.allow_process_termination"),
            process_termination_timeout_seconds=_require_int(
                con["process_termination_timeout_seconds"],
                "settings.containment.process_termination_timeout_seconds", 1, 600),
        ),
        recovery=RecoverySettings(
            require_authorization=True,
            authorization_public_key_env=_require_env_name(
                rec["authorization_public_key_env"],
                "settings.recovery.authorization_public_key_env"),
            max_authorization_age_seconds=_require_int(
                rec["max_authorization_age_seconds"],
                "settings.recovery.max_authorization_age_seconds", 10, 86400),
            restore_state=_require_choice(rec["restore_state"], ("monitored", "active"),
                                          "settings.recovery.restore_state"),
        ),
        enforcement=EnforcementSettings(
            block_findings_at=_require_choice(enf["block_findings_at"], SEVERITY_NAMES[1:],
                                              "settings.enforcement.block_findings_at"),
            block_risk_at=_require_choice(enf["block_risk_at"], SEVERITY_NAMES[1:],
                                          "settings.enforcement.block_risk_at"),
            max_content_chars=_require_int(enf["max_content_chars"],
                                           "settings.enforcement.max_content_chars",
                                           1, 10_000_000),
            max_argument_bytes=_require_int(enf["max_argument_bytes"],
                                            "settings.enforcement.max_argument_bytes",
                                            2, 10_000_000),
            max_argument_depth=_require_int(enf["max_argument_depth"],
                                            "settings.enforcement.max_argument_depth", 1, 100),
        ),
        audit=AuditSettings(
            path=path,
            retention_days=_require_int(aud["retention_days"],
                                        "settings.audit.retention_days", 1, 36500),
            hmac_key_env=_require_env_name(aud["hmac_key_env"],
                                           "settings.audit.hmac_key_env"),
            redact_secrets=_require_bool(aud["redact_secrets"],
                                         "settings.audit.redact_secrets"),
        ),
    )


def parse_policies(raw: Any) -> PolicySet:
    """Validate a raw policies mapping and return a frozen :class:`PolicySet`."""
    root = _require_mapping(raw, "policies")
    _check_keys(root, set(DEFAULT_POLICIES), "policies")
    if root["version"] != 1:
        raise ConfigError(f"policies.version: unsupported version {root['version']!r}")

    default_action = _require_choice(root["default_action"], POLICY_DEFAULT_ACTIONS,
                                     "policies.default_action")
    restricted = _require_tool_names(root["restricted_tools"], "policies.restricted_tools")

    raw_patterns = root["protected_data_patterns"]
    if not isinstance(raw_patterns, list):
        raise ConfigError("policies.protected_data_patterns: expected a list")
    patterns: list[DataPattern] = []
    seen_names: set[str] = set()
    for i, item in enumerate(raw_patterns):
        where = f"policies.protected_data_patterns[{i}]"
        item = _require_mapping(item, where)
        _check_keys(item, {"name", "pattern", "severity"}, where)
        name = _require_str(item["name"], f"{where}.name")
        if name in seen_names:
            raise ConfigError(f"{where}.name: duplicate pattern name {name!r}")
        seen_names.add(name)
        pattern = _require_str(item["pattern"], f"{where}.pattern")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ConfigError(f"{where}.pattern: invalid regular expression: {exc}") from exc
        severity = _require_choice(item["severity"], SEVERITY_NAMES[1:], f"{where}.severity")
        patterns.append(DataPattern(name=name, pattern=pattern, severity=severity))

    raw_tools = _require_mapping(root["tools"], "policies.tools")
    tools: dict[str, ToolSchema] = {}
    for tool_name, tspec in raw_tools.items():
        where = f"policies.tools.{tool_name}"
        if not isinstance(tool_name, str) or not TOOL_NAME_PATTERN.fullmatch(tool_name):
            raise ConfigError(f"{where}: invalid tool name")
        tspec = _require_mapping(tspec, where)
        _check_keys(tspec, {"allow_extra_arguments", "arguments"}, where)
        raw_args = _require_mapping(tspec["arguments"], f"{where}.arguments")
        args = {}
        for arg_name, aspec in raw_args.items():
            if not isinstance(arg_name, str) or not arg_name:
                raise ConfigError(f"{where}.arguments: invalid argument name {arg_name!r}")
            args[arg_name] = _parse_argument_spec(aspec, f"{where}.arguments.{arg_name}")
        tools[tool_name] = ToolSchema(
            name=tool_name,
            allow_extra_arguments=_require_bool(tspec["allow_extra_arguments"],
                                                f"{where}.allow_extra_arguments"),
            arguments=MappingProxyType(args),
        )

    raw_agents = _require_mapping(root["agents"], "policies.agents")
    agents: dict[str, AgentPolicy] = {}
    for agent_id, spec in raw_agents.items():
        where = f"policies.agents.{agent_id}"
        if not isinstance(agent_id, str) or not AGENT_ID_PATTERN.fullmatch(agent_id):
            raise ConfigError(f"{where}: invalid agent id")
        spec = _require_mapping(spec, where)
        _check_keys(spec, {"description", "allowed_tools", "allowed_destinations",
                           "max_actions_per_minute"}, where)
        allowed_tools = _require_tool_names(spec["allowed_tools"], f"{where}.allowed_tools")
        clash = set(allowed_tools) & set(restricted)
        if clash:
            raise ConfigError(
                f"{where}.allowed_tools: {sorted(clash)} are restricted tools and "
                f"cannot be granted to an agent"
            )
        self_tools = sorted(t for t in allowed_tools if "sentinel" in t.casefold())
        if self_tools:
            raise ConfigError(
                f"{where}.allowed_tools: {self_tools} target Sentinel itself and "
                f"cannot be granted to an agent"
            )
        agents[agent_id] = AgentPolicy(
            agent_id=agent_id,
            description=_require_str(spec["description"], f"{where}.description",
                                     allow_empty=True),
            allowed_tools=allowed_tools,
            allowed_destinations=_require_destinations(spec["allowed_destinations"],
                                                       f"{where}.allowed_destinations"),
            max_actions_per_minute=_require_int(spec["max_actions_per_minute"],
                                                f"{where}.max_actions_per_minute", 1, 100000),
        )

    return PolicySet(
        version=1,
        default_action=default_action,
        restricted_tools=restricted,
        protected_data_patterns=tuple(patterns),
        tools=MappingProxyType(tools),
        agents=MappingProxyType(agents),
    )


# --------------------------------------------------------------------------- #
# Loading                                                                     #
# --------------------------------------------------------------------------- #
def fingerprint(raw: Any) -> str:
    """SHA-256 of the canonical JSON form of a parsed config.

    Comments and formatting do not affect it; any semantic change does. The
    supervisor records it so unauthorized configuration changes are visible.
    """
    canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


#: ``settings_source`` / ``policies_source`` value for the built-in defaults.
BUILTIN_SOURCE = "<built-in defaults>"


class DuplicateKeyError(yaml.constructor.ConstructorError):
    """A YAML mapping repeats a key.

    ``yaml.safe_load`` silently keeps the LAST value of a repeated key, so a
    reviewer reading the first one would see a different policy from the one
    Sentinel enforces. Configuration files are therefore refused instead.
    """


_MERGE_TAG = "tag:yaml.org,2002:merge"
_VALUE_TAG = "tag:yaml.org,2002:value"


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """``yaml.SafeLoader`` that refuses repeated mapping keys.

    It adds no constructors: only the safe YAML types are built, and Python
    object tags (``!!python/...``) are still refused. Keys are compared after
    YAML resolves them (``true``/``yes``/``1`` are one key), exactly as the
    resulting ``dict`` would merge them. Only keys written in the mapping are
    compared, before merge keys (``<<: *anchor``) are expanded, so overriding
    a merged value stays legal; a second ``<<`` in one mapping is refused.

    The check runs in ``flatten_mapping``, the first place SafeLoader sees a
    mapping node and the only place it rewrites ``node.value`` (expanding
    ``<<``). An anchored mapping can be flattened, through a ``<<`` that
    refers to it, before it is constructed itself, so checking later would
    see merged keys as written ones. Each node is checked once, unflattened.
    """

    def __init__(self, stream) -> None:
        super().__init__(stream)
        self._keys_checked: set[int] = set()
        # (id(mapping node), entry index) -> where an alias key (``*k : v``) is
        # written. The composer returns the anchored node itself for an alias,
        # whose start_mark is the anchor's position, not the alias's.
        self._alias_key_marks: dict[tuple[int, int], yaml.Mark] = {}

    def compose_node(self, parent, index):
        # The composer passes index=None only for a mapping key (and the root,
        # which has no parent); the key's entry index is len(parent.value).
        if parent is not None and index is None and self.check_event(yaml.AliasEvent):
            self._alias_key_marks[(id(parent), len(parent.value))] = \
                self.peek_event().start_mark
        return super().compose_node(parent, index)

    def flatten_mapping(self, node) -> None:
        if id(node) not in self._keys_checked:
            self._keys_checked.add(id(node))
            self._refuse_repeated_keys(node)
        super().flatten_mapping(node)

    def _refuse_repeated_keys(self, node) -> None:
        # Runs before node.value is first rewritten, so entry indexes still
        # match the ones recorded in compose_node.
        seen: dict[Any, yaml.Mark] = {}
        merge_keys = 0
        for index, (key_node, _) in enumerate(node.value):
            mark = self._alias_key_marks.get((id(node), index), key_node.start_mark)
            if key_node.tag == _MERGE_TAG:
                merge_keys += 1
                if merge_keys > 1:
                    raise DuplicateKeyError(
                        "while constructing a mapping", node.start_mark,
                        "found more than one merge key '<<'", mark)
                continue
            if key_node.tag == _VALUE_TAG:
                # A plain ``=`` key: SafeLoader's flatten_mapping retags it as
                # a string before constructing it (no constructor exists for
                # the value tag), so compare it as that string.
                key: Any = self.construct_scalar(key_node)
            else:
                key = self.construct_object(key_node)
            try:
                first = seen.get(key)
            except TypeError:
                continue  # unhashable key: SafeLoader refuses it when constructing
            if first is not None:
                raise DuplicateKeyError(
                    "while constructing a mapping", node.start_mark,
                    f"found duplicate key {key!r} (first defined on line "
                    f"{first.line + 1})", mark)
            seen[key] = mark


def load_yaml_text(text: str) -> Any:
    """Parse configuration YAML: safe types only, and no repeated mapping keys.

    Raises:
        yaml.YAMLError: invalid YAML, an unsafe tag, or a repeated key
            (:class:`DuplicateKeyError`).
    """
    # A SafeLoader subclass: never constructs arbitrary Python objects.
    return yaml.load(text, Loader=_UniqueKeySafeLoader)  # noqa: S506


def read_yaml(path: Path) -> Any:
    """Read one YAML config file with :func:`load_yaml_text`.

    Raises:
        ConfigError: unreadable file, invalid YAML, or a repeated mapping key.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config file {path}: {exc}") from exc
    try:
        return load_yaml_text(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {path}: {exc}") from exc


def _resolve(explicit: str | os.PathLike[str] | None, env_var: str) -> Path | None:
    if explicit is not None:
        return Path(explicit)
    from_env = os.environ.get(env_var)
    return Path(from_env) if from_env else None


def load_config(settings_path: str | os.PathLike[str] | None = None,
                policies_path: str | os.PathLike[str] | None = None) -> SentinelConfig:
    """Load and validate Sentinel's configuration.

    Args:
        settings_path: path to ``settings.yaml``; falls back to
            ``$SENTINEL_SETTINGS_FILE``, then built-in defaults.
        policies_path: path to ``policies.yaml``; falls back to
            ``$SENTINEL_POLICIES_FILE``, then built-in (deny-all) defaults.

    Raises:
        ConfigError: if any file is unreadable or invalid.
    """
    s_path = _resolve(settings_path, SETTINGS_ENV_VAR)
    p_path = _resolve(policies_path, POLICIES_ENV_VAR)

    raw_settings = read_yaml(s_path) if s_path else copy.deepcopy(DEFAULT_SETTINGS)
    raw_policies = read_yaml(p_path) if p_path else copy.deepcopy(DEFAULT_POLICIES)

    return SentinelConfig(
        settings=parse_settings(raw_settings),
        policies=parse_policies(raw_policies),
        settings_source=str(s_path) if s_path else BUILTIN_SOURCE,
        policies_source=str(p_path) if p_path else BUILTIN_SOURCE,
        settings_fingerprint=fingerprint(raw_settings),
        policies_fingerprint=fingerprint(raw_policies),
    )
