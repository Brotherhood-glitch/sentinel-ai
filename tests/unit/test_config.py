"""Tests for configuration loading and validation."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest
import yaml

from sentinel.core.config import (
    DEFAULT_POLICIES,
    DEFAULT_SETTINGS,
    load_config,
    parse_policies,
    parse_settings,
)
from sentinel.exceptions import ConfigError

from tests.conftest import CONFIG_DIR


def test_shipped_settings_match_builtin_defaults():
    shipped = yaml.safe_load((CONFIG_DIR / "settings.yaml").read_text(encoding="utf-8"))
    assert shipped == DEFAULT_SETTINGS


def test_shipped_files_validate(shipped_config):
    assert shipped_config.settings.risk.thresholds.critical == 80
    assert shipped_config.policies.default_action == "deny"
    assert "example-assistant" in shipped_config.policies.agents
    assert len(shipped_config.settings_fingerprint) == 64


def test_builtin_defaults_are_secure():
    cfg = load_config()
    s = cfg.settings
    assert s.supervisor.fail_closed is True
    assert s.supervisor.reject_unregistered_agents is True
    assert s.recovery.require_authorization is True
    assert s.containment.allow_process_termination is False
    assert s.audit.redact_secrets is True
    assert cfg.policies.default_action == "deny"
    assert dict(cfg.policies.agents) == {}
    assert cfg.settings_source == "<built-in defaults>"


@pytest.mark.parametrize("score,expected", [
    (0, "normal"), (19, "normal"), (20, "low"), (39, "low"), (40, "moderate"),
    (59, "moderate"), (60, "high"), (79, "high"), (80, "critical"), (100, "critical"),
])
def test_default_severity_bands(score, expected):
    assert load_config().settings.risk.severity_for(score) == expected


def test_config_objects_are_immutable(shipped_config):
    with pytest.raises(dataclasses.FrozenInstanceError):
        shipped_config.settings.risk.thresholds.critical = 101  # type: ignore[misc]
    with pytest.raises(TypeError):
        shipped_config.policies.agents["rogue"] = None  # type: ignore[index]


def test_unknown_key_rejected(raw_settings):
    raw_settings["supervisor"]["fail_closd"] = True  # typo
    with pytest.raises(ConfigError, match="unknown key"):
        parse_settings(raw_settings)


def test_missing_key_rejected(raw_settings):
    del raw_settings["audit"]["redact_secrets"]
    with pytest.raises(ConfigError, match="missing key"):
        parse_settings(raw_settings)


@pytest.mark.parametrize("thresholds", [
    {"low": 40, "moderate": 20, "high": 60, "critical": 80},   # out of order
    {"low": 20, "moderate": 20, "high": 60, "critical": 80},   # duplicate
    {"low": 0, "moderate": 40, "high": 60, "critical": 80},    # below range
    {"low": 20, "moderate": 40, "high": 60, "critical": 101},  # above range
    {"low": "20", "moderate": 40, "high": 60, "critical": 80},  # wrong type
    {"low": True, "moderate": 40, "high": 60, "critical": 80},  # bool is not int
])
def test_bad_thresholds_rejected(raw_settings, thresholds):
    raw_settings["risk"]["thresholds"] = thresholds
    with pytest.raises(ConfigError):
        parse_settings(raw_settings)


def test_recovery_authorization_cannot_be_disabled(raw_settings):
    raw_settings["recovery"]["require_authorization"] = False
    with pytest.raises(ConfigError, match="cannot be disabled"):
        parse_settings(raw_settings)


def test_emergency_below_quarantine_rejected(raw_settings):
    raw_settings["containment"]["auto_quarantine_at"] = "critical"
    raw_settings["containment"]["auto_emergency_at"] = "high"
    with pytest.raises(ConfigError, match="auto_emergency_at"):
        parse_settings(raw_settings)


def test_containment_cannot_trigger_at_normal(raw_settings):
    raw_settings["containment"]["auto_quarantine_at"] = "normal"
    with pytest.raises(ConfigError):
        parse_settings(raw_settings)


def test_secret_value_in_env_name_field_rejected(raw_settings):
    raw_settings["audit"]["hmac_key_env"] = "sk-this-looks-like-an-actual-secret"
    with pytest.raises(ConfigError, match="environment variable NAME"):
        parse_settings(raw_settings)


def _policies(**overrides):
    import copy
    p = copy.deepcopy(DEFAULT_POLICIES)
    p.update(overrides)
    return p


def test_invalid_regex_rejected():
    with pytest.raises(ConfigError, match="invalid regular expression"):
        parse_policies(_policies(protected_data_patterns=[
            {"name": "bad", "pattern": "([unclosed", "severity": "high"}]))


def test_restricted_tool_cannot_be_granted():
    with pytest.raises(ConfigError, match="restricted tools"):
        parse_policies(_policies(
            restricted_tools=["shell_exec"],
            agents={"a1": {"description": "", "allowed_tools": ["shell_exec"],
                           "allowed_destinations": [], "max_actions_per_minute": 5}}))


def test_invalid_agent_id_in_policy_rejected():
    with pytest.raises(ConfigError, match="invalid agent id"):
        parse_policies(_policies(agents={"bad id\n": {
            "description": "", "allowed_tools": [], "allowed_destinations": [],
            "max_actions_per_minute": 5}}))


def test_invalid_yaml_file(tmp_path: Path):
    bad = tmp_path / "settings.yaml"
    bad.write_text("version: [1\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_config(bad)


def test_missing_file(tmp_path: Path):
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "nope.yaml")


def test_yaml_python_object_tags_are_refused(tmp_path: Path):
    evil = tmp_path / "settings.yaml"
    evil.write_text("version: !!python/object/apply:os.system ['echo pwned']\n",
                    encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_config(evil)


def test_env_var_selects_settings_file(tmp_path: Path, monkeypatch, raw_settings):
    raw_settings["detection"]["sensitivity"] = "high"
    f = tmp_path / "s.yaml"
    f.write_text(yaml.safe_dump(raw_settings), encoding="utf-8")
    monkeypatch.setenv("SENTINEL_SETTINGS_FILE", str(f))
    cfg = load_config()
    assert cfg.settings.detection.sensitivity == "high"
    assert cfg.settings_source == str(f)


def test_fingerprint_changes_with_content(raw_settings, tmp_path: Path):
    f1, f2 = tmp_path / "a.yaml", tmp_path / "b.yaml"
    f1.write_text(yaml.safe_dump(raw_settings), encoding="utf-8")
    raw_settings["risk"]["thresholds"]["critical"] = 90
    f2.write_text(yaml.safe_dump(raw_settings), encoding="utf-8")
    assert load_config(f1).settings_fingerprint != load_config(f2).settings_fingerprint


# ------------------------------------------------------------- Phase 2 ----
def test_shipped_tool_schemas_parsed(shipped_config):
    schema = shipped_config.policies.tools["create_support_ticket"]
    assert schema.allow_extra_arguments is False
    assert schema.arguments["priority"].enum == ("low", "normal", "high")
    assert schema.arguments["priority"].required is False
    assert shipped_config.settings.enforcement.block_findings_at == "high"


@pytest.mark.parametrize("field,value", [
    ("block_findings_at", "normal"),
    ("block_findings_at", "extreme"),
    ("max_content_chars", 0),
    ("max_argument_depth", 0),
    ("max_argument_bytes", "big"),
])
def test_bad_enforcement_settings_rejected(raw_settings, field, value):
    raw_settings["enforcement"][field] = value
    with pytest.raises(ConfigError):
        parse_settings(raw_settings)


@pytest.mark.parametrize("dest", [
    "https://api.example.com", "api.example.com/path", "api.example.com:443",
    "API.EXAMPLE.COM", "", "*", "*.", "ex ample.com", "a..b",
])
def test_bad_destinations_rejected(dest):
    with pytest.raises(ConfigError):
        parse_policies(_policies(agents={"a1": {
            "description": "", "allowed_tools": [], "allowed_destinations": [dest],
            "max_actions_per_minute": 5}}))


def test_good_destinations_accepted():
    p = parse_policies(_policies(agents={"a1": {
        "description": "", "allowed_tools": [],
        "allowed_destinations": ["api.example.com", "*.example.org", "10.0.0.1"],
        "max_actions_per_minute": 5}}))
    assert p.agents["a1"].allowed_destinations == ("api.example.com", "*.example.org",
                                                   "10.0.0.1")


@pytest.mark.parametrize("bad_name", ["has space", "semi;colon", "1starts_digit", ""])
def test_bad_tool_names_rejected(bad_name):
    with pytest.raises(ConfigError):
        parse_policies(_policies(restricted_tools=[bad_name]))


@pytest.mark.parametrize("spec", [
    {"type": "date"},                                 # unknown type
    {"required": True},                               # missing type
    {"type": "integer", "max_length": 5},             # max_length on non-string
    {"type": "string", "min": 1},                     # min on string
    {"type": "integer", "min": 10, "max": 1},         # min > max
    {"type": "string", "enum": []},                   # empty enum
    {"type": "string", "pattern": ".*"},              # unsupported key
    {"type": "string", "required": "yes"},            # wrong type
])
def test_bad_argument_specs_rejected(spec):
    with pytest.raises(ConfigError):
        parse_policies(_policies(tools={"t1": {"allow_extra_arguments": False,
                                               "arguments": {"a": spec}}}))


def test_tool_schema_requires_allow_extra_arguments():
    with pytest.raises(ConfigError, match="missing key"):
        parse_policies(_policies(tools={"t1": {"arguments": {}}}))


# ------------------------------------------------------------- Phase 3 ----
def test_risk_settings_parsed(shipped_config):
    risk = shipped_config.settings.risk
    assert dict(risk.severity_points) == {"low": 15, "moderate": 30, "high": 50,
                                          "critical": 70}
    assert risk.min_signals_for_critical == 2
    assert shipped_config.settings.enforcement.block_risk_at == "high"
    with pytest.raises(TypeError):
        risk.severity_points["critical"] = 1  # type: ignore[index]


@pytest.mark.parametrize("patch", [
    {"severity_points": {"low": 50, "moderate": 30, "high": 50, "critical": 70}},
    {"severity_points": {"low": 0, "moderate": 30, "high": 50, "critical": 70}},
    {"severity_points": {"low": 15, "moderate": 30, "high": 50}},
    {"min_signals_for_critical": 0},
    {"min_signals_for_critical": "2"},
])
def test_bad_risk_settings_rejected(raw_settings, patch):
    raw_settings["risk"].update(patch)
    with pytest.raises(ConfigError):
        parse_settings(raw_settings)


def test_bad_block_risk_at_rejected(raw_settings):
    raw_settings["enforcement"]["block_risk_at"] = "normal"
    with pytest.raises(ConfigError):
        parse_settings(raw_settings)
