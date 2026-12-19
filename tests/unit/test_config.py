"""Tests for configuration loading and validation."""

from __future__ import annotations

import dataclasses
import re
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from sentinel.cli import ExitCode, cli
from sentinel.core.config import (
    DEFAULT_POLICIES,
    DEFAULT_SETTINGS,
    DuplicateKeyError,
    fingerprint,
    load_config,
    load_yaml_text,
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


# ======================================== duplicate keys (strict YAML loader) ===
# yaml.safe_load silently keeps the LAST value of a repeated key, so a reviewer
# reading the first one would see a different policy from the one enforced.
# read_yaml (and the integrity monitor) use load_yaml_text, which refuses them.

def _with(tmp_path: Path, name: str, old: str, new: str) -> Path:
    """A copy of a shipped config file with ``old`` (exactly once) replaced by ``new``."""
    text = (CONFIG_DIR / name).read_text(encoding="utf-8")
    assert text.count(old) == 1, f"{old!r} must occur once in {name}"
    path = tmp_path / name
    path.write_text(text.replace(old, new), encoding="utf-8")
    return path


def _line_of(path: Path, needle: str, nth: int = 1) -> int:
    lines = [i for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
             if line.lstrip().startswith(needle)]
    return lines[nth - 1]


def _refused(path: Path, kind: str) -> str:
    args = (path, CONFIG_DIR / "policies.yaml") if kind == "settings" \
        else (CONFIG_DIR / "settings.yaml", path)
    with pytest.raises(ConfigError, match="invalid YAML") as exc:
        load_config(*args)
    return str(exc.value)


def test_duplicate_key_error_names_file_key_and_both_lines(tmp_path):
    path = _with(tmp_path, "settings.yaml", "version: 1\n", "version: 1\nversion: 2\n")
    assert yaml.safe_load(path.read_text(encoding="utf-8"))["version"] == 2   # silently
    message = _refused(path, "settings")
    first, second = _line_of(path, "version:"), _line_of(path, "version:", 2)
    assert str(path) in message
    assert f"found duplicate key 'version' (first defined on line {first})" in message
    assert f"line {second}, column 1" in message


def test_duplicate_nested_key_in_policies_agent_is_refused(tmp_path):
    """The dangerous case: the first allowed_tools is what a reviewer reads."""
    path = _with(tmp_path, "policies.yaml", "    allowed_tools:\n",
                 "    allowed_tools: [search_knowledge_base]\n    allowed_tools:\n")
    message = _refused(path, "policies")
    first, second = _line_of(path, "allowed_tools:"), _line_of(path, "allowed_tools:", 2)
    assert f"found duplicate key 'allowed_tools' (first defined on line {first})" in message
    assert f"line {second}, column 5" in message


def test_duplicate_nested_key_in_settings_section_is_refused(tmp_path):
    path = _with(tmp_path, "settings.yaml", "  auto_quarantine_at: high\n",
                 "  auto_quarantine_at: critical\n  auto_quarantine_at: high\n")
    assert "duplicate key 'auto_quarantine_at'" in _refused(path, "settings")


def test_duplicate_key_in_flow_mapping_is_refused(tmp_path):
    path = _with(tmp_path, "policies.yaml", "query: {type: string, max_length: 500}",
                 "query: {type: string, max_length: 500, type: integer}")
    assert "duplicate key 'type'" in _refused(path, "policies")


def test_same_key_in_different_list_items_is_accepted():
    """Each protected_data_patterns item has its own ``name``: not a duplicate."""
    text = "p:\n  - name: a\n    severity: high\n  - name: b\n    severity: high\n"
    assert load_yaml_text(text) == yaml.safe_load(text)


@pytest.mark.parametrize("text,key", [
    ("true: 1\nyes: 2\n", "True"),
    ("1: a\ntrue: b\n", "True"),       # True == 1: one dict key
    ("1: a\n1.0: b\n", "1.0"),
    ("~: a\nnull: b\n", "None"),
    ("'a': 1\n\"a\": 2\n", "'a'"),
])
def test_keys_that_resolve_to_the_same_value_are_duplicates(text, key):
    assert len(yaml.safe_load(text)) == 1                  # safe_load drops one silently
    with pytest.raises(DuplicateKeyError, match=f"found duplicate key {re.escape(key)} "):
        load_yaml_text(text)


@pytest.mark.parametrize("text", [
    pytest.param("base: &b {x: 1, y: 2}\nc:\n  <<: *b\n  x: 3\n", id="override"),
    pytest.param("a: &a {x: 1}\nb: &b {y: 1}\nc:\n  <<: [*a, *b]\n  y: 2\n", id="merge-list"),
    # The anchor is flattened through c's << before it is constructed itself:
    pytest.param("a: &a {k: 0}\nx:\n  y:\n    b: &b\n      <<: *a\n      k: 1\n"
                 "c:\n  <<: *b\n  z: 2\n", id="nested-anchor-chain"),
])
def test_merge_key_overrides_stay_legal(text):
    assert load_yaml_text(text) == yaml.safe_load(text)


@pytest.mark.parametrize("text,problem", [
    ("b: &b {x: 1}\nc:\n  <<: *b\n  <<: *b\n", "found more than one merge key '<<'"),
    ("b: &b {x: 1}\nc:\n  <<: *b\n  y: 1\n  y: 2\n", "found duplicate key 'y'"),
    ("a: &a {k: 0, k: 1}\nc:\n  <<: *a\n", "found duplicate key 'k'"),
    ("a: &a {k: 0}\nx:\n  b: &b\n    <<: *a\n    k: 1\n    k: 2\nc:\n  <<: *b\n",
     "found duplicate key 'k'"),
    ("!!set {a, a}\n", "found duplicate key 'a'"),
])
def test_duplicates_around_merge_keys_and_sets_are_refused(text, problem):
    with pytest.raises(DuplicateKeyError, match=re.escape(problem)):
        load_yaml_text(text)


def _duplicate_lines(text: str) -> tuple[int, int]:
    """(first, second) line numbers that a DuplicateKeyError for ``text`` reports."""
    with pytest.raises(DuplicateKeyError) as exc:
        load_yaml_text(text)
    first = re.search(r"first defined on line (\d+)", str(exc.value))
    assert first is not None and exc.value.problem_mark is not None
    return int(first.group(1)), exc.value.problem_mark.line + 1


def test_equals_key_loads_as_a_string_like_safe_load():
    """Plain ``=`` resolves to tag:yaml.org,2002:value; SafeLoader makes it a str key."""
    assert load_yaml_text("=: x\n") == yaml.safe_load("=: x\n") == {"=": "x"}
    text = "a: 1\n=: x\nb: {=: y}\n"
    assert load_yaml_text(text) == yaml.safe_load(text)


@pytest.mark.parametrize("text,lines", [
    pytest.param("a: 1\n=: x\n=: y\n", (2, 3), id="plain-twice"),
    pytest.param("=: x\n'=': y\n", (1, 2), id="plain-and-quoted"),
    pytest.param("&e =: x\n*e : y\n", (1, 2), id="anchored-and-alias"),
])
def test_repeated_equals_key_is_refused(text, lines):
    assert yaml.safe_load(text)["="] == "y"                # safe_load drops 'x' silently
    with pytest.raises(DuplicateKeyError, match="found duplicate key '=' "):
        load_yaml_text(text)
    assert _duplicate_lines(text) == lines


@pytest.mark.parametrize("text,lines", [
    # The anchor is on line 1, but *k is written on line 2: report line 2.
    pytest.param("k: &k a\n*k : 1\na: 2\n", (2, 3), id="alias-first"),
    pytest.param("k: &k a\na: 1\n*k : 2\n", (2, 3), id="alias-second"),
    pytest.param("k: &k a\nm:\n  x: 0\n  *k : 1\n  *k : 2\n", (4, 5), id="alias-twice-nested"),
    pytest.param("k: &k a\nm: {*k : 1, a: 2}\n", (2, 2), id="flow-mapping"),
    pytest.param("k: &k a\nb: &b {x: 1}\nc:\n  <<: *b\n  *k : 1\n  a: 2\n", (5, 6),
                 id="beside-a-merge"),
])
def test_alias_key_duplicate_reports_the_lines_it_is_written_on(text, lines):
    with pytest.raises(DuplicateKeyError, match="found duplicate key 'a' "):
        load_yaml_text(text)
    assert _duplicate_lines(text) == lines


def test_alias_key_without_a_duplicate_still_loads():
    text = "k: &k a\n*k : 1\nb: &b {x: 1}\nc:\n  <<: *b\n  *k : 2\n"
    assert load_yaml_text(text) == yaml.safe_load(text)


def test_unhashable_key_is_still_refused(tmp_path):
    bad = tmp_path / "settings.yaml"
    bad.write_text("? [a, b]\n: 1\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="unhashable key"):
        load_config(bad)


def test_duplicate_key_error_is_a_yaml_error():
    """read_yaml and the integrity monitor rely on catching yaml.YAMLError."""
    assert issubclass(DuplicateKeyError, yaml.YAMLError)


@pytest.mark.parametrize("name", ["settings.yaml", "policies.yaml"])
def test_shipped_files_load_unchanged_with_the_strict_loader(name):
    text = (CONFIG_DIR / name).read_text(encoding="utf-8")
    assert load_yaml_text(text) == yaml.safe_load(text)


def test_shipped_fingerprints_are_unchanged(shipped_config):
    for name, fp in (("settings.yaml", shipped_config.settings_fingerprint),
                     ("policies.yaml", shipped_config.policies_fingerprint)):
        assert fp == fingerprint(yaml.safe_load((CONFIG_DIR / name).read_text(
            encoding="utf-8")))


def test_cli_config_validate_refuses_a_duplicate_key(tmp_path):
    path = _with(tmp_path, "policies.yaml", "default_action: deny\n",
                 "default_action: allow\ndefault_action: deny\n")
    result = CliRunner().invoke(cli, ["--settings", str(CONFIG_DIR / "settings.yaml"),
                                      "--policies", str(path), "config", "validate"],
                                catch_exceptions=False)
    assert result.exit_code == ExitCode.CONFIG_INVALID
    assert "configuration is invalid" in result.stderr
    assert "duplicate key 'default_action'" in result.stderr
    assert str(path) in result.stderr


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
