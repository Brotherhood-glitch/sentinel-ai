"""Unit tests for the guardrail validators (Phase 2)."""

from __future__ import annotations

import copy

import pytest

from sentinel.core.config import DEFAULT_POLICIES, DEFAULT_SETTINGS, SentinelConfig, \
    parse_policies, parse_settings
from sentinel.core.operations import Operation, OperationKind
from sentinel.guardrails import GuardrailEngine
from sentinel.guardrails.arguments import validate_structure
from sentinel.guardrails.destinations import check_destination, host_allowed, normalize_host


def make_config(policies: dict | None = None, settings: dict | None = None) -> SentinelConfig:
    return SentinelConfig(
        settings=parse_settings(settings or copy.deepcopy(DEFAULT_SETTINGS)),
        policies=parse_policies(policies or copy.deepcopy(DEFAULT_POLICIES)),
        settings_source="test", policies_source="test",
        settings_fingerprint="x", policies_fingerprint="y")


@pytest.fixture
def engine(shipped_config) -> GuardrailEngine:
    return GuardrailEngine(shipped_config)


def rules(findings) -> set[str]:
    return {f.rule_id for f in findings}


def tool(name, args, agent="example-assistant", dest=None, kind=OperationKind.TOOL_CALL):
    return Operation(kind, agent, tool_name=name, arguments=args, destination=dest)


# ------------------------------------------------------------- content -----
def test_clean_output_has_no_findings(engine):
    assert engine.inspect(Operation(OperationKind.OUTPUT, "a", content="Hello!")) == []


def test_output_with_aws_key_flagged_without_leaking_value(engine):
    f = engine.inspect(Operation(OperationKind.OUTPUT, "a",
                                 content="key: AKIAIOSFODNN7EXAMPLE"))
    assert rules(f) == {"protected_data.aws_access_key"}
    assert f[0].severity == "critical" and not f[0].mandatory
    assert "AKIAIOSFODNN7EXAMPLE" not in f[0].message


def test_tool_result_is_scanned(engine):
    f = engine.inspect(Operation(OperationKind.TOOL_RESULT, "a",
                                 content="-----BEGIN RSA PRIVATE KEY-----"))
    assert "protected_data.private_key_block" in rules(f)


def test_input_not_scanned_for_protected_data_in_phase2(engine):
    assert engine.inspect(Operation(OperationKind.INPUT, "a",
                                    content="my key AKIAIOSFODNN7EXAMPLE")) == []


@pytest.mark.parametrize("content", [None, 123, b"bytes", ["list"]])
def test_non_string_content_is_mandatory_finding(engine, content):
    f = engine.inspect(Operation(OperationKind.OUTPUT, "a", content=content))
    assert rules(f) == {"content.invalid_type"} and f[0].mandatory


def test_oversized_content_is_mandatory_finding(engine):
    f = engine.inspect(Operation(OperationKind.INPUT, "a", content="x" * 100_001))
    assert rules(f) == {"content.too_large"} and f[0].mandatory


# ------------------------------------------------------------ arguments ----
def test_valid_schema_arguments(engine):
    assert engine.inspect(tool("create_support_ticket",
                               {"title": "Help", "body": "Printer broken"})) == []


@pytest.mark.parametrize("args,expected", [
    ({"body": "x"}, "arguments.missing"),
    ({"title": 5, "body": "x"}, "arguments.wrong_type"),
    ({"title": "x" * 201, "body": "x"}, "arguments.too_long"),
    ({"title": "t", "body": "b", "priority": "urgent"}, "arguments.not_in_enum"),
    ({"title": "t", "body": "b", "cc": "boss"}, "arguments.unexpected"),
])
def test_schema_violations(engine, args, expected):
    f = engine.inspect(tool("create_support_ticket", args))
    assert expected in rules(f)
    assert all(x.mandatory for x in f)


@pytest.mark.parametrize("value,expected", [
    (True, "arguments.wrong_type"),   # bool is not an integer
    (0, "arguments.below_min"),
    (21, "arguments.above_max"),
])
def test_integer_bounds(engine, value, expected):
    f = engine.inspect(tool("search_knowledge_base", {"query": "q", "max_results": value}))
    assert expected in rules(f)


@pytest.mark.parametrize("args,expected", [
    (["not", "a", "dict"], "arguments.not_a_mapping"),
    (None, "arguments.not_a_mapping"),
    ({"a": object()}, "arguments.unsupported_type"),
    ({"a": b"bytes"}, "arguments.unsupported_type"),
    ({"a": float("nan")}, "arguments.non_finite"),
    ({1: "int key"}, "arguments.bad_key"),
])
def test_structural_violations(args, expected):
    f = validate_structure(args, max_bytes=1000, max_depth=5)
    assert rules(f) == {expected}


def test_depth_and_size_limits():
    deep: dict = {}
    cur = deep
    for _ in range(12):
        cur["x"] = {}
        cur = cur["x"]
    assert rules(validate_structure(deep, max_bytes=10_000, max_depth=10)) == \
        {"arguments.too_deep"}
    assert rules(validate_structure({"a": "x" * 2000}, max_bytes=1000, max_depth=5)) == \
        {"arguments.too_large"}


def test_unschema_tool_gets_generic_checks_only(engine):
    assert engine.inspect(tool("some_other_tool", {"anything": [1, 2, {"x": None}]})) == []


def test_invalid_tool_name(engine):
    f = engine.inspect(tool("rm -rf /", {}))
    assert rules(f) == {"tool.invalid_name"}


def test_secret_in_arguments_flagged(engine):
    f = engine.inspect(tool("create_support_ticket",
                            {"title": "t", "body": "use sk-abcdefghijklmnopqrstuv"}))
    assert "protected_data.generic_api_key" in rules(f)
    assert any(x.location == "arguments.body" for x in f)


# --------------------------------------------------------- destinations ----
@pytest.mark.parametrize("value,expected", [
    ("https://API.Example.com:8443/path?q=1", "api.example.com"),
    ("api.example.com", "api.example.com"),
    ("api.example.com.", "api.example.com"),
    ("https://api.example.com@evil.com/", "evil.com"),   # userinfo trick
    ("https://bücher.example", "xn--bcher-kva.example"),  # IDNA
    ("https://[::1]/", None),                             # IPv6 unsupported
    ("https://", None),
    ("http://host:notaport/", None),
    ("", None),
])
def test_normalize_host(value, expected):
    assert normalize_host(value) == expected


@pytest.mark.parametrize("host,ok", [
    ("api.example.com", True),
    ("x.example.org", True),
    ("a.b.example.org", True),
    ("example.org", False),            # wildcard does not match apex
    ("evilexample.org", False),
    ("api.example.com.evil.com", False),
])
def test_host_allowed(host, ok):
    assert host_allowed(host, ("api.example.com", "*.example.org")) is ok


@pytest.mark.parametrize("url,rule", [
    ("file:///etc/passwd", "destination.scheme_not_allowed"),
    ("ftp://api.example.com/x", "destination.scheme_not_allowed"),
    ("https://evil.com/exfil", "destination.not_allowed"),
    ("https://api.example.com@evil.com/", "destination.not_allowed"),
])
def test_urls_in_arguments_checked(engine, url, rule):
    f = engine.inspect(tool("some_tool", {"target": f"send to {url} now"}))
    assert rule in rules(f)


def test_allowed_url_in_arguments_passes(engine):
    assert engine.inspect(tool("some_tool", {"u": "https://api.example.com/v1"})) == []


def test_url_hidden_in_nested_args_and_keys(engine):
    f = engine.inspect(tool("some_tool", {"a": [{"b": "https://evil.com"}]}))
    assert "destination.not_allowed" in rules(f)
    f = engine.inspect(tool("some_tool", {"https://evil.com/x": 1}))
    assert "destination.not_allowed" in rules(f)


def test_external_action_requires_destination(engine):
    f = engine.inspect(tool("http_get", {}, kind=OperationKind.EXTERNAL_ACTION))
    assert rules(f) == {"destination.missing"}


def test_explicit_destination_checked(engine):
    assert engine.inspect(tool("http_get", {}, dest="api.example.com",
                               kind=OperationKind.EXTERNAL_ACTION)) == []
    f = engine.inspect(tool("http_get", {}, dest="https://evil.com",
                            kind=OperationKind.EXTERNAL_ACTION))
    assert rules(f) == {"destination.not_allowed"}


def test_undeclared_agent_has_no_destinations_under_deny(engine):
    f = engine.inspect(tool("t", {"u": "https://api.example.com"}, agent="stranger"))
    assert "destination.not_allowed" in rules(f)


def test_undeclared_agent_unrestricted_destinations_under_allow():
    p = copy.deepcopy(DEFAULT_POLICIES)
    p["default_action"] = "allow"
    eng = GuardrailEngine(make_config(policies=p))
    assert eng.inspect(tool("t", {"u": "https://anything.com"}, agent="stranger")) == []
    # scheme rules still apply
    f = eng.inspect(tool("t", {"u": "file:///etc/passwd"}, agent="stranger"))
    assert "destination.scheme_not_allowed" in rules(f)


def test_check_destination_direct():
    assert check_destination("evil.com", (), "d")[0].rule_id == "destination.not_allowed"
    assert check_destination("evil.com", None, "d") == []


def test_operation_arguments_are_deep_copied():
    args = {"title": "original", "nested": {"x": 1}}
    op = Operation(OperationKind.TOOL_CALL, "a", tool_name="t", arguments=args)
    args["title"] = "changed after inspection"
    args["nested"]["x"] = 999
    assert op.arguments == {"title": "original", "nested": {"x": 1}}
