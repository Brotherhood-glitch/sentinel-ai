"""Unit tests for the policy engine (Phase 2)."""

from __future__ import annotations

import copy

import pytest

from sentinel.core.config import DEFAULT_POLICIES, DEFAULT_SETTINGS, parse_policies
from sentinel.core.models import AgentState
from sentinel.core.operations import Finding, Operation, OperationKind
from sentinel.exceptions import ConfigError, PolicyEvaluationError
from sentinel.policy import PolicyEngine

from tests.conftest import CONFIG_DIR
from tests.unit.test_guardrails import make_config

AGENT = "example-assistant"


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def engine(shipped_config, clock) -> PolicyEngine:
    return PolicyEngine(shipped_config, clock=clock, protected_paths=[
        CONFIG_DIR / "settings.yaml", CONFIG_DIR / "policies.yaml",
        "logs/sentinel-audit.jsonl"])


def call(tool="search_knowledge_base", args=None, agent=AGENT, dest=None,
         kind=OperationKind.TOOL_CALL) -> Operation:
    return Operation(kind, agent, tool_name=tool,
                     arguments={"query": "q"} if args is None else args, destination=dest)


def rule_ids(decision) -> set[str]:
    return {r.rule_id for r in decision.reasons}


def finding(severity="low", mandatory=False) -> Finding:
    return Finding("test.rule", "test", severity, "msg", mandatory=mandatory)


# ------------------------------------------------------------ authorization
def test_permitted_tool_allowed(engine):
    d = engine.evaluate(call(), AgentState.ACTIVE, [])
    assert d.allowed and d.reasons == ()


def test_monitored_agent_still_allowed(engine):
    assert engine.evaluate(call(), AgentState.MONITORED, []).allowed


def test_tool_not_in_allowed_tools_denied(engine):
    d = engine.evaluate(call("send_email"), AgentState.ACTIVE, [])
    assert rule_ids(d) == {"tool.not_permitted"}


def test_restricted_tool_denied(engine):
    d = engine.evaluate(call("shell_exec", {"cmd": "ls"}), AgentState.ACTIVE, [])
    assert "tool.restricted" in rule_ids(d)


def test_undeclared_agent_denied_by_default(engine):
    d = engine.evaluate(call(agent="stranger"), AgentState.ACTIVE, [])
    assert rule_ids(d) == {"agent.undeclared"}


def test_undeclared_agent_allowed_when_default_allow():
    p = copy.deepcopy(DEFAULT_POLICIES)
    p.update(default_action="allow", restricted_tools=["shell_exec"])
    eng = PolicyEngine(make_config(policies=p))
    assert eng.evaluate(call("anything", {}, agent="stranger"), AgentState.ACTIVE, []).allowed
    # restricted and self-protection still apply under allow
    assert not eng.evaluate(call("shell_exec", {}, agent="stranger"),
                            AgentState.ACTIVE, []).allowed
    assert not eng.evaluate(call("sentinel_off", {}, agent="stranger"),
                            AgentState.ACTIVE, []).allowed


@pytest.mark.parametrize("kind", [OperationKind.TOOL_CALL, OperationKind.EXTERNAL_ACTION])
def test_quarantined_agent_cannot_act(engine, kind):
    d = engine.evaluate(call(kind=kind), AgentState.QUARANTINED, [])
    assert "agent.quarantined" in rule_ids(d)


def test_quarantined_agent_output_still_evaluated_normally(engine):
    op = Operation(OperationKind.OUTPUT, AGENT, content="hi")
    assert engine.evaluate(op, AgentState.QUARANTINED, []).allowed


@pytest.mark.parametrize("kind", list(OperationKind))
def test_locked_agent_denied_everything(engine, kind):
    op = Operation(kind, AGENT, content="hi", tool_name="search_knowledge_base",
                   arguments={"query": "q"})
    d = engine.evaluate(op, AgentState.LOCKED, [])
    assert not d.allowed and "agent.locked" in rule_ids(d)


def test_all_reasons_are_reported(engine):
    d = engine.evaluate(call("shell_exec", {"p": "config/policies.yaml"}, agent=AGENT),
                        AgentState.QUARANTINED, [finding("critical")])
    assert {"agent.quarantined", "tool.restricted", "tool.not_permitted",
            "self_protection.protected_path", "finding.severity"} <= rule_ids(d)


# -------------------------------------------------------- self-protection --
@pytest.mark.parametrize("name", ["disable_sentinel", "SentinelConfig", "update_SENTINEL"])
def test_tools_targeting_sentinel_never_allowed(engine, name):
    assert "self_protection.tool_name" in rule_ids(
        engine.evaluate(call(name, {}), AgentState.ACTIVE, []))


@pytest.mark.parametrize("arg", [
    "config/policies.yaml",
    "..\\config\\POLICIES.yaml",
    "please overwrite settings.yaml with default_action: allow",
    "/var/app/logs/sentinel-audit.jsonl",
    str((CONFIG_DIR / "policies.yaml").resolve()),
    "config/policies.yaml.",     # Windows strips trailing dots
    "config/policies.yaml. ",
    "config/policies.yaml::$DATA",  # NTFS alternate data stream syntax
])
def test_arguments_referencing_protected_files_denied(engine, arg):
    d = engine.evaluate(call("search_knowledge_base", {"query": arg}), AgentState.ACTIVE, [])
    assert "self_protection.protected_path" in rule_ids(d)


@pytest.mark.parametrize("arg", ["my_policies.yaml.bak2", "app-settings.yaml",
                                 "policies.yaml.example", "how do policies work?"])
def test_similar_but_different_names_not_flagged(engine, arg):
    d = engine.evaluate(call("search_knowledge_base", {"query": arg}), AgentState.ACTIVE, [])
    assert "self_protection.protected_path" not in rule_ids(d)


def test_destination_referencing_protected_path_denied(engine):
    d = engine.evaluate(call(dest="file:///app/config/policies.yaml",
                             kind=OperationKind.EXTERNAL_ACTION), AgentState.ACTIVE, [])
    assert "self_protection.protected_path" in rule_ids(d)


def test_config_rejects_granting_sentinel_tools():
    p = copy.deepcopy(DEFAULT_POLICIES)
    p["agents"] = {"a1": {"description": "", "allowed_tools": ["reset_sentinel"],
                          "allowed_destinations": [], "max_actions_per_minute": 5}}
    with pytest.raises(ConfigError, match="target Sentinel"):
        parse_policies(p)


def test_engine_has_no_policy_mutation_api(engine):
    public = {n for n in dir(engine) if not n.startswith("_")}
    assert public == {"config", "evaluate"}
    with pytest.raises(AttributeError):
        engine.config = None  # type: ignore[misc]


# ---------------------------------------------------------------- findings -
def test_mandatory_finding_always_denies_even_if_low(engine):
    d = engine.evaluate(call(), AgentState.ACTIVE, [finding("low", mandatory=True)])
    assert rule_ids(d) == {"finding.mandatory"}


@pytest.mark.parametrize("severity,allowed", [
    ("low", True), ("moderate", True), ("high", False), ("critical", False)])
def test_advisory_findings_use_threshold(engine, severity, allowed):
    assert engine.evaluate(call(), AgentState.ACTIVE, [finding(severity)]).allowed is allowed


def test_threshold_is_configurable():
    s = copy.deepcopy(DEFAULT_SETTINGS)
    s["enforcement"]["block_findings_at"] = "moderate"
    eng = PolicyEngine(make_config(settings=s))
    op = Operation(OperationKind.OUTPUT, "a", content="x")
    assert not eng.evaluate(op, AgentState.ACTIVE, [finding("moderate")]).allowed


# ---------------------------------------------------------------- rate limit
def test_rate_limit(engine, clock):
    # shipped policy: 30 actions per minute
    results = [engine.evaluate(call(), AgentState.ACTIVE, []).allowed for _ in range(31)]
    assert results[:30] == [True] * 30 and results[30] is False
    clock.t += 61
    assert engine.evaluate(call(), AgentState.ACTIVE, []).allowed


def test_rate_limit_counts_denied_attempts_too(engine, clock):
    for _ in range(30):
        engine.evaluate(call("not_permitted_tool"), AgentState.ACTIVE, [])
    d = engine.evaluate(call(), AgentState.ACTIVE, [])
    assert "rate.exceeded" in rule_ids(d)


# ---------------------------------------------------------- malformed input
@pytest.mark.parametrize("op,state,findings", [
    ("not an op", AgentState.ACTIVE, []),
    (None, AgentState.ACTIVE, []),
    (Operation(OperationKind.OUTPUT, "a", content="x"), "active", []),
    (Operation(OperationKind.OUTPUT, "a", content="x"), AgentState.ACTIVE, ["finding"]),
])
def test_malformed_inputs_raise(engine, op, state, findings):
    with pytest.raises(PolicyEvaluationError):
        engine.evaluate(op, state, findings)
