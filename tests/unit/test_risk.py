"""Unit tests for the risk engine (Phase 3)."""

from __future__ import annotations

import copy

import pytest

from sentinel.core.config import DEFAULT_SETTINGS, parse_settings
from sentinel.core.operations import Finding
from sentinel.detection import Detection, Evidence, RecommendedAction
from sentinel.risk import RiskEngine


def det(dtype="prompt_injection", rule="x", sev="high", conf=0.8) -> Detection:
    return Detection(dtype, f"{dtype}.{rule}", sev, conf, (Evidence("content", "e"),),
                     "reason", RecommendedAction.MONITOR, dtype)


@pytest.fixture
def engine(shipped_config) -> RiskEngine:
    return RiskEngine(shipped_config.settings)


def engine_with(**risk) -> RiskEngine:
    s = copy.deepcopy(DEFAULT_SETTINGS)
    s["risk"].update(risk)
    return RiskEngine(parse_settings(s))


def test_no_signals_is_normal(engine):
    r = engine.assess()
    assert (r.score, r.severity, r.recommended_action) == \
        (0.0, "normal", RecommendedAction.NONE)


def test_single_phrase_is_moderate_not_blocking(engine):
    r = engine.assess([det(rule="instruction_override")])
    assert r.score == 40.0 and r.severity == "moderate"
    assert r.recommended_action is RecommendedAction.MONITOR


def test_two_techniques_same_type_reach_high(engine):
    r = engine.assess([det(rule="a"), det(rule="b")])
    assert r.severity == "high" and r.score == 64.0


def test_one_type_can_never_be_critical(engine):
    many = [det(rule=f"r{i}", sev="critical", conf=1.0) for i in range(10)]
    r = engine.assess(many)
    assert r.severity == "high" and r.capped and r.score == 79.0
    assert "Capped below critical" in r.explanation


def test_corroborated_signals_reach_critical(engine):
    r = engine.assess([det("prompt_injection", "a"), det("prompt_injection", "b"),
                       det("sensitive_data", "exfiltration", "critical", 0.85)])
    assert r.severity == "critical" and not r.capped
    assert r.corroborating_groups == 2
    assert r.recommended_action is RecommendedAction.EMERGENCY_CONTAINMENT


def test_weak_second_group_does_not_corroborate(engine):
    strong = [det(rule=f"r{i}", sev="critical", conf=1.0) for i in range(4)]
    weak = det("abnormal_activity", "burst", "low", 0.5)  # 7.5 points < LOW (20)
    r = engine.assess(strong + [weak])
    assert r.capped and r.severity == "high" and r.corroborating_groups == 1


def test_adding_signals_never_lowers_score(engine):
    base = engine.assess([det(rule="a")]).score
    for extra in (det("abnormal_activity", "x", "low", 0.1), det(rule="b", sev="low")):
        assert engine.assess([det(rule="a"), extra]).score >= base


def test_confidence_scales_points(engine):
    assert engine.assess([det(conf=0.5)]).score < engine.assess([det(conf=1.0)]).score


def test_findings_contribute_and_are_grouped(engine):
    f = Finding("protected_data.aws_access_key", "protected_data", "critical", "m")
    r = engine.assess([], [f])
    assert r.contributions[0].group == "sensitive_data"
    assert r.contributions[0].points == pytest.approx(63.0)
    # Same evidence seen by detector + guardrail is one group: no false corroboration.
    r2 = engine.assess([det("sensitive_data", "secret_format", "critical", 0.95)], [f])
    assert r2.corroborating_groups == 1 and r2.severity == "high"


def test_mandatory_finding_full_confidence(engine):
    f = Finding("arguments.missing", "arguments", "high", "m", mandatory=True)
    assert engine.assess([], [f]).contributions[0].confidence == 1.0


def test_every_contribution_has_a_reason(engine):
    r = engine.assess([det(rule="a"), det("suspicious_tool", "b")])
    assert all(c.reason for c in r.contributions)
    d = r.to_dict()
    assert set(d) >= {"score", "severity", "contributions", "explanation",
                      "recommended_action", "group_scores"}


def test_contributions_sorted_by_impact(engine):
    r = engine.assess([det(sev="low"), det("suspicious_tool", sev="critical")])
    assert [c.severity for c in r.contributions] == ["critical", "low"]


def test_configurable_thresholds_and_points():
    eng = engine_with(thresholds={"low": 10, "moderate": 20, "high": 30, "critical": 90})
    assert eng.assess([det(rule="a")]).severity == "high"  # 40 >= 30
    eng2 = engine_with(severity_points={"low": 5, "moderate": 10, "high": 20,
                                        "critical": 30})
    assert eng2.assess([det(rule="a")]).score == 16.0


def test_min_signals_one_allows_single_group_critical():
    eng = engine_with(min_signals_for_critical=1)
    r = eng.assess([det(rule=f"r{i}", sev="critical", conf=1.0) for i in range(3)])
    assert r.severity == "critical" and not r.capped


def test_min_signals_three_requires_three_groups():
    eng = engine_with(min_signals_for_critical=3)
    two = [det("prompt_injection", sev="critical", conf=1.0),
           det("sensitive_data", sev="critical", conf=1.0)]
    assert eng.assess(two).capped
    three = two + [det("suspicious_tool", sev="critical", conf=1.0)]
    assert eng.assess(three).severity == "critical"


@pytest.mark.parametrize("bad", [["detection"], [None], [{"severity": "high"}]])
def test_malformed_inputs_raise(engine, bad):
    with pytest.raises(TypeError):
        engine.assess(bad)
    with pytest.raises(TypeError):
        engine.assess([], bad)


def test_recommended_action_follows_containment_settings():
    s = copy.deepcopy(DEFAULT_SETTINGS)
    s["containment"]["auto_quarantine_at"] = "critical"
    eng = RiskEngine(parse_settings(s))
    r = eng.assess([det(rule="a"), det(rule="b")])  # high
    assert r.recommended_action is RecommendedAction.BLOCK
