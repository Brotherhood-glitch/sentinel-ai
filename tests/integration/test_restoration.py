"""Phase 6: restoring containment when moving to a new audit log.

Scenario: the old log is damaged, Sentinel refuses to start on it, the
operator moves to a new log. Previously contained agents - including ones
whose containment was recorded only in the DAMAGED part - must not silently
become trusted.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from sentinel import Sentinel
from sentinel.audit.logger import AuditLogger
from sentinel.cli.audit_view import open_audit_view
from sentinel.cli.restoration import build_plan, python_snippet, unverified_agent_ids
from sentinel.core.config import load_config
from sentinel.core.models import AgentState
from sentinel.exceptions import AuditIntegrityError, RecoveryDeniedError
from sentinel.recovery import generate_recovery_keypair
from tests.conftest import CONFIG_DIR, operator_token
from tests.integration.test_cli import AGENT, CFG, build_log, run, tamper


@pytest.fixture
def cfg():
    return load_config(CONFIG_DIR / "settings.yaml", CONFIG_DIR / "policies.yaml")


def plan_for(cfg, path: Path):
    return {e.agent_id: e for e in build_plan(open_audit_view(cfg, str(path)),
                                              cfg.policies.agents)}


# ===================================================== intact old log =======
def test_intact_log_plan_restores_verified_containment(cfg, tmp_path):
    old = tmp_path / "old.jsonl"
    build_log(old)
    plan = plan_for(cfg, old)
    assert plan[AGENT].action == "emergency" and plan[AGENT].verified_state == "locked"
    assert plan["helper-bot"].action == "quarantine"
    assert set(plan) == {AGENT, "helper-bot"}


def test_intact_log_with_no_containment_gives_empty_plan(cfg, tmp_path):
    old = tmp_path / "old.jsonl"
    with Sentinel(CONFIG_DIR / "settings.yaml", CONFIG_DIR / "policies.yaml",
                  audit=AuditLogger(old)) as s:
        s.check_tool_call(AGENT, "search_knowledge_base", {"query": "x"})
    assert plan_for(cfg, old) == {}
    r = run(*CFG, "--audit-log", str(old), "restoration-plan")
    assert r.exit_code == 0 and "No agent needs to be contained again" in r.output


def test_monitored_agent_is_quarantined_again(cfg, tmp_path):
    private, public = generate_recovery_keypair()
    old = tmp_path / "old.jsonl"
    with Sentinel(CONFIG_DIR / "settings.yaml", CONFIG_DIR / "policies.yaml",
                  audit=AuditLogger(old), recovery_public_key=public) as s:
        s.quarantine(AGENT, "incident")
        s.recover(AGENT, operator_token(private, AGENT, operator="ops", reason="reviewed"))
        assert s.agent_state(AGENT) is AgentState.MONITORED
    e = plan_for(cfg, old)[AGENT]
    assert e.action == "quarantine" and "MONITORED" in e.basis


# ===================================================== damaged old log ======
def test_damaged_log_plan_contains_everything_unknown(cfg, tmp_path):
    old = tmp_path / "old.jsonl"
    build_log(old)
    tamper(old)            # damages helper-bot's quarantine record (seq 9)
    view = open_audit_view(cfg, str(old))
    assert not view.ok
    # helper-bot's quarantine is ONLY in the unverified part:
    assert view.agents()["helper-bot"].state is AgentState.ACTIVE
    assert "helper-bot" in unverified_agent_ids(view)
    plan = plan_for(cfg, old)
    assert plan[AGENT].action == "emergency"                       # verified LOCKED
    assert plan["helper-bot"].action == "quarantine"
    assert "UNVERIFIED" in plan["helper-bot"].basis
    assert set(cfg.policies.agents) <= set(plan)                    # declared agents too


def test_agents_only_in_unverified_part_are_found(cfg, tmp_path):
    old = tmp_path / "old.jsonl"
    build_log(old)
    with old.open("a", encoding="utf-8") as fh:                     # forged/garbled tail
        fh.write(json.dumps({"seq": 999, "agent_id": "late-agent", "hash": "x"}) + "\n")
        fh.write('garbage {"agent_id": "half-written-agent", "event_type": \n')
        fh.write('{"agent_id": "evil\\u0007bell"}\n')                # non-printable: ignored
    plan = plan_for(cfg, old)
    assert {"late-agent", "half-written-agent"} <= set(plan)
    assert not any("\x07" in a for a in plan)


def test_cli_restoration_plan_is_read_only_and_exits_4(tmp_path):
    old = tmp_path / "old.jsonl"
    build_log(old)
    tamper(old)
    before = old.read_bytes()
    anchor_before = (tmp_path / "old.jsonl.anchor").read_bytes()
    r = run(*CFG, "--audit-log", str(old), "restoration-plan")
    assert r.exit_code == 4
    assert "DAMAGED" in r.output and "helper-bot" in r.output and "emergency" in r.output
    assert "s.quarantine" in r.output and "recovery sign" in r.output
    assert old.read_bytes() == before
    assert (tmp_path / "old.jsonl.anchor").read_bytes() == anchor_before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["old.jsonl", "old.jsonl.anchor"]
    j = run(*CFG, "--audit-log", str(old), "restoration-plan", "--json")
    data = json.loads(j.stdout)
    assert j.exit_code == 4 and data["verified"] is False
    assert {e["agent_id"] for e in data["plan"]} >= {AGENT, "helper-bot"}
    assert str(tmp_path) not in j.stdout          # only the file name, not the path


def test_snippet_quotes_hostile_agent_ids_safely(cfg):
    from sentinel.cli.restoration import PlanEntry
    hostile = 'x"); import os; os.system("echo pwned"); ("'
    code = python_snippet([PlanEntry(hostile, "quarantine", "test", None)], "old.jsonl")
    compile(code, "<snippet>", "exec")              # still valid Python
    plan_line = [line for line in code.splitlines() if "pwned" in line]
    assert plan_line == [f"    ({hostile!r}, 'quarantine'),"]


# ============================================ the whole restoration flow ====
def test_end_to_end_move_to_new_log_keeps_agents_contained(cfg, tmp_path, monkeypatch):
    private, public = generate_recovery_keypair()
    old = tmp_path / "old.jsonl"
    build_log(old)
    tamper(old)

    # 1. Sentinel refuses to start on the damaged log - no bypass.
    with pytest.raises(AuditIntegrityError):
        Sentinel(CONFIG_DIR / "settings.yaml", CONFIG_DIR / "policies.yaml",
                 audit=AuditLogger(old))

    # 2. Plan from the old log; apply its snippet against a NEW log.
    plan = build_plan(open_audit_view(cfg, str(old)), cfg.policies.agents)
    new = tmp_path / "new.jsonl"
    raw = yaml.safe_load((CONFIG_DIR / "settings.yaml").read_text())
    raw["audit"]["path"] = str(new)
    settings = tmp_path / "settings.yaml"
    settings.write_text(yaml.safe_dump(raw))
    code = python_snippet(plan, old.name).replace(
        '"config/settings.yaml"', repr(str(settings))).replace(
        '"config/policies.yaml"', repr(str(CONFIG_DIR / "policies.yaml")))
    exec(compile(code, "<snippet>", "exec"), {"__name__": "snippet"})  # noqa: S102

    # 3. Restart on the new log: containment survives (audit replay), nothing is ACTIVE.
    with Sentinel(settings, CONFIG_DIR / "policies.yaml", recovery_public_key=public) as s:
        s.register_agent("helper-bot")      # undeclared: the app registers it; the
        for e in plan:                      # replayed containment is restored on registration
            assert s.agent_state(e.agent_id) is not AgentState.ACTIVE, e.agent_id
        assert s.agent_state(AGENT) is AgentState.LOCKED
        assert s.agent_state("helper-bot") is AgentState.QUARANTINED
        assert s.check_tool_call("helper-bot", "search_knowledge_base", {"query": "x"}).blocked
        # 4. Release only with an operator-signed token.
        with pytest.raises(RecoveryDeniedError):
            s.recover("helper-bot", "not-a-token")
        s.recover("helper-bot", operator_token(private, "helper-bot",
                                               operator="ops", reason="reviewed"))
        assert s.agent_state("helper-bot") is AgentState.MONITORED
    # The old, damaged log is untouched evidence.
    assert old.read_bytes().count(b"manual reviex") == 1
