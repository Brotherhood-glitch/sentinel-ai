"""Containment restoration plan for moving to a new audit log (read-only).

When an audit log is damaged, Sentinel refuses to start on it, and the only
way forward today is a NEW log. A new log has no history, so every agent
would start ACTIVE. This module works out, from the old log, which agents
must be contained again so that no previously contained agent silently
becomes trusted:

* verified records: LOCKED -> emergency; QUARANTINED -> quarantine;
  MONITORED (released after an incident) -> quarantine, then recover with a
  signed token (recovery restores to ``monitored``).
* if the old log is DAMAGED, the state of every agent after the damage point
  is unknown: every agent seen anywhere in the old log (including the
  unverified part, parsed best-effort) and every agent declared in the
  policies -> quarantine until an operator has reviewed it.

Over-containing is the safe failure: a wrongly quarantined agent is released
with a signed recovery token; a wrongly trusted agent is not detectable.
Agent ids read from the unverified part are attacker-controllable: they are
only ever printed with ``repr()`` and never executed or interpolated.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable

from sentinel.cli.audit_view import AuditView
from sentinel.core.models import AgentState

_AGENT_ID_RE = re.compile(r'"agent_id"\s*:\s*"((?:[^"\\]|\\.){1,200})"')
_MAX_ID_LEN = 200


@dataclass(frozen=True)
class PlanEntry:
    agent_id: str
    action: str                  # "emergency" | "quarantine"
    basis: str
    verified_state: str | None   # last state in the VERIFIED records, if any

    def to_dict(self) -> dict[str, Any]:
        return {"agent_id": self.agent_id, "action": self.action, "basis": self.basis,
                "verified_state": self.verified_state}


def _valid_id(value: Any) -> bool:
    return isinstance(value, str) and 0 < len(value) <= _MAX_ID_LEN \
        and value.isprintable()


def unverified_agent_ids(view: AuditView) -> set[str]:
    """Agent ids mentioned after the verified prefix (best effort, untrusted)."""
    found: set[str] = set()
    if not view.exists or view.ok:
        return found
    skip = len(view.verified_records)
    with view.path.open("r", encoding="utf-8", errors="replace") as fh:
        seen = 0
        for line in fh:
            if not line.strip():
                continue
            seen += 1
            if seen <= skip:
                continue
            try:
                rec = json.loads(line)
                candidate = rec.get("agent_id") if isinstance(rec, dict) else None
                if _valid_id(candidate):
                    found.add(candidate)
                    continue
            except (ValueError, RecursionError):
                pass
            for m in _AGENT_ID_RE.finditer(line):
                try:
                    candidate = json.loads(f'"{m.group(1)}"')
                except ValueError:
                    continue
                if _valid_id(candidate):
                    found.add(candidate)
    return found


def build_plan(view: AuditView, declared_agents: Iterable[str]) -> list[PlanEntry]:
    """Containment to re-apply in a new audit log. Most severe first."""
    histories = view.agents()
    plan: dict[str, PlanEntry] = {}
    for agent_id, hist in histories.items():
        state = hist.state
        if state is AgentState.LOCKED:
            plan[agent_id] = PlanEntry(agent_id, "emergency",
                                       "LOCKED in the verified records", state.value)
        elif state is AgentState.QUARANTINED:
            plan[agent_id] = PlanEntry(agent_id, "quarantine",
                                       "QUARANTINED in the verified records", state.value)
        elif state is AgentState.MONITORED:
            plan[agent_id] = PlanEntry(
                agent_id, "quarantine",
                "MONITORED (released after an incident) in the verified records; "
                "quarantine, then recover with a signed token to restore MONITORED",
                state.value)
    if view.exists and not view.ok:
        unknown_basis = "audit log damaged: state after the damage point is unknown"
        tail = unverified_agent_ids(view)
        candidates = set(histories) | set(declared_agents) | tail
        for agent_id in candidates:
            if agent_id in plan:
                continue
            basis = unknown_basis + ("; mentioned in the UNVERIFIED part"
                                     if agent_id in tail else "")
            plan[agent_id] = PlanEntry(
                agent_id, "quarantine", basis,
                histories[agent_id].state.value if agent_id in histories else None)
    order = {"emergency": 0, "quarantine": 1}
    return sorted(plan.values(), key=lambda e: (order[e.action], e.agent_id))


def python_snippet(plan: list[PlanEntry], old_log_name: str) -> str:
    """Code the operator runs ONCE against the new audit log (ids via repr())."""
    rows = ",\n".join(f"    ({e.agent_id!r}, {e.action!r})" for e in plan)
    return f'''# Run ONCE with the NEW audit log configured, before the agents handle traffic.
from sentinel import Sentinel

PLAN = [
{rows},
]
REASON = {("restored containment from previous audit log " + old_log_name)!r}

with Sentinel("config/settings.yaml", "config/policies.yaml") as s:
    registered = {{a.agent_id for a in s.supervisor.list_agents()}}
    for agent_id, action in PLAN:
        if agent_id not in registered:
            s.register_agent(agent_id)
        result = (s.emergency if action == "emergency" else s.quarantine)(agent_id, REASON)
        print(agent_id, action, "OK" if result.success else f"FAILED: {{result.failures}}")
'''
