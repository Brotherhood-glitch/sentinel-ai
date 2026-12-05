"""Read-only view of an audit log for the CLI.

Guarantees: never appends, never creates the file or its directory, never
"repairs" anything. Agent states and incidents are derived **only from the
verified prefix** of the chain; anything after the first integrity failure
is reported as unverified and ignored.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinel.audit.logger import AuditLogger, VerificationResult
from sentinel.core.config import SentinelConfig
from sentinel.core.operations import severity_rank as severity_rank_name
from sentinel.core.replay import AgentHistory, replay_agents

#: Event types that are always incidents.
INCIDENT_EVENTS = ("containment.applied", "recovery.denied", "recovery.completed",
                   "operation.cancelled", "security.alert")


@dataclass(frozen=True)
class AuditView:
    path: Path
    exists: bool
    algorithm: str
    verification: VerificationResult
    verified_records: tuple[dict[str, Any], ...]
    total_lines: int

    @property
    def ok(self) -> bool:
        return self.verification.ok

    @property
    def unverified_lines(self) -> int:
        return self.total_lines - len(self.verified_records)

    def agents(self) -> dict[str, AgentHistory]:
        return replay_agents(self.verified_records)

    def incidents(self, *, min_severity: str = "high", agent: str | None = None
                  ) -> list[dict[str, Any]]:
        """Incident records (verified prefix only), oldest first."""
        floor = severity_rank_name(min_severity)
        out = []
        for rec in self.verified_records:
            et = rec.get("event_type")
            if agent is not None and rec.get("agent_id") != agent:
                continue
            if et in INCIDENT_EVENTS:
                out.append(rec)
            elif et == "security.decision":
                data = rec.get("data") or {}
                sev = rec.get("severity") or data.get("severity") or "normal"
                if data.get("allowed") is False and severity_rank_name(sev) >= floor:
                    out.append(rec)
        return out


def open_audit_view(config: SentinelConfig, path_override: str | None = None) -> AuditView:
    """Open the configured (or given) audit log read-only and verify it."""
    audit = config.settings.audit
    raw = path_override if path_override is not None else audit.path
    if raw is None:
        raise ValueError("audit logging to a file is not configured (settings.audit.path)")
    path = Path(raw)
    key_text = os.environ.get(audit.hmac_key_env)
    key = key_text.encode("utf-8") if key_text else None
    # verify_on_open=False + no appends = pure reading; nothing is created.
    logger = AuditLogger(path, hmac_key=key, redact_secrets=audit.redact_secrets,
                         verify_on_open=False)
    verification = logger.verify()
    verified: list[dict[str, Any]] = []
    total = 0
    if path.exists():
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip():
                    continue
                total += 1
                if len(verified) < verification.records_checked:
                    verified.append(json.loads(line))
    return AuditView(path=path, exists=path.exists(), algorithm=logger.algorithm,
                     verification=verification, verified_records=tuple(verified),
                     total_lines=total)
