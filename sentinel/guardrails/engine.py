"""The guardrail engine: runs deterministic validators on an operation.

The guardrail engine **inspects and reports**; it never allows or blocks.
Its findings go to the policy engine, which makes the final decision.

What is checked, per operation kind:

=================  ==========================================================
INPUT              content is a string within ``max_content_chars``
OUTPUT             same, plus protected-data scan
TOOL_RESULT        same as OUTPUT
TOOL_CALL          tool name format; argument structure/size/depth; argument
                   schema (if configured); protected data in arguments; every
                   URL in arguments and the explicit destination (if any)
                   checked against the agent's allowed destinations
EXTERNAL_ACTION    as TOOL_CALL, and an explicit destination is required
=================  ==========================================================
"""

from __future__ import annotations

from sentinel.core.config import SentinelConfig
from sentinel.core.models import TOOL_NAME_PATTERN
from sentinel.core.operations import Finding, Operation, OperationKind
from sentinel.guardrails.arguments import iter_strings, validate_schema, validate_structure
from sentinel.guardrails.content import ProtectedDataScanner
from sentinel.guardrails.destinations import check_destination, check_text_urls


class GuardrailEngine:
    """Deterministic validators driven by the (immutable) configuration."""

    def __init__(self, config: SentinelConfig) -> None:
        self._config = config
        self._scanner = ProtectedDataScanner(config.policies.protected_data_patterns)

    def allowed_destinations(self, agent_id: str) -> tuple[str, ...] | None:
        """Allow-list for an agent; ``None`` means unrestricted.

        Undeclared agents are unrestricted only if ``default_action: allow``;
        with the default ``deny`` they get an empty allow-list.
        """
        policies = self._config.policies
        agent = policies.agents.get(agent_id)
        if agent is not None:
            return agent.allowed_destinations
        return None if policies.default_action == "allow" else ()

    # ------------------------------------------------------------------ #
    def inspect(self, op: Operation) -> list[Finding]:
        """Return all findings for ``op``. Never raises for bad *input* data;
        malformed input becomes a mandatory finding."""
        if op.kind in (OperationKind.INPUT, OperationKind.OUTPUT, OperationKind.TOOL_RESULT):
            return self._inspect_content(op)
        return self._inspect_action(op)

    def _inspect_content(self, op: Operation) -> list[Finding]:
        limit = self._config.settings.enforcement.max_content_chars
        if not isinstance(op.content, str):
            return [Finding("content.invalid_type", "content", "high",
                            f"content must be a string, got {type(op.content).__name__}",
                            "content", mandatory=True)]
        if len(op.content) > limit:
            return [Finding("content.too_large", "content", "high",
                            f"content is {len(op.content)} characters (limit {limit})",
                            "content", mandatory=True)]
        if op.kind is OperationKind.INPUT:
            return []  # input threat detection (prompt injection) arrives in Phase 3
        return self._scanner.scan(op.content, "content")

    def _inspect_action(self, op: Operation) -> list[Finding]:
        enf = self._config.settings.enforcement
        name = op.tool_name
        if not isinstance(name, str) or not TOOL_NAME_PATTERN.fullmatch(name):
            return [Finding("tool.invalid_name", "tool", "high",
                            f"invalid tool name {name!r}", "tool_name", mandatory=True)]

        findings = validate_structure(op.arguments, max_bytes=enf.max_argument_bytes,
                                      max_depth=enf.max_argument_depth)
        if findings:
            return findings  # cannot safely inspect malformed arguments further

        schema = self._config.policies.tools.get(name)
        if schema is not None:
            findings.extend(validate_schema(op.arguments, schema))

        allowed = self.allowed_destinations(op.agent_id)
        for location, text in iter_strings(op.arguments):
            findings.extend(self._scanner.scan(text, location))
            findings.extend(check_text_urls(text, allowed, location))

        if op.destination is not None:
            if not isinstance(op.destination, str):
                findings.append(Finding("destination.invalid", "destination", "high",
                                        "destination must be a string", "destination",
                                        mandatory=True))
            else:
                findings.extend(check_destination(op.destination, allowed, "destination"))
        elif op.kind is OperationKind.EXTERNAL_ACTION:
            findings.append(Finding("destination.missing", "destination", "high",
                                    "external actions require a destination",
                                    "destination", mandatory=True))
        return findings
