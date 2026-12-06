"""The high-level Python API: ``Sentinel``.

``Sentinel`` wires together the supervisor, interceptor, containment engine
and recovery manager with one constructor. Everything it does is also
available from the lower-level classes.

What :meth:`Sentinel.inspect` does - and does NOT do
-----------------------------------------------------
``inspect(agent_id=..., content=...)`` inspects **text/content** that flows
into or out of an AI - a user prompt
(``kind="input"``, the default) or a model response (``kind="output"``), and
returns a :class:`~sentinel.core.operations.Decision`. Content returned by a
tool is inspected with :meth:`Sentinel.inspect_tool_result`.

* It does **not** execute, block or protect any tool. Inspecting the text
  of a model response that *mentions* a tool call does not stop that tool
  from running. Tool calls must be checked with :meth:`Sentinel.check_tool_call`
  (or run through :meth:`Sentinel.execute_tool` / :meth:`Sentinel.guard_tool`)
  **before** the tool executes.
* It enforces nothing by itself: ``decision.allowed`` is a verdict your code
  must act on (e.g. not show a blocked response to the user).
* Content operations follow ``supervisor.fail_closed`` (default ``true``:
  an internal error produces ``allowed=False``). Tool calls and external
  actions always fail closed.
* Inputs and tool results can be blocked, but never trigger containment
  (they come from users / external sources). Outputs can trigger
  containment if ``containment.trigger_on`` includes ``output``.

Integration pattern for tools (pre-execution first, result separately)::

    decision = sentinel.check_tool_call(agent, "search", {"query": q})   # BEFORE
    if not decision.allowed:
        refuse(decision)                      # the tool never runs
    else:
        result = search(query=q)              # your code runs it
        after = sentinel.inspect_tool_result(agent, "search", result)    # AFTER
        if not after.allowed:
            withhold(result)                  # side effects already happened

or, preferably, let Sentinel do both and pass the inspected argument copy::

    result = sentinel.execute_tool(agent, "search", search, {"query": q})
"""

from __future__ import annotations

import os
from typing import Any, Callable, Iterable, Mapping

from sentinel.audit.logger import AuditLogger
from sentinel.containment.engine import ContainmentEngine, ContainmentResult
from sentinel.containment.integrations import ContainmentIntegration
from sentinel.core.config import SentinelConfig, load_config
from sentinel.core.models import AgentRecord, AgentState
from sentinel.core.operations import Decision, Operation, OperationKind
from sentinel.core.supervisor import Supervisor
from sentinel.interceptor.interceptor import Interceptor
from sentinel.recovery.manager import RecoveryManager, RecoveryResult

#: Content kinds accepted by :meth:`Sentinel.inspect`.
CONTENT_KINDS = {"input": OperationKind.INPUT, "output": OperationKind.OUTPUT}


class Sentinel:
    """One-object entry point to Sentinel.

    Args:
        settings_path / policies_path: configuration files. If omitted, the
            ``SENTINEL_SETTINGS_FILE`` / ``SENTINEL_POLICIES_FILE`` environment
            variables are used, then the built-in defaults.
        config: an already-loaded configuration (instead of the paths).
        audit: audit logger; default: the file in ``settings.audit.path``.
        integrations: systems to suspend/revoke access in during containment.
        recovery_public_key: base64 Ed25519 public key for recovery; default:
            the environment variable named in ``recovery.authorization_public_key_env``.
        register_declared_agents: register every agent declared in
            ``policies.yaml`` at start (default ``True``). Other agents must be
            registered with :meth:`register_agent`; unregistered agents are denied.

    Raises:
        ConfigError: invalid configuration or recovery public key.
        AuditIntegrityError: the existing audit log is damaged or tampered
            with. There is deliberately **no option to start anyway**.
    """

    def __init__(self, settings_path: str | os.PathLike[str] | None = None,
                 policies_path: str | os.PathLike[str] | None = None, *,
                 config: SentinelConfig | None = None,
                 audit: AuditLogger | None = None,
                 integrations: Iterable[ContainmentIntegration] = (),
                 recovery_public_key: str | bytes | None = None,
                 register_declared_agents: bool = True) -> None:
        if config is not None and (settings_path or policies_path):
            raise ValueError("pass either config or settings/policies paths, not both")
        self._config = config if config is not None else load_config(settings_path,
                                                                     policies_path)
        self._supervisor = Supervisor(self._config, audit=audit)
        self._supervisor.start()            # verifies the audit log; raises if damaged
        try:
            self._containment = ContainmentEngine(self._supervisor,
                                                  integrations=integrations)
            self._interceptor = Interceptor(self._supervisor, containment=self._containment)
            self._recovery = RecoveryManager(self._supervisor,
                                             public_key=recovery_public_key)
            if register_declared_agents:
                for agent_id in self._config.policies.agents:
                    self._supervisor.register_agent(agent_id)
        except BaseException:
            self._supervisor.stop()
            raise

    # ----------------------------------------------------------- lifecycle --
    def close(self) -> None:
        """Stop supervising (records ``supervisor.stopped``)."""
        self._supervisor.stop()

    def __enter__(self) -> "Sentinel":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ---------------------------------------------------------- components --
    @property
    def config(self) -> SentinelConfig:
        return self._config

    @property
    def supervisor(self) -> Supervisor:
        return self._supervisor

    @property
    def interceptor(self) -> Interceptor:
        return self._interceptor

    @property
    def containment(self) -> ContainmentEngine:
        return self._containment

    @property
    def recovery(self) -> RecoveryManager:
        return self._recovery

    # -------------------------------------------------------------- agents --
    def register_agent(self, agent_id: str, *, name: str | None = None) -> AgentRecord:
        """Register an agent. Contained agents keep their state across restarts."""
        return self._supervisor.register_agent(agent_id, name=name)

    def agent_state(self, agent_id: str) -> AgentState:
        """The state enforced for an agent: the strictest of its recorded state,
        the containment engine's hold and any interceptor fallback hold."""
        recorded = self._supervisor.get_agent(agent_id).state
        return self._interceptor._effective_state(agent_id, recorded)

    # ---------------------------------------------------------- inspection --
    def inspect(self, agent_id: str, content: Any, *, kind: str = "input") -> Decision:
        """Inspect content going into (``input``) or out of (``output``) an AI.

        Returns the :class:`Decision`; ``decision.allowed`` is the verdict.
        This does **not** check or block tool execution - use
        :meth:`check_tool_call` / :meth:`execute_tool` for that.

        Raises:
            ValueError: ``kind`` is not ``input`` or ``output``. Tool calls,
                external actions and tool results have their own methods so
                they cannot be confused with text inspection.
        """
        op_kind = CONTENT_KINDS.get(kind)
        if op_kind is None:
            raise ValueError(f"kind must be 'input' or 'output', not {kind!r}; use "
                             f"check_tool_call(), check_external_action() or "
                             f"inspect_tool_result() for tools")
        return self._interceptor.process(Operation(op_kind, agent_id, content=content))

    def check_tool_call(self, agent_id: str, tool_name: str,
                        arguments: Mapping[str, Any] | None = None, *,
                        destination: str | None = None) -> Decision:
        """PRE-execution authorization of a tool call. Run the tool only if
        ``allowed``. Fails closed. Prefer :meth:`execute_tool`, which also
        passes the inspected argument copy to the tool and inspects the result."""
        return self._interceptor.inspect_tool_call(agent_id, tool_name, arguments,
                                                   destination=destination)

    def check_external_action(self, agent_id: str, action: str, destination: str,
                              arguments: Mapping[str, Any] | None = None) -> Decision:
        """PRE-execution authorization of an action on an external destination."""
        return self._interceptor.inspect_external_action(agent_id, action, destination,
                                                         arguments)

    def inspect_tool_result(self, agent_id: str, tool_name: str, result: Any) -> Decision:
        """POST-execution inspection of what a tool returned. Blocking withholds
        the data; it cannot undo what the tool already did."""
        return self._interceptor.inspect_tool_result(agent_id, tool_name, result)

    def execute_tool(self, agent_id: str, tool_name: str, func: Callable[..., Any],
                     arguments: Mapping[str, Any] | None = None, *,
                     destination: str | None = None) -> Any:
        """Authorize, run ``func(**arguments)`` and inspect its result.

        Raises:
            OperationBlockedError: blocked before execution (``func`` never ran)
                or result withheld after execution.
            OperationCancelledError: the agent was contained during execution.
        """
        return self._interceptor.execute_tool(agent_id, tool_name, func, arguments,
                                              destination=destination)

    def guard_tool(self, agent_id: str, tool_name: str | None = None
                   ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator routing every call of a tool function through :meth:`execute_tool`."""
        return self._interceptor.guard_tool(agent_id, tool_name)

    # ------------------------------------------------- containment/recovery --
    def quarantine(self, agent_id: str, reason: str) -> ContainmentResult:
        """Manually quarantine an agent (operator action)."""
        return self._containment.quarantine(agent_id, reason)

    def emergency(self, agent_id: str, reason: str) -> ContainmentResult:
        """Manual emergency containment - the kill switch (operator action)."""
        return self._containment.emergency(agent_id, reason)

    def recover(self, agent_id: str, token: str) -> RecoveryResult:
        """Release a contained agent with an operator-signed recovery token.

        Raises:
            RecoveryDeniedError: any recovery check failed (audited).
        """
        return self._recovery.recover(agent_id, token)

    def status(self) -> dict[str, Any]:
        """Supervisor status plus whether recovery is configured."""
        data = self._supervisor.status()
        data["recovery_configured"] = self._recovery.configured
        return data
