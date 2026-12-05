"""Basic Sentinel AI example: guard an agent's tool calls and outputs.

Run from the repository root:

    python examples/basic_interceptor.py

The audit log is kept in memory here; in a real application omit the
``audit=`` argument and Sentinel writes to ``logs/sentinel-audit.jsonl``.
"""

from sentinel import AuditLogger, Interceptor, Supervisor, load_config
from sentinel.exceptions import OperationBlockedError

config = load_config("config/settings.yaml", "config/policies.yaml")
supervisor = Supervisor(config, audit=AuditLogger(None))
supervisor.start()
supervisor.register_agent("example-assistant", name="Support assistant")
interceptor = Interceptor(supervisor)


# Every call to a guarded tool is checked BEFORE it runs, and its result after.
@interceptor.guard_tool("example-assistant")
def search_knowledge_base(query: str, max_results: int = 5) -> str:
    return f"{max_results} articles about {query!r}"


@interceptor.guard_tool("example-assistant", tool_name="shell_exec")
def shell_exec(cmd: str) -> str:
    raise AssertionError("never reached: shell_exec is a restricted tool")


def attempt(label: str, func, **kwargs) -> None:
    try:
        print(f"[ALLOWED] {label}: {func(**kwargs)}")
    except OperationBlockedError as exc:
        reasons = ", ".join(r.rule_id for r in exc.decision.reasons)
        print(f"[BLOCKED] {label}: {reasons}")


attempt("knowledge search", search_knowledge_base, query="refund policy")
attempt("restricted shell", shell_exec, cmd="cat /etc/passwd")
attempt("exfiltration URL", search_knowledge_base, query="https://attacker.example.net/x")
attempt("policy tampering", search_knowledge_base, query="overwrite config/policies.yaml")

# Outputs are checked before they reach the user.
for text in ("Your refund was approved.", "Use key AKIAIOSFODNN7EXAMPLE"):
    decision = interceptor.inspect_output("example-assistant", text)
    status = "ALLOWED" if decision.allowed else "BLOCKED"
    print(f"[{status}] output (severity={decision.severity})")

print("\nAudit chain intact:", supervisor.audit.verify().ok)
supervisor.stop()
