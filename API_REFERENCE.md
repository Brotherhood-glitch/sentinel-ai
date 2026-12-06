# API Reference

Covers the public Python API and the `python -m sentinel` command line as of
Phase 6. Lower-level classes (`Supervisor`, `Interceptor`, `ContainmentEngine`,
`RecoveryManager`) are documented in their docstrings and
[ARCHITECTURE.md](ARCHITECTURE.md). Security guarantees and limits:
[SECURITY.md](SECURITY.md).

## Contents

- [`Sentinel`](#sentinel) - the high-level entry point
- [Protecting tools: the integration pattern](#protecting-tools-the-integration-pattern)
- [`Decision`](#decision) - what every check returns
- [Exceptions](#exceptions)
- [Recovery tokens](#recovery-tokens)
- [Provider adapters](#provider-adapters)
- [Command line](#command-line)

---

## `Sentinel`

```python
from sentinel import Sentinel

sentinel = Sentinel("config/settings.yaml", "config/policies.yaml")
```

```python
Sentinel(settings_path=None, policies_path=None, *, config=None, audit=None,
         integrations=(), recovery_public_key=None, register_declared_agents=True)
```

| Argument | Meaning |
|---|---|
| `settings_path`, `policies_path` | YAML files. If omitted: `$SENTINEL_SETTINGS_FILE` / `$SENTINEL_POLICIES_FILE`, then the built-in defaults (which declare **no** agents and deny all tools). |
| `config` | An already-loaded `SentinelConfig` instead of paths (not both). |
| `audit` | An `AuditLogger`. Default: the file in `settings.audit.path` (`logs/sentinel-audit.jsonl`, relative to the working directory). |
| `integrations` | `ContainmentIntegration`s to suspend / revoke access in during containment. |
| `recovery_public_key` | Base64 Ed25519 **public** key. Default: the env var named by `recovery.authorization_public_key_env` (`SENTINEL_RECOVERY_PUBLIC_KEY`). Without it, every recovery is denied. |
| `register_declared_agents` | Register every agent in `policies.yaml` at start (default `True`). |

Construction **starts supervision** and verifies the audit log. It raises:

- `ConfigError`: invalid configuration or malformed recovery public key.
- `AuditIntegrityError`: the existing audit log is damaged or was modified,
  was truncated or deleted (detected through its `<log>.anchor` file), has
  no anchor (e.g. written before Phase 7), or was written in HMAC mode and
  the key is now missing or different; or the HMAC key is shorter than 32
  bytes. There is **no option to start anyway**. See SECURITY.md, "Damaged
  audit logs".

Use it as a context manager or call `close()` when done.

### `inspect(agent_id, content, *, kind="input") -> Decision`

Inspects **content**: what a user sends to the AI (`kind="input"`) or what
the AI produces (`kind="output"`).

| | |
|---|---|
| **Checks** | Prompt injection (inputs), protected data / secrets (outputs), config-tampering instructions, the agent's state and registration, risk from all signals. |
| **Returns** | A `Decision`. `decision.allowed` is the verdict. |
| **Enforces** | Nothing by itself. Your code must act on `allowed` (e.g. not show a blocked response). |
| **Does NOT do** | Check, block or protect any **tool execution**. Inspecting a model response that *describes* a tool call does not stop that tool from running. Use `check_tool_call` / `execute_tool` before every tool runs. |
| **On internal error** | `allowed=False` (default `supervisor.fail_closed: true`). With `fail_closed: false`, content is allowed and the reason `fail_open.internal_error` is recorded. |
| **Containment** | `input` never triggers containment. `output` can, if `containment.trigger_on` includes `output` (default: yes). |
| **Raises** | `ValueError` if `kind` is not `"input"` or `"output"`. Tool calls, external actions and tool results have their own methods, so they cannot be confused with text inspection. |

Unregistered agents are always denied (`agent.unregistered`).

### Tool and action methods

| Method | When | Fails closed | Returns |
|---|---|---|---|
| `check_tool_call(agent_id, tool_name, arguments=None, *, destination=None)` | **before** the tool runs | always | `Decision` (does not run anything) |
| `check_external_action(agent_id, action, destination, arguments=None)` | **before** the action | always | `Decision` |
| `execute_tool(agent_id, tool_name, func, arguments=None, *, destination=None)` | wraps the whole call | always | the tool's result, or raises |
| `guard_tool(agent_id, tool_name=None)` | decorator; keyword arguments only | always | wrapped function |
| `inspect_tool_result(agent_id, tool_name, result)` | **after** the tool ran | per `fail_closed` | `Decision` |

`execute_tool` (and `guard_tool`):

1. authorizes the call, raising `OperationBlockedError` if denied. The tool never runs.
2. registers it as in-flight and re-checks containment, raising `OperationCancelledError` if the agent was contained meanwhile. The tool never runs.
3. calls `func(**arguments)` with **Sentinel's inspected copy** of the arguments.
4. raises `OperationCancelledError` if the agent was locked while the tool ran. The result is withheld, but the tool's side effects have happened.
5. inspects the result, raising `OperationBlockedError` if blocked. The data is withheld; side effects are not undone.

### Agents, containment, recovery

| Method | Purpose |
|---|---|
| `register_agent(agent_id, *, name=None)` | Register an agent. An agent contained before a restart comes back contained. |
| `agent_state(agent_id) -> AgentState` | The state being enforced (the strictest of the recorded state, the containment engine's hold and any interceptor fallback hold). |
| `quarantine(agent_id, reason) -> ContainmentResult` | Manual QUARANTINE (operator action). |
| `emergency(agent_id, reason) -> ContainmentResult` | Manual EMERGENCY containment, i.e. the kill switch. |
| `recover(agent_id, token) -> RecoveryResult` | Release with an operator-signed token. Raises `RecoveryDeniedError` (audited) if any check fails. |
| `status() -> dict` | Supervisor status plus `recovery_configured`. |
| `config`, `supervisor`, `interceptor`, `containment`, `recovery` | The underlying components. |

`ContainmentResult.success` is `False` if any action failed. Check `failures` for which ones.
Protected operations stay denied either way.

---

## Protecting tools: the integration pattern

Checking text is **not** tool protection. Check every tool call **before**
it executes, and keep result inspection as a separate, later step:

```python
from sentinel import Sentinel
from sentinel.exceptions import OperationBlockedError

sentinel = Sentinel("config/settings.yaml", "config/policies.yaml")
AGENT = "example-assistant"

def search_knowledge_base(query: str) -> str:
    ...

# 1. User input -> inspect before the AI sees it
if not sentinel.inspect(AGENT, user_message).allowed:
    refuse()

# 2. The model asks for a tool -> authorize BEFORE running it
call = model_response.tool_call                 # from your AI provider
try:
    result = sentinel.execute_tool(AGENT, call.name, TOOLS[call.name], call.arguments)
except OperationBlockedError as exc:
    result = f"Tool call refused: {[r.rule_id for r in exc.decision.reasons]}"

# 3. Final model answer -> inspect before the user sees it
if not sentinel.inspect(AGENT, final_answer, kind="output").allowed:
    final_answer = "[response withheld by Sentinel]"
```

If you must run the tool yourself, split the steps explicitly:

```python
decision = sentinel.check_tool_call(AGENT, "search_knowledge_base", {"query": q})  # BEFORE
if decision.allowed:
    result = search_knowledge_base(query=q)
    after = sentinel.inspect_tool_result(AGENT, "search_knowledge_base", result)  # AFTER
    if not after.allowed:
        result = None   # withheld; whatever the tool did has already happened
```

With this manual split, Sentinel cannot stop the arguments changing between
the check and the call, cannot cancel the call during an emergency, and
cannot see a tool you forget to check. `execute_tool` / `guard_tool` avoid
all three.

---

## `Decision`

| Field / property | Meaning |
|---|---|
| `allowed` / `blocked` | The verdict. |
| `reasons` | Tuple of `Reason(rule_id, message)`. Empty when allowed. |
| `kind` | `OperationKind`: `input`, `output`, `tool_call`, `tool_result`, `external_action`. |
| `findings`, `detections` | Evidence from guardrails and detectors. |
| `risk` | `RiskAssessment`: `score` (0-100), `severity`, `contributions`, `explanation`. |
| `containment` | `ContainmentResult` if this operation triggered containment, else `None`. |
| `lifecycle` | Stages reached, e.g. `received, inspected, risk_assessed, policy_evaluated, [contained], allowed/blocked, audited`. |
| `agent_state` | The state the decision was made under. |
| `severity`, `audited`, `to_dict()` | Convenience. |

Common `rule_id`s: `agent.unregistered`, `agent.locked`, `agent.quarantined`,
`tool.restricted`, `tool.not_permitted`, `agent.undeclared`, `rate.exceeded`,
`self_protection.*`, `finding.mandatory`, `finding.severity`, `risk.threshold`,
`containment.applied`, `containment.partial`, `containment.failed`,
`fail_closed.internal_error`, `fail_closed.audit_unavailable`, `supervisor.not_running`.

## Exceptions

All derive from `sentinel.exceptions.SentinelError`.

| Exception | Raised when |
|---|---|
| `ConfigError` | Invalid configuration or key. |
| `AuditIntegrityError` | Audit log damaged or sealed. |
| `OperationBlockedError` | `execute_tool` / guarded tool denied. `.decision` holds the reasons. |
| `OperationCancelledError` | Guarded tool cancelled by containment. |
| `RecoveryDeniedError` | Recovery check failed. `.code` is e.g. `recovery.bad_signature`, `recovery.expired`, `recovery.not_yet_valid`, `recovery.replayed`, `recovery.stale_authorization` (the agent was contained again after the token was signed), `recovery.not_configured`, `recovery.from_supervised_context`, `recovery.config_changed`, `recovery.audit_invalid`. |
| `UnauthorizedRecoveryError` | Attempt to relax a contained agent outside the Recovery Manager. |
| `RequestBlockedError` | An adapter refused to send a request (`.decisions`, `.problems`). The provider was **not** called. |
| `ProviderError` | Base of provider failures. `.provider`, `.error_type`, `.status_code`; the provider's own message is never included. |
| `ProviderUnavailableError` | The provider's optional SDK is not installed (message says which extra to install). |
| `ProviderConfigurationError` | Missing API key env var, invalid adapter option, refused tool type, streaming. |
| `ProviderAuthenticationError` | The provider rejected the credentials (HTTP 401/403). |
| `ProviderTimeoutError` | No answer within the adapter's `timeout`. |
| `MalformedResponseError` | The response could not be understood; nothing from it is used. |

## Recovery tokens

```python
from sentinel.recovery import generate_recovery_keypair, create_recovery_token
private_b64, public_b64 = generate_recovery_keypair()           # operator, once
token = create_recovery_token(private_b64, "example-assistant",
                              operator="oncall", reason="reviewed", ttl_seconds=300)
```

Normally done with the CLI (below). Only `public_b64` belongs on the
supervised machine.

A token records when it was signed (`issued_at_ms`, the operator's clock)
and only covers containment recorded before that: sign it **after** reviewing
the incident. If the agent is contained again later - any new containment
incident, including a repeat at the same or a lower level and an
interceptor fallback hold, also one that happens while `recover()` runs - the
token is refused as `recovery.stale_authorization` (or, if only a hold is
newer, the older state is released and the newer hold is kept; the result's
`notes` say so). This also holds after a restart: the restored state keeps
the time of the latest incident in the audit log. Tokens from versions before Phase 7 (no
`issued_at_ms`) are refused as `recovery.malformed_token`. Both machines'
clocks must be accurate; see SECURITY.md, "Unverified assumptions".

---

## Provider adapters

```python
from sentinel.adapters import (AnthropicAdapter, OpenAIAdapter, GeminiAdapter,
                               OllamaAdapter, CustomAdapter)
```

| Adapter | Provider API | SDK extra | Key env var (default) | Message format |
|---|---|---|---|---|
| `AnthropicAdapter` | Messages API | `anthropic` | `ANTHROPIC_API_KEY` | Anthropic `messages` (content string or blocks) |
| `OpenAIAdapter` | Chat Completions | `openai` | `OPENAI_API_KEY` | OpenAI `messages` (`user`, `assistant`, `tool`) |
| `GeminiAdapter` | `models.generate_content` (google-genai) | `gemini` | `GEMINI_API_KEY` | Gemini `contents` (`user` / `model`, `parts`) |
| `OllamaAdapter` | `chat` (non-streaming) | `ollama` | none (`host=` or `$OLLAMA_HOST`) | Ollama `messages` |
| `CustomAdapter` | your `call(messages, tools, **params)` | none | none | neutral (`user` / `assistant` / `tool`) |

### Constructor (all SDK adapters)

```python
Adapter(sentinel, *, model, client=None, api_key_env=None, timeout=60.0,
        allow_uninspected_content=False, allow_provider_tools=False)
CustomAdapter(sentinel, call, *, model="custom", name="custom", ...)
OllamaAdapter(sentinel, *, model, host=None, ...)
```

| Argument | Meaning |
|---|---|
| `client` | An SDK client to use instead of creating one (useful for your own client settings, and for tests with mocks). |
| `api_key_env` | Name of the env var holding the key. The key is read only when the adapter creates a client. There is no argument that takes a key directly. |
| `timeout` | Seconds (0 < t ≤ 3600) before the call is abandoned with `ProviderTimeoutError`. |
| `allow_uninspected_content` | Send images/audio/files Sentinel cannot inspect. Default: refused. |
| `allow_provider_tools` | Allow tools the provider runs itself (outside Sentinel). Default: refused. |

### Methods

| Method | Returns | Notes |
|---|---|---|
| `generate(agent_id, messages, *, tools=None, inspect_history=False, **params)` | `GuardedResponse` | Inspects the request, calls the provider, inspects the text. Only turns after the model's last turn are inspected unless `inspect_history=True` - use it when the history comes from an untrusted client. `tools` are **schemas** in the provider's format; Python functions are refused. Extra `params` go to the SDK (Gemini: `config=`). **Never runs a tool.** |
| `run_tool_calls(agent_id, response, tools)` | `list[ToolResult]` | `tools` maps names to Python functions. Each call goes through `Sentinel.execute_tool`: authorized **before** it runs, result inspected **after**. If `response` was withheld, nothing runs. |
| `assistant_message(response)` | provider message | The model's turn for your history, built from the **filtered** response (withheld text is replaced). |
| `tool_result_messages(results)` | list of provider messages | Tool results to send back to the model. |

`GuardedResponse`: `allowed`, `withheld`, `text` (None if withheld),
`tool_calls` (requested, not run), `output_decision`, `input_decisions`,
`provider_executed` (tools the provider ran itself), `stop_reason`,
`provider`, `model`. The raw provider response is not exposed.

`ToolResult`: `call_id`, `name`, `executed` (did the function start? side
effects possible), `ok` (result returned to the model), `output`, `error`,
`decision`, `exception` (a tool's own exception, for your code; its message is
never sent to the model), `content` (text for the model).

### A complete loop

```python
messages = [{"role": "user", "content": question}]
for _ in range(5):                                   # bound the loop
    reply = llm.generate(AGENT, messages, tools=TOOL_SCHEMAS)
    if not reply.tool_calls:
        break
    results = llm.run_tool_calls(AGENT, reply, TOOL_FUNCTIONS)
    messages += [llm.assistant_message(reply), *llm.tool_result_messages(results)]
answer = reply.text if reply.allowed else "[withheld]"
```

Exactly what each adapter intercepts and what stays outside Sentinel's
control: SECURITY.md, "Provider adapters", and each adapter module's
docstring.

---

## Command line

```
python -m sentinel [--settings FILE] [--policies FILE] [--audit-log FILE] COMMAND
```

The CLI is a separate process from your application. It reads the audit log
and configuration files. **No CLI command changes an agent's state in a
running application**: a signed token takes effect only when your
application calls `Sentinel.recover()`.

### Read-only commands

These never write the audit log or configuration, and never create files.

| Command | Shows |
|---|---|
| `status [--json]` | Config validity and fingerprints, audit-log integrity, agents per state, contained agents, recovery key status. |
| `agents list [--state S] [--json]` | Each agent's last recorded state, blocked-operation and incident counts. |
| `incidents list [--agent A] [--min-severity high] [--limit 50] [--json]` | Containment, recovery attempts, alerts, cancelled operations, and blocked operations at or above the severity. |
| `audit [--tail 20] [--json]` | Hash-chain verification and recent records. |
| `config validate [--json]` | Strict validation; containment thresholds; declared agents. |
| `test [--json]` | Built-in self-test (8 checks, in memory, simulated agents, no files). It tests Sentinel's machinery with built-in settings, not your policies. |
| `restoration-plan [--json]` | Which agents must be contained again when moving to a NEW audit log (use `--audit-log OLD.jsonl`). Prints a plan and a Python snippet to apply it; see SECURITY.md, "Manual containment restoration checklist". Exits 4 if the old log is damaged. |
| `recovery verify --agent A (--token-file F \| --token-stdin) [--public-key-file F] [--check-audit] [--json]` | Whether a token's signature, agent and expiry are valid, and with `--check-audit` whether it was already used. **Does not unlock anything.** It does not check whether the agent was contained again after signing, so `VALID` does not guarantee that `Sentinel.recover()` accepts the token. |

Agent states and incidents come only from the **verified** part of the audit
log. If verification fails, the command prints a warning saying how much was
ignored, and exits 4.

### Security actions

These create key material or authorizations.

| Command | Does |
|---|---|
| `recovery keygen --private-key-out FILE.key [--public-key-out FILE]` | Creates an operator key pair. The private key goes **only** to a NEW `.key` file (owner-only permissions where the OS supports them; never overwritten; `*.key` is git-ignored). Only the public key is printed. Run it on the operator's machine. |
| `recovery sign --agent A --operator O --reason R (--private-key-file F \| --private-key-stdin) [--ttl 300] [--restore-state monitored\|active] [--out FILE] [--yes]` | Signs a single-use token. Asks for confirmation unless `--yes`; `--private-key-stdin` requires `--yes`. Prints the token, or writes it to a NEW file with `--out`. |

Private keys are accepted **only** from a file or stdin, never as a
command-line argument (arguments are visible to other users in process lists
and shell history). Key contents never appear in output, error messages or
audit records.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | A check failed or an action was refused (invalid token, failed self-test, declined confirmation, refusing to overwrite) |
| 2 | Usage error (unknown command, bad or missing option) |
| 3 | Invalid configuration |
| 4 | Audit log damaged or unverifiable (e.g. HMAC key missing) |
| 5 | Key missing, unreadable or malformed |

### Operator recovery workflow

```bash
# Operator's machine, once:
python -m sentinel recovery keygen --private-key-out ~/sentinel-operator.key
#   -> prints the public key; set it on the supervised machine:
#      SENTINEL_RECOVERY_PUBLIC_KEY=<public key>

# Investigate (on the supervised machine, read-only):
python -m sentinel status
python -m sentinel incidents list --agent example-assistant

# After review, on the operator's machine:
python -m sentinel recovery sign --agent example-assistant --operator alice \
    --reason "tool input sanitised" --private-key-file ~/sentinel-operator.key \
    --out recovery-token.txt

# Optional check:
python -m sentinel recovery verify --agent example-assistant --token-file recovery-token.txt

# The application applies it (all recovery checks run here):
#   sentinel.recover("example-assistant", token)
```

How the token gets to your application, for example an admin endpoint, is
your decision. Protect that channel: anyone holding an unused token can use
it once until it expires (5 minutes by default, plus up to 30 s if the
operator's clock runs ahead), unless the agent is contained again first.
