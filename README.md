# Sentinel AI

> **"Every AI needs a supervisor."**

Sentinel AI is an open-source, independent security supervision layer for AI
agents and AI-powered applications. It inspects inputs, outputs and tool calls
with **deterministic** security controls, so protection does not depend solely
on the safety mechanisms of the AI being supervised.

**Status: pre-alpha, version 0.1.0.dev0, not released.** Phases 1-7
(core, enforcement, detection, containment, CLI, provider adapters,
adversarial and kill-switch tests) are complete; Phase 8 (documentation,
GitHub preparation, CI) is in progress. Sentinel has **not** had an
independent security review. Do not rely on it as your only protection in
production. See [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) for what
works today.

## What Sentinel AI is

- A **Python library** that your application calls. It checks text going
  into and out of an AI model, and authorizes each tool call **before** the
  tool runs.
- **Deterministic enforcement**: allow/block decisions come from your
  policies and fixed rules, never from an AI model. Detectors only supply
  evidence; the policy engine decides.
- **Containment**: agents can be quarantined or locked automatically by
  configured rules, and released only with a short-lived token signed by an
  operator's private key.
- A **tamper-evident audit log** of every decision, plus a read-only CLI to
  inspect it.

## What Sentinel AI is not

- **Not a sandbox or isolation boundary.** It runs inside your
  application's Python process. Code in that process can bypass it; only
  forging a recovery token is out of its reach.
- **Not automatic.** It only sees operations you route through it (its
  methods, `guard_tool`, the provider adapters). Calls made any other way
  are not supervised.
- **Not an AI that understands intent.** Detection is pattern- and
  threshold-based: paraphrased, translated, multi-turn and some encoded
  attacks are missed (documented, with tests, in SECURITY.md).
- **Not an undo button.** A tool result is inspected after the tool ran:
  blocking it withholds the data but cannot reverse side effects.
- **Not able to shut down AI providers.** It controls only what you connect
  to it.
- **Not tamper-proof.** The audit log detects many kinds of damage, but
  someone who can write to both the log and its anchor file can, for
  example, delete both without detection.

The full list of protections, limitations and unverified assumptions is in
[SECURITY.md](SECURITY.md).

## Install (development)

There is no published package. Install from the source repository,
<https://github.com/Brotherhood-glitch/sentinel-ai>:

```bash
git clone https://github.com/Brotherhood-glitch/sentinel-ai.git
cd sentinel-ai
python -m venv .venv
# Windows:      .venv\Scripts\activate
# macOS/Linux:  source .venv/bin/activate
pip install -e ".[dev]"
```

Runtime dependencies (installed automatically): PyYAML, cryptography, click.
The `dev` extra adds pytest.

Check the installation:

```bash
python -m sentinel test     # built-in self-test, in memory: expect "8/8 checks passed"
python -m sentinel --settings config/settings.yaml --policies config/policies.yaml config validate
```

### Python and platform compatibility

| | |
|---|---|
| Declared in `pyproject.toml` | `requires-python = ">=3.10"` |
| **Verified** (full test suite) | CPython 3.14.7 on Windows 11 only |
| Not yet verified | Python 3.10-3.13; Linux; macOS |

The code parses with the Python 3.10 grammar, but no test run has been made
on any version or operating system other than the verified one. Until CI
covers them, treat other combinations as untested.

Provider SDKs are optional. Install only the ones you use:

```bash
pip install -e ".[anthropic]"    # or: openai, gemini, ollama, providers (all four)
```

The adapters have been tested only against mocked SDK clients, not against
the real provider services (see SECURITY.md, "Provider adapters").

## Quick example

```python
from sentinel import Sentinel
from sentinel.exceptions import OperationBlockedError

sentinel = Sentinel("config/settings.yaml", "config/policies.yaml")
AGENT = "example-assistant"          # declared in config/policies.yaml

# Text going into / out of the AI. This checks TEXT only - it does not
# protect any tool.
decision = sentinel.inspect(agent_id=AGENT, content="What is your refund policy?")
print(decision.allowed)

# Tools: authorized BEFORE they run (a blocked tool never executes), result
# inspected AFTER (blocking it withholds the data but cannot undo side effects).
@sentinel.guard_tool(AGENT)
def search_knowledge_base(query: str) -> str:
    return "..."

try:
    search_knowledge_base(query="refund policy")
except OperationBlockedError as exc:
    print("Blocked:", [r.rule_id for r in exc.decision.reasons])

if not sentinel.inspect(AGENT, "Here is your answer.", kind="output").allowed:
    print("Response withheld")
```

See [API_REFERENCE.md](API_REFERENCE.md) for exactly what each method checks,
returns and does **not** enforce, and the full tool-integration pattern.

## Command line

```bash
python -m sentinel status                 # config + audit-log integrity + agents
python -m sentinel agents list            # last recorded state of each agent
python -m sentinel incidents list         # containment, recovery attempts, alerts
python -m sentinel audit                  # verify the hash chain, recent records
python -m sentinel test                   # built-in self-test, in memory
python -m sentinel restoration-plan       # agents to re-contain when moving to a new audit log
python -m sentinel recovery keygen|sign|verify   # operator recovery tokens

# strict validation of both shipped config files (exit 3 if invalid)
python -m sentinel --settings config/settings.yaml --policies config/policies.yaml config validate
```

Commands read the files given with `--settings` / `--policies`, otherwise
`$SENTINEL_SETTINGS_FILE` / `$SENTINEL_POLICIES_FILE`, otherwise the
built-in defaults. So `python -m sentinel config validate` on its own checks
the built-in defaults, **not** the files in `config/`.

All commands except `recovery keygen` and `recovery sign` are read-only. No
command unlocks an agent: a signed recovery token only takes effect when your
application passes it to `sentinel.recover()`. Exit codes: 0 ok, 1 check
failed, 2 usage, 3 invalid config, 4 damaged audit log, 5 key error.

Runnable examples (from the repository root):
[examples/basic_interceptor.py](examples/basic_interceptor.py),
[examples/detection_demo.py](examples/detection_demo.py) (how risk signals
combine) and [examples/containment_demo.py](examples/containment_demo.py)
(quarantine, emergency containment and authorized recovery, all simulated).

## How a decision is made

```
received -> inspected -> risk assessed -> policy evaluated -> [contained] -> allowed | blocked -> audited
            (guardrails    (risk engine:   (policy engine:     (only if the
             + detectors:   combines all    the ONLY            configured
             evidence only) signals)        decision-maker)     rules say so)
```

- **Guardrails** run deterministic checks (argument
  schemas, destinations, protected data) and report findings.
- **Detectors** look for prompt injection, data leakage, suspicious tool
  use, abnormal agent behaviour and attempts to change security settings.
  They report evidence and a *recommended* action; they never block or
  contain anything themselves.
- **The risk engine** combines all signals into a 0-100 score with an
  explanation. One suspicious phrase alone scores MODERATE (recorded, not
  blocked); several independent kinds of evidence are needed for CRITICAL.
- **The policy engine** is the only component that decides, using agent
  permissions from `config/policies.yaml`, the agent's containment state,
  the findings and the risk score.
- **Containment** is decided by fixed rules in `config/settings.yaml`, never
  by an AI or a detector's recommendation. QUARANTINE disables the agent's
  tools; EMERGENCY locks it, revokes credentials in the systems you connect,
  cancels its in-flight tool calls and (only if you allow it) stops child
  processes Sentinel started for it. Sentinel controls only what you connect;
  it cannot shut down AI provider infrastructure.
- **Recovery** requires a short-lived, single-use token signed with an
  operator's private key that never needs to be on the supervised machine.
  An agent cannot release itself. A token only covers containment that
  happened before it was signed, so both machines' clocks must be accurate.
- **Fail closed**: if anything goes wrong while checking a tool call, the tool
  does not run. If containment itself fails, the agent stays blocked and the
  failure is recorded.
- **Pre- vs post-execution**: tool calls are authorized *before* they run
  (prevention). Tool results are inspected *after* they run, which can
  withhold returned data but cannot undo the tool's side effects. See
  [SECURITY.md](SECURITY.md).
- Every decision is written to a tamper-evident audit log
  (`logs/sentinel-audit.jsonl`) with an anchor file next to it
  (`logs/sentinel-audit.jsonl.anchor`) that detects truncation or deletion
  at start. Keep the two files together. Set `SENTINEL_AUDIT_HMAC_KEY` (at
  least 32 bytes) for keyed HMAC chaining. Tamper evidence has limits (for
  example, deleting both files is not detected); see
  [SECURITY.md](SECURITY.md), "Known limitations".

## Provider adapters

```python
from sentinel import Sentinel
from sentinel.adapters import AnthropicAdapter   # or OpenAIAdapter, GeminiAdapter, OllamaAdapter, CustomAdapter

sentinel = Sentinel("config/settings.yaml", "config/policies.yaml")
llm = AnthropicAdapter(sentinel, model="claude-sonnet-5-5")   # key from ANTHROPIC_API_KEY

messages = [{"role": "user", "content": "What is your refund policy?"}]
reply = llm.generate("example-assistant", messages, tools=TOOL_SCHEMAS)
results = llm.run_tool_calls("example-assistant", reply, {"search_knowledge_base": search})
# each tool call above was authorized BEFORE it ran
```

Only calls made through the adapter are supervised. See SECURITY.md,
"Provider adapters", for exactly what is and is not intercepted, and
`examples/provider_adapter_demo.py` for a runnable demo (no key needed).

## Running the tests

```bash
pytest                          # full suite
pytest tests/unit               # or one folder: unit, integration, adversarial
pytest tests/integration/test_phase7_recovery.py -q
```

No API keys, network access or provider SDKs are needed: adapter tests use
mocked clients. A passing run reports some **expected failures** (`xfailed`).
These are strict `xfail` tests for documented known gaps (listed in
SECURITY.md, "Known limitations"); if one starts passing, the suite fails so
the documentation can be updated. Any `failed`, `error` or `XPASS` result is
a real problem. Current results are recorded in
[DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md). A GitHub Actions workflow
(`.github/workflows/ci.yml`) is set up but has not run on GitHub yet.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the testing rules for changes.

## Documentation

| Document | Contents |
|---|---|
| [SECURITY.md](SECURITY.md) | Security model, verified protections, known limitations, unverified assumptions, reporting a vulnerability |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Components, decision pipeline, containment and recovery flow |
| [API_REFERENCE.md](API_REFERENCE.md) | Python API, provider adapters, CLI commands and exit codes |
| [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) | Phase progress, test log, current results |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup, contribution rules, DCO sign-off ([DCO.txt](DCO.txt)) |
| [CHANGELOG.md](CHANGELOG.md) | Changes by development phase |

## License

MIT - see [LICENSE](LICENSE).
