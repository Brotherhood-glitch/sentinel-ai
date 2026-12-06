# Architecture

This document describes what is **built and tested today** (through Phase 6).
Planned parts are marked as such. For security guarantees and limitations see
[SECURITY.md](SECURITY.md); for progress see
[DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md).

## One sentence

Your application routes every AI input, output and tool call through the
**Interceptor**. Deterministic code inspects it, scores its risk, decides
allow/deny, contains the agent if the configured rules say so, and writes
everything to a tamper-evident audit log. An AI (or a detector) never makes
the decision.

## Where Sentinel sits

```
            your application (one Python process)
 ┌───────────────────────────────────────────────────────────────┐
 │  AI model client ──► agent logic ──► tools / external APIs    │
 │                         │   ▲                                 │
 │                         ▼   │  allowed / blocked              │
 │                   ┌──────────────┐                            │
 │                   │  Interceptor │──► Audit log (JSONL, hash  │
 │                   └──────────────┘     chained, on disk)      │
 └───────────────────────────────────────────────────────────────┘
```

Sentinel is a library, not a service: there is no server, dashboard or
network component. It only controls calls that are routed through it, the
integrations you connect, and processes it started (see SECURITY.md,
"Embedded (in-process) enforcement").

## Components

| Package | Role | Decides? |
|---|---|---|
| `sentinel/core/config.py` | Load + strictly validate `settings.yaml` / `policies.yaml`; immutable, fingerprinted | - |
| `sentinel/core/supervisor.py` | Agent registry, state ladder, event bus, audit-first publishing, restart replay | state changes |
| `sentinel/audit/` | Hash-chained audit log, `<log>.anchor` high-water mark (detects truncation/deletion at start), redaction, verification, sealing | - |
| `sentinel/guardrails/` | Deterministic checks → **findings** (arguments, schemas, destinations, protected data) | no |
| `sentinel/detection/` | Heuristic detectors → **detections** (evidence + recommendation) | no |
| `sentinel/risk/` | Combines findings + detections → explained **risk score** | no |
| `sentinel/policy/` | **The** allow/deny decision | **yes** |
| `sentinel/containment/` | Containment policy (verdict) + engine (execution) | containment only |
| `sentinel/recovery/` | Verifies operator tokens, releases contained agents | release only |
| `sentinel/interceptor/` | Orchestrates the pipeline, fail-closed handling, guarded execution | - |
| `sentinel/api.py` | `Sentinel` facade: builds and starts all of the above with one call | - |
| `sentinel/adapters/` | Optional provider adapters (Anthropic, OpenAI, Gemini, Ollama, custom) on top of `Sentinel` | provider SDKs (optional) |
| `sentinel/cli/` | `python -m sentinel`: read-only inspection of config and audit log; key/token tools | never changes agent state |
| `sentinel/core/replay.py` | Rebuilds agent states from **verified** audit records (supervisor start and CLI) | - |

## The pipeline for one operation

```
 RECEIVED          Operation captured; tool arguments deep-copied (the tool
     │             later receives this copy, so they cannot change after checking)
     ▼
 INSPECTED         guardrails → findings          detectors → detections
     │             (the agent's effective state = stricter of recorded state
     │              and the containment engine's hold)
     ▼
 RISK_ASSESSED     risk engine → score, severity, per-signal explanation
     ▼
 POLICY_EVALUATED  policy engine → allowed / denied + reasons
     ▼
 CONTAINED         only if the containment POLICY authorizes it (configured
     │             thresholds; never the detectors' recommendation):
     │             engine applies QUARANTINE or EMERGENCY; operation denied
     ▼
 ALLOWED/BLOCKED
     ▼
 AUDITED           decision written to the audit log; if that fails the
                   operation is denied (protected operations always)
```

Any exception anywhere in the pipeline denies protected operations (tool
calls, external actions). Content operations follow `supervisor.fail_closed`.

## Guarded tool execution (`Interceptor.execute_tool`)

```
 process(TOOL_CALL) ── blocked ──► OperationBlockedError (tool never runs)
        │ allowed
        ▼
 register as in-flight (cancellation token) ──► re-check hold
        │                                          │ contained meanwhile
        │                                          ▼
        │                                OperationCancelledError (tool never runs)
        ▼
 tool(**inspected_copy)  ◄── EMERGENCY may cancel the token while it runs
        │
        ├─ token cancelled ──► result withheld, OperationCancelledError
        ▼                      (side effects already happened)
 process(TOOL_RESULT) ── blocked ──► OperationBlockedError (data withheld)
        ▼
 result returned
```

Registering before the re-check closes the race between "authorized" and
"started": an emergency on another thread either sees the operation (and
cancels it) or has already set a hold that the re-check sees.

## Containment

```
 risk of one operation ─► ContainmentPolicy ─► verdict: none | QUARANTINE | EMERGENCY
                          (settings.containment only)
                                   │
                                   ▼
                          ContainmentEngine.apply()
                          1. hold (deny-list)            ◄─ first, always
                          2. agent state  QUARANTINED / LOCKED
                          3. QUARANTINE: integrations.suspend()
                             EMERGENCY:  cancel in-flight operations
                                         integrations.revoke()
                                         terminate supervised processes
                                         (only if allow_process_termination)
                          4. audit containment.applied (with every action's result)
```

* There is exactly **one** containment engine per supervisor (the
  interceptor uses the attached one), so there is one deny-list.
* Two locks: a short one for the deny-list (every operation reads it) and
  one serializing containment actions (which can be slow). A slow
  integration never delays other agents' decisions.
* Operators trigger the same code manually: `engine.quarantine(agent, reason)`
  and `engine.emergency(agent, reason)`.

## Recovery

```
 operator machine                         supervised machine
 ────────────────                         ──────────────────
 private key ──► create_recovery_token ──► RecoveryManager.recover(agent, token)
                 (Ed25519, single use,        1 not inside a guarded tool call
                  ≤ 5 min, for one agent)     2 public key configured
                                              3 signature, agent, expiry
                                              4 nonce unused (session + audit log)
                                              5 agent contained
                                              6 not stale: no containment newer
                                                than the token's issued_at_ms or
                                                the start of recover()
                                              7 audit log + anchor verify; config
                                                on disk validates and matches
                                                fingerprints
                                              8 audit the release, then release
                                                (→ MONITORED), lift hold, clear
                                                behaviour history
```

Step 6 is checked again under the supervisor lock at the moment of release,
and each hold (the engine's and any fallback hold) is checked again under
its own lock when it is lifted: a newer hold is kept. It compares the
operator's clock (`issued_at_ms`) with this host's; see SECURITY.md,
"Unverified assumptions".

**Containment incidents.** Every containment request is one incident with
a new time and a new value of a strictly increasing counter
(`Supervisor._next_containment_seq`, own leaf lock), even when the level
does not change: each `ContainmentEngine.apply()` (also a repeat at the
same level or a lower-level request; the hold's level never decreases),
`escalate_agent` to a contained state (also again to the same one, audited
with `repeat_containment: true`), each interceptor fallback hold, and the
registration of an agent whose contained state was restored from the
audit log. `recover()` reads the counter before anything else
(`_current_containment_seq`); an incident with a larger number is newer,
even if its wall-clock time is equal (coarse clocks) or earlier. A missing
time or number counts as newer (fail closed;
`supervisor.newer_than_authorization`).

**Counter lifecycle.** In memory, per `Supervisor` object, never written to
the audit log or to tokens. `stop()` then `start()` on the same object
keeps it, with agent records and holds. A new `Supervisor` (in practice, a
process restart) starts from zero; restored agents take a fresh number at
registration, and their state keeps the time of the latest incident in the
log (`incident_at` in `containment.applied` / `containment.fallback_hold`,
or the record's own time), so a token signed before any of them stays
stale. If that time cannot be read, the registration time is used (fail
closed).

**Fallback holds.** When `ContainmentEngine.apply()` raises, the
interceptor calls `Supervisor._set_fallback_hold`: the hold (state, time,
number) is set in memory under its own lock first, then audited as
`containment.fallback_hold`. It lives in the supervisor, so every
`Interceptor` enforces it, and only `RecoveryManager` (with the capability)
can lift it, through `_release_fallback_hold`, under the same staleness
rules as the engine's hold.

**Locks** (none is held while acquiring one listed before it):

| Lock | Guards | Acquires inside it |
|---|---|---|
| `RecoveryManager._lock` | one `recover()` at a time | any lock below |
| `ContainmentEngine._lock` | containment actions | process lock, supervisor lock, `_holds_lock`, counter lock |
| `ProcessSupervisor._lock` | the agent's process list; check + start + register in `spawn()` | supervisor lock, `_holds_lock`, fallback lock |
| `Supervisor._lock` | agent records, event bus, audit writes | `_holds_lock`, fallback lock (enforced-state check), counter lock, audit lock |
| `ContainmentEngine._holds_lock` | engine holds | counter lock |
| `Supervisor._fallback_lock` | fallback holds | counter lock |
| `Supervisor._seq_lock` | the counter | nothing |
| `AuditLogger._lock` | the log file | nothing |

Locks are only ever acquired in the order of this table (none is held
while acquiring one listed above it), so there is no cycle. In particular
the holds and fallback locks acquire only the counter lock, so the
enforced-state check (`Supervisor._effective_state`, which takes the holds
lock and then the fallback lock, one at a time) may run under the
supervisor lock, and the supervisor lock never acquires the engine,
process or recovery lock. Event handlers run while the supervisor lock is
held; Sentinel's own handler takes only the activity tracker's lock, a
leaf. A handler you subscribe must not call into the containment engine or
`spawn()` (it could deadlock with a thread inside `apply()` or `spawn()`).

**One enforced-state rule.** `Supervisor._effective_state` - the strictest
of the recorded state, the engine's hold and any fallback hold - is used by
the interceptor (every tool and model call), `Sentinel.agent_state()`,
`ProcessSupervisor.spawn()`, `Supervisor.deregister_agent()` and the state
`recover()` reports. `spawn()` checks it, starts the process and registers
it under the process lock, which EMERGENCY termination also takes to list
the agent's processes; holds are set before termination starts, so a
racing process is either refused or terminated.

The state release and the hold releases are separate steps. An incident
that only renews a hold after the pre-release check releases the older
state and keeps the newer hold; every enforcement path above still denies
the agent (only `AgentRecord.state` shows the released state).
`recover()` computes the enforced state and records it in
`recovery.completed` as one step under the supervisor lock: every state
change and audit record needs that lock, so an incident not reflected in
the record is logged after it and a restart keeps it.

The Recovery Manager receives a one-time **recovery capability** from the
supervisor; `Supervisor._release_agent` and `ContainmentEngine._release_hold`
refuse any other caller. `escalate_agent` can never relax QUARANTINED or
LOCKED.

## State and persistence

| What | Where | Survives restart? |
|---|---|---|
| Configuration | YAML files → immutable objects | reloaded (fingerprints audited) |
| Agent states | memory + `agent.state_changed` / `containment.applied` / `containment.fallback_hold` / `recovery.completed` audit records | **yes** (replayed from the verified audit log, keeping the time of the latest containment incident) |
| Audit high-water mark | `<log>.anchor` file next to the log (HMAC-authenticated in HMAC mode) | **yes** (start refused if the log is missing, shorter, rewritten, or has no anchor) |
| Containment holds (engine and fallback) | memory | as the agent's state, via the audit replay above (`containment.applied`, `containment.fallback_hold`) |
| Containment sequence numbers | memory, per `Supervisor` object | no (restored agents are renumbered at registration; the latest incident **time** is restored) |
| Behaviour history (5 min) | memory | no |
| Rate-limit windows | memory | no |
| Used recovery nonces | memory + audit log | **yes** |

## Event types in the audit log

`supervisor.started/stopped`, `config.loaded`, `agent.registered/deregistered/
state_changed`, `agent.activity`, `security.decision`, `security.alert`,
`containment.applied`, `containment.fallback_hold`, `operation.cancelled`,
`process.started`,
`recovery.denied`, `recovery.completed`, `supervisor.handler_error`.
All except `agent.activity` are reserved: `Supervisor.emit()` refuses them,
so application code (and anything it relays from an agent) cannot forge them.

## The CLI is a separate process

```
 supervised machine                                   operator machine
 ─────────────────────────────────────────────        ────────────────────────
 your app + Sentinel ──writes──► audit log            recovery keygen (once)
                                    │                 recovery sign ─► token
 python -m sentinel status ─reads─┘ (verified only)        │
 python -m sentinel agents/incidents/audit ─reads          │ trusted channel
                                                           ▼
 your app: sentinel.recover(agent, token) ◄────────── (e.g. admin endpoint)
```

* The CLI never appends to the audit log and never changes a running
  application's agents. What it reports is what the application last wrote.
* Only the application, through `Sentinel.recover()`, can release an agent.
* `python -m sentinel test` builds its own in-memory Sentinel to exercise
  the enforcement machinery; it does not touch the real log.

## Whose behaviour counts

`OperationKind.is_agent_originated` (tool calls, external actions, outputs)
defines what the agent itself did. Only these may trigger containment
(`containment.trigger_on`) and only these feed the abnormal-activity
detector's history. Inputs and tool results can be blocked, but never make
the agent look suspicious or get it contained.

## Provider adapters

```
 your code
   │ adapter.generate(agent, messages, tools=schemas)
   ▼
 ProviderAdapter (common flow, sentinel/adapters/base.py)
   1. precheck: Sentinel running, agent registered, not LOCKED
   2. inspect NEW user text (input) and tool results ─── blocked? ──► RequestBlockedError
   3. provider call in a worker thread with a timeout ── error? ───► Provider*Error (audited)
   4. parse -> ModelResponse(text, tool_calls) ────────── bad? ─────► MalformedResponseError
   5. inspect text (output) ───────────────────────────── blocked? ─► text withheld
   ▼
 GuardedResponse (tool calls REQUESTED, not run)
   │ adapter.run_tool_calls(agent, response, {name: function})
   ▼
 Sentinel.execute_tool per call: authorize BEFORE -> run -> inspect result AFTER
```

Each provider subclass only translates formats (`_send`, `_parse`, `_items`,
`assistant_message`, `tool_result_messages`); every security decision is in
the shared base class and in `Sentinel`. SDKs are imported lazily inside
`_create_client`, so `import sentinel.adapters` never needs an SDK. The
Gemini adapter additionally turns off the SDK's automatic function calling,
which would otherwise execute Python tools without Sentinel.

## Moving to a new audit log

`sentinel/cli/restoration.py` (CLI: `restoration-plan`, read-only) reads an
old log and lists which agents must be contained again in a new log; see
SECURITY.md, "Manual containment restoration checklist".

## Not built yet

* Real containment integrations (only the interface and an in-memory mock).
* Verified recovery of a sealed audit log; audit retention/rotation.
