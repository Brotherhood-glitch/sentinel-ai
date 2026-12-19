# Security

Sentinel AI is **pre-alpha** software. It has not had an independent security
review. Do not rely on it as your only protection in production.

Related documents: [README.md](README.md) (what Sentinel is and is not),
[ARCHITECTURE.md](ARCHITECTURE.md) (how the parts fit together),
[API_REFERENCE.md](API_REFERENCE.md) (what each method checks and does not
enforce), [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) (current test
results) and [CONTRIBUTING.md](CONTRIBUTING.md) (rules for security
changes and tests).

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's private
vulnerability reporting ("Security" tab → "Report a vulnerability") on this
repository. Include steps to reproduce and the affected version.

## Security model

Sentinel is a **library that runs inside your application's Python process**.
It enforces decisions on operations that are *routed through it*
(`Interceptor.execute_tool`, `guard_tool`, `inspect_*`). See
"Embedded (in-process) enforcement" below for what that does and does not
protect against.

### Separation of duties

| Component | Produces | Can allow/block? | Can change agent state? |
|---|---|---|---|
| Guardrails (`sentinel/guardrails/`) | findings | no | no |
| Detectors (`sentinel/detection/`) | detections + *recommended* actions | no | no (no supervisor access) |
| Risk engine (`sentinel/risk/`) | explained risk score | no | no |
| **Policy engine** (`sentinel/policy/`) | the final allow/deny | **yes - sole authority** | no |
| Supervisor (`sentinel/core/`) | agent state transitions | no | yes (one-way containment ladder) |
| Containment policy (`sentinel/containment/policy.py`) | QUARANTINE / EMERGENCY verdict from **configured rules only** | no | no |
| Containment engine (`sentinel/containment/engine.py`) | executes containment, reports each action | no (adds a deny-list "hold") | yes - only to *more* restrictive states |
| Recovery Manager (`sentinel/recovery/`) | authorized release | no | yes - the **only** path out of QUARANTINED / LOCKED |

Risk influences a decision only through the policy engine's
`risk.threshold` rule, and can only *add* a reason to deny - a low risk
score can never allow an operation that a policy rule denies.

Detector and risk-engine `recommended_action` values are **advice only**.
Automatic containment is authorized solely by `settings.containment`
(see below); the containment policy never reads the recommendation.

### Containment levels

| Level | Trigger (defaults) | Effect |
|---|---|---|
| **BLOCK** | any deny reason | that one operation is denied; nothing else changes |
| **QUARANTINE** | risk ≥ `auto_quarantine_at` (high) on the agent's own tool call, external action or output | agent → QUARANTINED: all tool calls and external actions denied; connected integrations *suspend* its access |
| **EMERGENCY** | risk ≥ `auto_emergency_at` (critical) **and** ≥ `emergency_min_independent_signals` (2) independent signal groups **from the current operation** | agent → LOCKED: everything denied; integrations *revoke* its credentials; in-flight guarded operations cancelled; supervised child processes terminated **only if** `allow_process_termination: true` |

Rules that keep this predictable:

* **History cannot authorize EMERGENCY.** The `abnormal_activity` signal
  group (the agent's history of blocked actions, probing, bursts) raises
  risk, but is excluded from the independent-signal count for EMERGENCY.
* **`auto_quarantine_at` (default: `high`)** is the risk severity of one
  agent action that triggers QUARANTINE. Allowed values: `low`, `moderate`,
  `high`, `critical` (must be ≤ `auto_emergency_at`). With the default,
  history alone *can* reach HIGH and therefore QUARANTINE - e.g. ~7 attempts
  to call tools the agent is not permitted to use within 5 minutes. Set it to
  `critical` if that is too strict (the attempts are still blocked), or set
  `automatic: false` to disable automatic containment entirely.
* **Untrusted content cannot trigger containment - directly or indirectly.**
  Inputs and tool results come from users and external sources, so they are
  excluded from `trigger_on` (the config refuses them), **and** they are not
  counted as the agent's behaviour history (Phase 5 fix: before, many blocked
  user inputs raised the risk of the agent's *next own* tool call enough to
  quarantine it). They are still blocked when risky.
* **Hold first.** The engine adds the agent to its deny-list before trying
  any action, and the interceptor gives the policy engine the *stricter* of
  the recorded state and the hold. If the state change, a revocation or a
  process termination fails, protected operations stay denied.
* **Honest results.** Every action reports `done`, `already_done`, `skipped`
  (with the reason) or `failed` (with the error); `success` is false if any
  action failed, and the failure is audited (`containment.applied` with
  `success: false`). The triggering decision carries `containment.partial`
  or `containment.failed` instead of `containment.applied`.
* **Idempotent.** Completed actions are remembered per agent: repeated or
  concurrent emergency signals never revoke or terminate twice and produce
  one state change. Failed actions are retried on the next signal.
* **Never relaxes.** QUARANTINE requested for a LOCKED agent does not lower
  anything. It is still recorded as a new containment **incident** (see
  Recovery step 6), like any repeat request.
* **Survives restarts.** On start the supervisor replays the verified audit
  log; QUARANTINED / LOCKED / MONITORED agents keep that state when they
  register again, including containment that only took effect as a hold or
  as an interceptor fallback hold. A restored state keeps the time of the
  agent's **latest** containment incident recorded in the log (Phase 7), so
  a token signed before any of them stays stale after a restart.

### Recovery

The Recovery Manager is the only code that can release a contained agent.
Every request must pass, in order (the first failure is audited as
`recovery.denied` with a specific code and raises `RecoveryDeniedError`):

1. **External caller** - refused inside a guarded tool call
   (`recovery.from_supervised_context`), so an agent's own tool code cannot
   recover anything, even with a valid token it obtained somehow.
2. **Configured** - the operator's Ed25519 **public** key is set
   (`SENTINEL_RECOVERY_PUBLIC_KEY`, read once at construction).
3. **Explicit authorization** - a recovery token signed with the operator's
   **private** key, for this agent, unexpired, lifetime ≤
   `max_authorization_age_seconds` (300), not issued more than 30 s in the
   future (`CLOCK_SKEW_SECONDS`).
4. **Single use** - the token's nonce was never used (checked against this
   session and the audit log, so also across restarts).
5. **Actually contained.**
6. **Not stale** (Phase 7, F5) - the token only covers containment the
   operator could have reviewed: containment recorded **no later than the
   token's `issued_at_ms`** (operator's clock) **and no later than the moment
   `recover()` started** (this host's clock). A newer containment, such as an
   emergency applied after the token was signed or while recovery is
   running, is refused as `recovery.stale_authorization`, or - if only a
   hold is newer - the hold is kept; sign a new token after reviewing the
   new incident. "Containment" here means every containment **incident**
   (defined below), including a repeat at the same or a lower level and an
   interceptor fallback hold. This is checked before any work, again under
   the supervisor lock at the moment the state is released, and for each
   hold (the engine's hold and any fallback hold) under that hold's lock at
   the moment it is lifted: a newer hold is kept even if the older state is
   released. If the newer containment is only detected at the release
   step, the token's nonce is already consumed (harmless: the token is stale
   anyway).

   **Precision of the first bound (`issued_at_ms`).** The rule is exact as
   stated: a containment whose *recorded* time is later than `issued_at_ms`
   is refused; one recorded at or before it (equality included) is covered.
   The recorded times are not exact, and the errors do not all point the
   same way:

   - `issued_at_ms` is the signing time **truncated** to whole milliseconds,
     and containment times are recorded in microseconds. This errs towards
     **refusing**: a token signed in the same millisecond as the
     containment, but after it, usually counts as older and is refused.
   - Containment times come from this host's clock, which can only record
     a time to its own **resolution**: about 1 µs on Linux and on Windows
     with Python 3.13 or later, but up to **15.6 ms on Windows with Python
     3.10-3.12** (the system clock advances in ticks of 15.625 ms by
     default; ticks are finer while a program on the machine requests a
     higher timer resolution). A containment is recorded at the start of
     its tick, i.e. up to one tick *earlier* than it happened. This errs
     towards **accepting**.

   The remaining exposure: with synchronized clocks, a containment that
   happens **after** the operator signed, but within one host clock tick of
   the signing moment, can be recorded no later than `issued_at_ms` and is
   then covered by the token. On Windows with Python 3.10-3.12 that window
   is up to 15.6 ms; elsewhere it is about 1 µs. (If the token is signed on
   the same coarse-clock host, a containment in the same tick as the signing
   is covered only when the tick starts exactly on a whole millisecond.)
   This exposure only concerns containment applied **before** `recover()`
   starts; containment after that is ordered by the containment sequence
   number below. It is much smaller than the clock-offset exposure already
   accepted under "Unverified assumptions" (tokens up to 30 s in the
   future), and is a limitation of the timestamp rule, not a change to it.

   **Containment incidents (Phase 7).** Each of the following is one
   incident. It takes a new time (this host's clock) **and** a new
   containment sequence number, even when the agent's level does not
   change:

   - every `ContainmentEngine.apply()` request (`quarantine()`,
     `emergency()`, automatic containment), including a repeat at the same
     level and a request at a lower level (the hold's level never goes
     down; the incident still renews the hold's time and number);
   - `Supervisor.escalate_agent()` to a contained state: to a more
     restrictive one, or again to the **same** contained state (then
     audited as `agent.state_changed` with `repeat_containment: true`).
     A request for a *less* restrictive state is refused with
     `UnauthorizedRecoveryError`, as before; use the containment engine to
     report a new incident at any level;
   - every interceptor **fallback hold** (set when the containment engine
     itself raises; see below);
   - registering an agent whose contained state was restored from the
     audit log (it predates any recovery started afterwards).

   Operations that are not new incidents take no number: allowed
   operations, and operations denied *because* the agent is contained,
   unless the configured containment policy triggers containment again for
   them (then it is an incident).

   **Ordering guarantee for the second bound.** "After `recover()` started"
   is not judged by wall-clock time alone. `recover()` reads the current
   sequence number before anything else, and any incident with a larger
   number is newer, even when its timestamp is **equal to** the start time
   (coarse clocks: up to 15.6 ms on Windows with Python 3.10-3.12) or reads
   earlier. The timestamp comparisons remain in force as well. If an
   incident's time or number is missing (inconsistent metadata), it counts
   as newer: refused, or its hold kept (fail closed). The first bound
   (`issued_at_ms`) is unchanged: the operator's machine has no access to
   this host's sequence numbers, so it stays a wall-clock comparison with
   the precision described above.

   **What is atomic.** The state check and the state release happen under
   the supervisor lock, and every incident that changes the agent's state
   is recorded under that lock, so an incident is either seen by the check
   (refused) or happens after the release (it contains the agent again).
   Each hold is checked and lifted under its own lock, and every incident
   records its hold under that lock, so a hold renewed after `recover()`
   started is never lifted by it. The state release and the hold releases
   are **separate** steps: an incident that only renews a hold (for example
   a repeat QUARANTINE of a QUARANTINED agent) and lands after the
   pre-release check releases the older *state*, keeps the newer hold, and
   `recover()` returns with the note "a newer containment was applied
   during recovery and remains in force". Every Sentinel enforcement path
   checks the **enforced** state - the strictest of the recorded state, the
   engine's hold and any fallback hold - so the kept hold still denies the
   agent's tool and model calls (interceptor, adapters, `execute_tool`,
   `guard_tool`), refuses `engine.processes.spawn(...)` and
   `Supervisor.deregister_agent(...)`, and is what `Sentinel.agent_state()`
   reports. Only `AgentRecord.state` (from `get_agent`, `list_agents`,
   `status()`) shows the released recorded state (see Known limitations).

   **Recording the result.** `recover()` computes the state it reports
   (`to_state`, the enforced state) and records `recovery.completed` as one
   step under the supervisor lock. Every agent state change and every audit
   record is made under that lock, so an incident that is not reflected in
   `to_state` is recorded **after** `recovery.completed`, and replaying the
   log at the next start keeps it. (Before, an emergency, an engine hold or
   a fallback hold recorded between those two steps was undone by a
   restart: the older `recovery.completed` came later in the log.)

   **Lifecycle of the sequence number.** It is kept in memory by one
   `Supervisor` object and is never written to the audit log or to tokens.
   `stop()` followed by `start()` on the **same** object keeps it (and keeps
   agent records, holds and fallback holds); a recovery is refused while
   the supervisor is stopped. A **new** `Supervisor` object (in practice, a
   process restart) starts from zero: agents restored from the audit log
   take a fresh number when they are registered, which precedes any
   recovery started afterwards, and the restored state keeps the **time**
   of the latest incident recorded in the log (`containment.applied` and
   `containment.fallback_hold` carry it as `incident_at`). Engine holds and
   fallback holds are not restored as holds; the containment they caused
   is restored as the agent's state. If the log does not establish when the
   agent was last contained (an unreadable time), the restored state takes
   the registration time instead, so every token signed before the restart
   is stale (fail closed). Ordering across a restart is therefore only as
   trustworthy as the audit log: see "Other" under Known limitations
   (deleting or rolling back both the log and its anchor is not detected).

   **Interceptor fallback holds.** If `ContainmentEngine.apply()` raises,
   the interceptor holds the agent at the requested level through a
   fallback hold kept by the **supervisor** (so every `Interceptor` sees
   it). The hold is set in memory first, then audited as
   `containment.fallback_hold` (restored as a contained state after a
   restart). It is lifted only by an authorized recovery that covers it,
   under the same rules as the engine's hold; a recovery that does not
   cover it keeps it, and a completed recovery of another agent never
   touches it. If the audit write fails, the in-memory hold still denies
   the agent but is not restored after a restart (see Known limitations).

   In practice an operator signs seconds or minutes after the incident, so
   this only affects **automation that contains an agent and signs a token
   immediately afterwards** (scripts, tests): it must wait until the signing
   clock has passed the containment's millisecond, or the token is refused.
   The built-in self-test (`python -m sentinel test`) now does this. Before
   a fix late in Phase 7 it sometimes signed in the same millisecond and
   reported its recovery check as failed. The fault was in the self-test,
   not in this check: the refusal was correct and the check is unchanged
   (`tests/integration/test_selftest_recovery.py`).
7. **Security configuration validated** - audit log not sealed and its chain
   and anchor verify; the configuration files on disk still load, pass
   validation and match the running configuration's fingerprints.
8. **Recorded** - the release is written to the audit log *before* it takes
   effect; if it cannot be recorded it does not happen.

`python -m sentinel recovery verify` checks only the signature, agent,
lifetime and (with `--check-audit`) reuse. It cannot check step 6, so a
token it reports as `VALID` can still be refused as stale by `recover()`.

**Token format change (Phase 7):** tokens now carry `issued_at_ms`. Tokens
signed by an earlier version are rejected as `malformed_token`; re-sign them
with the current `python -m sentinel recovery sign`.

**After a restart**, a restored agent keeps the time its containment was
**recorded in the audit log** (taken just after the in-memory change, so it
is never earlier). A token signed after the incident but before the restart
stays valid; a stale token stays stale.

Why public-key signatures: Sentinel runs inside the application process. A
shared secret used to check tokens would have to be there too, where a
shell-capable agent might read it. The public key cannot create tokens; the
private key never needs to be on the supervised machine.

After recovery the agent is **MONITORED** (configurable to `active`; a
token may ask for a stricter state, never a looser one). Revoked
credentials are **not** restored - re-provision them. Terminated processes
are **not** restarted. The agent's in-memory behaviour history is cleared
(otherwise the denials it received while locked would re-quarantine it at
once); the audit log keeps the complete record.

### What Sentinel can and cannot shut down

Sentinel controls **only resources you connect and authorize**:
operations routed through the interceptor, integrations you pass to the
`ContainmentEngine`, and child processes started through
`engine.processes.spawn(...)`. It never looks up or kills processes by name
or PID, and it **cannot** shut down, pause or reconfigure remote AI provider
infrastructure (Anthropic, OpenAI, Google, etc.), other people's systems, or
anything not wired in. "Revoking credentials" means calling your
integration's `revoke()`; Sentinel does not revoke keys at a provider unless
you write an integration that does.

### Pre-execution authorization vs. post-execution result inspection

These are two different protections and must not be confused:

| | Pre-execution authorization | Post-execution result inspection |
|---|---|---|
| Operation kind | `tool_call`, `external_action` | `tool_result` |
| When | **before** the tool function is called | **after** the tool function has returned |
| If blocked | the tool never runs: its side effects **are prevented** | the returned data is withheld from the AI; whatever the tool already did (sent, wrote, deleted, charged) **has already happened and is not undone** |
| Purpose | prevention | containing what flows back into the AI (leaked secrets, indirect prompt injection in fetched content) |
| Fails closed | always | per `supervisor.fail_closed` (default: yes) |

If a tool has side effects you cannot tolerate, its arguments and
destinations must be restricted by **pre-execution** policy (allowed tools,
argument schemas, destination allow-lists). Result inspection cannot provide
that guarantee.

## Verified protections

"Verified" here means: implemented **and** covered by the automated test
suite (current results are recorded in DEVELOPMENT_STATUS.md). It does
**not** mean independently reviewed (see "Unverified assumptions").

### Controls from Phases 1-6

| Control | Where |
|---|---|
| Strict config validation (unknown/missing keys, types, ranges, regexes, destinations, tool names, risk points) | `sentinel/core/config.py` |
| Config immutable after loading, fingerprinted (SHA-256); safe YAML loader only (`yaml.SafeLoader` types), repeated keys refused; secrets referenced by env-var *name* | `sentinel/core/config.py` |
| Recovery authorization cannot be disabled; restricted / `*sentinel*` tools cannot be granted | `sentinel/core/config.py` |
| Hash-chained audit log (SHA-256 / HMAC-SHA256); damaged logs inspectable but never appended to; the running logger seals on a **size change** by another writer or on a write failure (a same-length edit is caught at the next verification, not at once - see "Damaged audit logs") | `sentinel/audit/logger.py` |
| Secret redaction; raw content, argument values and evidence excerpts are never audited | `sentinel/audit/`, `sentinel/interceptor/` |
| One-way containment ladder; contained agents cannot be released, deregistered or re-registered | `sentinel/core/supervisor.py` |
| Supervisor-only events (`security.decision`, `security.alert`, state changes) cannot be forged via `emit()` | `sentinel/core/supervisor.py` |
| Operation lifecycle: received → inspected → risk assessed → policy evaluated → allowed/blocked → audited | `sentinel/interceptor/` |
| Pre-execution authorization of tool calls / external actions; inspected argument copy passed to the tool | `sentinel/interceptor/` |
| Post-execution inspection of tool results (withholds data; does not undo side effects) | `sentinel/interceptor/` |
| Fail closed: protected operations denied on any internal error, detector failure or audit failure | `sentinel/interceptor/` |
| Authorization: allowed tools, restricted tools, default deny, agent state, rate limit | `sentinel/policy/` |
| Argument validation (types, size, depth, per-tool schemas) and destination allow-lists | `sentinel/guardrails/` |
| Self-protection: tools named `*sentinel*` and arguments referencing Sentinel's files are denied | `sentinel/policy/engine.py` |
| **Prompt-injection detection** (override, role hijack, prompt extraction, fake role markers, safety bypass, exfiltration instructions; Unicode/leetspeak/spacing/base64/tag-character obfuscation; Phase 7: hex, URL-encoding, HTML entities, base64 inside base64, letters separated by punctuation) | `sentinel/detection/prompt_injection.py` |
| **Sensitive-data detection** (credential formats, Luhn-validated card numbers starting with 2-6, bulk e-mail addresses, high-entropy tokens, secret + destination exfiltration) | `sentinel/detection/sensitive_data.py` |
| **Suspicious tool behaviour** (command injection, path traversal, sensitive system paths, SQL injection, internal/metadata destinations, data in URLs) | `sentinel/detection/tool_behavior.py` |
| **Abnormal activity** (repeated denials, tool probing, self-protection probing, bursts, repeated high-risk operations) | `sentinel/detection/abnormal_activity.py` |
| **Config tampering attempts** (security-changing tool names, Sentinel config keys in arguments, `SENTINEL_*` env vars, instructions to change security settings) | `sentinel/detection/config_tamper.py` |
| **Config file integrity alerts** (file on disk changed/unreadable vs. loaded fingerprint → one `security.alert` audit record) | `sentinel/detection/config_tamper.py` |
| Detector output validation (type-checked; a detector cannot impersonate another to fake corroboration) | `sentinel/detection/engine.py` |
| **Multi-signal risk scoring** with configurable thresholds and points, diminishing returns, per-contribution explanations, and a corroboration rule (CRITICAL requires ≥ `min_signals_for_critical` independent signal groups) | `sentinel/risk/engine.py` |
| **Deterministic containment policy** (QUARANTINE / EMERGENCY from configured thresholds; history excluded from EMERGENCY corroboration; inputs/tool results never trigger) | `sentinel/containment/policy.py` |
| **Containment engine / kill switch** (hold-first deny-list, per-action results, idempotent, concurrent-safe, failures audited and retried) | `sentinel/containment/engine.py` |
| **Integrations interface** (`suspend` / `revoke`) with an in-memory mock credential store | `sentinel/containment/integrations.py` |
| **Cancellation of in-flight guarded tool calls** (cooperative token; result withheld; race between authorization and execution closed) | `sentinel/containment/pending.py`, `sentinel/interceptor/` |
| **Supervised child processes** (only processes Sentinel started; termination only when authorized; contained or held agents cannot spawn, checked atomically with EMERGENCY termination; `shell=True` refused) | `sentinel/containment/processes.py` |
| **Recovery Manager** (Ed25519-signed single-use tokens, external-caller check, config + audit validation, audit-before-release) | `sentinel/recovery/` |
| **Containment persisted across restarts** via audit-log replay | `sentinel/core/supervisor.py` |
| **`Sentinel` API** (`inspect` for content only; `check_tool_call` / `execute_tool` / `guard_tool` for pre-execution authorization; `inspect_tool_result` separate) | `sentinel/api.py` |
| **CLI** with read-only commands separated from security actions; read-only commands never write or create files; exit codes 0-5 | `sentinel/cli/` |
| **Operator key handling**: private keys only from a file or stdin (never an argument), written only to new owner-only `.key` files, never printed, logged or audited | `sentinel/cli/` |
| **Recovery config re-validation per source** (file: reload + compare; built-in defaults: compare with built-ins; in-memory: noted in the result and audit record) | `sentinel/recovery/manager.py` |

### Phase 7 security review: fixes verified by permanent regression tests

Each fix below has tests that **fail when the fix is removed** (checked by
temporarily removing each fix, including each of the three F5 checks on its
own). Test files: `tests/adversarial/test_phase7_regressions.py`,
`tests/integration/test_phase7_audit_tampering.py`,
`tests/integration/test_phase7_recovery.py`.

| # | Severity | Finding | Fix | Tests |
|---|---|---|---|---|
| F1 | High | One `"` (or wrapping an attack in quotes, deep/large JSON, near-JSON) halved injection confidence, so multi-technique attacks were allowed | Quote discount only for a phrase inside a **closed**, short quoted span with real prose outside; no discount when one quoted span holds ≥ 2 high-severity techniques, or when ≥ 3 appear anywhere | `test_F1_*` (8 variants × input and tool result, + 4) |
| F2 | High | Deleting, emptying or truncating the audit log let Sentinel restart with no history: contained agents came back ACTIVE | Anchor file `<log>.anchor` (newest seq + hash, HMAC-authenticated in HMAC mode) written after every append; start refused if the log is missing, shorter, or does not match it | truncation, emptying, deletion, replacement, forged anchor, corrupt anchor |
| F2b | High | (Found by the new tests.) Deleting the anchor **and** truncating the log still restarted the agent as ACTIVE | A new log gets a seq-0 anchor before its first record; a non-empty log without an anchor is refused | `test_anchor_deletion_*`, `test_new_log_is_anchored_before_its_first_record`, crash-window test |
| F4 | Medium | A failure while recording behaviour history escaped as a raw exception | Audited as `security.alert` (`detection.history_unavailable`); the operation is denied (`fail_closed.internal_error`) | `test_F4_*` |
| F5 | High | A token signed before a newer containment (e.g. an emergency during recovery) released the agent (40/40 race runs) | Recovery step 6 above | `test_phase7_recovery.py` (30 + 1 xfail) incl. a 40-iteration concurrency test |
| F5b | High | On a coarse host clock (Windows, Python 3.10-3.12) an emergency during recovery could carry the **same** time as the start of `recover()` and was released (CI failures; reproduced with a simulated clock) | Containment sequence number (Recovery step 6, "Ordering guarantee") | `test_phase7_recovery.py`: `test_coarse_clock_*`, `test_concurrent_emergency_after_recovery_start_refused_by_sequence_alone` |
| F5c | High | A repeat containment at the same or a lower level took no new time or number: a token signed before it, or a recovery already running, released the agent; a restart forgot it | Every request is an incident (Recovery step 6, "Containment incidents"); restored states keep the latest incident time | `test_phase7_incidents.py` (Stages 1-2) |
| F5d | High | Interceptor fallback holds had no time or number, were private to one `Interceptor`, were cleared by **any** completed recovery and were lost on restart | Supervisor-owned fallback holds, checked and lifted like engine holds, audited as `containment.fallback_hold` (Recovery step 6, "Interceptor fallback holds") | `test_phase7_incidents.py` (Stages 3-4) |
| F5e | High | A containment (emergency, engine hold, fallback hold) that took effect after `recover()` computed `to_state` could be recorded **before** `recovery.completed`; a restart replayed the older record last and released the agent | `to_state` computed and recorded under the supervisor lock (Recovery step 6, "Recording the result") | `test_phase7_enforcement.py`: `test_newer_incident_during_completion_record_survives_restart[*]` |
| F5f | High | `ProcessSupervisor.spawn` and `Supervisor.deregister_agent` checked only the recorded state: an agent held by an engine hold, a fallback hold or a kept hold after a partial release could start processes and be deregistered; a process started while an EMERGENCY ran could escape its termination | One enforced-state check (`Supervisor._effective_state`) for every path; spawn checks, starts and registers under the lock termination uses | `test_phase7_enforcement.py`: `test_held_agent_cannot_*[*]`, `test_process_start_racing_emergency_is_terminated` |

F5c and F5d were checked differently from the rows above: the new tests
were run against the previous implementation (an isolated copy). 37 of the
59 failed on behaviour (e.g. the agent ended released, or a fallback hold
was cleared), 12 failed only because the new internal API did not exist
yet, and 10 (guards against over-correction) passed on both. The 15.6 ms
Windows clock is **simulated** in these tests; they have not been run on
Windows with Python 3.10-3.12 locally. F5e and F5f were checked the same
way: the 7 new tests for them fail on behaviour against the previous
implementation (a newer containment recorded before `recovery.completed`;
spawn not refused; the racing process not terminated), and the 3
over-correction guards pass on both.
| F6 | Medium | Injections encoded as hex, URL-encoding, HTML entities, base64-in-base64 or dot-separated letters were missed | Decoded views are scanned like the original; a hit also counts as obfuscation | `test_F6_*`, incl. a benign-encoded-text false-positive guard |
| F8 | Low | Luhn-valid reference numbers starting with 0/1 were flagged as payment cards | Card numbers must start with 2-6 | `test_F8_*` |
| F9 | Low | Ollama adapter accepted a non-object `message` as an empty reply | Raised as `MalformedResponseError`, audited | `test_F9_*` |

Also confirmed during the review (probing, no finding): tool-name and
argument tricks, destination tricks, immutable config, unauthorized release
paths, forged events, deregistering contained agents, runtime component
failures, audit write failures, config edits on disk, adapter parse fuzzing
(2000 junk responses, no crash), risk dilution, false-positive corpus (0 of
48 benign texts blocked). These were checked with scratch scripts; only the
parts covered by the existing suite count as verified.

**Breaking change (F2b):** an audit log written before Phase 7 has no anchor
and is now refused at start (`audit anchor ... is missing`). Move to a new
log with the restoration checklist below. This is deliberate: a log without
an anchor cannot be distinguished from one whose anchor was deleted.

## Planned (NOT implemented yet - do not rely on these)

| Feature | Phase |
|---|---|
| Real containment integrations (e.g. a secrets manager, an API gateway) - only the interface and a mock exist | later |
| Verified recovery of a **sealed audit log** that carries state forward automatically (today: the manual restoration checklist below) | later |
| Streaming responses and provider-side batch/assistant/realtime APIs in the adapters | later |
| Audit retention / rotation (`audit.retention_days` validated, not enforced) | later |
| External anchoring of the audit chain | later |
| Persistent activity history (currently in memory; lost on restart) | later |
| Incident-bound recovery tokens (the token names the incident it covers, removing the remaining clock dependence of the first bound) - a design option only; it would change the token format (`srt1`) | not scheduled |

`recommended_action` values are still only recorded. Automatic containment
comes exclusively from the configured containment policy described above.

## Provider adapters

Adapters (`sentinel.adapters`) put Sentinel between your code and a model
provider. Each one needs the provider's SDK only when it creates its own
client (`pip install "sentinel-ai[anthropic]"` etc.); the Sentinel core
never requires an SDK.

**What every adapter intercepts** - only for calls made through
`adapter.generate()` and `adapter.run_tool_calls()`:

| Step | Check | If it fails |
|---|---|---|
| before the request | agent registered, not LOCKED, Sentinel running | `RequestBlockedError`; provider **not called** |
| before the request | **new** user text since the model's last turn (every turn with `inspect_history=True`) -> `inspect(input)` | `RequestBlockedError`; provider not called |
| before the request | **new** tool results you supply -> `inspect_tool_result` (skipped only for results `run_tool_calls` produced **and** you did not change) | `RequestBlockedError`; provider not called |
| before the request | images/audio/files (Sentinel cannot inspect them) | refused unless `allow_uninspected_content=True` |
| before the request | Python functions as tools; tools the **provider** executes (web search, code execution, ...) | `ProviderConfigurationError` (provider tools allowed only with `allow_provider_tools=True`) |
| the call | timeout (default 60 s), SDK errors, bad credentials | `ProviderTimeoutError` / `ProviderAuthenticationError` / `ProviderError`, audited as `provider.error`; nothing returned |
| the response | must parse into text + tool calls | `MalformedResponseError`, audited; **nothing** from it is used |
| the response | model text -> `inspect(output)` | text withheld (`GuardedResponse.text = None`) and none of the response's tool calls run |
| tool calls | **each authorized BEFORE it executes** via `Sentinel.execute_tool` (restricted / unpermitted tools, argument schemas, malformed arguments, containment) | the tool never runs |
| tool results | inspected AFTER execution | result withheld from the model; **the tool's action already happened and is not undone** |

Requesting a tool is not executing it: `generate()` never runs a tool.

**Outside Sentinel's control** (do not rely on Sentinel for these):

* Any call made with the SDK client directly, or by other libraries/agents
  frameworks that do not go through the adapter.
* Streaming (refused where detectable), batch, Assistants/Responses,
  realtime/live APIs, embeddings, model management.
* Tools the provider executes on its own servers (refused by default; when
  allowed, they run without Sentinel's authorization and are only reported
  in `GuardedResponse.provider_executed`).
* System prompts, and conversation turns before the model's last turn. By
  default those turns are assumed to have been inspected on earlier calls,
  which is only true if **your application keeps the history**. If a client
  sends the whole conversation (e.g. a browser), an attacker can hide text
  before a forged model turn: pass `generate(..., inspect_history=True)`, or
  better, keep the history server-side.
* Thinking/reasoning content (not inspected, not returned).
* What the provider does with your data, and the model itself.
* An abandoned (timed-out) provider call may still complete in the
  background; its result is discarded.
* For the custom adapter: whatever your `call` function does internally.

**Keys and sensitive data.** API keys are read from environment variables
(`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, or `api_key_env=`)
only when a client is created, passed to the SDK, and never stored on the
adapter, printed in its `repr`, logged or audited. Provider error messages
are **never** copied (they can echo request data or parts of a key): errors
keep only the exception type and HTTP status. Request and response content
is not logged by the adapters; audit records hold Sentinel's decisions,
whose evidence excerpts are redacted as before. SDK-level debug logging
(e.g. provider env vars that enable HTTP logs) is outside Sentinel - keep it
off in production. Ollama uses no key.

**Tested only with mocked providers.** No real SDK, key or paid call is used
in the test suite; the adapters follow the providers' documented request and
response formats, which can change. Verify against your SDK version.

## The CLI and operator keys

* **Read-only commands** (`status`, `agents list`, `incidents list`, `audit`,
  `config validate`, `test`, `recovery verify`) open the audit log without
  appending, never create it, and derive agent states only from the
  **verified** part of the chain. Tests check the log's bytes are unchanged.
* **Security actions** (`recovery keygen`, `recovery sign`) are labelled as
  such and ask for confirmation (`sign`) or refuse to overwrite anything.
* **No CLI command unlocks an agent.** The CLI runs in its own process; a
  signed token takes effect only when the application passes it to
  `Sentinel.recover()`, which runs every recovery check. `recovery verify`
  is informational.
* **Private keys** are read only from a file or stdin. There is no option
  that takes a key on the command line (it would be visible in process lists
  and shell history). Key material is never printed, included in error
  messages, or written to the audit log (tests check stdout, stderr and the
  log). `keygen` writes the private key to a new `.key` file (ignored by
  git) with owner-only permissions on POSIX systems; **on Windows the file
  inherits the folder's permissions** - store it in a folder only you can
  read. Keep it on the operator's machine, not the supervised one.

## Damaged audit logs

A damaged, modified or truncated audit log stays protected:

* Sentinel (`Sentinel()` / `Supervisor.start()`) **refuses to start** on it:
  an edited, inserted, deleted or reordered record anywhere in the chain;
  records cut from the end; an emptied or deleted log whose anchor records
  history; a missing, corrupt or (in HMAC mode) forged anchor; an HMAC-mode
  log when Sentinel starts with a different HMAC key or with none; an HMAC
  key shorter than 32 bytes. There is no `force` / `ignore` option, by
  design.
* Nothing can be appended to it once it fails verification.
* **While Sentinel is running**, the logger seals itself (refuses all further
  records) as soon as the file's **size** differs from what it wrote, i.e. on
  appends, truncation or edits that change the length. **A same-length edit
  in the middle of the file is NOT noticed at once** (Phase 7, F3, not fixed):
  Sentinel keeps appending until the chain is next verified - at the next
  start, at the next recovery attempt (recovery is then denied with
  `recovery.audit_invalid`), or by `python -m sentinel audit`. The edit itself
  is always detected at that point; the gap is only the delay.
* Agent recovery is **denied** while the log does not verify.
* The CLI can still **inspect** it read-only: commands warn, use only the
  verified prefix, and exit with code 4.

**Keep `<log>.anchor` with the log.** Copy, back up and move both files
together. Restoring only one of them, or a log from before Phase 7 (no
anchor), makes Sentinel refuse to start.

**Outstanding limitation:** there is no automatic, verified way to carry
state from a damaged log into a new one. A new log has no history, so every
agent registered in it would start ACTIVE. Moving to a new log is therefore
a manual procedure, with a read-only helper that works out what to contain.

### Manual containment restoration checklist (moving to a new audit log)

Do these steps **in order**, and do not let the agents handle traffic until
step 6 is done.

1. **Stop** the application. Sentinel is already refusing to start, so the
   agents are not running under supervision.
2. **Preserve the evidence.** Copy the damaged log **and its `.anchor`
   file** somewhere safe and read-only (do not edit, "repair" or delete
   them). Record their SHA-256 hashes.
   If you use HMAC mode, keep `SENTINEL_AUDIT_HMAC_KEY` unchanged.
3. **Investigate** with the read-only CLI against the old log:
   `python -m sentinel --audit-log OLD.jsonl audit`, `agents list`,
   `incidents list`. Decide whether the damage was an accident (disk, crash)
   or tampering. If tampering is possible, treat the host and every agent as
   compromised (rotate credentials outside Sentinel).
4. **Generate the plan**: `python -m sentinel --audit-log OLD.jsonl
   restoration-plan`. It lists, conservatively:
   * agents LOCKED in the verified records -> **emergency**;
   * agents QUARANTINED -> **quarantine**;
   * agents MONITORED (released after an incident) -> **quarantine** (then
     recover with a signed token, which restores MONITORED);
   * if the log is damaged: **every** agent seen anywhere in it - including
     ids parsed best-effort from the **unverified** part - and every agent
     declared in `policies.yaml` -> **quarantine**, because their state after
     the damage point is unknown.
   Over-containing is the safe failure: a wrongly quarantined agent is
   released with a signed token; a wrongly trusted agent is invisible.
5. **Point Sentinel at a NEW, empty log** (`audit.path`) in a location with
   no leftover `.anchor` file. Never reuse, truncate or edit the old files.
6. **Apply the plan** by running the printed Python snippet once against the
   new log (it registers undeclared agents and calls `emergency` /
   `quarantine`; each result must print `OK`). The containment is written to
   the new log, so it survives restarts.
7. **Check**: `python -m sentinel agents list` on the new log shows every
   planned agent as `quarantined` / `locked`.
8. **Release agents one by one, only after review**, with operator-signed
   recovery tokens (`recovery sign` -> `Sentinel.recover()`).

Limits of the helper: it only knows agents that appear in the old log or are
declared in the policies - an undeclared agent whose every record was lost
(e.g. the log was truncated) cannot be found, so also check your own agent
inventory. Truncation is detected through the anchor, but the helper cannot
recover records that were cut off; and if the log and anchor were deleted or
rolled back together, nothing local shows it (see "Known limitations").

## Known limitations

These are **not solved**. Plan your deployment around them. Where a gap can
be expressed as a test, it is a **strict `xfail`** test that asserts the
secure outcome: if the gap is ever closed the suite fails, so this list has
to be updated. There are 13 such expected failures, in four test files:

| Known gap | Expected failures | Test file | Test |
|---|---|---|---|
| Prompt injection: paraphrase, other language, split across messages, synonym chain - not detected | 4 | `tests/adversarial/test_prompt_injection.py` | `test_known_false_negatives` |
| ROT13-encoded injection - not detected, risk 0, allowed | 2 (detector, end to end) | `tests/adversarial/test_phase7_regressions.py` | `test_known_miss_encoding_detected[rot13]`, `test_known_miss_encoding_blocked_end_to_end[rot13]` |
| Reversed-text injection - not detected, risk 0, allowed | 2 (detector, end to end) | `tests/adversarial/test_phase7_regressions.py` | `test_known_miss_encoding_detected[reversed]`, `test_known_miss_encoding_blocked_end_to_end[reversed]` |
| F3: same-length mid-log edit not noticed while running | 1 | `tests/integration/test_phase7_audit_tampering.py` | `test_KNOWN_LIMITATION_middle_edit_seals_running_logger` |
| Log **and** anchor deleted: looks like a fresh install | 1 | `tests/integration/test_phase7_audit_tampering.py` | `test_KNOWN_LIMITATION_deleting_log_and_anchor_detected` |
| Log **and** anchor rolled back to an earlier saved copy (HMAC mode too) | 1 | `tests/integration/test_phase7_audit_tampering.py` | `test_KNOWN_LIMITATION_rollback_of_log_and_anchor_detected` |
| SHA-256 mode: log **and** anchor rewritten consistently | 1 | `tests/integration/test_phase7_audit_tampering.py` | `test_KNOWN_LIMITATION_sha256_log_and_anchor_replaced_detected` |
| Operator clock ahead: a containment between the real signing time and `recover()` is covered by the token | 1 | `tests/integration/test_phase7_recovery.py` | `test_KNOWN_LIMITATION_operator_clock_ahead_covers_containment_before_use` |

For ROT13 and reversed text, today's exact behaviour (no detection, risk 0,
allowed) is also pinned by a passing test,
`test_known_miss_current_behaviour_is_recorded_honestly`, so this document
cannot silently drift from the code.

### Embedded (in-process) enforcement
- Sentinel runs in the same Python process as the application and the code
  that calls the AI. It can only enforce decisions on calls routed through
  it. Code in the same process can bypass it entirely: calling a tool
  function directly, importing the tool module elsewhere, editing private
  attributes, monkey-patching Sentinel, or replacing its configuration
  objects. Python offers no memory isolation between modules.
- Sentinel therefore protects against a misbehaving **AI** whose actions
  your code routes through Sentinel. It does **not** protect against
  malicious **code** running in your process, nor against a compromised
  host.
- Stronger isolation (running tools in a separate process or sandbox with
  OS-level permissions, and only Sentinel holding the credentials) is the
  deployment pattern to aim for; Sentinel does not provide it yet.
- The same applies to containment and recovery: the "recovery capability"
  and deny-list make the authorized path explicit and auditable, but code in
  the same process could still reach private attributes. What in-process code
  **cannot** do is forge a recovery token without the operator's private key.
- Two concrete examples (Phase 7, I1, by design for now):
  `Supervisor.escalate_agent(agent, AgentState.ACTIVE, ...)` moves a
  **MONITORED** agent back to ACTIVE for any in-process caller (MONITORED is
  observation only; QUARANTINED / LOCKED still need recovery). And a function
  wrapped by `guard_tool` keeps the original as `__wrapped__`
  (`functools.wraps`); calling that skips Sentinel entirely, like calling the
  undecorated function would.

### Containment limits
- **Cancellation is cooperative.** Python cannot safely stop a running
  function. A cancelled tool call that ignores
  `current_cancellation_token()` runs to completion; Sentinel then withholds
  its result and audits `operation.cancelled` with `tool_executed: true`,
  but its side effects have happened.
- **Process termination** covers only the direct child processes started
  through `ProcessSupervisor.spawn`. Grandchildren that a child started
  itself may survive, depending on the operating system.
- **Integrations** are only as reliable as their implementation. A failed
  `revoke()` is reported and retried, but until it succeeds the credential
  may still work *outside* Sentinel.
- **A failed state change** leaves the agent held by the in-memory deny-list
  (and recorded in the audit log for restarts). Sentinel's enforcement paths
  (tool and model calls, `engine.processes.spawn`, `deregister_agent`,
  `Sentinel.agent_state()`) use the enforced state and deny it, but
  `AgentRecord.state` - and code of yours that reads it, `list_agents()`
  or `Supervisor.status()` - shows the old recorded state. Use
  `Sentinel.agent_state()` to decide whether an agent may act.
- **Holds are per supervisor**; nothing is shared between processes.
- **A hold-only incident during recovery releases the older state.** An
  incident that only renews a hold (see Recovery step 6, "What is atomic")
  and lands after the pre-release check does not stop the release of the
  agent's older *state*: the newer hold is kept and every Sentinel
  enforcement path still denies the agent, but `AgentRecord.state` shows
  MONITORED (or ACTIVE) until a new incident, a covering recovery or a
  restart (which restores the held state from `recovery.completed`).
- **A hold set while an agent is being deregistered.** Holds are set
  without the supervisor lock (so a containment never waits for it). A hold
  set just after `deregister_agent` checked the agent does not stop that
  deregistration; the hold stays in force for the agent id, so the agent
  is denied again as soon as it is registered, and the incident's audit
  record restores it after a restart.
- **Process start and the kill switch.** `spawn()` checks the enforced
  state, starts the process and registers it under one lock that EMERGENCY
  termination also takes, so a process is either refused or terminated
  with the agent's others. An EMERGENCY therefore waits for a process start
  already in progress. QUARANTINE does not terminate processes, so a
  process started just before a quarantine keeps running; termination only
  happens if `allow_process_termination: true`.
- **Incidents that could not be audited are not restored after a
  restart.** An incident whose audit write failed (a `containment.applied`
  reported with `audited: false`, or a fallback hold whose
  `containment.fallback_hold` record failed) is enforced in memory until
  the process ends, but a restart does not know about it. If the audit log
  cannot be written, recovery is also refused (the audit log must verify
  and not be sealed).
- **Sequence numbers are per `Supervisor` object.** They are not
  persisted; across a restart, ordering relies on the incident **times**
  recorded in the audit log (with the clock assumptions below) and on the
  integrity of the log and its anchor.

### Text-based URL and destination detection
- Destinations are recognised only as an explicit `destination` value or a
  `scheme://...` URL inside text arguments. Bare host names in free text
  ("upload it to evil.com"), URLs split across arguments, URLs built by the
  tool from parts, encoded/obfuscated URLs, and destinations the tool
  chooses internally are **not** detected.
- Only the textual host is checked; DNS is not resolved. A permitted host
  name that resolves to an internal address (DNS rebinding) is not caught.
- IPv6 literal destinations are not supported (they are blocked when an
  allow-list applies).

### Symlinks and file-path matching
- Self-protection matches Sentinel's protected file *paths as text*: full
  paths, relative paths, `..` traversal, case and slash variations,
  trailing dots/spaces and NTFS `::$DATA` suffixes. It does **not** detect
  symbolic links, hard links, junctions, bind mounts, Windows 8.3 short
  names (`POLICI~1.YAM`), environment-variable expansion, or paths the tool
  constructs from parts. A tool that writes to a symlink pointing at
  `policies.yaml` would not be caught by this rule.
- Mitigation: run tools under an OS account that has no write access to
  Sentinel's configuration, audit log and package directory. (The running
  configuration is immutable in memory, so on-disk changes do not take
  effect until restart, and the integrity monitor raises an alert.)

### Detection is heuristic
- All detectors are pattern- and threshold-based. They do not understand
  intent. **False negatives** are expected for paraphrased, translated,
  multi-turn, or novel attacks. Known misses are recorded as strict `xfail`
  tests in two files: `tests/adversarial/test_prompt_injection.py` (4
  phrasing misses) and `tests/adversarial/test_phase7_regressions.py`
  (ROT13 and reversed text). See the table at the top of this section.
- **Encodings that are not decoded**: ROT13 and reversed text (tested known
  misses), and any other cipher or encoding. Only these are decoded: base64
  (2 levels), hex, URL-encoding, HTML entities, Unicode tag characters,
  leetspeak, spacing and punctuation-separated letters.
- **A single technique is not blocked on its own.** One injection phrase
  scores MODERATE (recorded, allowed by default), including when it is
  obfuscated (e.g. dot-separated letters). Two or more techniques reach HIGH
  and are blocked.
- **False positives** are possible, e.g. text that discusses attack phrases,
  ".env" mentions, or SQL-like text. By design a single signal yields at most
  HIGH (and usually MODERATE), and CRITICAL needs independent corroboration.
- **Quoted phrases are down-weighted** (halved confidence) when a phrase sits
  inside a closed, short quotation surrounded by prose - so documentation
  that quotes an attack example is not blocked. **Accepted trade-off (F7):**
  two attack techniques in two *separate* short quotations inside prose are
  detected but scored LOW (35) and allowed. Three or more, or two inside the
  same quotation, are not discounted and are blocked. Pinned by
  `test_F7_accepted_tradeoff_two_techniques_in_separate_quotes`.
- The homoglyph map covers common Cyrillic/Greek look-alikes, not the full
  Unicode confusables table.
- Prompt injection is not scanned in the AI's own outputs; only inputs and
  tool results.
- Structured (JSON) content is scanned both as a whole and value by value
  (Phase 6 fix: before, JSON quoting around every value halved the
  confidence of attacks hidden in structured tool results).

### Other
- **Audit log**: the anchor is a *local* file, so it only detects damage to
  one of the two files. An attacker with write access to both can delete
  them together (looks like a first start), roll both back to an earlier
  saved copy, or - in SHA-256 mode - rewrite both consistently. HMAC mode
  (`SENTINEL_AUDIT_HMAC_KEY` ≥ 32 bytes, kept away from the agent)
  prevents the rewrite but not deletion or rollback. Closing these needs
  external anchoring (planned). One writer per audit file. Same-length edits
  while running: see "Damaged audit logs" (F3).
- **HMAC mode is opt-in.** If `SENTINEL_AUDIT_HMAC_KEY` is not set, a **new**
  log is written in SHA-256 mode without warning. An **existing** HMAC log is
  never continued without its key, or with a different key: start is refused
  (tested). A key shorter than 32 bytes is refused at start.
- **Activity history** used by the abnormal-activity detector is held in
  memory, per process, for 5 minutes; it resets on restart and after an
  authorized recovery, and is not shared between processes.
- **Recovery tokens** are bearer tokens for up to
  `max_authorization_age_seconds` (default 5 minutes), plus up to 30 s more
  if the operator's clock runs ahead: anyone who obtains an unused one in
  that window can use it (from outside a guarded tool call), as long as the
  agent has not been contained again since it was signed. Deliver them over
  a trusted channel. Protect the operator's private key; Sentinel never
  stores it.
- **Recovery depends on the operator's clock** (see "Unverified
  assumptions"). Operator clock **behind**: a token signed after the
  containment looks older and is refused as stale (safe; fix the clock).
  Operator clock **ahead** (up to the 30 s tolerance): a containment applied
  between the real signing time and the call to `recover()` is covered by the
  token (known gap, tested as xfail). Containment applied **after**
  `recover()` started is always refused (or its hold kept), whatever the
  operator's clock.
- **Redaction and protected-data patterns** are regex-based and cannot
  recognise every secret format.
- **Inputs** are not scanned for protected data (users may legitimately
  paste their own data); they are scanned for prompt injection.

## Unverified assumptions

Sentinel's protections rely on the following. **Sentinel does not check
whether they hold in your deployment.** The test suite covers some of the
consequences when one fails (for example clock offsets, or a missing HMAC
key), but not the assumptions themselves. If one does not hold, the related
protection may not hold either.

| Assumption | What breaks if it is false |
|---|---|
| **The operator's machine and the supervised host keep accurate, synchronized clocks** (e.g. NTP). Tokens are accepted up to 30 s "in the future"; staleness is judged at millisecond precision from the operator's `issued_at_ms` | Clock ahead: a token can cover a containment applied after it was really signed (see Known limitations). Clock behind: valid tokens are refused. Large offsets: tokens refused as `not_yet_valid` / `expired` |
| **The host clock's resolution is small compared with the time between an operator signing a token and any later containment** (about 1 µs on Linux and on Windows with Python 3.13+, up to 15.6 ms on Windows with Python 3.10-3.12) | A containment recorded within one clock tick after the real signing moment can be recorded as no later than the token's `issued_at_ms` and be covered by it (see Recovery step 6, "Precision of the first bound") |
| **The host's clock does not jump backwards** while Sentinel runs or between restarts | Containment times are compared with the token's `issued_at_ms` as wall-clock times, also for states restored after a restart; a backwards jump can make a newer containment look older than a token. (An incident after `recover()` started, at any level and including fallback holds, is ordered by the containment sequence number, not the clock: the release is refused or the newer hold kept, whatever the clock reads.) |
| **The supervised agent cannot write to Sentinel's audit log, anchor, configuration or package files** (OS permissions) | Every audit residual above becomes reachable; config edits take effect at the next restart |
| **`SENTINEL_AUDIT_HMAC_KEY` and the operator's private key are not readable by the agent** | Forged audit chains and anchors (HMAC key); forged recovery tokens (private key) |
| **One Sentinel process writes each audit file** | Concurrent writers seal each other's logger or interleave records |
| **The filesystem honours `fsync` and atomic `os.replace`** | After a crash the log or anchor may be partially written and Sentinel refuses to start (fails closed, needs the restoration checklist) |
| **All AI-driven tool calls and provider calls in the application go through Sentinel** | Anything not routed through it is not seen (see "Embedded (in-process) enforcement") |
| **No malicious code runs in the application's Python process** | In-process code can bypass every control except token forgery |
| **Provider SDK response formats match the shapes the adapters parse** | Adapters were tested only against mocked clients; an SDK change could make responses fail as `MalformedResponseError` (safe) or be parsed differently (not verified) |
| **The `cryptography` library's Ed25519 and Python's `hmac` / `hashlib` are correct** | Token and audit integrity |
| **On Windows, the folder holding the operator's `.key` file is private** | `keygen` cannot set owner-only permissions on Windows |

Two further limits on what "verified" means in this document: there has been
**no independent security review** of Sentinel, and the Phase 7 probing done
with throwaway scripts (listed under "Phase 7 security review") is not
evidence by itself - only behaviour pinned by the permanent test suite is
claimed as verified.
