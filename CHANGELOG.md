# Changelog

All notable changes to Sentinel AI are recorded here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

**No version has been released.** The package version is `0.1.0.dev0`
(pre-alpha). Everything below is unreleased development work, grouped by
development phase. Dates are the dates recorded in the test log in
[DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md), which has the full detail.
Security limitations are listed in [SECURITY.md](SECURITY.md).

## [Unreleased]

### Phase 8 - documentation and GitHub preparation (in progress, 2026-12-06)

#### Added
- `CONTRIBUTING.md` (development setup, test and documentation rules) and
  this changelog.
- README: "What Sentinel AI is" / "is not", installation check, verified
  Python and platform compatibility, how to run the tests, documentation
  index.
- `.gitattributes`: line-ending rules per file type; audit logs, anchors
  and keys are never converted.
- GitHub Actions workflow `.github/workflows/ci.yml` (Ubuntu and Windows,
  Python 3.10-3.14) and `.github/scripts/check_test_report.py` (no skipped
  tests, exactly the documented number of expected failures). Not yet run
  on GitHub.
- `tests/integration/test_examples.py`: the four examples run, and the
  containment demo is deterministic.
- Repository links in the package metadata (`[project.urls]`) and README
  install instructions for https://github.com/Brotherhood-glitch/sentinel-ai.
- `DCO.txt` (Developer Certificate of Origin 1.1, unmodified) and a DCO
  sign-off requirement (`git commit -s`) in CONTRIBUTING.md. No CLA.

#### Changed
- README and SECURITY.md: the HMAC key minimum is stated as 32 bytes (what
  the code checks), not 32 characters.
- Build requirement `setuptools>=77.0.1` (was `>=68`, which cannot build the
  project); the unneeded `wheel` build requirement removed.
- Classifiers list the tested Python version and platform only (CPython
  3.14, Windows 11).
- `.gitignore`: audit-log anchor files (`*.anchor`, `*.anchor.tmp`).
- **Configuration files with a repeated key are refused** (`ConfigError`,
  CLI exit code 3), naming the file, the key and both line numbers.
  `yaml.safe_load` silently kept the last value, so a reviewer reading the
  first one saw a different policy from the one enforced. Keys are compared
  as YAML resolves them (`true`/`yes`, `1`/`1.0`, `~`/`null` are one key).
  Overriding a value merged with `<<` stays legal; a second `<<` in one
  mapping is refused. Still safe types only. The same loader is used when
  recovery re-checks the files on disk (refused as `config_invalid`) and by
  the configuration integrity monitor (`config_integrity.unreadable`). The
  shipped files are unaffected (no repeated keys; same fingerprints).

#### Removed
- The empty `docs/` directory.

#### Fixed
- **Config-integrity alerts were sent once per process.** The interceptor
  sent each `config_integrity` alert (per rule and file) once and never
  again, so a problem that cleared and later returned, or any later
  problem of the same kind on that file, raised no alert. A problem is now
  forgotten once a successful check no longer reports it, so it alerts
  again if it returns; it still alerts only once while it lasts. A check
  that fails clears nothing. Checking and updating the alert state is
  atomic across threads, and alerts are recorded outside that lock, so an
  alert handler that calls back into the interceptor neither deadlocks nor
  repeats the alert.
- **Security (recovery, fail-open on equal timestamps):** a containment
  applied while `recover()` was running, with the same recorded time as the
  start of `recover()`, was treated as covered by the token, so the newer
  (e.g. emergency) containment was released. CI failed two recovery tests
  on Windows with Python 3.10, 3.11 and 3.12. Equal timestamps from a
  coarse system clock are the identified probable cause: the failures were
  reproduced locally by simulating a coarse host clock, not on those
  interpreters.
  Containment incidents are now also ordered by a strictly increasing,
  process-local (in-memory) containment sequence number, and an incident
  numbered after `recover()` started is refused
  (`recovery.stale_authorization`) or its hold kept, whatever its
  timestamp. The token's `issued_at_ms` boundary is
  unchanged. `AgentRecord` gains `containment_seq`; `ContainmentEngine`
  gains `hold_changed_seq()`. New regression tests in
  `tests/integration/test_phase7_recovery.py`: deterministic tests using a
  controlled coarse clock and, for concurrent containment, threads
  synchronized by events at fixed points inside `recover()`; plus one
  stress test (`test_token_time_boundary_stress_concurrent_emergency_after_signing`)
  whose thread interleaving is not deterministic and which exercises the
  token-time boundary, not the sequence number.
- **Security (recovery, repeat containment):** a containment request at the
  same or a lower level than the agent's current containment took no new
  time or sequence number, so a token signed before it, or a recovery
  already running, released the agent, and a restart forgot it. Every
  `ContainmentEngine.apply()` request is now a new incident (new hold time
  and number; the hold's level never decreases), and
  `Supervisor.escalate_agent()` to the same contained state is a recorded
  incident (`agent.state_changed` with `repeat_containment: true`). A
  request for a less restrictive state through `escalate_agent` is still
  refused with `UnauthorizedRecoveryError`.
- **Security (recovery, restart):** a restored contained state now keeps the
  time of the agent's **latest** containment incident in the audit log
  (`containment.applied` records carry `incident_at`), not only of its last
  level change. If that time cannot be read, the registration time is used
  (fail closed).
- **Security (interceptor fallback holds):** the last-resort hold used when
  the containment engine raises had no time or sequence number, was private
  to one `Interceptor`, was cleared by **any** completed recovery of the
  agent (even one that started before it), and was lost on restart. It is
  now kept by the supervisor (seen by every `Interceptor`), is a numbered,
  timed incident, is audited as the new `containment.fallback_hold` event
  (restored as a contained state after a restart), and is lifted only by an
  authorized recovery that covers it, under the same rules as the engine's
  hold. `recovery.completed` records the effective state including it.
- **Fail closed on inconsistent recovery metadata:** a hold, fallback hold
  or contained state whose time or sequence number is missing counts as
  newer than any authorization (refused, or the hold kept).
- `Sentinel.agent_state()` did not include fallback holds; it now returns
  the strictest of the recorded state, the engine's hold and any fallback
  hold.
- A containment (emergency, engine hold or fallback hold) that took effect
  after `recover()` computed the state it reports could be recorded before
  `recovery.completed`; a restart replayed the older record last and
  released the agent. `recover()` now computes and records that state as one
  step under the supervisor lock, so such an incident is logged after it.
- `engine.processes.spawn()` and `Supervisor.deregister_agent()` checked
  only the recorded state: an agent held by an engine hold, a fallback hold
  or a hold kept after a partial release could start processes and be
  deregistered. Both now use the enforced state (one shared check,
  `Supervisor._effective_state`, also used by the interceptor,
  `Sentinel.agent_state()` and recovery). `spawn()` checks, starts and
  registers the process under the lock EMERGENCY termination uses, so a
  process started while an emergency runs is terminated with the others.
- New tests `tests/integration/test_phase7_enforcement.py` (10,
  deterministic): the exact recovery/restart ordering for an emergency, an
  engine hold and a fallback hold; spawn and deregister refused for every
  hold type (incl. the partial-release case) and allowed after a covering
  recovery; a process start racing an emergency. Against the previous
  implementation 7 fail on behaviour and the 3 over-correction guards pass.
- New tests `tests/integration/test_phase7_incidents.py` (59): deterministic
  (frozen host clock; threads released by events at fixed points) for
  same/lower-level re-containment after signing and during recovery,
  concurrent re-containment, harmless operations, inconsistent metadata,
  stop/start versus a new `Supervisor`, restart restoration and replay, and
  fallback holds (engine failing before and during `apply()`, created
  before/after signing, after recovery starts, just before the final
  release, concurrently, multiple `Interceptor`s, restart, audit failure);
  plus one stress test (`test_STRESS_racing_same_level_recontainment_never_releases`).
  Run against the previous implementation, 37 failed on behaviour and 12
  only on the missing internal API; 10 pass on both.
- SECURITY.md: corrected the statement that the recovery timestamp
  comparison always errs towards refusing. Token truncation errs towards
  refusing, but the host clock's resolution (up to 15.6 ms on Windows with
  Python 3.10-3.12) errs towards accepting; the remaining exposure is
  documented. The `issued_at_ms` boundary is unchanged.
- `test_successful_recovery_moves_state_time_forward` compared two
  real-clock readings strictly, which fails when both readings are equal;
  it now uses a controlled clock.
- `examples/containment_demo.py` could sign its recovery token in the same
  millisecond as the containment and be refused as stale; it now waits
  until the clock has passed the containment's millisecond.
- `examples/detection_demo.py` printed an outdated "Phase 3 only recommends"
  note.
- **Tests (intermittent CI failures on Windows, Python 3.10-3.12):** tests
  waited a fixed 2-10 ms (`time.sleep`) to put a token after a containment,
  or a containment after a token. The wall clock there advances in
  15.625 ms ticks, so both often got the same time: recovery was (correctly)
  refused as stale, or the newer containment was covered. The new
  `tests.conftest.wait_for_clock()` waits until the clock is seen to advance
  (2 s timeout, measured on `time.monotonic()`), and `operator_token()` signs
  with that reading. Test changes only; recovery rules and assertions are
  unchanged. New deterministic tests in
  `tests/integration/test_coarse_clock_timing.py` (13). New CI job
  `coarse-clock` runs the full suite with that clock simulated
  (`tests/coarse_clock.py`, `pytest -p tests.coarse_clock`).
- **Tests (first `coarse-clock` CI run):** that job found one more case on
  GitHub's faster Linux runners: `test_cli.py::
  test_operator_flow_keygen_sign_recover_verify` signed with
  `sentinel recovery sign` (which reads the clock itself) in the same tick as
  the containment, and recovery was (correctly) refused as stale. It now
  waits for the clock first. Whether a fast machine hits this depends on
  machine speed, so the whole suite was also run with 250.25 ms and
  1000.25 ms simulated ticks: this was the only test affected. Three more
  deterministic tests cover the CLI signing path (16 in total).

### Phase 7 - extended adversarial and kill-switch tests (2026-12-06)

#### Security
- F1: a single `"` or quoting an attack no longer halves prompt-injection
  confidence.
- F2 / F2b: deleting, emptying or truncating the audit log no longer lets
  contained agents restart as ACTIVE. A `<log>.anchor` file records the
  newest record, and a log with records but no anchor is refused.
- F4: a failure while recording behaviour history is audited and the
  operation is denied.
- F5: a recovery token signed before a newer containment no longer releases
  the agent (`recovery.stale_authorization`).
- F6: injections encoded as hex, URL-encoding, HTML entities,
  base64-in-base64 or dot-separated letters are detected.
- F8: Luhn-valid numbers starting with 0 or 1 are no longer flagged as
  payment cards.
- F9: the Ollama adapter rejects a non-object `message`.

#### Changed (breaking)
- Recovery tokens carry `issued_at_ms`; tokens from earlier versions are
  refused as `recovery.malformed_token`.
- Audit logs without an anchor (written before Phase 7) are refused at
  start; move to a new log with the restoration checklist in SECURITY.md.
- A token signed in the same millisecond as a containment is refused as
  stale (fail closed).

#### Fixed
- The built-in self-test's recovery check could sign in the same millisecond
  as its containment and report 7/8; it now waits until the clock has passed
  the containment's millisecond.
- Stale docstrings and configuration comments about token fields, recovery
  checks, token lifetime and HMAC behaviour.
- README and `config/settings.yaml`: the documented validation command now
  names both shipped files (`--settings config/settings.yaml --policies
  config/policies.yaml`). Without them, `config validate` checks the
  built-in defaults.

#### Documented
- Known gaps recorded as strict `xfail` tests (13 in total): ROT13 and
  reversed text, the F3 runtime delay for same-length audit edits,
  deletion / rollback / SHA-256 rewrite of both log and anchor, and the
  operator-clock-ahead case. Accepted trade-off F7 and in-process limitation
  I1 documented.

### Phase 6 - provider adapters (2026-12-05)

#### Added
- Adapters for Anthropic (Messages API), OpenAI (Chat Completions), Gemini
  (google-genai), Ollama and a custom function, sharing one supervised flow;
  tools run only through `run_tool_calls()`.
- Optional extras `anthropic`, `openai`, `gemini`, `ollama`, `providers`.
- `python -m sentinel restoration-plan` and the manual containment
  restoration checklist.
- `examples/provider_adapter_demo.py`.

#### Fixed
- Injection inside a JSON tool result was under-scored; JSON content is now
  also scanned value by value.
- The custom adapter accepted a response with no recognised fields.
- Content before a forged model turn was not inspected
  (`inspect_history=True`).

### Phase 5 - CLI and `Sentinel` API (2026-12-05)

#### Added
- `Sentinel` high-level API (`inspect`, `check_tool_call`,
  `check_external_action`, `execute_tool`, `guard_tool`,
  `inspect_tool_result`, `quarantine`, `emergency`, `recover`,
  `agent_state`, `status`).
- CLI: `status`, `agents list`, `incidents list`, `audit`,
  `config validate`, `test`, `recovery keygen | sign | verify`.
- Built-in self-test (8 checks, in memory).

#### Fixed
- Abnormal-activity history counted blocked user inputs, which could get an
  agent quarantined on its next benign tool call.
- Recovery with an in-memory configuration was always denied; configuration
  is now re-validated per source.

### Phase 4 - containment and recovery (2026-12-05)

#### Added
- Containment policy, containment engine / kill switch (QUARANTINE and
  EMERGENCY), credential-revocation interface with an in-memory mock,
  cancellation of in-flight tool calls, supervised-process termination
  (opt-in).
- Recovery Manager with Ed25519-signed, single-use, short-lived operator
  tokens; containment state survives restarts.
- `examples/containment_demo.py`.

#### Changed (breaking)
- `recovery.authorization_key_env` replaced by
  `authorization_public_key_env`; new dependency `cryptography`.

### Phase 3 - detection and risk scoring (2026-12-05)

#### Added
- Five detectors (prompt injection, sensitive data, suspicious tool
  behaviour, abnormal activity, config tampering), detection engine and
  risk engine; `risk.threshold` policy rule.
- Four known prompt-injection misses recorded as strict `xfail` tests.

### Phase 2 - enforcement (2026-12-05)

#### Added
- Operation model, guardrail engine, policy engine (the only decision
  maker), interceptor with pre-execution authorization, post-execution
  result inspection and fail-closed behaviour; audit sealing.

### Phase 1 - foundation (2026-12-05)

#### Added
- Strict, immutable, fingerprinted configuration; hash-chained audit log
  with redaction; supervisor with agent registry, containment ladder and
  event bus.
