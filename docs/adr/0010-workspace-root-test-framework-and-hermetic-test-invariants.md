---
id: ADR-0010
title: "Workspace-Root Test Framework, Tiered Suites, and Hermetic Test Invariants"
status: accepted
date: 2026-11-27
scope: testing/framework, architecture/layout, observability
superseded_by: null
negative_knowledge: true
---

# 0010. Workspace-Root Test Framework, Tiered Suites, and Hermetic Test Invariants

- Status: Accepted
- Date: 2026-11-27
- Deciders: Core Engineering
- Amends: [ADR-0006](0006-clean-break-concentric-crate-topology-and-tcb-hardening.md) (physical layout rule "zero crates at the workspace root")

---

## Context and Problem Statement

Sigil's tests were scattered across eleven per-crate test binaries with
copy-pasted helpers (`unique_temp_dir`, ad-hoc socket polling, a private
`PrivateBus` in one file). Three systemic gaps surfaced in
[postmortem 2026-11-27](../dev/postmortems/2026-11-27-ipc-disconnect-watcher-busy-spin.md),
where a test spun at 100% CPU for 13.5 hours:

1. **No starvation-proof deadline.** In-test `tokio::time::timeout` shares the
   runtime it is meant to police; `cargo test` has no runner timeout.
2. **No idleness assertions.** Tests checked a waiting caller's final answer,
   never the cost of the wait.
3. **Non-hermetic D-Bus tests.** Four `sigil-dbus-secrets` tests registered
   names on the developer's *real* session bus via `Builder::session()`.

Cross-crate integration tests also lived inside whichever crate happened to
own them (`sigil-client/tests` exercised the IPC server and vault), and no
test spawned the production `sigil` binary at all.

## Decision Drivers

- A hung or spinning test must fail in seconds and explain which thread spun.
- Tests must never touch the developer's running keyring, bus, or vault.
- Cross-crate and binary-level tests need one obvious home and one link per tier.
- Layout should match sibling Atrium repositories (Tessera), where `tests/` is the root suite.

## Architectural Decisions

### Subsystem Boundaries & Structural Changes

```text
tests/                        package `sigil-tests` (publish = false)
  common/                     TestServer, Daemon, private_bus(), begin()
  integration/                ONE binary: crates wired together in-process
  e2e/                        ONE binary: the production `sigil` binary
crates/sigil-test-support/    dev-only helper library (no Sigil dependencies)
.config/nextest.toml          runner policy: hard timeouts, setup scripts
```

- `tests/` is the **only** workspace member outside `crates/*`. It is never a
  dependency of anything and is excluded from the ADR-0006 layer model.
- `sigil-test-support` stays in `crates/` because crate unit tests depend on
  it as a `[dev-dependencies]` entry; it depends on no Sigil crate, so it
  cannot create a layer cycle.
- Tests that exercise more than one crate move to `tests/integration/`;
  tests of a single crate's public API (`sigil-ipc` framing, `sigil-vault`
  store) remain in that crate.
- `cargo-nextest` is the supported runner, locally and in CI.

### Normative Invariants Established

- `[INV-TEST-01] Starvation-proof deadlines`: every suite test arms
  `sigil_test_support::Watchdog` (via `sigil_tests::begin`), an OS-thread
  deadline outside any async runtime. Nextest additionally kills any test at
  30s (CI 60s). Enforced by `.config/nextest.toml` and the watchdog self-test.
- `[INV-TEST-02] Idle waits are asserted`: any scenario that parks a caller
  (interactive unlock, silent peer) asserts CPU usage across the park with
  `CpuMeter::assert_idle`. Enforced by the integration and e2e suites.
- `[INV-TEST-03] Hermetic buses`: tests never connect to the real session or
  system bus. They use `sigil_tests::private_bus()`; the daemon harness
  clears the environment and points both buses at a private `dbus-daemon`.
  CI sets `SIGIL_TEST_REQUIRE_DBUS=1` so a missing bus fails instead of skipping.
- `[INV-TEST-04] No leaked children`: long-lived test children are spawned
  with `spawn_guarded` (`PR_SET_PDEATHSIG` + kill-on-drop).
- `[INV-TEST-05] Observability is a contract`: e2e tests assert on the
  daemon's JSON log records; the catalogue in
  [Observability](../dev/observability.md) changes together with the tests.

## Consequences

- **Positive**: Hangs fail fast with a per-thread diagnosis; busy-spins fail
  even when the answer is right; 11 test binaries become 2 suite binaries plus
  per-crate unit tests; developers can run the full suite while their real
  Sigil daemon is running.
- **Negative & Trade-offs**: One more workspace exception to remember
  (mitigated by this ADR and the architecture standard). E2E tests require
  `dbus-daemon` and a prior build of `sigil` (handled by the nextest setup
  script). CPU-idle thresholds are timing-dependent (mitigated by generous
  limits, `SIGIL_TEST_WATCHDOG_SCALE`, and 10× stress runs).

## Rejected Alternatives & Negative Knowledge

### 1. `crates/sigil-tests` (keep every crate under `crates/`)
- **Why considered**: Preserves the ADR-0006 rule verbatim.
- **Why rejected**: Blurs "crates that ship" with test tooling and diverges
  from the Tessera layout and Cargo's `tests/` convention for no gain.

### 2. Keep integration tests in their owning crates
- **Why considered**: No migration.
- **Why rejected**: Cross-crate tests have no single owner, each file links
  its own binary, and helpers were already being duplicated.

### 3. Rely on `tokio::time::timeout` inside tests
- **Why considered**: Idiomatic and already present.
- **Why rejected**: Shown ineffective by the 2026-11-27 incident: a task that
  never yields starves the very timer that should end the test.

---

## Links

- Related Standards: [Architecture Standards](../dev/standards/architecture.md), [Testing Guide](../dev/testing.md)
- ADR Index: [ADR Index](index.md)
