# Testing

How to run, read, and extend Sigil's automated tests. The tier model and
infrastructure follow one rule learned the hard way
([postmortem 2026-11-27](postmortems/2026-11-27-ipc-disconnect-watcher-busy-spin.md)):
**every wait has a deadline that the code under test cannot starve, and every
"waiting" component is asserted to be idle.**

---

## 1. Tiers

| Tier | Where | What is real | What is substituted |
| :--- | :--- | :--- | :--- |
| **Unit** | `#[cfg(test)]` modules; `crates/<crate>/tests/` only for a *single* crate's public API (`sigil-ipc` framing, `sigil-vault` store) | One crate | Collaborators |
| **Integration** | `tests/integration/` (one binary) | `SigilClient` ↔ `NativeIpcServer` ↔ `SigilService` ↔ `FileVaultStore`, and the `sigil-dbus-secrets` objects, in one process | Process boundary; bus is a private `dbus-daemon`; GUI prompter is a shell script |
| **End-to-end** | `tests/e2e/` (one binary) | The production `sigil` binary, its CLI, native IPC, Secret Service on D-Bus, structured logs | Private `dbus-daemon`; fake prompter; scratch `$HOME`/`$XDG_RUNTIME_DIR` |
| **Live** (manual) | `tests/e2e/live.rs`, `#[ignore]` | Your *running* session's daemon and portal | Nothing |

The framework ([ADR-0010](../adr/0010-workspace-root-test-framework-and-hermetic-test-invariants.md)):

```text
tests/                        package `sigil-tests` (the only crate outside crates/*)
  common/                     TestServer, Daemon, private_bus(), begin()
  integration/                client_lifecycle, interactive_unlock, portal_derivation,
                              recovery_key, secret_service/{collection_item_lifecycle,
                              create_item_replace, get_secret_wire, prompt_lifecycle,
                              session_lifecycle}
  e2e/                        cli, idle_wait, overlay, secret_service, live (ignored)
crates/sigil-test-support/    generic helpers, no Sigil dependency (usable by unit tests)
.config/nextest.toml          hard timeouts, setup script that builds `sigil`
```

**Where does a new test go?** One crate's internals: that crate. Two or more
crates in one process: `tests/integration/`. Needs the real binary, CLI, or
process boundary: `tests/e2e/`.

---

## 2. Running

[cargo-nextest](https://nexte.st) is the supported runner
(`cargo install cargo-nextest --locked`). It runs every test in its own
process and enforces the hard timeouts in `.config/nextest.toml`.

```bash
# Everything (unit + integration + e2e). The setup script builds `sigil` first.
cargo nextest run --workspace

# One tier
cargo nextest run -p sigil-tests --test integration
cargo nextest run -p sigil-tests --test e2e

# One crate / one test
cargo nextest run -p sigil-ipc-server
cargo nextest run -p sigil-tests -E 'test(parked_unlock)'

# Live checks against your running session (manual)
cargo nextest run -p sigil-tests --test e2e --run-ignored only

# Show logs of passing tests too
cargo nextest run -p sigil-tests --no-capture

# Flakiness check for timing-sensitive suites
cargo nextest run -p sigil-tests -p sigil-ipc-server --stress-count 10

# Doctests (nextest does not run them)
cargo test --workspace --doc

# Lints
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

Plain `cargo test` still works for unit and integration tests. For the e2e
suite, run `cargo build -p sigil --bin sigil` first: tests never build
binaries themselves, because a nested `cargo build` would block on the
target-directory lock the runner holds.

---

## 3. Hang and spin defences

| Layer | Mechanism | Catches |
| :--- | :--- | :--- |
| Runner | `.config/nextest.toml`: `slow-timeout` 15s, killed at 30s (CI: 30s / 60s) | Any hang, in any test |
| Test | `Watchdog::arm(name, budget)`, an **OS-thread** deadline that dumps per-thread CPU state and `_exit(124)`s | Hangs under plain `cargo test`; tells you *which* thread spun |
| Test | `CpuMeter::assert_idle(limit, what)` from `/proc/<pid>/stat` | Busy-spins that still produce the right answer |
| Process | `spawn_guarded` (`PR_SET_PDEATHSIG(SIGKILL)` + kill-on-drop) | Leaked daemons/prompters re-parented to `systemd --user` |
| Product | `ReadinessSpinDetector` in `wait_for_peer_disconnect` warns and backs off | The original bug class, in production |

Why a watchdog and not `tokio::time::timeout`: the Tokio timer is driven by
the runtime's workers. A task that never returns `Pending` monopolises its
worker, so neither its own timeout nor a task stuck in that worker's LIFO slot
ever runs again. Only something outside the runtime can end the test.

---

## 4. Writing tests

### Every suite test

```rust
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn my_scenario() {
    let _t = sigil_tests::begin("module::my_scenario"); // watchdog + log capture
    // ...
}
```

In a crate's own unit tests:

```rust
let _watchdog = sigil_test_support::Watchdog::arm("name", Duration::from_secs(20));
sigil_test_support::log::init();
```

### Integration

```rust
let server = TestServer::builder("label")
    .initialized()                            // vault provisioned, locked
    .with_prompter("exec sleep 10\n")         // fake prompter body (/bin/sh)
    .start().await;
let client = server.client();
```

### End-to-end

```rust
let Some(daemon) = Daemon::builder("label")
    .unlocked_with(TEST_PASSWORD)
    .prompter("exit 0\n")
    .start() else { return };                 // None => dbus-daemon missing (skip)

daemon.cli(&["status"]);                      // run the real CLI, bounded
daemon.client().ping().await?;                // native IPC
daemon.wait_for_event("what", timeout, |e| message(e) == "sigil-prompter spawned");
CpuMeter::process(daemon.pid())?;             // CPU of the real daemon
```

The daemon harness is **hermetic**: the environment is cleared, both buses
point at a private `dbus-daemon`, `SIGIL_PROMPTER` is always a fake (the real
GUI prompter next to the binary is never launched), and `DISPLAY` is a dummy.
A test can never displace your running keyring or lock your real vault.

### Rules

1. **Bounded waits only.** Use `poll::wait_until*`, `wait_for_path*`,
   `process::output_with_timeout`, or `tokio::time::timeout`, never an
   unbounded loop.
2. **Assert idleness of waits.** If a scenario parks a caller (unlock,
   slow peer), measure CPU across the park with `CpuMeter`. A limit of `0.30`
   is generous; a spin is `~1.0`.
3. **Spawn children with `spawn_guarded`.** Never `Command::spawn` directly
   for long-lived children.
4. **Scratch state in `TestDir`.** It is `0700` (Sigil refuses permissive
   vault directories) and removed on drop.
5. **Assert on structured events, not prose.** E2E checks use the JSON log
   (`fields.message`, `fields.<key>`, `span.<key>`). A message changed in
   [Observability](observability.md)'s catalogue must be changed in the
   tests too.
6. **Private buses only.** Never `zbus::connection::Builder::session()` or
   `Connection::system()` in a test: use `sigil_tests::private_bus()`
   (`let Some(bus) = private_bus() else { return };`) and
   `Builder::address(bus.address())`.
7. **No secrets in output.** Never log or `assert_eq!`-print raw secrets or
   passwords; compare `SecretBytes::as_slice()` values without formatting them.

---

## 5. Debugging a failing or hung test

```bash
# Full Sigil trace for one test
RUST_LOG=sigil_ipc_server=trace,sigil_vault=debug \
  cargo nextest run -p sigil-tests -E 'test(dismissed)' --no-capture

# Keep the e2e scratch dir (daemon.log, vault, fake prompter) for inspection
SIGIL_TEST_KEEP=1 cargo nextest run -p sigil-tests --test e2e -E 'test(cli)'

# Slow machine / valgrind: scale every watchdog budget
SIGIL_TEST_WATCHDOG_SCALE=4 cargo nextest run --workspace
```

When a watchdog fires it prints:

```text
=== sigil-test watchdog fired ===
test:    e2e::idle_wait::parked_unlock_waiter_keeps_daemon_idle
elapsed: 30.0s
threads (a runnable `R` thread with growing CPU is a busy-spin; all-`S` means a deadlock or a lost wakeup):
  tid=1412756  state=R user=  3547.9s sys=  1195.0s name=tokio-rt-worker
```

A failing e2e test always prints the daemon's log tail.

If you find a stray test process eating CPU (e.g. after `^C` of plain
`cargo test`), inspect it before killing it: `ps -L -o tid,stat,%cpu,comm -p
<pid>` shows the spinning thread, `ls -l /proc/<pid>/exe` shows whether it
runs an outdated build, and `cp /proc/<pid>/exe` recovers that build for
disassembly even after the binary was rebuilt.

### Environment variables

| Variable | Effect |
| :--- | :--- |
| `RUST_LOG` | Filter for captured test logs (default: `warn` + Sigil crates at `debug`) |
| `SIGIL_TEST_WATCHDOG_SCALE` | Multiply every watchdog budget (CI uses `2`) |
| `SIGIL_TEST_KEEP` | Keep e2e scratch directories |
| `SIGIL_TEST_REQUIRE_DBUS` | Fail instead of skipping D-Bus tests when `dbus-daemon` is missing (set in CI) |
| `SIGIL_TEST_TARGET_DIR` | Override where the e2e suite looks for the `sigil` binary |

---

## 6. Failure triage

| Symptom | Likely cause | Next step |
| :--- | :--- | :--- |
| `expected an idle wait but used ... CPU` | Busy-spin in a waiting path | Read the thread report in the panic; run with `RUST_LOG=sigil_ipc_server=trace` and look for `peer-disconnect watcher woke without data` |
| `watcher never yielded: ... starved the runtime's timer` | A loop that never returns `Pending` | Look for raw `libc` I/O on a Tokio fd outside `try_io`/`async_io` |
| `sigil-test watchdog fired` | Hang or spin | Thread states in the dump: `R` = spin, all `S` = deadlock/lost wakeup |
| `daemon never logged <x>` | Code path not reached, or the message changed | The log tail is printed; check [Observability](observability.md)'s event catalogue |
| `workspace binary 'sigil' is missing` | e2e run outside nextest | `cargo build -p sigil --bin sigil` |
| `SKIP: dbus-daemon unavailable` | `dbus` not installed | Install `dbus` (provides `dbus-daemon`) |
| `AccessDenied: Peer UID mismatch` | Socket reached across users | Keep sockets in `TestDir` / `$XDG_RUNTIME_DIR` |
| `CryptoFailure: Argon2 derivation failed` | Memory limits | `argon2` is built at `opt-level = 3` in test profile; check `ulimit -v` |
