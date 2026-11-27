# Postmortem: IPC peer-disconnect watcher busy-spin (2026-11-27)

**Status:** Resolved · **Severity:** Development-only (never released) · **Data integrity:** Unaffected

## 1. Executive summary

During ADR-0009 development, a test binary for
`test_interactive_unlock_cancelled_when_prompter_exits_locked` ran for
13.5 hours at 100% of one CPU core after its `cargo test` parent was
interrupted. The new `wait_for_peer_disconnect` watcher in
`sigil-ipc-server` busy-looped on a stale Tokio readiness flag. The loop
never yielded, so it also froze the runtime timer and an unlock task queued
behind it. The test's 5-second timeout could therefore never fire. No release
shipped the defect. A production daemon would have pinned one core for as
long as a caller waited for interactive unlock.

## 2. Timeline (UTC)

| Mark | Time | Event |
| :--- | :--- | :--- |
| T₀ | 2026-11-26, before 16:41 | `wait_for_peer_disconnect` added (uncommitted ADR-0009 work): `stream.readable().await` followed by a raw `libc::recv(MSG_PEEK \| MSG_DONTWAIT)`, `continue` on `WouldBlock`. |
| T_impact | 2026-11-26 16:41:59 | Test process starts and hangs; the parent run is interrupted and the process is re-parented to `systemd --user`. |
| T_mitigate | 2026-11-26 16:44:36 | Watcher rewritten to wrap the peek in `stream.try_io(Interest::READABLE, …)`; binary rebuilt 16:44:45. The orphan keeps running the old, deleted executable. |
| T_detect | 2026-11-27 ~06:06 | Noticed as a process at 98% CPU; analysed from `/proc` (ptrace blocked by Yama). |
| T_resolve | 2026-11-27 | Root cause confirmed by disassembling the orphan's original executable; regression tests, watchdogs, CPU-idle assertions, and the in-product spin detector landed. |

## 3. Detection gaps

- **No hard runner timeout.** `cargo test` has none, and the in-test
  `tokio::time::timeout` depends on the same runtime that was starved.
- **No idleness assertions.** Every test checked *what* a waiting caller
  eventually received, never *what the wait cost*. A wait that spins
  but still returns the right answer passes any outcome check.
- **No orphan protection.** Spawned test processes (and the test binary
  itself) could outlive their parent indefinitely without anyone noticing.
- **No signal in logs.** The watcher logged nothing per wakeup, so even
  `RUST_LOG=trace` would have shown only silence.

## 4. Trigger and root cause

1. The client sends `GetApplicationSecret`; the socket becomes readable and
   Tokio caches *readable* readiness for the fd.
2. `read_request` consumes exactly one frame. It never reads to
   `WouldBlock`, so the cached readiness stays set.
3. The vault is locked, so the handler parks in
   `select!(wait_flight_result, wait_for_peer_disconnect)`.
4. `readable().await` returns immediately (stale cache); the raw `recv`
   returns `EAGAIN`. It bypasses Tokio, so the cache is **not cleared**, and the
   loop `continue`s.
5. The loop never returns `Pending`: cooperative budgeting did not force a
   yield on this path, as shown by a self-contained repro in which a
   surrounding `tokio::time::timeout` never fires. The worker never gets back
   to the scheduler (observed: one `tokio-rt-worker` in state `R`, ~75% user / 25%
   system time from the `recv` syscalls; every other thread asleep).
6. The unlock flight was started with `tokio::spawn` *from inside that task*,
   which put it in the worker's **LIFO slot**, a slot other workers cannot
   steal. The flight never ran, so the prompter's immediate exit was never
   observed, `Cancelled` was never sent, and the timer that should have fired
   the 5s test timeout never fired.

The e2e suite reproduced point 6 directly: against a daemon built with the
old watcher, the `sigil-prompter spawned` record never appears.

**Fix:** perform the peek inside `stream.try_io(Interest::READABLE, …)`, which
clears Tokio's readiness when the closure returns `WouldBlock`, so the next
`readable().await` really parks.

## 5. Action items

| # | Kind | Action | Verifiable completion |
| :--- | :--- | :--- | :--- |
| 1 | Preventative | Raw `libc` I/O on a Tokio-registered fd must go through `try_io`/`async_io` (documented in `wait_for_peer_disconnect` and [Testing](../testing.md) triage) | Code review checklist; regression test 2 |
| 2 | Detection | Unit test `disconnect_watcher_parks_while_peer_is_idle`: stale readiness, isolated runtime thread, CPU ≤ 25% | Fails in 5s against the old watcher (verified) |
| 3 | Detection | Integration `parked_caller_is_idle_and_receives_secret_after_external_unlock` and e2e `parked_unlock_waiter_keeps_daemon_idle_then_completes` measure CPU across a parked unlock | E2E fails against a daemon built with the old watcher (verified) |
| 4 | Defence in depth | `ReadinessSpinDetector`: warn once and back off after 256 empty wakeups in 1s | Unit test `readiness_spin_detector_trips_only_above_threshold` |
| 5 | Detection | `sigil_test_support::Watchdog`: OS-thread deadline with per-thread CPU dump | Self-test `starved_runtime_timeout_never_fires_but_watchdog_does` |
| 6 | Detection | nextest is the supported runner; `.config/nextest.toml` kills tests at 30s (CI 60s); CI runs nextest | CI workflow step |
| 7 | Preventative | `spawn_guarded` (`PR_SET_PDEATHSIG` + kill-on-drop) for every long-lived test child | 10× stress run leaves no stray `sigil`, prompter, or `dbus-daemon` |
| 8 | Observability | `ipc.conn` / `unlock.flight` spans, request/response kinds, flight outcome and reason, `SIGIL_LOG_FORMAT=json` ([Observability](../observability.md)) | e2e tests assert on the JSON records |
