# Observability

How Sigil logs, how to control it, and the level discipline contributors
follow. Implementation: `crates/sigil/src/observe.rs`.

---

## 1. The seam

Library crates emit through `tracing` macros and never install a subscriber.
The `sigil` binary installs exactly one, first thing in `main`, through
`observe::init` (before process hardening, so hardening failures are
reported). Tests install a capturing subscriber with
`sigil_test_support::log::init()`.

`sigil-pam` (a `.so` loaded into the PAM stack) and `sigil-prompter` (a GUI
child process) do not install subscribers.

## 2. Configuration

All records go to **stderr**, so CLI results on stdout stay
machine-readable and journald captures the daemon uniformly.

| Control | Effect |
| :--- | :--- |
| *(default)* | `warn` for dependencies, `info` for Sigil crates |
| `-v` / `-vv` | Sigil crates at `debug` / `trace` (dependencies stay quiet) |
| `-q` | `error` only |
| `RUST_LOG` | Full `EnvFilter` directive; overrides the flags, e.g. `info,sigil_ipc_server=trace` |
| `SIGIL_LOG_FORMAT=json` | One JSON object per record, including the current span's fields |
| `NO_COLOR` | Disable ANSI color (also disabled when stderr is not a TTY) |

```bash
# Trace one daemon's IPC handling as JSON and filter one connection
RUST_LOG=info,sigil_ipc_server=debug SIGIL_LOG_FORMAT=json sigil 2>&1 \
  | jq -c 'select(.span.conn == 7)'

# Under systemd
systemctl --user edit sigil.service   # Environment=RUST_LOG=... SIGIL_LOG_FORMAT=json
journalctl --user -u sigil -o cat | jq .
```

A panic is recorded as a final `error` record (`target: sigil::panic`, with
`location` and `thread`) before the default hook prints the backtrace.

## 3. Levels

| Level | When |
| :--- | :--- |
| `error` | Broken now: a subsystem cannot start, a fatal invariant failed |
| `warn` | Survived but a maintainer should know, **once**, not per retry |
| `info` | Lifecycle: startup, bind, D-Bus registration, vault lock/unlock, interactive unlock flight outcome |
| `debug` | Per-connection and per-request flow, fallbacks, routine recovery |
| `trace` | Per-wakeup detail (e.g. readiness wakeups of the disconnect watcher) |

Downgrade, don't silence: anything on a hot path or per retry is `debug` or
`trace`. **Never log secret material**: passwords, recovery keys, derived
secrets, or request payloads. Requests and responses are logged by kind
(`request_kind` / `response_kind`), never by value.

## 4. Spans and the IPC event catalogue

| Span | Fields | Scope |
| :--- | :--- | :--- |
| `ipc.conn` (`debug`) | `conn` (per-process id), `pid`, `uid` of the peer | One native IPC connection |
| `unlock.flight` (`info`) | `flight` (per-process id) | One single-flight interactive unlock (shared by every waiter) |

Records the test suites assert on. Changing one of these messages or fields
is a contract change: update `tests/` in the same commit.

| Message | Level | Fields | Span |
| :--- | :--- | :--- | :--- |
| `Starting sigil daemon v…` | info | `pid` | n/a |
| `Native IPC server listening on …` | info | n/a | n/a |
| `sigil successfully registered on D-Bus as org.freedesktop.secrets.` | info | n/a | n/a (the e2e harness treats this as "daemon ready") |
| `connection accepted` | debug | n/a | `ipc.conn` |
| `request received` | debug | `request` | `ipc.conn` |
| `request handled` | debug | `request`, `response`, `elapsed_ms` | `ipc.conn` |
| `connection closed` / `connection closed with error` | debug | `elapsed_ms`, `error` | `ipc.conn` |
| `joined in-flight interactive unlock` | debug | `waiters` | `ipc.conn` |
| `sigil-prompter spawned` | debug | `prompter_pid` | `unlock.flight` |
| `sigil-prompter exited` | debug | `status`, `unlocked` | `unlock.flight` |
| `sigil-prompter exited abnormally without unlocking` | error | `status` | `unlock.flight` |
| `interactive unlock wait ended` | debug | `reason` (`vault_unlocked`, `prompter_exited`, `prompter_failed`, `timeout`, `all_waiters_disconnected`, `prompter_wait_failed`), `unlocked`, `prompter_failed`, `waited_ms` | `unlock.flight` |
| `interactive unlock flight finished` | info | `outcome` (`Unlocked`, `Cancelled`, `PrompterFailed`, `Unavailable`), `elapsed_ms` | `unlock.flight` |
| `readiness spin detected in peer-disconnect watcher; backing off …` | warn | `wakeups`, `window_ms` | `ipc.conn` |

The last record should never appear. If it does, a readiness cache is not
being cleared (the bug class of
[postmortem 2026-11-27](postmortems/2026-11-27-ipc-disconnect-watcher-busy-spin.md));
the watcher backs off instead of spinning, but it is still a bug to fix.

## 5. Diagnosing a live process

Sigil sets `PR_SET_DUMPABLE=0`, so `gdb`/`eu-stack` cannot attach to a
production daemon. `/proc` still works for the owning user:

```bash
ps -L -o tid,stat,%cpu,comm -p "$(pidof sigil)"   # which thread is busy?
cat /proc/<pid>/task/<tid>/stat                    # utime/stime (fields 14/15)
ls -l /proc/<pid>/fd; ss -xp | grep "pid=<pid>"    # sockets and peers
```

Then restart with `RUST_LOG=sigil_ipc_server=trace SIGIL_LOG_FORMAT=json` and
correlate by `span.conn` / `span.flight`.
