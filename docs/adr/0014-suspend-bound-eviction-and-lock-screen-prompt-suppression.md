---
id: ADR-0014
title: "Suspend-Bound Vault Eviction and Lock-Screen Prompt Suppression"
status: accepted
date: 2026-12-22
scope: sigil, sigil-ipc-server, sigil-dbus-secrets, sigil-pam
amends: ADR-0002
---

# 0014. Suspend-Bound Vault Eviction and Lock-Screen Prompt Suppression

- Status: Accepted (amends [ADR-0002](0002-industrial-grade-zero-friction-desktop-lifecycle-and-envelope-vault.md) session-eviction policy)
- Date: 2026-12-22
- Deciders: Sigil Maintainers
- Related: [ADR-0002](0002-industrial-grade-zero-friction-desktop-lifecycle-and-envelope-vault.md), [ADR-0007](0007-production-readiness-and-protocol-completion.md), [ADR-0009](0009-ipc-boundary-hardening-type-safe-zeroization-and-session-lifecycle.md), [ADR-0011](0011-locked-search-index-dh-padding-and-user-service-display-discovery.md)

---

## Context and Problem Statement

ADR-0002 originally coupled in-memory key zeroization to both screen lock (`Session.Lock` / `Session.LockedHint == true`) and system suspend (`Manager.PrepareForSleep(true)`). Production desktop usage revealed two compounding failure modes with immediate eviction on screen lock and lock-blind interactive prompting:

1. **Background Credential Starvation on Brief Screen Locks**: While the screen is locked (but the machine remains awake), legitimate user-session services—browsers, coding agents (`agy`), OAuth refresh loops, mail/cloud sync daemons—continue running. Evicting the vault on screen lock breaks every background token refresh until the user returns, even though running processes already hold active session tokens in their own RAM and the compositor lock screen (`ext-session-lock`) already blocks walk-up interaction.
2. **Hidden Prompter Blocking & Client Circuit-Breaker Poisoning**: `PrompterCoordinator` did not observe logind session-lock state. Whenever a background client queried `org.freedesktop.secrets` or Native IPC while the vault was locked behind a lock screen (either during screen lock or during the brief thaw window after resume from suspend before the user finishes unlocking), `sigil` spawned `sigil-prompter` invisibly behind the lock screen and held the D-Bus `Prompt` open for 120 seconds. Clients with short keyring timeouts (for example `agy`'s 5-second timeout) interpreted this hang as a broken keyring daemon, recorded a 1-hour fallback circuit-breaker, and silently stopped reading `sigil` even after PAM transparently unlocked the vault.
3. **Redundant PAM Key Derivation**: `pam_sigil.so` unconditionally sent `UnlockWithPassword` during both `pam_sm_authenticate` and `pam_sm_setcred` (and on every non-suspend screen unlock), re-running Argon2id even when the vault was already `Unlocked`.

## Decision Drivers

- **Symmetric Physical-Threat Defense**: Physical theft / cold-boot attacks occur when a machine is suspended or powered off; during `PrepareForSleep`, user processes are frozen by the kernel so key eviction has zero conflict with background workloads.
- **Background Service Continuity**: Brief away-from-desk screen locks must not break running background agents or browsers; unattended machines are protected by idle-suspend triggering `PrepareForSleep`.
- **Fail-Fast Under Lock Screen**: No interactive GUI prompter may ever spawn behind a locked screen or block background clients into timeout-driven fallback modes.
- **Opt-In Strictness**: High-security environments that explicitly prefer immediate screen-lock eviction must still be able to enable it via `--lock-on-screen-lock` (`SIGIL_LOCK_ON_SCREEN_LOCK`).
- **Zero-Cost Idempotent PAM**: Unlocking a screen when the vault is already `Unlocked` must incur no Argon2id latency.

## Decision

### 1. Suspend-Only Default Eviction (`--lock-on-screen-lock` Opt-In)

- `Manager.PrepareForSleep(true)` (guarded by a logind `delay` sleep inhibitor) **always** zeroizes in-memory keys and locks the vault before releasing the inhibitor.
- `Session.Lock` and `Session.LockedHint == true` **do not** lock the vault by default (`--lock-on-screen-lock` / `SIGIL_LOCK_ON_SCREEN_LOCK` defaults to `false`).
- Symmetric unlock on resume from suspend remains transparent via `pam_sigil.so` at the lock screen (with post-unlock `sigil-prompter` or `sigil unlock` as fallback if lock-on-suspend is disabled).

### 2. Orthogonal Lock-Screen & Sleep Prompt Suppression

- `crates/sigil/src/logind.rs` maintains an orthogonal `PromptSuppressionState` (`prompt_suppressed = screen_locked || sleeping`) published over a `tokio::sync::watch::Sender<bool>`:
  - `screen_locked` tracks `Session.Lock`, `Session.Unlock`, and `Session.LockedHint` (seeded from `LockedHint` on connect, reset to `false` on stream disconnect so suppression cannot wedge if logind restarts).
  - `sleeping` tracks `Manager.PrepareForSleep(true)` / `PrepareForSleep(false)` (reset to `false` on stream disconnect).
- `PrompterCoordinator` (`crates/sigil-ipc-server/src/prompter.rs`) consumes this watch channel:
  - When `prompt_suppressed == true`, `wait_for_unlock_with` immediately returns `UnlockOutcome::Unavailable` without spawning `sigil-prompter`.
  - If `prompt_suppressed` transitions to `true` while a `sigil-prompter` is already open, the coordinator immediately terminates the child process and returns `UnlockOutcome::Unavailable`.
  - Downstream adapters react cleanly: D-Bus `Prompt.Prompt()` immediately emits `Completed(dismissed=true, [])`, and Native IPC returns `IpcResponse::Locked` / `Desynced` without stalling.

### 3. Idempotent `pam_sigil` Fast-Path

- Before transmitting `IpcRequest::UnlockWithPassword`, `pam_sigil.so` sends `IpcRequest::GetLockStatus` over the same Unix socket.
- If the daemon reports `LockState::Unlocked`, `pam_sigil.so` immediately zeroizes the password buffer and returns `PAM_SUCCESS` without triggering Argon2id.
- Any I/O or protocol error during `GetLockStatus` aborts cleanly without writing credentials onto a desynchronized stream.

## Invariants Established (Guarded by Automated Tests)

- `[INV-LIFE-01] Suspend-Always Eviction`: `PrepareForSleep(true)` must always zeroize keys and suppress prompts regardless of `--lock-on-screen-lock`.
- `[INV-LIFE-02] Screen-Lock Non-Eviction Default`: `--lock-on-screen-lock` defaults to `false`; screen lock must suppress prompts without evicting keys unless explicitly opted in.
- `[INV-LIFE-03] Lock-Screen Prompt Suppression`: When `screen_locked || sleeping` is `true`, `PrompterCoordinator` must fast-fail without spawning `sigil-prompter`, abort any in-flight prompter, emit D-Bus `Prompt.Completed(dismissed=true, [])` promptly, and return `IpcResponse::Locked` on Native IPC.
- `[INV-LIFE-04] Idempotent PAM Unlock`: `pam_sigil.so` must skip `UnlockWithPassword` when `GetLockStatus` returns `LockState::Unlocked`.

## Consequences

- **Positive**: Background agents, browsers, and sync daemons continue refreshing credentials across screen locks; wake-from-suspend lock screens remain symmetrically protected by `PrepareForSleep` + `pam_sigil`; clients never suffer 120-second hidden-prompter hangs or 1-hour keyring circuit-breakers; normal screen unlocks avoid duplicate Argon2id latency.
- **Trade-off**: While the screen is locked *and* the machine has not yet suspended, the vault remains unlocked in RAM (matching GNOME Keyring, KWallet, and macOS Keychain defaults). Users requiring immediate screen-lock eviction can opt in via `--lock-on-screen-lock`.
