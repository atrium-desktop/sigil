# Acceptance

This document defines the real, end-to-end acceptance validation procedures for `sigil`.

It answers: **Can an authentic user install, launch, configure, and operate `sigil` through standard desktop and CLI interfaces according to specification?**

---

## Scope & Prerequisites

- **Scope**: Vault initialization, PAM automatic login unlock, screensaver lock/re-unlock, CLI secret operations, and D-Bus Secret Service client integration (e.g. `secret-tool` / browsers).
- **Prerequisites**:
  - Linux desktop environment (Wayland or X11) with systemd user session.
  - Rust toolchain (>= 1.85) and compiled binaries (`sigil`, `sigil-prompter`, `libpam_sigil.so`).
  - Access to `sudo` for PAM module installation in testing environments.

---

## Launch & User Entry Point

1. Start the daemon under the current user session:
   ```bash
   systemctl --user start sigil.socket
   # Or run directly for inspection:
   sigil
   ```
2. Verify D-Bus service ownership and run diagnostics:
   ```bash
   busctl --user status org.freedesktop.secrets
   sigil doctor
   ```

---

## Core User Journeys

### Journey 1: First-Time Zero-Touch Provisioning (Envelope Format v2)

1. Unlock or initialize the vault (via PAM on first login, or manually via CLI):
   ```bash
   sigil unlock
   ```
2. Enter your passphrase when prompted (echo suppressed).
3. **Expected Result**:
   - `~/.local/share/sigil/vault.meta`, `vault.data`, `vault.slots/slot-0.kdf`, and `vault.slots/slot-0.enc` are created with `0600` permissions inside `0700` directories.
   - `~/.local/share/sigil/vault.key` does **NOT** exist.
   - `sigil status` reports `Lock State: Unlocked`.

### Journey 2: PAM Memory-Only Login Unlock

1. Install `pam_sigil.so` to `/usr/lib/security/pam_sigil.so` (or `/usr/lib/x86_64-linux-gnu/security/pam_sigil.so` on Debian/Ubuntu).
2. Add `auth optional pam_sigil.so` and `session optional pam_sigil.so` (after `pam_systemd.so`) to your login PAM stack.
3. Log out and log back in with your user password.
4. **Expected Result**:
   - No plaintext token file is ever created under `/run/user/$(id -u)/`.
   - `sigil` daemon is socket-activated and in `Unlocked` state immediately after login without any extra password prompt.

### Journey 3: Screensaver Lock & Re-Unlock Integration

1. Add `auth optional pam_sigil.so` to `/etc/pam.d/swaylock` (or your screensaver PAM configuration).
2. Trigger a lock signal via `loginctl lock-session`.
3. Check daemon status:
   ```bash
   sigil status
   # Expected: Lock State: Locked
   ```
4. Unlock the screen by entering your password in the screensaver.
5. Check daemon status:
   ```bash
   sigil status
   # Expected: Lock State: Unlocked
   ```

### Journey 4: D-Bus Secret Service Storage & Retrieval

1. Store a secret using standard `secret-tool`:
   ```bash
   secret-tool store --label="Test Credential" service test-service username alice
   # Enter secret: "super-secret-token"
   ```
2. Retrieve the stored secret:
   ```bash
   secret-tool lookup service test-service username alice
   ```
3. **Expected Result**:
   - Outputs `super-secret-token`.
   - Data is stored encrypted in `~/.local/share/sigil/vault.data`.

---

## Acceptance Scenario Matrix

| Scenario ID | Precondition | User Action | Expected Observable Outcome | Pass / Fail |
|---|---|---|---|:---:|
| **SC-01** | Empty vault directory | Launch `sigil` | Daemon logs `No vault found... Awaiting zero-touch auto-provisioning`; does NOT write unencrypted `vault.key` | [ ] |
| **SC-02** | Initialized vault | Launch `sigil` | Daemon stays in `Locked` state awaiting PAM / CLI / prompter unlock | [ ] |
| **SC-03** | Vault is locked | Run `sigil unlock` | Prompts for password, unblocks, `sigil status` becomes `Unlocked` | [ ] |
| **SC-04** | Running daemon with secrets | Change OS password (`passwd`) or run `sigil recover` | Atomically re-seals `vault.slots/slot-0.{kdf,enc}` in $O(1)$; secrets in `vault.data` remain intact | [ ] |
| **SC-05** | System suspends (or screen locks with `--lock-on-screen-lock`) | Trigger suspend (`systemctl suspend`) or `loginctl lock-session` under `--lock-on-screen-lock` | Master key and in-memory secret ciphertexts zeroized (locked search index metadata retained per ADR-0011), `sigil status` becomes `Locked`; under default policy, plain `loginctl lock-session` keeps vault `Unlocked` while suppressing interactive prompts behind the lock screen (ADR-0014) | [ ] |
| **SC-06** | Third-party UID process | Connect to `native.sock` | Rejected with `AccessDenied` | [ ] |
| **SC-07** | Daemon running | Inspect process hardening | `PR_GET_DUMPABLE == 0`, `RLIMIT_CORE == 0`, `sigil doctor` passes | [ ] |

---

## Final Acceptance Checklist

- [ ] All automated unit, integration, and E2E tests pass (`cargo nextest run --workspace` or `cargo test --workspace`).
- [ ] Static analysis and formatting pass cleanly (`cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --all -- --check`).
- [ ] PAM module transmits passwords over Unix socket with zero files on disk.
- [ ] Native IPC rejects connections from unauthorized UIDs and unverified portal binaries.
- [ ] No unencrypted `vault.key` is silently created on cold boot.
- [ ] D-Bus `org.freedesktop.secrets` interface works seamlessly with `secret-tool`, Chrome, and `sigil overlay`.
