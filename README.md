# sigil

`sigil` is an industrial-grade, zero-friction implementation of the
[`org.freedesktop.secrets`](https://specifications.freedesktop.org/secret-service/latest/)
Secret Service specification and XDG Desktop Portal Secret backend for modern Linux desktops (Atrium, Tessera, Hyprland, Sway, River).

It provides a transparent, zero-touch credential lifecycle matching macOS Keychain quality:
- **Zero-Touch Provisioning**: Initialized automatically on first user login via PAM — no manual setup required (with optional `sigil` CLI subcommands for diagnostics, recovery, backups, and credential overlays).
- **Envelope Multi-Slot Storage**: 256-bit CSPRNG `VolumeKey` protects bulk data; user passwords wrap the key in independent slots (`vault.slots/`).
- **Race-Free Socket Activation**: Managed via `sigil.socket` on `%t/sigil/native.sock`. Eliminates cold-boot timing races.
- **Suspend-Bound Memory Zeroization & Lock-Screen Prompt Suppression**: Monitored via systemd-logind (`PrepareForSleep` with a `delay` inhibitor always wipes keys in RAM via `zeroize::Zeroize` before suspend; `Session.Lock` / `Unlock` / `LockedHint` suppress interactive prompts behind the lock screen and optionally evict keys via `--lock-on-screen-lock`).
- **Self-Healing Password Synchronization**: Catches `passwd` changes via `pam_sm_chauthtok` to atomically re-encrypt Slot 0. Administrator resets automatically trigger self-healing recovery prompts on next access.

---

## Credential overlays

Use [`sigil overlay`](docs/reference/cli.md#sigil-overlay) to keep independent account states for selected Secret Service items. Activation persists across restarts. Enabling another overlay with any shared target disables the entire previous overlay. The original values stay in the encrypted vault. Account refreshes update a separate working copy. To add a second account, quit the app without signing out and pause other credential writers. Run `sigil overlay capture work --clean`, then reopen the app and sign in. **All Secret Service clients start with empty collections during clean capture. Only selected writes in the capture collection survive.** Use `sigil overlay enable personal` to return. Inspect shared items with `sigil overlay list --conflicts`.

## Architecture Overview

```text
                     Native Desktop Apps                         Sandboxed Flatpak / Snap Apps
                              │                                                │
                              ▼                                                ▼
                   org.freedesktop.secrets                           org.freedesktop.portal.Secret
                              │                                                │
                              ▼                                                ▼
                ┌───────────────────────────┐                         xdg-desktop-portal
                │           sigil           │                                  │
                │                           │                                  ▼
                │     sigil-dbus-secrets    │                         xdg-desktop-portal-atrium
                │             │             │                                  │
                │             ▼             │                                  ▼ (sigil-client)
                │        sigil-vault        │                       Unix Socket (SO_PEERCRED)
                │  (store / state machine)  │                       /run/user/<uid>/sigil/native.sock
                │             │             │                                  │
                │             ▼             │◄─────────────────────────────────┤
                │     sigil-ipc-server      │◄────────────────── pam_sigil.so (auth, session, chauthtok)
                └─────────────┬─────────────┘
                              │
                              ▼
                   systemd-logind system bus
                   (Lock, LockedHint & PrepareForSleep)
```

---

## Quick Start

### 1. Build from Source

```bash
cargo build --release
```

Binaries produced:
- `target/release/sigil`: Core infrastructure daemon
- `target/release/sigil-prompter`: Native GUI unlock & recovery prompter
- `target/release/libpam_sigil.so`: Zero-disk PAM pass-through and password sync module

### 2. Install Binaries and Units

```bash
# Install binaries
sudo install -m 0755 target/release/sigil /usr/bin/
sudo install -m 0755 target/release/sigil-prompter /usr/bin/
sudo install -m 0755 target/release/libpam_sigil.so /usr/lib/security/pam_sigil.so

# Install systemd user units (system-wide for all users)
sudo install -m 0644 systemd/user/sigil.service /usr/lib/systemd/user/
sudo install -m 0644 systemd/user/sigil.socket /usr/lib/systemd/user/
sudo install -m 0644 dbus/org.freedesktop.secrets.service /usr/share/dbus-1/services/

# Enable socket activation in user session
systemctl --user daemon-reload
systemctl --user enable --now sigil.socket
```

### 3. Pre-flight: Clean Conflicting Providers

Only one daemon can own `org.freedesktop.secrets` on the user session bus:

```bash
# Mask legacy keyrings
systemctl --user mask gnome-keyring-daemon.service gnome-keyring-daemon.socket
systemctl --user mask kwalletd5.service kwallet-pam.service

# Remove stale D-Bus service files if present
rm -f ~/.local/share/dbus-1/services/org.freedesktop.secrets.service
```

### 4. PAM Integration (Transparent Lifecycle)

Add `pam_sigil.so` to your system authentication and password stacks:

#### Login & Session (`/etc/pam.d/system-login` or `/etc/pam.d/login`)
```pam
# Authenticate & capture token in memory (avoid `sufficient` before pam_sigil.so)
auth       [success=1 default=ignore]  pam_unix.so try_first_pass nullok
auth       default=die                 pam_deny.so
auth       optional                    pam_sigil.so

# Password changes: cascade rotation to Slot 0
password   sufficient                  pam_unix.so sha512 shadow try_first_pass use_authtok
password   optional                    pam_sigil.so

# Session: connect to socket-activated sigil after pam_systemd
session    required                    pam_systemd.so
session    optional                    pam_sigil.so
```

#### Screen Locker (`/etc/pam.d/tessera-lock`, `/etc/pam.d/swaylock`, or `/etc/pam.d/hyprlock`)
```pam
#%PAM-1.0
auth       [success=1 default=ignore]  pam_unix.so try_first_pass
auth       default=die                 pam_deny.so
auth       optional                    pam_sigil.so
account    include                     system-login
session    optional                    pam_sigil.so
```

---

## Verification & Standard CLI Tooling

Verify binary installations:
```bash
sigil --version
sigil-prompter --version
```

`sigil` strictly implements the Freedesktop Secret Service standard. You can query, store, and inspect credentials using the standard `secret-tool` utility:

```bash
# Store a credential
secret-tool store --label="Test Secret" service test user alice

# Lookup the credential
secret-tool lookup service test user alice

# Clear the credential
secret-tool clear service test user alice
```

Verify service status on D-Bus:
```bash
busctl --user status org.freedesktop.secrets
```

---

## Security Model

| Security Layer | Implementation Mechanism |
|---|---|
| **At-Rest Bulk Encryption** | XChaCha20-Poly1305 with random 256-bit `VolumeKey` |
| **Slot Key Wrapping** | Argon2id (64 MiB RAM, 3 iterations, 4 lanes) |
| **In-Transit Wire** | Diffie-Hellman Key Exchange (`dh-ietf1024-sha256-aes128-cbc-pkcs7`) |
| **In-Memory Hardening** | `ZeroizeOnDrop`, `PR_SET_DUMPABLE = 0`, and `RLIMIT_CORE = 0` |
| **Suspend Eviction & Lock-Screen Suppression** | Systemd-logind `PrepareForSleep` zeroization (plus opt-in `--lock-on-screen-lock`) and `LockedHint` prompt suppression |
| **IPC Isolation** | Kernel-level `SO_PEERCRED` UID equality and system account filtering |

---

## Documentation

- **[Getting Started Tutorial](docs/tutorials/getting-started.md)**: Hands-on guide to building and running Sigil.
- **[Documentation Index](docs/index.md)**: Full Diátaxis documentation suite.
- **[ADR-0001: Zero-Compromise Memory-First Security Architecture](docs/adr/0001-zero-compromise-memory-first-security-architecture.md)**
- **[ADR-0002: Industrial-Grade Zero-Friction Desktop Lifecycle](docs/adr/0002-industrial-grade-zero-friction-desktop-lifecycle-and-envelope-vault.md)**
- **[Architecture Guide](docs/explanation/architecture.md)**
- **[Threat Model](docs/explanation/threat-model.md)**
- **[Vault Lifecycle & Recovery](docs/how-to/vault-lifecycle.md)**
- **[Desktop & Compositor Setup](docs/how-to/desktop-setup.md)**
- **[Packaging Guide](docs/how-to/packaging-guide.md)**
- **[Storage Format Reference](docs/reference/storage-format.md)**
- **[Native IPC Reference](docs/reference/native-ipc.md)**
- **[CLI Reference](docs/reference/cli.md)**

---

## License

Licensed under the [MIT License](LICENSE).
