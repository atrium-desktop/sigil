# CLI & Standard Tooling Reference

`sigil` is a modern desktop session credential infrastructure daemon implementing the [`org.freedesktop.secrets`](https://specifications.freedesktop.org/secret-service/latest/) specification.

In accordance with ADR-0002 (Zero-Friction Desktop Lifecycle) and modern Unix ergonomics:
- **Daemon Interface**: `sigil` and `sigil-prompter` provide complete, standard POSIX/GNU CLI interfaces (`--version`, `--help`, configuration overrides, and diagnostic verbosity flags) with strict validation.
- **Credential Storage & Retrieval**: Standard desktop tools (`secret-tool` from `libsecret` and `busctl` from `systemd`) manage credential items over the standard D-Bus session bus. Administrative commands do not directly mutate on-disk vault files, preventing race conditions with the running daemon.

---

## 1. `sigil` Daemon CLI Reference

### Synopsis

```bash
sigil [OPTIONS] [COMMAND]
```

### Options

| Option | Short | Environment Variable | Default Value | Description |
|---|:---:|---|---|---|
| `--version` | `-V` | *(None)* | *(Current version)* | Print version information and exit immediately with status 0. |
| `--help` | `-h` | *(None)* | *(Help text)* | Print help information and exit immediately with status 0. |
| `--data-dir <DIR>` | `-d` | `SIGIL_DATA_DIR` | `~/.local/share/sigil` | Custom path to the vault persistent storage directory. |
| `--socket-path <PATH>` | `-s` | `SIGIL_SOCKET_PATH` | `$XDG_RUNTIME_DIR/sigil/native.sock` | Custom path to the native IPC Unix domain socket. |
| `--password <PASSWORD>` | | `SIGIL_PASSWORD` | *(None)* | Headless vault unlock password for automated testing/CI environments. |
| `--password-file <FILE>`| | *(None)* | *(None)* | Read headless vault unlock password from a file. |
| `--verbose` | `-v` | *(None)* | `info` level | Increase logging verbosity (`-v` for `debug`, `-vv` for `trace`). |
| `--quiet` | `-q` | *(None)* | `info` level | Suppress non-error log messages (restricts output to `error`). Conflicts with `--verbose`. |

#### Additional Runtime Environment Variables

| Environment Variable | Applies To | Description |
|---|---|---|
| `RUST_LOG` | `sigil` | Standard `tracing_subscriber` filter directive (overrides `-v` / `-q`). |
| `SIGIL_LOG_FORMAT` | `sigil` | Log output format: `text` (default) or `json`. |
| `NO_COLOR` | `sigil` | When set, disables ANSI colors in text logs. |
| `SIGIL_PROMPTER` | `sigil` | Explicit path override for the `sigil-prompter` binary. |
| `SIGIL_PORTAL_ALLOWED_EXES` | `sigil` | Colon-separated canonical executable allowlist for `atrium.portal.Secret/v1` IPC callers. |
| `SIGIL_ALLOW_UNRESTRICTED_PORTAL_IPC` | `sigil` | Set to `1` to bypass portal `/proc/<pid>/exe` verification (diagnostics only). |
| `SIGIL_RECOVERY_SECRET` | `sigil recover` | Env fallback for `--recovery-secret`. |
| `SIGIL_NEW_PASSWORD` | `sigil recover` | Env fallback for `--new-password`. |
| `SIGIL_BACKUP_PASSWORD` | `sigil export-vault` / `import-vault` | Env fallback for `--archive-password`. |

### Configuration Precedence

When configuring runtime directories or passwords, `sigil` evaluates configuration in the following order:

```text
Command-line Flag  >  Environment Variable  >  Standard XDG / System Default
  (--data-dir)           (SIGIL_DATA_DIR)        (~/.local/share/sigil)
```

### Security Considerations for Headless Passwords

> [!WARNING]
> Command-line arguments may be visible to other processes under the same user ID via `/proc/$PID/cmdline`.
> For automated, headless, or production deployments, prefer `--password-file` (e.g. integrated with `systemd` credentials via `LoadCredential=`) or the `SIGIL_PASSWORD` environment variable. In all cases, memory holding the password buffer is zeroized (`zeroize::Zeroize`) immediately after vault initialization or unlocking.

### Strict Argument Validation

Unlike legacy daemons, `sigil` parses and validates all command-line arguments **before** applying process hardening, initializing log subsystems, or binding D-Bus and socket endpoints:
- Executing `sigil --version` or `sigil --help` will **never** register a D-Bus name or conflict with an active instance.
- Providing an unknown argument (e.g., `sigil --invalid`) will fail immediately with exit code `2` and display the help hint, preventing accidental daemon execution.

### Subcommands

The `sigil` CLI provides client commands to interact with the running user daemon over its native IPC socket (`/run/user/<uid>/sigil/native.sock`) as well as offline storage utilities:

#### `sigil status`
Queries the running daemon's liveness, lock status, active socket path, and storage directory:
```bash
sigil status
```

#### `sigil unlock`
Unlocks the running daemon from a terminal session. Prompts interactively with terminal echo suppressed:
```bash
# Interactive prompt (recommended)
sigil unlock

# Headless / scripted unlock
sigil unlock --password "$MY_VAULT_PASSWORD"
sigil unlock --password-file /path/to/password.txt

# Unlock using an emergency recovery key
sigil unlock --recovery-key SIGIL-RKEY-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX
```

#### `sigil lock`
Requests the running daemon to lock immediately and zeroize all master keys and decrypted caches in RAM:
```bash
sigil lock
```

#### `sigil recover`
Recovers and re-synchronizes the vault with a new session password after an out-of-band administrative password change:
```bash
# Interactive prompt (prompts for recovery secret and new password)
sigil recover

# Non-interactive / scripted recovery
sigil recover --recovery-secret "$PREVIOUS_PWD_OR_RECOVERY_KEY" --new-password "$NEW_SYSTEM_PWD"
```

#### `sigil recovery-key`
Generates and verifies Slot 1 emergency recovery keys:
```bash
# Generate a new 160-bit Crockford Base32 emergency recovery key and enroll into Slot 1
sigil recovery-key generate

# Verify a recovery key against Slot 1
sigil recovery-key verify
sigil recovery-key verify SIGIL-RKEY-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX
```

#### `sigil doctor`
Executes an automated 7-point diagnostic suite checking Native IPC socket liveness and permissions, vault storage permissions and manifest integrity, D-Bus `org.freedesktop.secrets` ownership (and conflicting `gnome-keyring`/`kwallet` daemons), graphical display availability, `sigil-prompter` binary resolution, `pam_sigil.so` placement, and process hardening (`PR_GET_DUMPABLE`, `RLIMIT_CORE`). Exits non-zero if any check fails:
```bash
sigil doctor
```

#### `sigil import-credentials`
Imports credential items from an external JSON or CSV file into a collection (`-i`/`--input`, `-c`/`--collection`, `--format json|csv`):
```bash
sigil import-credentials --input credentials.json --collection login
sigil import-credentials -i passwords.csv --format csv
```

#### `sigil export-vault` & `sigil import-vault`
Creates or restores authenticated, encrypted offline disaster recovery archives (Argon2id + XChaCha20-Poly1305; `-o`/`--output`, `-i`/`--input`). Both commands require unlocking the vault via global `--password`, `--password-file`, or `SIGIL_PASSWORD` (the exported file is written with mode `0600`):
```bash
# Export encrypted backup archive
sigil --password-file /path/to/vault.pass export-vault \
    --output ~/vault-backup.enc --archive-password "$BACKUP_PWD"

# Import encrypted backup archive
sigil --password-file /path/to/vault.pass import-vault \
    --input ~/vault-backup.enc --archive-password "$BACKUP_PWD"
```

#### `sigil profile`
Application-agnostic credential profile manager built on snapshot-diff encapsulation over DH-encrypted `org.freedesktop.secrets` D-Bus (see [ADR-0012](../adr/0012-application-agnostic-credential-profiles-via-snapshot-diff.md)):
```bash
# Record credential additions/modifications and encapsulate them as a named profile
# Options: -c/--collection <COL>, --save-previous <NAME>, --restore, --force, -y/--yes
sigil profile record agy-personal

# Record while also saving the pre-change credential as a profile and restoring it afterwards
sigil profile record agy-personal --save-previous agy-work --restore

# Record around a wrapped command (non-interactive)
sigil profile record agy-personal -y -- agy

# Switch active credential (automatically syncs back refreshed live tokens first)
# Options: --no-sync, --dry-run, --force
sigil profile use agy-work
sigil profile use agy-work --dry-run

# List profiles and live active state (alias: ls)
sigil profile list

# Inspect non-secret metadata and SHA-256 fingerprints
sigil profile show agy-work

# Delete a saved profile without modifying live credentials (alias: rm)
sigil profile delete agy-personal
```

---

## 2. `sigil-prompter` CLI Reference

`sigil-prompter` is the native Wayland/X11 graphical unlock and self-healing recovery prompter.

### Synopsis

```bash
sigil-prompter [OPTIONS]
```

### Options

| Option | Short | Description |
|---|:---:|---|
| `--socket <PATH>` | | Override the Sigil native IPC socket path (defaults to `SIGIL_SOCKET_PATH` or `$XDG_RUNTIME_DIR/sigil/native.sock`). |
| `--version` | `-V` | Print version information and exit immediately. |
| `--help` | `-h` | Print help information and exit immediately. |

---

## 3. Credential Management with `secret-tool`

`secret-tool` (part of `libsecret`) is the standard freedesktop tool for querying, storing, and clearing secrets.

### Storing a Secret

```bash
# Prompts for secret on stdin (or echo "secret" | secret-tool store ...)
secret-tool store --label="GitHub Personal Access Token" \
    service github.com \
    account alice@example.com
```

### Retrieving a Secret

```bash
secret-tool lookup service github.com account alice@example.com
```

### Searching for Credentials

```bash
secret-tool search service github.com
```

### Deleting a Secret

```bash
secret-tool clear service github.com account alice@example.com
```

---

## 4. Daemon Inspection with `busctl`

You can inspect the running daemon and its D-Bus properties directly using `systemd`'s `busctl`:

### Check Owning Process

```bash
busctl --user status org.freedesktop.secrets
```

### List Available Collections

```bash
busctl --user call org.freedesktop.secrets \
    /org/freedesktop/secrets \
    org.freedesktop.DBus.Properties Get ss \
    org.freedesktop.Secret.Service Collections
```

### Manually Lock the Default Login Collection

```bash
busctl --user call org.freedesktop.secrets \
    /org/freedesktop/secrets \
    org.freedesktop.Secret.Service Lock ao 1 /org/freedesktop/secrets/collection/login
```
