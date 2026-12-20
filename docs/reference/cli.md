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

#### `sigil overlay`

An overlay holds an immutable snapshot of selected Secret Service items. Origin is the underlying collection, normally `login`. No default overlay is created. A successful capture enables the new overlay immediately unless you specify `--restore`.

```bash
sigil overlay capture personal
sigil overlay capture work
sigil overlay switch personal
sigil overlay list
sigil overlay show personal
sigil overlay disable personal
sigil overlay enable personal
sigil overlay delete personal
```

Use `sigil overlay duplicates` (default `login`) or `sigil overlay duplicates -c ID` to inspect a collection while unlocked. This read-only command groups visible items by their complete attributes and lists item IDs and labels. Different saved accounts may share attributes safely. Only items visible together count as duplicates. The report contains no secret values, but labels and attributes may identify accounts. Review them before sharing output.

Capture skips a group if it was ambiguous at either the start or the end of capture. The diagnostic shows the current view, so a group that has since disappeared may no longer be listed. Check the owning application before making changes. Sigil never merges or removes duplicates automatically.

Start capture before signing in. The timer and event counts show collection activity. Press **Enter** to review the changes. Multiple writes can affect one item. A fresh encrypted write of the same value can also appear as a modification. The CLI never receives secret bytes. Review labels and attributes before selecting anything, as other applications may write to the same collection.

- Use **↑/↓** and **Space** to select items, **Enter** to confirm, or **Esc** to cancel. Piped input accepts comma-separated indices or `all`. A single item uses a yes/no prompt.
- `-c ID` selects a collection by ID. `--save-previous NAME` also creates a disabled snapshot of the selected baseline entries. `--restore` saves the new overlay disabled and restores the previous view of the selected items, including any active account.
- `-y` confirms all eligible changes. Manual capture still ends with Enter. `-- COMMAND [ARGS...]` ends capture when the command exits successfully. Cancellation or a failed command discards temporary writes. Uncovered writes remain in Origin.
- Start another capture directly while the first account is active. During capture, **all active overlay targets in the chosen collection** accept temporary writes visible to applications. Disk and backups retain the pre-capture working copies. Only selected changes enter the new overlay. Other temporary writes, including background refreshes, are discarded on commit, cancellation, disconnect or lock. Keep the capture short and pause unrelated clients that refresh credentials. Ambiguous attribute groups in either snapshot are excluded.
- Targets match on collection ID and the complete attribute map. A new key outside the selected set belongs to Origin. Disable the overlay before changing a covered key's attributes. An absent target is distinct from an empty value.
- `enable` and `disable` are idempotent. Disjoint overlays may be enabled together. `enable` rejects conflicts. Use `switch NAME` to activate an existing account in one vault transaction. Both switching and activating a new capture disable each overlapping overlay in full, retaining its latest pre-switch working copy. Targets exclusive to a displaced overlay return to Origin. Disjoint overlays remain active. `delete` reveals Origin and discards both the snapshot and the working copy. No overwrite flag exists.

Enabled overlays resume with their latest working values after unlock, including after daemon or system restart. Management commands require an unlocked vault. Restart applications that cache credentials when switching. An overlay cannot renew an expired remote login or isolate files, browser cookies or process memory.

Upgrade the daemon and CLI together. Stop older writers before upgrading. Vaults containing overlays use encrypted payload v3. Earlier readers require the v2 `collections` field and cannot open that payload. Vaults without overlays keep payload v2. Existing profile collections are left untouched. Their active markers are never imported. Backups containing overlays use archive v2 and include Origin, snapshots, working state and activation. Restore into a vault without existing overlays. If a separate process changes the vault, a stale writer refuses to save. Lock and unlock to reload the latest state before retrying.

Unlock requires sufficient `RLIMIT_MEMLOCK` for the dedicated master-key page. If key protection fails the vault stays locked.

See [ADR-0013](../adr/0013-persistent-credential-overlays.md).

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
