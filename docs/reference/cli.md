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
| `--lock-on-screen-lock` | | `SIGIL_LOCK_ON_SCREEN_LOCK` | `false` | Also zeroize keys and lock the vault when the screen locks (in addition to system suspend). Disabled by default so background services continue refreshing credentials while the screen is locked; `PrepareForSleep` always locks the vault. |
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
sigil overlay capture work --clean
sigil overlay enable personal
sigil overlay list
sigil overlay list --conflicts
sigil overlay show personal
sigil overlay disable personal
sigil overlay delete personal
```

**Capture a second account without signing out**

**Global effect.** During `--clean`, every Secret Service client sees an initially empty set of items across **all collections**. Existing collections and the default alias remain available. Clients share the same temporary view, so new writes are visible to other clients. All unselected writes, including background token refreshes and writes to other collections, are discarded. Applications that cannot find a key may create a replacement or change local files. Sigil cannot undo those external changes.

1. Quit the app and its background processes without signing out. Signing out may revoke the old session on the server. Pause other applications that use the keyring.
2. Run `sigil overlay capture work --clean`. If the previous login only lives in Origin, add `--save-previous personal` to preserve a separate snapshot of the selected targets.
3. Wait for the capture prompt, reopen the app and sign in to the new account. Press Enter in Sigil and select the relevant items. Only the final items in the capture collection (`login` by default, selectable with `-c ID`) are eligible. Avoid `--yes` if other applications may write to that collection.
4. After saving, quit the app before switching back with `sigil overlay enable personal`, then reopen it. Use `--restore` during capture to save the new account disabled and return immediately to the original view.

Hiding existing items never counts as a deletion. Only the selected targets enter the new overlay. Other original items become visible again according to normal overlay activation rules. If the application writes a different set of attributes for each login, these targets may coexist. Inspect them with `list --conflicts`.

Cancelling, disconnecting, locking, or completing an empty capture discards the temporary view. Backups and a restarted daemon use committed state. Clean capture affects Secret Service items only. It does not clear files, browser cookies, process memory or portal-derived secrets. If the app still shows the old account, close it and cancel the capture.

**Inspect account overlap**

`list` shows enabled and disabled overlays. `list --conflicts` groups them by shared collection and complete lookup attributes, with each snapshot's label and activation state. An overlay may appear under several items. Two overlays conflict only if they share a target directly. Attributes and labels can identify accounts. Review output before sharing it.

**Ordinary capture**

If multiple visible items in the same collection have identical attributes at the start or end of capture, Sigil cannot identify a unique target. Review reports how many targets it skipped. Sigil leaves those items alone. Saved accounts can share targets safely.

Start capture before signing in. The timer and event counts show collection activity. Press **Enter** to review the changes. Multiple writes can affect one item. A fresh encrypted write of the same value can also appear as a modification. The CLI never receives secret bytes. Review labels and attributes before selecting anything, as other applications may write to the same collection.

- Use **↑/↓** and **Space** to select items, **Enter** to confirm, or **Esc** to cancel. Piped input accepts comma-separated indices or `all`. A single item uses a yes/no prompt.
- `-c ID` selects a collection by ID. `--save-previous NAME` also creates a disabled snapshot of the selected baseline entries. `--restore` saves the new overlay disabled and restores the previous view of the selected items, including any active account.
- `-y` confirms all eligible changes. Manual capture still ends with Enter. `-- COMMAND [ARGS...]` ends capture when the command exits successfully. Cancellation or a failed command discards temporary writes. Uncovered writes remain in Origin.
- During ordinary capture, **all active overlay targets in the chosen collection** accept temporary writes visible to applications. Disk and backups retain the pre-capture working copies. Only selected changes enter the new overlay. Other temporary writes, including background refreshes, are discarded on commit, cancellation, disconnect or lock. Keep the capture short and pause unrelated clients that refresh credentials. Ambiguous attribute groups in either snapshot are excluded.
- Targets match on collection ID and the complete attribute map. A new key outside the selected set belongs to Origin. Disable the overlay before changing a covered key's attributes. An absent target is distinct from an empty value.
- `enable NAME` and capture without `--restore` activate the requested overlay in one vault transaction. They disable and list every active overlay that shares even one target. Each displaced overlay keeps its latest working copy. Its unshared targets return to Origin. Unrelated overlays stay active.
- For example, if `personal` covers A and B and `work` covers B and C, enabling `work` disables all of `personal`. A returns to Origin. B and C use `work`. Disabling `work` returns B and C to Origin. To resume `personal`, enable it again.
- Repeating `enable` or `disable` preserves the working copy. Deleting an overlay discards its snapshot and working copy. Deleting an active overlay also reveals Origin for its targets.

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
