---
id: ADR-0012
title: "Application-Agnostic Credential Profiles via Snapshot Diff Encapsulation"
status: superseded
date: 2026-12-08
scope: sigil, sigil-dbus-secrets
superseded_by: ADR-0013
negative_knowledge: true
---

# 0012. Application-Agnostic Credential Profiles via Snapshot Diff Encapsulation

- Status: Superseded by [ADR-0013](0013-persistent-credential-overlays.md) for account management. D-Bus registration requirements remain in effect.
- Date: 2026-12-08
- Deciders: Sigil Maintainers
- Related: [ADR-0002](0002-industrial-grade-zero-friction-desktop-lifecycle-and-envelope-vault.md), [ADR-0006](0006-clean-break-concentric-crate-topology-and-tcb-hardening.md), [ADR-0010](0010-workspace-root-test-framework-and-hermetic-test-invariants.md), [ADR-0011](0011-locked-search-index-dh-padding-and-user-service-display-discovery.md)

---

## Context and Problem Statement

Many desktop and terminal applications (such as `agy`, `gh`, and other `go-keyring` / `keyring-rs` clients) store authentication credentials in `org.freedesktop.secrets` using a single hardcoded attribute pair (for example `service="gemini", username="antigravity"`). Users who maintain multiple accounts on such tools must repeatedly log out and re-authenticate because the client does not namespace credentials by account.

Several naïve workarounds violate Sigil's architectural invariants:

1. **App-specific wrapper commands (e.g., `agy-acct`)**: Hardcoding per-application attributes fragments the user experience and turns a general Secret Service problem into brittle one-off glue.
2. **Global `default` alias switching**: Switching the entire `default` collection affects unrelated desktop applications (`Chrome Safe Storage`, SSH/Git helpers, etc.) simultaneously.
3. **Daemon-level read-only / shadow-write capture modes**: Introducing a global read-only or copy-on-write interception mode into `sigil-vault` or `sigil-dbus-secrets` complicates the security-critical daemon state machine, risks breaking client login flows that reject `CreateItem` failures or perform immediate read-back verification, and risks stranding the desktop keyring in capture mode if a CLI client crashes.
4. **Direct on-disk vault mutation**: Bypassing the running daemon violates ADR-0002's single-owner daemon invariant and introduces concurrency races.

## Decision Drivers

- **Pure, Unpolluted Daemon Core (KISS / Occam's Razor)**: `sigil-vault`, `sigil-crypto`, `sigil-ipc`, and `sigil-ipc-server` must remain completely unaware of profiles, capture sessions, or application-specific logic.
- **Zero App-Specific Hardcoding**: Users must never need to know or type an application's internal Secret Service attributes to record or switch identities.
- **Multi-Item & Refresh-Token Safety**: Encapsulation must support applications that write multiple items during a single login, preserve refreshed OAuth tokens on switch via automatic sync-back, and refuse to silently clobber untracked credentials.
- **Memory-First Confidentiality**: Profile secrets must transit over DH-encrypted `org.freedesktop.secrets` sessions, reside encrypted inside the vault, never touch plaintext disk, never appear in terminal output, and zeroize on drop.
- **Protocol Completeness**: Standard `org.freedesktop.secrets` multi-collection and item enumeration must survive daemon restarts without stale/unregistered D-Bus object paths.

## Decision

### 1. Client-Side Snapshot-Diff Profile Engine (`sigil profile`)

Introduce a generic, application-agnostic `sigil profile` CLI subsystem in Layer 4 (`crates/sigil/src/profile/`) that communicates exclusively with the running daemon over standard `org.freedesktop.secrets` D-Bus using DH-encrypted (`dh-ietf1024-sha256-aes128-cbc-pkcs7`) sessions:

- **`sigil profile record <NAME>`**:
  1. Captures an in-memory baseline snapshot of the target collection (default: `login`), including canonicalized attributes, labels, content types, SHA-256 secret fingerprints, and zeroizing secret copies.
  2. Waits for user completion (interactive prompt) or runs an optional wrapped command (`-- <CMD...>`).
  3. Captures a post-login snapshot and computes a deterministic diff (`Added` / `Modified` items).
  4. Displays only non-secret metadata (`Label`, `Attributes`, change kind) for user selection/confirmation and encapsulates the selected items into a named profile.
  5. When an existing untracked item is modified during recording, offers to encapsulate the pre-change baseline as a second profile in the same flow, eliminating the need to re-authenticate an already-logged-in account.
  6. Optionally restores the pre-recording values (`--restore`) so recording a new account does not disturb the active session.
- **`sigil profile use <NAME>`**:
  1. Inspects the live target collection for all attribute keys owned by `<NAME>`.
  2. **Automatic Sync-Back** (unless `--no-sync`): If the live credential matches a previously active profile's target keys (tracked via non-secret active-profile metadata and live SHA-256 fingerprints) and has been refreshed in-place (e.g., OAuth token rotation), writes the latest live secret back into that active profile before switching.
  3. **Untracked Credential Guard** (unless `--force`): Refuses to overwrite a live credential that does not belong to any known profile.
  4. Overwrites the target collection items via `CreateItem(..., replace=true)` (or previews changes with `--dry-run`).
- **`sigil profile list` (`ls`)**: Lists all profiles with live active-state detection (`active` / `active (modified)` / `-`), item counts, and target attribute summaries.
- **`sigil profile show <NAME>`**: Prints non-secret metadata and `sha256:` fingerprint prefixes for all items in a profile.
- **`sigil profile delete <NAME>` (`rm`)**: Removes the profile encapsulation without touching live target credentials.

### 2. Encrypted Vault Storage Without Daemon Core Changes

Profiles are stored inside a dedicated Secret Service collection labeled `sigil_profiles`, inheriting Sigil's XChaCha20-Poly1305 at-rest encryption, PAM unlock lifecycle, and lock-time memory zeroization with zero plaintext files on disk.

Each encapsulated item stores its original secret bytes as the item secret and carries deterministic metadata attributes:

- `sigil.profile.schema = "v1"`
- `sigil.profile.name = "<profile-name>"`
- `sigil.profile.target_collection = "<collection-id>"`
- `sigil.profile.target_label = "<original-label>"`
- `sigil.profile.target_attrs = "<canonical-sorted-json>"`

Active profile tracking per target attribute key is stored as non-secret metadata items (`sigil.profile.schema = "v1-active"`) inside `sigil_profiles`, enabling accurate sync-back even after in-place OAuth token refresh without creating any external state file.

### 3. Standard D-Bus Collection & Item Registration Hardening (`sigil-dbus-secrets`)

Fix two existing Freedesktop Secret Service compliance gaps in Layer 3 (`sigil-dbus-secrets`) and daemon startup (`crates/sigil/src/main.rs`) via a single idempotent `sync_dbus_objects()` registrar (always called outside `#[zbus(property)]` getters so `zbus`'s `ObjectServer` read lock is never re-entered):

1. **Persisted Collection & Item Registration on Startup and Unlock**: Register all persisted collections (not only `login`) and their items on `conn.object_server()` during daemon startup, reactively on every vault unlock (via `SigilService::subscribe_unlock()` covering PAM, native IPC `sigil unlock`, and recovery), before `Prompt.Completed` / `Service.Unlock` return, and on `Service.OpenSession`.
2. **Immediate Addressability for `Collection.Items`**: Because `sync_dbus_objects()` registers every persisted `Item` object path alongside its parent `Collection`, standard clients enumerating `Service.Collections` or `Collection.Items` directly never hit `Unknown object` errors—even on long-lived D-Bus sessions opened prior to vault unlock.

## Invariants Established

- `[INV-PROF-01] Daemon Core Purity`: `sigil-vault`, `sigil-crypto`, `sigil-ipc`, and `sigil-ipc-server` must contain zero profile-specific types, opcodes, or capture modes.
- `[INV-PROF-02] Zero Plaintext Exposure`: Profile recording, diffing, listing, inspection, and switching must never print raw secret bytes to stdout/stderr or persist plaintext secrets to disk; all in-memory secret buffers must use `Zeroizing` / `SecretBytes`.
- `[INV-PROF-03] Refresh-Safe Switching`: Switching away from an active profile must sync back live in-place token updates by default before overwriting, and must refuse to clobber untracked live credentials unless `--force` is specified.
- `[INV-DBUS-01] Restart-Persistent Collection Addressing`: Every collection path returned by `org.freedesktop.Secret.Service.Collections` and every item path returned by `org.freedesktop.Secret.Collection.Items` must be registered and addressable on the D-Bus `ObjectServer`.

## Consequences

### Positive

- Users can record and switch multi-account credentials for any `org.freedesktop.secrets` application without inspecting or typing application-specific attributes.
- `sigil` daemon core remains 100% standard and free of capture/read-only state-machine complexity.
- Fixing persisted collection and `Collection.Items` D-Bus registration improves standard compliance for all third-party Secret Service clients (`busctl`, `secret-tool`, `libsecret`).

### Negative / Trade-offs

- Switching profiles is sequential (one active identity per target attribute key at a time); parallel concurrent multi-account execution for applications that share on-disk state remains outside the scope of keyring-level profile switching.
- Applications that cache tokens in memory must be restarted (or idle) when switching to avoid stale-process token refresh races.
