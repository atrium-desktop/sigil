# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [1.4.10] - 2026-12-22

### Changed
- **Suspend-Bound Default Vault Eviction (`sigil`, ADR-0014)**: `Manager.PrepareForSleep(true)` always zeroizes in-memory keys and locks the vault before releasing the sleep inhibitor, while screen locks (`Session.Lock` / `Session.LockedHint`) no longer evict keys by default so background services can keep refreshing credentials. Pass `--lock-on-screen-lock` (or `SIGIL_LOCK_ON_SCREEN_LOCK=true`) to opt in to immediate eviction on screen lock.
- **Lock-Screen & Sleep Prompt Suppression (`sigil`, `sigil-ipc-server`, `sigil-dbus-secrets`, ADR-0014)**: `PrompterCoordinator` now observes logind `screen_locked || sleeping` state, fast-failing interactive unlock requests while suppressed and terminating any in-flight `sigil-prompter` on lock or sleep so background clients receive immediate D-Bus `Prompt.Completed(dismissed=true, [])` or Native IPC `Locked` responses instead of hanging behind a locked screen.
- **Idempotent `pam_sigil` Fast-Path (`sigil-pam`, ADR-0014)**: `pam_sigil.so` checks `GetLockStatus` before sending `UnlockWithPassword`, skipping redundant Argon2id derivation when the vault is already `Unlocked`.

### Build
- Upgraded Optics pin from `v0.0.113` to `v0.0.118` in `Cargo.toml`, `.github/workflows/ci.yml`, and `.github/workflows/release.yml`, and updated `sigil-prompter` to use `Application::request_frame()`, `Application::post(...)`, and pre-fold `Application::builder(...).on_event(...)` bare-`Escape` interception.

### Testing
- Added unit and integration tests for lock-screen/sleep prompt suppression (`tests/integration/secret_service/prompt_lifecycle.rs`, `sigil-ipc-server`, `sigil`), idempotent PAM unlock (`sigil-pam`), and pre-fold `Escape` interception (`sigil-prompter`).

### Documentation
- Added ADR-0014 (`docs/adr/0014-suspend-bound-eviction-and-lock-screen-prompt-suppression.md`) and updated `README.md`, `SECURITY.md`, and `docs/` for suspend-bound eviction, `--lock-on-screen-lock`, and prompt suppression.

## [1.4.9] - 2026-12-20

### Added
- Start with empty Secret Service collections using `sigil overlay capture work --clean`. All clients share this temporary view. Only selected items in the capture collection can be saved.
- Inspect direct overlap by shared item with `sigil overlay list --conflicts`.

### Breaking changes
- Replace `sigil overlay switch NAME` with `sigil overlay enable NAME`. Enabling an overlay now atomically disables every overlapping overlay. Both enable and capture report which overlays were disabled.
- Removed `sigil overlay duplicates`. Capture review reports skipped ambiguous targets directly.
- Upgrade the CLI and daemon together. The private D-Bus interface is now `org.atrium.Sigil.Overlay2`. Begin takes a clean capture flag and returns the unique baseline count. List returns structured targets. Commit and Change return disabled overlay names. Duplicates was removed. The vault format is unchanged.

## [1.4.8] - 2026-12-20

### Added
- Inspect ambiguous Secret Service targets with the read-only `sigil overlay duplicates [-c ID]` command.

### Changed
- Capture another account over an active overlay and use `sigil overlay switch NAME` to switch atomically. During capture, writes to active targets in that collection are temporary. Unselected temporary updates are discarded. Upgrade the CLI and daemon together.

## [1.4.7] - 2026-12-20

### Breaking changes
- Vaults with overlays now require payload v3 readers. Existing v2 vaults remain readable. Stop older writers before upgrading.
- Master-key page protection is mandatory. Unlock reports an error when the page cannot be pinned. Whole-process memory locking is reserved for unlimited lock budgets.
- Replaced the profile commands with `sigil overlay capture|enable|disable|list|show|delete`. Update both the daemon and CLI. There are no compatibility aliases. Legacy collections are preserved without automatic conversion.
- Activation persists in the encrypted vault. Independent working copies retain changes without modifying the captured snapshot or Origin. Backups with overlays require the new archive reader.
- Ambiguous Secret Service replacements now fail without deleting duplicates. Manual capture reports live item event counts and reviews the final selection on Enter.

## [1.4.6] - 2026-12-18

### Changed
- **Unified Single-Flight Interactive Unlock (`sigil-vault`, `sigil-ipc-server`, `sigil-dbus-secrets`)**: Introduced a transport- and UI-agnostic `UnlockCoordinator` / `UnlockOutcome` port in Layer 2 (`crates/sigil-vault/src/unlock.rs`) implemented by a shared `PrompterCoordinator` (`crates/sigil-ipc-server/src/prompter.rs`) used by both Native IPC and D-Bus Secret Service. Concurrent unlock requests across protocols now share a single `sigil-prompter` window, abnormal prompter exits trigger a 5-second crash cooldown to prevent fork/log storms, and cancelling one waiter keeps the shared prompter alive for remaining waiters.
- **Hardened `logind` Lock & Suspend Handling (`sigil`)**: Subscribes to `Session.Lock`, `Session.LockedHint == true`, and system-wide `Manager.PrepareForSleep(true)` (with a `delay` sleep inhibitor) to wipe master keys on screen lock and suspend/hibernate, watches `User.Display` to rebind across graphical session restarts under `user@UID.service`, and stops locking on `Session.Active == false` (VT switch) where no matching PAM unlock occurs.
- **Workspace & Packaging Hygiene**: Narrowed default features on `tokio` and `zbus`, removed unused `num-traits` and per-crate dependencies, updated project URLs to `atrium-desktop/sigil`, removed obsolete files (`AGENTS.md`, `docs/adr/template.md`, `docs/dev/setup.md`, `systemd/user/org.freedesktop.secrets.service`), and cleaned up `.github/workflows/release.yml` archive packaging.

### Fixed
- **D-Bus Dynamic Prompt Reaping (`sigil-dbus-secrets`)**: Added `PromptMap` and `spawn_prompt_reaper` watching `org.freedesktop.DBus.NameOwnerChanged` and idle timeouts so dynamic `Prompt` objects belonging to departed or abandoned D-Bus callers are dismissed and deregistered promptly.
- **`sigil-prompter` Memory Pinning Crash**: Removed `mlockall(MCL_CURRENT | MCL_FUTURE)` from `sigil-prompter` process hardening so Vulkan/Wayland/FreeType mappings exceeding default `RLIMIT_MEMLOCK` no longer fail `mmap()` with `EAGAIN` (sensitive input buffers remain zeroized on drop, and the master key stays in the headless daemon's `LockedKeyBox`).

### Build
- Upgraded Optics pin from `v0.0.106` to `v0.0.113` in `Cargo.toml`, `.github/workflows/ci.yml`, and `.github/workflows/release.yml`, and updated `sigil-prompter` to use `frame.reduced_motion()`, `Application::quit()`, `frame.badge(...)`, `theme.border_width()`, `window::request_animation_frame()`, and debug duplicate-ID assertions.

### Testing
- Expanded integration tests (`tests/integration/client_lifecycle.rs`, `tests/integration/secret_service/collection_item_lifecycle.rs`, `tests/integration/secret_service/prompt_lifecycle.rs`) and added `HeadlessApp` / duplicate-ID checks in `sigil-prompter`.

### Documentation
- Refreshed developer, architecture, how-to, and reference documentation across `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, and `docs/`.

## [1.4.5] - 2026-12-11

### Added
- **Application-Agnostic Credential Profiles (`sigil profile`, ADR-0012)**: Added `sigil profile record`, `use`, `list` (`ls`), `show`, and `delete` (`rm`) subcommands in Layer 4 (`crates/sigil/src/profile/`) communicating exclusively over DH-encrypted `org.freedesktop.secrets` D-Bus sessions with zero daemon-core changes. Profiles are stored encrypted in a dedicated `sigil_profiles` collection and support before/after snapshot-diff recording (`--save-previous`, `--restore`, `-- <CMD...>`), automatic sync-back of refreshed live tokens on switch (unless `--no-sync`), an untracked-credential overwrite guard (unless `--force`), `--dry-run` previews, and non-secret `show` inspection with SHA-256 fingerprints.
- **`sigil-prompter` Redesign & Preview Harness**: Modularized `sigil-prompter` into `backend`, `state`, `icons`, and `ui` with non-blocking worker execution so Argon2id key derivation never stalls the UI thread. Added a Password / Recovery Key segmented switcher, automatic desync detection and self-healing recovery flow, inline status banners, reduced-motion-aware error feedback, custom vector icons, Linux process hardening (`PR_SET_DUMPABLE`, `RLIMIT_CORE`, `mlockall`), `--socket <PATH>` CLI override, and a standalone `examples/preview.rs` visual acceptance harness.

### Fixed
- **Restart-Persistent D-Bus Collection & Item Registration (`sigil-dbus-secrets`, ADR-0012)**: Added an idempotent `sync_dbus_objects()` registrar invoked on daemon startup, `Service.OpenSession`, `Service.Unlock`, `Prompt.Completed`, and reactively via `SigilService::subscribe_unlock()` (covering PAM, native IPC, and recovery unlocks) so all persisted collections and `Collection.Items` object paths remain immediately addressable on the D-Bus `ObjectServer`.

### Build
- Upgraded Optics pin from `v0.0.101` to `v0.0.106` in `Cargo.toml`, `.github/workflows/ci.yml`, and `.github/workflows/release.yml`, adopting analytic shadows, motion presets, shared keymap/native text-editing improvements, and partial-paint/Wayland pacing optimizations.
- Updated `serde_json` to `1.0.157` and replaced yanked `serde`/`serde_core`/`serde_derive` `1.0.229` → `1.0.230`. `cargo audit` reports no vulnerabilities and no yanked crates.

### Testing
- Added end-to-end profile and restart-persistence tests (`tests/e2e/profile.rs`, `DaemonBuilder::data_dir`) covering snapshot-diff recording, profile switching, refresh-token sync-back, untracked-credential guards, and restart-persistent D-Bus addressing.
- Expanded headless `sigil-prompter` UI tests for password unlock, recovery key switching, desync recovery, keyboard handling, and error states.

### Documentation
- Added ADR-0012 (`docs/adr/0012-application-agnostic-credential-profiles-via-snapshot-diff.md`), updated `docs/adr/index.md`, documented `sigil profile` and `sigil-prompter --socket` in `docs/reference/cli.md`, and refreshed the `sigil-prompter` Optics crate summary in `docs/dev/subsystems.md`.

## [1.4.4] - 2026-12-06

### Build
- Upgraded Optics pin from `v0.0.90` to `v0.0.101` in `Cargo.toml`, `.github/workflows/ci.yml`, and `.github/workflows/release.yml`. `v0.0.96`–`v0.0.101` need no Sigil source changes: the breaking changes (Rust `Image::import_dmabuf(DmabufImage)`, `DeviceFeatures::DMABUF*`, new planar `Format` variants, shader-contract checks) are in gfx APIs `sigil-prompter` does not use. `v0.0.101` fixes the static link on Ubuntu 24.04: `optics-build` emitted `static:-bundle=optics_gfx` twice under pkgconf 1.8, which rustc rejects, so the production static `sigil-prompter` could not be built on CI runners.
- Repaired the CI, release, and canary workflows, which had failed since `v1.4.1`: the third-party `llvm.sh` installer needs `apt-key`, which current runner images no longer ship. The workflows now pin `ubuntu-24.04` and install `clang-19`/`libclang-19-dev` from the Ubuntu archive, Meson `>= 1.8` from PyPI (the archive ships 1.3), `spirv-tools`, and the Slang compiler (`2026.21`, matching Optics CI). Optics has required `slangc` since its offline shader build and `spirv-val` since ADR-0197 (`optics-sc`).
- Followed Optics ADR-0176 (retire the `optics` facade crate) and narrowed `optics-app` root re-exports (`v0.0.91`). `sigil-prompter` depends on `optics-app` alone and reaches UI types through `optics_app::ui`. The direct `optics-ui` dependency added in 1.4.3 is gone. `optics-app/static` and `DEP_OPTICS_APP_RS_RPATHS` already cover `ui`.
- Adapted `sigil-prompter` to Optics `v0.0.92`–`v0.0.95` APIs: per-edge `Insets` (`.padding()`), safe `Input::pressed_keys()`, fluent widget builders (`Frame::text`, `Frame::field`, `Frame::action`) with SemiBold weight tier and wrapped error text, and `Frame::announce` live-region announcements on unlock errors.
- Added the `Optics canary` workflow (`.github/workflows/optics-canary.yml`): weekly and on demand, it builds, lints, and tests Sigil against Optics `main` (or any ref) through `.cargo/optics-local.toml`, then verifies both shared and static link modes. It is not a merge gate.
- Dependency updates for RustSec advisories: `tokio` 1.53.1 → 1.54.1 (RUSTSEC-2026-0386, unsound `AsyncFd` constructors), `rustix` 1.1.4 → 1.1.6 (RUSTSEC-2026-0486), and the yanked `async-executor` 1.14.0 → 1.14.1 and `pin-project-lite` 0.2.17 → 0.2.19. `cargo audit` reports no vulnerabilities; the `zbus_names`/`zvariant`/`zvariant_derive` unmaintained notices have no fixed release yet.
- Workspace manifest hygiene: member crates inherit `edition` and `authors` from `[workspace.package]`, and the unused `hmac` and `oo7` workspace dependencies are removed.

### Fixed
- Secret Service `SearchItems` on a locked vault now reports matching items as locked instead of returning `([], [])`, so `libsecret`/Chromium call `Unlock` rather than concluding that `Chrome Safe Storage` does not exist. Locking still wipes every secret payload and the master key; only non-secret metadata (id, label, attributes, timestamps) stays indexed (ADR-0011).
- `dh-ietf1024-sha256-aes128-cbc-pkcs7` sessions left-pad the DH shared secret to 128 bytes before HKDF, fixing the ~1/256 handshakes that derived a different AES key than `libsecret` (ADR-0011).
- Interactive unlock no longer fast-fails when `sigil` is socket-activated before the graphical session exports `WAYLAND_DISPLAY`: `sigil` finds a live `wayland-*` compositor socket in `$XDG_RUNTIME_DIR` (stale sockets are skipped through their `.lock` file) and passes it to the prompter (ADR-0011).
- The `logind` lock listener resolves the user's display session through `GetUserByPID` when `sigil` runs under `user@UID.service`, where `GetSessionByPID` returns `NoSessionForPID` (ADR-0011).
- Creating, renaming, or deleting a collection while the vault is locked now fails with `Locked`. Previously the change was reported as successful but never persisted, and the next unlock silently discarded it.

### Testing
- `sigil doctor`'s desync-detection test pins its vault directory to `0700`; under umask 022 (CI runners) the permissions warning fired first and the test failed. A new test covers that permissions warning directly.
- `sigil-test-support`: new `cpu::ThreadRegistry` meters CPU over the threads of one runtime. The interactive-unlock busy-spin test uses it, so tests running concurrently in the same process (plain `cargo test`) are no longer charged to it; an injected spin still fails it.

### Documentation
- Added ADR-0011 and renamed `docs/dev/optics-local-development.md` to `docs/dev/local-worktree.md`.

## [1.4.3] - 2026-11-27

### Build
- Adopted Optics `v0.0.90` (ADR-0174 pure graphics/UI core, ADR-0175 Frame API consolidation). `sigil-prompter` uses the consolidated widget API: `column()`, `label_with(&LabelOpts)`, `textedit(&TextEditOpts { password, placeholder, .. })`, and `button_with_variant(ButtonVariant::{Primary, Subtle})`. It depends on `optics-ui` directly for these option types, which `optics-app` does not re-export.
- `sigil-prompter/build.rs` now calls upstream `optics_build::relay_rpaths` instead of its own copy of the rpath relay.
- Restored the local Cargo `[patch]` in `.cargo/optics-local.toml` so `dev` resolves Optics Rust bindings and C libraries from the same `../optics` commit. `.githooks/pre-commit` is read-only and refuses staged `Cargo.lock` edits and release version bumps while the patch is active. The primary `main` worktree owns the canonical `Cargo.lock`.
- CI and release workflows build Optics `v0.0.90` and no longer install `libpng-dev`/`libjpeg-dev`. Optics dropped those codecs when it removed `scene`.

### Fixed
- `sigil-ipc-server`: the peer-disconnect watcher no longer busy-spins on a stale Tokio readiness cache while a caller waits for interactive unlock (postmortem `docs/dev/postmortems/2026-11-27-ipc-disconnect-watcher-busy-spin.md`). A `ReadinessSpinDetector` now warns and backs off if the condition ever recurs.

### Observability
- `sigil` logs to stderr (stdout carries only CLI results), supports `SIGIL_LOG_FORMAT=json`, honours `NO_COLOR`, records panics as a final `error` record, and initialises logging before process hardening so hardening failures are visible.
- Native IPC: `ipc.conn` (peer `pid`/`uid`) and `unlock.flight` spans; per-request kind/response/latency at `debug`; interactive unlock outcome and reason at `info`/`debug`. Payloads and secrets are never logged.

### Testing
- New dev-only `sigil-test-support` crate: private scratch dirs, bounded polling, starvation-proof `Watchdog`, `/proc` CPU accounting (`CpuMeter::assert_idle`), orphan-proof `spawn_guarded`, bounded `output_with_timeout`, private `dbus-daemon`, test log capture.
- New workspace-root test framework `tests/` (ADR-0010) with one `integration` and one `e2e` binary. The e2e harness runs the real `sigil` binary hermetically (cleared env, private bus, fake prompter) and asserts on its JSON log.
- Migrated cross-crate tests from `sigil-client/tests` and `sigil-dbus-secrets/tests` into `tests/integration` and `tests/e2e/live.rs`; the four D-Bus tests that registered names on the developer's real session bus now use a private `dbus-daemon`.
- `sigil-prompter` has headless UI tests (`optics_ui::Ui::headless`, no GPU or compositor). They build the real widget tree and check Return/Escape/key-release handling.
- `cargo-nextest` with hard kill timeouts (`.config/nextest.toml`) is the supported runner, and CI uses it.

## [1.4.2] - 2026-11-26

### Build
- Adopted Optics `v0.0.87`: migrated `sigil-prompter` from `aperture` (`v0.0.80`) to `optics-app` (`window`), enabled `features = ["static"]` by default for canonical and production builds (zero runtime `liboptics_*.so` dependency), and updated `build.rs` to relay `DEP_OPTICS_APP_RS_RPATHS` only in shared link mode.
- Replaced Cargo `[patch]` overrides in `.cargo/optics-local.toml` with environment-resolved Optics discovery (`OPTICS_SOURCE_DIR`, `OPTICS_BUILD_DIR`, `OPTICS_DYNAMIC = "1"`), unifying `main` and `dev` on a single canonical `Cargo.lock` and updating `.githooks/pre-commit` to validate `cargo metadata --locked`.
- Added `scripts/check-optics-link.sh` ELF link-mode verification gate and wired pinned Optics `v0.0.87` builds and static/shared link checks into CI and release workflows.

### Documentation
- Renamed and updated local Optics development (`docs/dev/optics-local-development.md`), packaging (`docs/how-to/packaging-guide.md`), and RFC lifecycle standards (`docs/dev/standards/rfc.md`).

## [1.4.1] - 2026-11-16

### Build
- Adopted Optics `v0.0.80`: relocated binding paths under `bindings/crates/`, switched `sigil-prompter` to the new `aperture` application shell, and refreshed the local patch template and worktree documentation.

## [1.4.0] - 2026-10-31

### Added
- **Terminal Client Parity (ADR-0008)**: Added full CLI client subcommands allowing seamless command-line control of the running daemon over native IPC:
  - `sigil status`: Queries daemon liveness, lock status, active socket, and storage paths.
  - `sigil unlock`: Unlocks running daemon or local store with safe terminal echo suppression (`read_password_prompt`) and zeroizing memory buffer.
  - `sigil lock`: Sends instant lock command, clearing master key from memory.
  - `sigil recover`: Re-encrypts Slot 0 and re-synchronizes a desynchronized vault using previous password or recovery key.
- **Pre-flight Diagnostic Doctor (`sigil doctor`, ADR-0008)**: Comprehensive diagnostic suite that inspects D-Bus name ownership, active conflicting keyrings (`gnome-keyring`, `kwallet`), systemd socket state, storage permissions, graphical display variables, and PAM module placement.
- **Emergency Recovery Key (Slot 1, ADR-0008)**: Implemented multi-slot emergency recovery key generation and enrollment (`sigil recovery-key generate` / `verify`). Uses 160 bits of OsRng entropy encoded into typo-tolerant Crockford Base32 with automatic normalization, sealing Slot 1 to guarantee data recovery in out-of-band password desync events.
- **External Credential Migration Tool (`sigil import-credentials`, ADR-0008)**: Added bulk import for JSON and CSV credential archives with attribute tagging into target collections under exclusive `flock` protection.
- **Headless & SSH Display Detection**: `org.freedesktop.Secret.Prompt` now performs display environment pre-flight; if neither `WAYLAND_DISPLAY` nor `DISPLAY` is detected, it fails fast with clear remediation logs instead of stalling callers for 60 seconds.
- **Prompter UI Memory Zeroization**: Implemented `Drop for PrompterState` and explicit memory wiping in `sigil-prompter` using compiler barriers to eliminate sensitive password fragments in GUI buffers.
- **Interactive D-Bus Prompt Lifecycle (ADR-0007)**: Full compliance with the `org.freedesktop.Secret.Prompt` specification. Calling `Service.Unlock` while locked returns a dynamic, unique Prompt object (`/org/freedesktop/secrets/prompt/p_<id>`). When prompted, Sigil spawns `sigil-prompter` on demand, tracks unlock status, emits `Completed` signals, and automatically deregisters completed prompts from the D-Bus ObjectServer.
- **POSIX `flock` Multi-Process Protection (ADR-0007)**: All mutating operations across slots, metadata, and bulk payloads in `FileVaultStore` now acquire an exclusive `flock(LOCK_EX)` on `.vault.lock`, preventing concurrent race conditions and clobbering across multiple processes.
- **Native Disaster Recovery CLI (ADR-0007)**: Added `sigil export-vault` and `sigil import-vault` subcommands supporting authenticated Argon2id + XChaCha20-Poly1305 encrypted envelope archives (`sigil-backup-v1`) for portable offline backups.
- **Volatile Memory Zeroization Barriers (ADR-0007)**: Added volatile writes and `compiler_fence(Ordering::SeqCst)` to `LockedKeyBox`, ephemeral Diffie-Hellman private keys (`DhSession`), and PAM authentication token cleanup callbacks to eliminate compiler dead-store elimination risks.

### Fixed
- **Collection Label Mutation**: Fixed `Collection.set_label` to mutate existing collections in-place instead of erroneously invoking `create_collection` and crashing with `AlreadyExists`.
- **D-Bus Object Deregistration**: Deleting collections or items via `Collection.Delete` and `Item.Delete` now explicitly removes their object paths from the zbus `ObjectServer`, eliminating ghost paths and dangling object leaks on the session bus.
- **Accurate Timestamps**: `Collection` and `Item` now record and report real POSIX UTC timestamps (`created_at`, `modified_at`).

### Architecture
- **5-Layer Concentric Topology (ADR-0006)**: Restructured workspace into 10 decoupled, single-responsibility crates with strict inward dependency flow:
  - Layer 0: `sigil-types` (Zero I/O domain types, `SecretBytes`, `LockState`, `Namespace`, `Subject`, `Purpose`).
  - Layer 1: `sigil-crypto` (Modern vault cryptography: `XChaCha20Poly1305`, `Argon2id`, `HKDF-SHA256`, `LockedKeyBox`, Crockford recovery key).
  - Layer 2: `sigil-vault` (Pure envelope multi-slot persistence & lifecycle state machine) and `sigil-ipc` (Wire framing, codecs, socket locator).
  - Layer 3: `sigil-ipc-server` (Native Unix domain socket listener & systemd activation), `sigil-dbus-secrets` (D-Bus Secret Service adapter encapsulating legacy DH/AES-CBC session crypto), and `sigil-client` (Dual async/sync client SDK).
  - Layer 4: `sigil` (Host daemon & client CLI), `sigil-prompter` (Optics GUI prompter), and `sigil-pam` (`pam_sigil.so`).
- **TCB Minimization & Zero-Async in PAM/Prompter**: Feature-gated `sigil-ipc` and `sigil-client` (`sync` / `async`); completely eliminated Tokio and asynchronous runtime dependencies from `pam_sigil.so` and `sigil-prompter`.
- **Unified Workspace Lockstep Versioning**: All 10 crates unified under root workspace `version = "1.4.0"` via `version.workspace = true`.
- **Abolition of Legacy Persistence Shims**: Permanently removed deprecated pre-envelope single-file migration logic (`vault.enc`, `vault.kdf`, `vault.salt`) and unencrypted secret fields (`legacy_secret`).

## [1.3.11] - 2026-10-30

### Documentation
- Modernized documentation topology and information architecture following `nuo` pattern (ADR-0005):
  - Decoupled from external `docgov` tooling and deleted `.docgov.yml`, `.docgov.lock`.
  - Abolished nested `docs/governance/` junk drawer in favor of a flat, high-cohesion standards suite in `docs/dev/standards/`.
  - Completed four-quadrant Diátaxis structure with `docs/tutorials/getting-started.md`.
  - Created authoritative living architecture blueprint in `docs/dev/subsystems.md`.
  - Streamlined `AGENTS.md` with operational guardrails, memory-first mental model, and standards routing.

### Build
- Adopted Optics `v0.0.62` (presentation pacing, hardware subsurfaces, dual-thread presentation pipeline; GPU analytic vector coverage and curve rendering; convex fast-path tessellation and incremental candidate sets; device-resolution icon coverage masks; pre-lens event seam).

### UI
- Refined `sigil-prompter` with Lens subtle button semantics, theme-aware error styling, and muted text hierarchy.

## [1.3.10] - 2026-09-28

### Build
- Adopted Optics `v0.0.52` (unified monorepo identity to glyph, vista, and transit; global lockstep versioning across all bindings).

### Documentation
- Aligned documentation governance standard to Protocol v0.0.5 directives (`.docgov.yml`, `.docgov.lock`, `AGENTS.md`, and ADR frontmatter metadata).

## [1.3.9] - 2026-09-10

### Fixed
- **Secret Service `Item.GetSecret` wire format**: The reply is once again the single `Secret` STRUCT (`(oayays)`) mandated by the specification. zbus was flattening the bare struct return into four separate output arguments, so strict clients such as libsecret and `gh`'s go-keyring/godbus failed to decode the reply (`dbus.Store: length mismatch`) and reported the stored credential as invalid.
- **`Collection.CreateItem` replace semantics**: `replace=true` now replaces an existing item with identical attributes instead of creating a duplicate, and prunes duplicates left behind by earlier versions.

### Build
- Adopted Optics `v0.0.37`.

## [1.3.8] - 2026-09-08

### CLI & Usability
- **Unified Standard CLI Interface**: Migrated `sigil` and `sigil-prompter` to an industrial-grade `clap` CLI parser. Full standard compliance with `--version` (`-V`), `--help` (`-h`), configuration overrides (`--data-dir`, `--socket-path`), credential injection (`--password`, `--password-file`), and diagnostics verbosity (`-v`, `-vv`, `-q`).
- **Strict Pre-Execution Parsing**: Command-line arguments are fully validated before daemon hardening or D-Bus registration, eliminating accidental daemon execution on introspection queries.

## [1.3.7] - 2026-09-08

### Architecture & Security (ADR-0004)
- **Dual-Sovereign Architecture**: Formally decoupled stateless sandboxed application derivation (Portal Track via `org.freedesktop.portal.Secret`) from native host credential management (Keyring Track via `org.freedesktop.secrets`).
- **sigil-wire-v2 Binary Protocol**: Completely purged dynamic JSON serialization across native IPC. Adopted rigid 8-byte fixed-alignment binary framing with stack-allocated buffers, eliminating heap fragmentation and transient secret remnants.
- **Per-Item AEAD Envelope & Decrypt-on-Demand**: Refactored `FileVaultStore` and `SigilService` to encrypt every credential item with an individual derived subkey (`derive_item_key`). Secrets are decrypted on-demand strictly when requested and wiped immediately upon transmission, ensuring zero plaintext secrets remain resident in daemon memory while unlocked.
- **LockedMemoryBox**: Sealed the 256-bit `VolumeKey` within a private, memory-locked 4KB page (`mmap` + `mlock` + `MADV_DONTDUMP`), with sub-microsecond zeroization upon `systemd-logind` session lock or seat deactivation.

## [1.3.6] - 2026-09-08

### Security & Architecture (ADR-0003)
- **Canonical HKDF-SHA256 Derivation**: Retired legacy `derive_portal_secret` and ad-hoc namespace workarounds; all application and portal secrets are now strictly derived via `derive_app_secret` under canonical namespace `atrium.portal.Secret/v1`.
- **End-to-End Memory Zeroization**: Implemented `Serialize` and `Deserialize` on `SecretBytes` with compiler-guaranteed `Zeroize` and `ZeroizeOnDrop`, directly wrapping IPC secret payloads to eliminate transient heap copies.
- **Client & Integration Alignment**: Aligned portal secret integration tests and client handling to canonical standards.

## [1.3.5] - 2026-09-08

### Documentation & Architecture
- **Exhaustive PAM Lifecycle Documentation**: Added full phase-by-phase architectural specifications and production configurations for `auth`, `session`, and `password` stages across display managers (Greetd) and screen lockers.
- **Password Synchronization Specification**: Documented the role of `pam_sm_chauthtok` in cascading `passwd` updates to Slot 0 to prevent vault credential desynchronization.

## [1.3.4] - 2026-09-08

### Fixed & Hardened (Uncompromised Best Practice)
- **PAM Peer Credentials Authorization**: Explicitly authorized root (UID 0) in `sigil-ipc`'s `check_peer_credentials`, resolving the critical access denied blocker when display managers (`greetd`, `sddm`, `login`) execute `pam_sigil.so` during session setup.
- **PAM Transient Memory Zeroization**: Implemented cryptographic memory zeroization cleanup callbacks for stashed tokens and added explicit `wipe_stashed_password` calls upon session open and close.
- **Responsive Socket Backoff**: Replaced static 2.5s PAM polling with sub-millisecond exponential backoff and a 1.0s ceiling, preserving login responsiveness.
- **Systemd User Service Sandboxing Refinement**: Removed unsupported kernel-level namespace restrictions from unprivileged `sigil.service` to ensure flawless startup across all distributions, while adding strict dependencies on `sigil.socket` and `dbus.socket`.

## [1.3.3] - 2026-09-08

### Added & Improved
- **Systemd Socket Activation**: `NativeIpcServer` now inspects `LISTEN_FDS` / `LISTEN_PID` to adopt systemd-passed socket fd 3 directly, enabling seamless socket activation and zero-race startup.
- **Robust PAM Cold-Boot Session Unlocking**: `pam_sigil` now stashes authenticated credentials in the PAM handle context to survive downstream hooks, polls with backoff for the native socket during initial login, and logs syslog audit events on unlock and credential rotation.

## [1.3.2] - 2026-09-08

### Architecture & Refactoring (Uncompromised Best Practice)
- **Decoupled Wire Protocol (`sigil-ipc`)**: `sigil-ipc` is now a pure wire protocol and framing crate, completely decoupled from daemon, crypto, and storage logic. `pam_sigil.so` now carries zero cryptographic dependencies and zero storage engines, dramatically reducing binary surface.
- **Unified Core Engine (`sigil-core`)**: Consolidated micro-crates (`sigil-domain`, `sigil-crypto`, `sigil-store`, `sigil-service`) into a unified `sigil-core` crate containing domain entities, XChaCha20/Argon2id/DH engines, envelope multi-slot persistence, and state machine orchestration.
- **Server Side Relocation**: Relocated `NativeIpcServer` into `sigil-core`, maintaining clean single-direction dependency flow across all workspace crates.

## [1.3.1] - 2026-09-08

### Fixed
- **Systemd Namespacing Cold-Boot Bootstrapping**: Relaxed `ReadWritePaths` in `sigil.service` to `%h/.local/share` to prevent mount namespace setup failures (`status=226/NAMESPACE`) on pristine systems where `~/.local/share/sigil` does not exist yet.
- **Freedesktop Secret Service Spec Compliance**: Registered `/org/freedesktop/secrets/aliases/default` to fully support standard libsecret / `secret-tool` default collection invocations without requiring explicit collection paths.
- **Prompter IPC Frame Protocol Alignment**: Fixed `sigil-prompter` socket communication to send length-prefixed `IpcRequest::UnlockWithPassword` frames conforming to `NativeIpcServer`.

## [1.3.0] - 2026-09-08

### Architecture & Lifecycle (ADR-0002)
- **Envelope Multi-Slot Vault Architecture**: Vault payload is now decoupled from user passwords, encrypted by a dedicated 256-bit `VolumeKey` (XChaCha20-Poly1305) and wrapped into independent key slots (`vault.slots/`). Password rotation takes sub-100ms without rewriting bulk data. Includes seamless, transparent on-load migration from legacy v1 format.
- **Race-Free Socket Activation**: Added `systemd/user/sigil.socket` on `%t/sigil/native.sock`, completely eliminating cold-boot timing races between display manager PAM authentication and daemon initialization.
- **Zero-Touch Provisioning**: On first desktop login, empty vaults are auto-provisioned transparently via PAM into an active, unlocked state with zero CLI configuration or user dialog prompts.
- **Dual-Trigger Session Eviction**: `sigil` now monitors both `org.freedesktop.login1.Session.Lock` signals and session `Active=false` property changes, instantly zeroizing `VolumeKey` and memory caches during screen locks and fast user switching.
- **Cascade Password Synchronization & Self-Healing**: `pam_sigil.so` implements `pam_sm_chauthtok` to atomically re-encrypt Slot 0 when `passwd` runs. Out-of-band administrator resets are gracefully recovered via `LockState::Desynced` self-healing channels.
- **Purged CLI & Keyfile Compromises**: Completely removed `sigil-cli` and unencrypted `vault.key` keyfile compromises. Standard desktop operations now standardize on `secret-tool` and `busctl`.
- **Domain Renaming**: Renamed `sigil-core` to `sigil-domain` to strictly reflect domain entities, value objects, and error models under DDD best practices.
- **Hardening Enhancements**: Integrated POSIX thread-safe `getpwnam_r` in `sigil-pam` and kernel `mlockall(MCL_CURRENT | MCL_FUTURE)` memory anti-paging in daemon startup.

## [1.2.2] - 2026-09-05

### Security & Architecture (ADR-0001)
- **Zero-disk PAM credential transit**: Completely eliminated `/run/user/<uid>/sigil-pam-token` plaintext token file. `pam_sigil.so` now connects directly to the daemon's native Unix socket in memory with `SO_PEERCRED` kernel credential verification and immediate memory zeroization.
- **Removed insecure auto-keyfile default**: The daemon no longer automatically creates an unencrypted `vault.key` on empty vault directories. Vaults must be explicitly initialized with an Argon2id password, preventing accidental unprotected deployments.
- **Process memory anti-forensics**: Enabled `PR_SET_DUMPABLE=0` (blocking `ptrace` and `/proc/$pid/mem` snooping) and `RLIMIT_CORE=0` (disabling core dumps containing keys) on daemon startup.
- **In-memory IPC unlock protocol**: Added `UnlockWithPassword` command to Native IPC server and client for secure memory-only unlocking.
- **ADR adoption**: Added architecture decision records in `docs/adr/` documenting the Zero-Compromise Security Architecture (ADR-0001).
- **Cleaned legacy baggage**: Removed dead `inotify` dependency, removed `rand` from daemon, unified CLI KDF parsing with `sigil-store`, corrected `SECURITY.md` lock semantics.

## [1.2.1] - 2026-09-05

- Migrated `sigil-prompter` to native Optics (iris/lens) stack, completely removing GTK4 and Libadwaita dependencies.
- Updated Optics stack dependencies to v0.0.34.

## [1.2.0] - 2026-09-04

### Changed
- **Project renamed to `sigil`**:
  - Workspace crates renamed: `sigil`, `sigil-core`, `sigil-crypto`, `sigil-store`, `sigil-service`, `sigil-ipc`, `sigil-client`, `sigil-secret-service`, `sigil-cli`, `sigil-prompter`, `sigil-pam`. Public types renamed (`SigilError`, `SigilClient`, `SigilService`); domain types (`CredentialId`, `MasterKey`, `SecretBytes`, etc.) unchanged.
  - Daemon binary and systemd unit renamed to `sigil` / `sigil.service`.
  - PAM module artifact renamed to `pam_sigil.so` (token path `/run/user/<uid>/sigil-pam-token`).
  - Prompter GTK application ID updated to `org.sigil.Prompter`.
  - Runtime paths changed (`~/.local/share/sigil`, `$XDG_RUNTIME_DIR/sigil/native.sock`) and environment variable prefix changed to `SIGIL_` (`SIGIL_DATA_DIR`, `SIGIL_SOCKET_PATH`, `SIGIL_PROMPTER_PATH`, `SIGIL_PASSWORD`). **Breaking**: no automatic migration of existing vaults or env vars.
  - Documentation, CI release workflow, DBus/systemd service files updated. Wire-protocol contracts preserved unchanged (`aegis.portal.Secret/v1` namespace, `org.freedesktop.secrets` bus name).

## [1.1.4] - 2026-08-24

### Security & Hardening
- **Crash-safe atomic persistence**: Implemented `atomic_replace` with tempfile sync, atomic rename, and directory fsync across vault operations.
- **Argon2id KDF parameter persistence**: Persist explicit Argon2id parameters in `vault.kdf` sidecar with legacy migration and crash fallback.
- **In-memory secret protection**: Applied `mlock` and `MADV_DONTDUMP` to sensitive master key buffers in `wssp-core` and secure zeroization on drop.
- **Two-phase staged re-keying**: Introduced `.next` staging protocol in `wssp-cli` for crash-resilient password changes and mode transitions.
- **Interactive credential zeroization**: Ensured CLI interactive password buffers are zeroized immediately after prompt completion.
- **Session lock eviction**: Daemon now clears in-memory item secrets and locks the vault upon receiving `org.freedesktop.login1.Session` `Lock` signals.
- **Per-application secret derivation**: Implemented per-app HKDF secret derivation for xdg-desktop-portal Secret isolation.
- **PAM lifecycle hardening**: Moved unlock token planting to `pam_sm_setcred` / `pam_sm_open_session` for reliable session initialization.
- **D-Bus service activation**: Added standard D-Bus session activation configuration (`org.freedesktop.secrets.service`).

## [1.1.3] - 2026-06-19

### Fixed
- **`CreateItem` missing replace logic**: `CreateItem` now correctly honors the `replace` argument. If `replace` is true, existing items with the same attributes are deleted before inserting the new item. This prevents token accumulation in the vault.
- **`SearchItems` double array bug**: Fixed an issue where `Service::SearchItems` cloned identical matching items into both the unlocked and locked returned D-Bus arrays, violating the DBus Secret Service Spec.
- **Removed dead code**: Removed an unnecessary return statement in `wssp-cli/src/main.rs`.

## [1.1.2] - 2026-05-27

### Fixed
- **`Item.GetSecret` D-Bus signature**: zbus 5.x was flattening the returned `SecretStruct`
  into four separate OUT args (`oayays`) instead of one struct OUT arg (`(oayays)`), causing
  libsecret/`secret-tool` to reject the reply (`returned (oayays), expected ((oayays))`) and
  godbus-based clients to fail with `dbus.Store: length mismatch`. Third-party apps fell back
  to file storage and lost their tokens across restarts. Wrapped the return in a 1-tuple
  `(SecretStruct,)` so zbus emits a single struct OUT arg per the Secret Service spec.
- **Vault locking enforcement**: `is_unlocked` is now checked on all mutating operations
  (`create_collection`, `create_item`, `delete`, `set_secret`) and reads (`get_secret`,
  `delete`) to prevent silent data loss or unauthorized access while locked.
- **`sync_to_vault`** now returns early with a warning if called while locked or with no
  vault present, instead of writing partial state.
- **`Item.SetSecret`** now decrypts the incoming D-Bus `Secret` ciphertext before storing
  it in memory; previously the encrypted bytes were saved verbatim, corrupting the secret.
- **`Item.GetSecrets`** (batch read) now serializes secrets via `SecretStruct` so the map
  values have the correct `(oayays)` struct signature.

### Added
- Required `Locked` property on the D-Bus `Collection` and `Item` interfaces, per the
  freedesktop Secret Service spec.

## [1.1.1] - 2026-04-18

### Security
- **Interactive password input**: all `wssp-cli` commands that accept a password now prompt
  interactively with hidden input (`rpassword`) instead of reading from command-line arguments.
  Passwords no longer appear in shell history or `ps` output. Affected commands: `init`,
  `unlock`, `change-password`, `clear-password`, `set-password`.
- New password commands (`init`, `change-password`, `set-password`) now require confirmation
  before accepting a new password.

## [1.1.0] - 2026-04-18

### Added
- **No-password mode**: vault can now be initialized with a randomly generated keyfile
  (`vault.key`) instead of a user-supplied password. Recommended when full-disk encryption
  (LUKS) is active — FDE provides the actual protection, eliminating double-password friction.
- **Screensaver integration**: daemon now locks the vault on `org.freedesktop.login1.Session`
  `Lock` signal (screen lock) and re-unlocks automatically via inotify when the PAM token
  file is written by swaylock on screensaver dismissal.
- **`wssp-cli init`**: first-time vault initialization from the command line, supporting both
  `init <password>` (password mode) and `init --no-password` (keyfile mode).
- **`wssp-cli change-password`**: change the vault master password without losing secrets.
- **`wssp-cli clear-password`**: migrate an existing password-protected vault to no-password
  (keyfile) mode.
- **`wssp-cli set-password`**: migrate a keyfile-mode vault back to password mode.
- **`wssp-cli reset`**: wipe all vault files and start over, with `--force` flag to skip
  the confirmation prompt.
- **Auto-init on first run**: daemon automatically initializes a no-password vault on first
  startup if no vault exists — no manual setup or prompter interaction required.
- **Boot-time display retry**: daemon waits up to 30 seconds for `WAYLAND_DISPLAY` to appear
  before concluding the environment is headless, fixing unlock failures on early-boot service
  starts.
- `XDG_SESSION_ID` added to systemd `PassEnvironment` for reliable logind session lookup.

### Changed
- **Renamed all components** from `wss-*` to `wssp-*` to match the project name:
  `wssp-daemon`, `wssp-prompter`, `wssp-cli`, `wssp-pam`, `wssp-core`, `wssp-common`.
  Binaries, crate names, systemd service file, and all internal references updated.
- **Prompter responsibility reduced**: `wssp-prompter` is now a pure unlock dialog only.
  The "create vault" / `WSSP_PROMPT_MODE=create` flow has been removed; first-time vault
  initialization is handled by the daemon (auto-init) or `wssp-cli init`.
- `service.rs` unlock path no longer distinguishes `is_initial`; the daemon never creates a
  new vault through the prompter flow.
- systemd service now declares `After=graphical-session.target` for correct startup ordering.

### Fixed
- Prompter no longer silently ignores an empty password submission — an inline error label
  is shown instead, and the input field regains focus automatically on correction.

## [1.0.3] - 2026-04-18

### Fixed
- Fixed issue where `wssp-prompter` was not triggered due to overly restrictive systemd hardening (`ProtectSystem=strict` and missing `ReadWritePaths`).

## [1.0.2] - 2026-04-18

### Fixed
- Fixed missing `debug` macro imports in `wssp-daemon`.

## [1.0.1] - 2026-04-18 [YANKED]

### Fixed
- Fixed "swallowed keys" issue in the prompter by ensuring proper window focus and input field activation.
- Made prompter window modal and set default button for better user experience.

### Changed
- Reduced log noise by removing `[NATIVE]` and `[PORTAL]` prefixes.
- Downgraded internal D-Bus operation logs from `info` to `debug` level.

## [1.0.0] - 2026-04-18

### Added
- Initial release of WSSP (Web Secret Service Provider).
- Full implementation of `org.freedesktop.secrets` (Secret Service API).
- Native support for Flatpak via `org.freedesktop.impl.portal.Secret` implementation.
- Asynchronous secret transfer via file descriptors for enhanced security.
- Systemd user service integration.
- PAM module for automatic vault unlocking on login.
- Architecture for headless and Wayland-based desktop environments.
- Monorepo structure containing daemon, CLI, prompter, and common libraries.
