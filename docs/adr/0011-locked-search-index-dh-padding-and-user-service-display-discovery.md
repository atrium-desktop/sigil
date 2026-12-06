---
id: ADR-0011
title: "Locked Secret Service metadata index, 128-byte DH zero-padding, and user-service display/session discovery"
status: accepted
date: 2026-12-06
scope: sigil-vault, sigil-dbus-secrets, sigil-ipc-server, sigil
superseded_by: null
negative_knowledge: true
---

# 0011. Locked Secret Service Metadata Index, 128-Byte DH Zero-Padding, and User-Service Display/Session Discovery

- Status: Accepted
- Date: 2026-12-06
- Deciders: Sigil Maintainers
- Related: [ADR-0004](0004-dual-sovereign-architecture-and-zero-compromise-hardening.md), [ADR-0009](0009-ipc-boundary-hardening-type-safe-zeroization-and-session-lifecycle.md)

---

## Context and Problem Statement

Real-world Flatpak Chromium/Chrome sessions using both `org.freedesktop.portal.Secret` (`v12` keys via `xdg-desktop-portal-atrium`) and `org.freedesktop.secrets` (`v11` keys directly via `sigil-dbus-secrets`) exposed four compounding defects in the lock/unlock and transport boundary:

1. **Locked `SearchItems` returned `([], [])`**: `SigilService::lock()` cleared `col.items` entirely, and `SecretServiceDbus::search_items()` short-circuited to `([], [])` when locked. This violates the Freedesktop Secret Service specification, causing `libsecret`/Chromium to conclude that `Chrome Safe Storage` does not exist instead of calling `Service.Unlock()` on the locked item.
2. **Unpadded DH shared secret (~1/256 handshake failure)**: `DhSession::derive_shared_key()` passed `BigUint::to_bytes_be()` directly to HKDF-SHA256 without left-padding to 128 bytes (RFC 2409 1024-bit MODP Group 2). Whenever the shared secret had a leading `0x00` byte, `sigil` derived a different AES-128 key than `libsecret`.
3. **Early socket-activation lacked `WAYLAND_DISPLAY`**: `sigil.service` is socket-activated before `graphical-session.target` exports `WAYLAND_DISPLAY`/`DISPLAY`. Both `sigil-ipc-server` and `sigil-dbus-secrets` fast-failed interactive unlock prompts when those environment variables were absent in `sigil`'s own process environment.
4. **`logind` lock listener failed under `user@UID.service`**: `GetSessionByPID(pid)` returns `NoSessionForPID` for systemd user services, causing `run_lock_listener` to exit immediately without watching screen locks.

## Decision

1. **Zeroize secret payloads on lock while retaining non-secret item metadata**:
   - `SigilService::lock()` zeroizes, clears, and shrinks every `item.encrypted_secret` while retaining non-secret `ItemMetadata` (`id`, `label`, `attributes`, `content_type`, `created_at`, `modified_at`).
   - `SigilService::get_item()` and `get_item_secret()` remain strictly locked-gated (`Err(SigilError::Locked)`).
   - `SigilService::search_items_with_lock_state()` and `get_item_metadata()` allow `SecretServiceDbus::search_items()` to return `(vec![], locked_paths)`, `Collection::search_items()` to return matching paths, and `Item` read-only metadata properties (`Label`, `Attributes`, `Created`, `Modified`) to remain inspectable while locked.
2. **Enforce fixed 128-byte big-endian DH shared secret**:
   - `DhSession::derive_shared_key()` left-pads `shared_secret_bn.to_bytes_be()` to `DH_KEY_LEN = 128` bytes before HKDF-SHA256 and zeroizes both the raw and padded buffers immediately.
3. **Discover live Wayland sockets in `$XDG_RUNTIME_DIR` when display env vars are unset**:
   - Both `sigil-ipc-server` (`UnlockCoordinator`) and `sigil-dbus-secrets` (`Prompt::prompt`) fall back to scanning `$XDG_RUNTIME_DIR` for a live `wayland-*` Unix socket (excluding `*.lock`) and inject `WAYLAND_DISPLAY` into the spawned `sigil-prompter` child.
4. **Resolve graphical session via `GetUserByPID` → `User.Display` under `user@UID.service`**:
   - `crates/sigil/src/logind.rs` falls back from `GetSessionByPID` to `GetUserByPID(pid)` and reads `org.freedesktop.login1.User.Display` to subscribe to `Session.Lock` and `Active`.

## Consequences

- Locked vaults remain cryptographically zeroized (no master key, no item ciphertext in RAM) while remaining 100% compliant with Freedesktop Secret Service discovery and unlock flows.
- DH session negotiation matches `libsecret` / RFC 2409 across all 256 leading-byte values.
- Interactive unlock and `logind` screen-lock tracking work reliably in stock `systemd --user` socket-activated sessions.
