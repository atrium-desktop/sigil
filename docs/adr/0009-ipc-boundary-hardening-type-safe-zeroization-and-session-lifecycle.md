---
id: ADR-0009
title: "IPC Boundary Hardening, Type-Safe Zeroization, Peer Capability Enforcement, and D-Bus Session Lifecycle"
status: accepted
date: 2026-11-25
---

# ADR-0009: IPC Boundary Hardening, Type-Safe Zeroization, Peer Capability Enforcement, and D-Bus Session Lifecycle

- **Status**: Accepted
- **Date**: 2026-11-25
- **Scope**: `core/security`, `ipc/protocol`, `dbus/secrets`, `client/resilience`

## Context

An end-to-end industrial audit of `sigil`'s runtime boundaries against `xdg-desktop-portal-atrium` and host clients revealed five structural weaknesses that fell short of an uncompromising security posture:

1. **Missing Capability Separation on `native.sock`**: `NativeIpcServer` checked only `SO_PEERCRED` UID equality for every opcode. While `xdg-desktop-portal-atrium` strictly restricts its D-Bus backend to the portal frontend (`CallerGuard`) so no process can forge `app_id`, any same-UID non-sandboxed process could connect directly to `$XDG_RUNTIME_DIR/sigil/native.sock` and call `GetApplicationSecret("atrium.portal.Secret/v1", "<victim_app_id>", "master-secret")`, bypassing portal isolation completely.
2. **Manual Password Zeroization & Permissive Wire Parsing**: `IpcRequest` stored plaintext passwords and recovery keys in plain `String` fields without `ZeroizeOnDrop` or redacted `Debug`, risking memory residue on early error/panic paths. Meanwhile `decode_request` and `decode_response` ignored trailing bytes past the decoded TLV fields, and `endpoint::default_socket_path()` fell back to world-writable `/tmp/sigil/native.sock`.
3. **Unbounded Concurrency & Missing Timeouts**: `NativeIpcServer` spawned unbounded tasks per connection with no frame read/write timeouts (slow-loris DoS), and `SigilSyncClient` / `SigilClient` imposed no default socket timeouts (allowing a wedged daemon to stall CLI/prompter/PAM callers).
4. **Missing Interactive Unlock on Native IPC Track A**: `NativeIpcServer` failed closed immediately when locked instead of coordinating a single-flight `sigil-prompter` unlock for desktop portal callers, breaking non-PAM / post-desync desktop sessions.
5. **Unowned & Leaking D-Bus Sessions**: `org.freedesktop.Secret.Session` objects lacked D-Bus sender ownership enforcement, did not remove themselves from the session table or `ObjectServer` on `Close`, returned unzeroized `Vec<u8>` from `Session::decrypt`, and leaked indefinitely when clients disconnected.

## Decision

We execute a clean break across `sigil-types`, `sigil-ipc`, `sigil-ipc-server`, `sigil-client`, `sigil-dbus-secrets`, `sigil-pam`, and `sigil`:

1. **`[INV-MEM-01]` Type-Safe Secret Strings & Stack-Allocated Wire Framing**:
   - Introduce `sigil_types::SecretString` (`Zeroize`, `ZeroizeOnDrop`, redacted `Debug`/`Display`) and retire unused `PromptResponse`.
   - Every secret-bearing `IpcRequest` field uses `SecretString`. All sync and async wire read/write operations in `sigil-ipc::frame` encode/decode directly through fixed stack buffers (`Zeroizing<[u8; MAX_FRAME_SIZE]>` / `Zeroizing<[u8; MAX_PAYLOAD_SIZE]>`), eliminating intermediate heap allocations for wire bytes. `Session::decrypt` returns `SecretBytes`.
2. **`[INV-IPC-01]` Strict `sigil-wire-v2` Framing & Safe Endpoint Resolution**:
   - `decode_request` and `decode_response` fail closed on trailing bytes (`offset != payload.len()`, or non-empty payload on empty-body opcodes/statuses).
   - Remove the `/tmp/sigil/native.sock` fallback completely; resolve `SIGIL_SOCKET_PATH` -> `$XDG_RUNTIME_DIR/sigil/native.sock` -> `/run/user/<euid>/sigil/native.sock`.
3. **`[INV-IPC-02]` Peer Identity & Portal Capability Enforcement**:
   - `check_peer_credentials` returns `PeerCredentials { pid, uid, gid }`.
   - `NativeIpcServer` enforces `PortalPeerPolicy` on `GetApplicationSecret` in namespace `"atrium.portal.Secret/v1"`. The production daemon defaults to `PortalPeerPolicy::from_env()`, admitting only a `root`-owned non-group/world-writable `xdg-desktop-portal-atrium` binary (preventing same-UID `/tmp/xdg-desktop-portal-atrium` spoofing) or canonical paths listed in `SIGIL_PORTAL_ALLOWED_EXES` (unless `SIGIL_ALLOW_UNRESTRICTED_PORTAL_IPC=1` is explicitly set for diagnostics).
4. **`[INV-IPC-03]` Bounded Resources, Timeouts & Single-Flight Interactive Unlock**:
   - `NativeIpcServer` caps concurrent connections (`MAX_CONCURRENT_CONNECTIONS = 64`) and bounds per-frame reads (`10s`) and writes (`5s`).
   - `SigilSyncClient` and `SigilClient` enforce default I/O timeouts (`10s` control, `180s` secret retrieval), configurable via `with_timeout`.
   - Production `NativeIpcServer` enables single-flight interactive `sigil-prompter` unlock on locked `GetApplicationSecret` with `SIGIL_SOCKET_PATH` binding, `kill_on_drop(true)` orphan prevention on client disconnect, headless fast-fail, and direct `IpcResponse::Desynced` reporting when credentials are desynchronized. D-Bus `Prompt` likewise propagates `SIGIL_SOCKET_PATH` and `kill_on_drop(true)`.
5. **`[INV-DBUS-01]` D-Bus Session Ownership & Automatic Reclamation**:
   - `Session` records the creating D-Bus sender's unique name and enforces owner matching on `Session.Close`, `Service.GetSecrets`, `Item.GetSecret`, `Item.SetSecret`, and `Collection.CreateItem`.
   - `Session.Close` removes the session from the shared table and deregisters it from the D-Bus `ObjectServer`.
   - `spawn_session_reaper` subscribes to `org.freedesktop.DBus.NameOwnerChanged` to purge and deregister sessions belonging to departed peers.

## Consequences

- Same-UID non-portal processes can no longer forge `app_id` against `atrium.portal.Secret/v1` over `native.sock`.
- Plaintext credentials cannot leak via `{:?}` formatting or unzeroized early-return drops.
- Slow or malicious local peers cannot exhaust server tasks or stall PAM/CLI callers.
- Disconnected D-Bus clients no longer leak ephemeral AES-128 session keys in memory.
- Breaking API changes in `sigil-types`, `sigil-ipc`, and `sigil-dbus-secrets` (`SecretString`, `PeerCredentials`, `Session::decrypt -> SecretBytes`) are absorbed cleanly across the workspace in one atomic change.
