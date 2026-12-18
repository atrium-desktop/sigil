# Native IPC Protocol Reference (`sigil-wire-v2`)

## Overview

The native IPC interface is a private, zero-JSON, kernel-authenticated binary
transport between `sigil`, desktop platform components (e.g.,
`xdg-desktop-portal-atrium`), the authentication layer (`pam_sigil.so`), the
CLI client (`sigil status`/`lock`/`unlock`/`recover`), and the graphical unlock
prompter (`sigil-prompter`).

## Socket Location & Systemd Activation

- **Override**: `SIGIL_SOCKET_PATH` environment variable (takes precedence over
  the default path in both the daemon and native clients, including
  `xdg-desktop-portal-atrium` and `sigil-prompter`)
- **Default Path**: `$XDG_RUNTIME_DIR/sigil/native.sock` (typically
  `/run/user/<uid>/sigil/native.sock`)
- **Permissions**: Mode `0600` (strictly restricted to the session user UID)
- **Parent Directory**: Mode `0700`
- **Socket Activation**: Managed by `/usr/lib/systemd/user/sigil.socket`.
  Connecting to this socket automatically launches `sigil.service` on demand if
  not already running, eliminating cold-boot login races.

## Transport & Binary Framing (`sigil-wire-v2`)

Communication occurs over a `SOCK_STREAM` Unix Domain Socket using a fixed
8-byte big-endian binary header followed by an opcode/status-specific payload:

```text
+---------------+-------------+-----------------+-------------------+-------------------+
| Magic (4 B)   | Version (1) | Opcode/Stat (1) | Payload Len (2 B) | Payload (N bytes) |
| b"SIGL"       | 0x02        | u8              | u16_be (<= 4096)  | binary / TLV      |
+---------------+-------------+-----------------+-------------------+-------------------+
```

- **Magic**: `b"SIGL"` (`[0x53, 0x49, 0x47, 0x4C]`)
- **Version**: `2` (`0x02`)
- **Max Payload Size**: `4096` bytes (`MAX_FRAME_SIZE = 4104` bytes)
- **String TLV Encoding**: `[len: u16_be][utf8 bytes]`
- **Memory Hygiene**: All request and response buffers carrying secrets or
  passwords are wiped via `zeroize::Zeroize` / `Zeroizing` immediately upon
  consumption or drop.

## Authentication (`SO_PEERCRED`) & Capability Enforcement (ADR-0009)

Upon accepting a connection, `NativeIpcServer` queries
`getsockopt(..., SOL_SOCKET, SO_PEERCRED, ...)` on Linux:

- The caller's effective UID MUST match the daemon's UID (`ucred.uid == my_uid`)
  or be `root` (`ucred.uid == 0`, for display managers / PAM executing
  `pam_sigil.so`).
- Unauthorized UIDs receive `STATUS_ACCESS_DENIED (0x06)` and the connection
  is closed immediately.
- For `GetApplicationSecret` in namespace `"atrium.portal.Secret/v1"`, the
  production daemon additionally enforces `PortalPeerPolicy`: the peer's
  `/proc/<pid>/exe` must resolve to a `root`-owned, non-group/world-writable
  `xdg-desktop-portal-atrium` binary (or a canonical path explicitly
  allowlisted in `SIGIL_PORTAL_ALLOWED_EXES`; override with
  `SIGIL_ALLOW_UNRESTRICTED_PORTAL_IPC=1` for diagnostics). This prevents
  arbitrary same-UID host processes from bypassing the portal's `CallerGuard`
  or spoofing the binary name in `/tmp` to forge `app_id`.
- Trailing unconsumed bytes in any request or response frame are rejected
  (`MalformedPayload`).
- Concurrent connections are capped (`MAX_CONCURRENT_CONNECTIONS = 64`), and
  every frame read (`10s`) and write (`5s`) is bounded against slow peers.

---

## Request Opcodes

| Opcode | Name | Payload Layout |
|---|---|---|
| `0x01` | `GetApplicationSecret` | `TLV(namespace) \| TLV(subject) \| TLV(purpose)` |
| `0x02` | `GetLockStatus` | empty (`0` bytes) |
| `0x03` | `Lock` | empty (`0` bytes) |
| `0x04` | `UnlockWithPassword` | `TLV(password)` |
| `0x05` | `RotateSlotPassword` | `TLV(old_password) \| TLV(new_password)` |
| `0x06` | `RecoverAndSyncWithCurrentPassword` | `TLV(recovery_secret) \| TLV(new_system_password)` |
| `0x07` | `Ping` | empty (`0` bytes) |
| `0x08` | `EnrollRecoveryKey` | `TLV(recovery_key)` |
| `0x09` | `UnlockWithRecoveryKey` | `TLV(recovery_key)` |

### Portal Secret Track (`GetApplicationSecret`)

`xdg-desktop-portal-atrium` invokes `0x01` (`GetApplicationSecret`) with:
- `namespace = "atrium.portal.Secret/v1"`
- `subject = <app_id>` (empty string `""` for unsandboxed host callers)
- `purpose = "master-secret"`

When the vault is locked at request time:
1. If interactive unlock is enabled (the production `sigil` daemon default) and
   a graphical display (`WAYLAND_DISPLAY`, `DISPLAY`, or a live
   `$XDG_RUNTIME_DIR/wayland-*` compositor socket discovered per ADR-0011) plus
   `sigil-prompter` are available, the daemon's shared `PrompterCoordinator`
   spawns at most one `sigil-prompter` child at a time (single-flight
   deduplication across concurrent Native IPC and D-Bus Secret Service callers)
   with `SIGIL_SOCKET_PATH` bound to its active socket.
2. If the user unlocks the vault, all waiting callers immediately receive
   `STATUS_SECRET (0x01)` with their derived 32-byte keys.
3. If the user dismisses the prompt (`exit 0`) or the prompt times out (`120s`),
   waiting callers receive `STATUS_CANCELLED (0x05)`.
4. If `sigil-prompter` exits abnormally (non-zero status or signal) without
   unlocking, waiting callers receive `STATUS_ERROR (0x07)` and a 5-second crash
   cooldown (`PROMPTER_CRASH_COOLDOWN`) prevents fork/log storms across both
   Native IPC and D-Bus.
5. If the session is headless (no display), `sigil-prompter` is absent, or
   interactive unlock is disabled, the server fails closed immediately with
   `STATUS_DESYNCED (0x04)` (when desynchronized) or `STATUS_LOCKED (0x03)`.

---

## Response Status Codes

| Status | Name | Payload Layout | Meaning |
|---|---|---|---|
| `0x00` | `Success` | empty | Operation succeeded without payload |
| `0x01` | `Secret` | raw secret bytes (32 B) | Derived application secret (`HKDF-SHA256`) |
| `0x02` | `LockStatus` | `1` byte (`LockState`) | Current lock state (`0..=3`) |
| `0x03` | `Locked` | empty | Vault is sealed and could not be interactively unlocked |
| `0x04` | `Desynced` | empty | Vault credentials desynchronized (`sigil recover` required) |
| `0x05` | `Cancelled` | empty | User dismissed the unlock prompt or prompt timed out |
| `0x06` | `AccessDenied` | `TLV(message)` | Caller rejected by `SO_PEERCRED` UID check or `PortalPeerPolicy` executable check |
| `0x07` | `Error` | `TLV(message)` | Internal daemon error or invalid request |

---

## Lock States (`LockStatus` payload byte)

| Value | Variant | Description |
|---|---|---|
| `0` | `Uninitialized` | Vault files do not exist yet; `UnlockWithPassword` auto-provisions. |
| `1` | `Locked` | Vault is sealed; `VolumeKey` is zeroized in memory. |
| `2` | `Unlocked` | Vault is active and `VolumeKey` is loaded in `LockedKeyBox`. |
| `3` | `Desynced` | OS password changed out-of-band; requires recovery verification. |
