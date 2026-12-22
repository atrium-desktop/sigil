# Security Model & Formal Posture

`sigil` is a security-critical desktop credential infrastructure daemon implementing the Freedesktop Secret Service standard and XDG Desktop Portal Secret backend.

---

## 1. Threat Model & Mitigations

| Threat Vector | Mitigation Strategy | Security Invariant |
|---|---|---|
| **Stolen Drive / Offline Filesystem Extraction** | Vault bulk data (`vault.data`) encrypted with 256-bit `VolumeKey` via XChaCha20-Poly1305. The `VolumeKey` is sealed in `slot-0.enc` with Argon2id (64 MiB RAM, 3 iterations, 4 lanes). | Computationally intractable brute force; zero plaintext keys stored on disk. |
| **Tampering / Bit-Flipping Attacks** | Poly1305 AEAD authentication tags on both slots and bulk ciphertext. | Any byte modification triggers hard cryptographic authentication failure. |
| **Suspend / Cold-Boot Memory Inspection** | Logind listener: `Manager.PrepareForSleep` (with `delay` inhibitor) immediately zeroizes the `VolumeKey` and wipes in-memory secret caches before suspend; `Session.Lock` / `LockedHint` suppress prompts behind the lock screen and optionally evict keys under `--lock-on-screen-lock`. | Keys eradicated from physical RAM across system suspend (and screen lock when opted in). |
| **Process Snooping & Core Dump Theft** | Process hardening on startup: `PR_SET_DUMPABLE = 0`, `RLIMIT_CORE = 0`, mandatory master-key page pinning and opportunistic whole-process pinning with an unlimited memory lock quota. | Non-root processes cannot read `/proc/$PID/mem` or trigger core dumps. |
| **Multi-User / Local Cross-Tenant Snooping** | Runtime socket restricted to `/run/user/<uid>/sigil/native.sock` (`0600` on `0700` parent). Kernel `SO_PEERCRED` strictly enforced. | Cross-user IPC attempts rejected immediately by kernel credentials. |
| **System Daemon Credential Interception** | `pam_sigil.so` enforces a strict system account boundary (`UID < 1000` and `UID == 65534` bypassed). | System background processes generate zero credential transit. |
| **Secret Exfiltration Over Session D-Bus Wire** | Supports Diffie-Hellman session key exchange (`dh-ietf1024-sha256-aes128-cbc-pkcs7`) in addition to the spec-required `plain` session mode. | Clients using DH sessions transmit secrets encrypted on the session bus. |
| **Cross-Sandbox Flatpak/Snap Leakage** | Portal requests routed through `xdg-desktop-portal-atrium`. Application keys derived via HKDF-SHA256 keyed to `(namespace, app_id, purpose)`. | Applications receive mathematically orthogonal secrets. |
| **Password Change Desynchronization** | `pam_sm_chauthtok` captures password change events and re-encrypts Slot 0. Administrator resets trigger `LockState::Desynced` self-healing. | Zero password lockouts, zero lost credentials. |

---

## 2. Cryptographic Specifications

### Envelope Vault at Rest (Format v2)

```text
~/.local/share/sigil/
├── .vault.lock             # POSIX flock(2) advisory lock file
├── vault.meta              # Manifest and status flags (mode 0600)
├── vault.data              # Bulk payload encrypted by 256-bit VolumeKey (mode 0600)
└── vault.slots/            # Independent authentication key slots (mode 0700)
    ├── slot-0.kdf          # Slot 0: Login password Argon2id KDF parameters and salt
    ├── slot-0.enc          # Slot 0: Wrapped 256-bit VolumeKey
    ├── slot-1.kdf          # Slot 1: Emergency recovery key KDF parameters and salt (optional)
    └── slot-1.enc          # Slot 1: Wrapped 256-bit VolumeKey (optional)
```

| Component | Cryptographic Primitive | Parameters | Source |
|---|---|---|---|
| **VolumeKey** | Symmetric CSPRNG | 256 bits (32 bytes) | `rand::rngs::OsRng` / `getrandom` |
| **Slot 0 Wrapping** | XChaCha20-Poly1305 | 192-bit nonce, 128-bit Poly1305 tag | `chacha20poly1305` |
| **Key Derivation (Slot 0)** | Argon2id | 64 MiB RAM, 3 iterations, 4 lanes, 32-byte salt | `argon2` |
| **Bulk Data Encryption** | XChaCha20-Poly1305 | 192-bit nonce per atomic save | `chacha20poly1305` |
| **Portal Secret Derivation** | HKDF-SHA256 | Domain-separated `(namespace, subject, purpose)` | `hkdf` / `sha2` |

---

## 3. Memory Safety & Lifetime Guarantees

Secret buffers use zeroizing containers. `LockedKeyBox` clears its dedicated page before unmapping. Lock revokes the active key, invalidates pending capture reviews and clears the effective item payloads while retaining searchable metadata.

1. **Deterministic Eviction**: Memory buffers holding plaintext authentication tokens in `pam_sigil` and `sigil` are wiped immediately after the cryptographic operation completes.
2. **Anti-Paging (`mlockall`)**: The daemon requires `mlock` and `MADV_DONTDUMP` on the resident master-key page before publishing an unlocked vault. Whole-process `mlockall(MCL_CURRENT | MCL_FUTURE)` is attempted only with unlimited `RLIMIT_MEMLOCK`. A finite limit can otherwise make ordinary allocations abort the process. Transient buffers outside the key page may be pageable.
3. **Redacted Debug Formatting**: `SecretBytes` and `MasterKey` redact their raw byte contents in standard `Debug` and `Display` implementations.

---

## 4. Trust Boundaries & Non-Claims

Overlay administration trusts processes of the same UID on the session bus. Individual reviews are bound to the initiating D-Bus peer and vault session. This does not isolate mutually untrusted processes running under a single account. A lock supersedes an in-flight unlock. A mutation already submitted for storage may commit after a caller disconnects or the vault locks. Its working values remain unavailable while locked.


1. **Root / Kernel Compromise**: An attacker with root capabilities or kernel exploit access can inspect arbitrary user-space process memory while the vault is actively unlocked.
2. **Compromised Wayland Compositor / Display Manager**: An attacker controlling the Wayland compositor process can inspect graphical input events before they reach PAM or the prompt agent.
3. **Active Hardware Bus Interposer**: Attacking active DDR bus lines with physical hardware while the user is actively working and the machine is unlocked is outside user-space software guarantees.
