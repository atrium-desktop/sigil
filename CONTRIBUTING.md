# Contributing to sigil

## Reporting Issues

Open a GitHub issue with:
- Steps to reproduce
- Expected vs. actual behavior
- Environment: compositor, distro, Rust version (`rustc --version`), libsecret version

For security vulnerabilities, do **not** open a public issue. Contact the maintainer directly.

## Development Setup

See [docs/dev/development.md](docs/dev/development.md) for prerequisites, build instructions, and debugging tools,
[docs/dev/testing.md](docs/dev/testing.md) for the test suite and nextest workflow,
[docs/dev/local-worktree.md](docs/dev/local-worktree.md) for developing against a local Optics checkout,
and [docs/dev/standards/README.md](docs/dev/standards/README.md) for engineering standards.

## Submitting a Pull Request

1. Fork the repository and create a branch:
   ```bash
   git checkout -b feat/my-feature
   ```
2. Make your changes following [docs/dev/conventions.md](docs/dev/conventions.md) and [docs/dev/standards/workflow.md](docs/dev/standards/workflow.md).
3. Run the full verification suite before pushing:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo nextest run --workspace   # or: cargo test --workspace
   ```
4. Push and open a PR against `main`.

## PR Guidelines

**Scope**: one logical change per PR. A new D-Bus method and a UI change belong in separate PRs.

**Tests**: for any new logic in `sigil-crypto`, `sigil-vault`, `sigil-ipc-server`, or `sigil-dbus-secrets`, add unit or integration tests (see `crates/sigil-dbus-secrets/src/crypto.rs` `test_dh_session_roundtrip` and `tests/`).

**Security-sensitive files**: changes to the files below require careful review of the
cryptographic correctness and memory-safety implications:

| File | What to verify |
|------|---------------|
| `crates/sigil-crypto/src/` | Argon2id / XChaCha20-Poly1305 / HKDF parameters, `LockedKeyBox` `mlock`/`MADV_DONTDUMP`, zeroization |
| `crates/sigil-vault/src/store/file_store.rs` | Nonce uniqueness, `flock(2)` exclusivity, atomic replace, `0600`/`0700` permissions |
| `crates/sigil-dbus-secrets/src/crypto.rs` | RFC 2409 DH validation, HKDF-SHA256 session key derivation, AES-128-CBC buffer zeroization |
| `crates/sigil-ipc-server/src/lib.rs` | `SO_PEERCRED` UID checks, `PortalPeerPolicy` `/proc/<pid>/exe` verification, frame timeouts |
| `crates/sigil-pam/src/lib.rs` | System account UID bypass (`< 1000`), zero-disk memory-only IPC transit, token zeroization |

**Documentation**: if you change a data flow, update `docs/explanation/architecture.md` and `docs/dev/subsystems.md`. If you change a
cryptographic primitive, update `SECURITY.md` and `docs/reference/storage-format.md`.

## What We Welcome

- Bug fixes with reproduction steps and regression tests
- Hardware unlock factor integrations (e.g., TPM2 Slot 2 / FIDO2)
- Packaging improvements and distro integration testing
- Security audits and fuzzing harnesses for wire/storage decoders

## Code of Conduct

Be respectful and constructive. Harassment or abusive behavior will not be tolerated.
