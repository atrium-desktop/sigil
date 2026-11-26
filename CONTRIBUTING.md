# Contributing to sigil

## Reporting Issues

Open a GitHub issue with:
- Steps to reproduce
- Expected vs. actual behavior
- Environment: compositor, distro, Rust version (`rustc --version`), libsecret version

For security vulnerabilities, do **not** open a public issue. Contact the maintainer directly.

## Development Setup

See [docs/dev/setup.md](docs/dev/setup.md) for environment setup and dependencies,
[docs/dev/development.md](docs/dev/development.md) for build instructions and debugging tools,
[docs/dev/optics-local-development.md](docs/dev/optics-local-development.md) for developing against a local Optics checkout,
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
   cargo test --workspace
   ```
4. Push and open a PR against `main`.

## PR Guidelines

**Scope**: one logical change per PR. A new D-Bus method and a UI change belong in separate PRs.

**Tests**: for any new logic in `session.rs` or `vault.rs`, add a unit test. The existing
`session::tests::full_dh_roundtrip` is the model for cryptographic tests.

**Security-sensitive files**: changes to the files below require careful review of the
cryptographic correctness and memory-safety implications:

| File | What to verify |
|------|---------------|
| `sigil/src/session.rs` | HKDF parameters, AES key zeroization, DH validation |
| `sigil-store/src/file_store.rs` | Nonce uniqueness, Argon2 parameters, zeroize on drop |
| `sigil/src/ipc.rs` | Socket permissions, timeout handling |
| `sigil-pam/src/lib.rs` | File permissions (0600), ownership, prompt delete-on-read |

**Documentation**: if you change a data flow, update `docs/explanation/architecture.md`. If you change a
cryptographic primitive, update `SECURITY.md`.

## What We Welcome

- Bug fixes with reproduction steps
- Completing the `org.freedesktop.portal.Secret` implementation (write master key to fd)
- Implementing `Service.Lock()` (evict decrypted secrets from memory)
- `mlock` support to prevent secret pages from being swapped
- Integration tests using a real libsecret client

## Code of Conduct

Be respectful and constructive. Harassment or abusive behavior will not be tolerated.
