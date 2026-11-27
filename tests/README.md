# Workspace test framework (`sigil-tests`)

The single entry point for tests that cross crate or process boundaries
([ADR-0010](../docs/adr/0010-workspace-root-test-framework-and-hermetic-test-invariants.md)).
A workspace member, never a dependency of anything.

```text
tests/
  common/        harnesses: TestServer (in-process), Daemon (spawned binary),
                 private_bus(), begin(); re-exports sigil-test-support
  integration/   one binary: real crates wired together in one process
  e2e/           one binary: the production `sigil` binary (+ ignored live checks)
```

```bash
cargo nextest run -p sigil-tests                          # both suites
cargo nextest run -p sigil-tests --test integration
cargo nextest run -p sigil-tests --test e2e               # setup script builds `sigil`
cargo nextest run -p sigil-tests --test e2e --run-ignored only   # live session checks
```

Every test starts with `let _t = sigil_tests::begin("module::name");` (an
OS-thread watchdog plus log capture), uses `TestDir` for scratch state and
`private_bus()` for D-Bus, and never touches the developer's real session.
Outside nextest, build the daemon first: `cargo build -p sigil --bin sigil`.

Full guide: [docs/dev/testing.md](../docs/dev/testing.md).
