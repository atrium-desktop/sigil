//! End-to-end tier: the production `sigil` binary as a separate process.
//!
//! Every test spawns a hermetic daemon (cleared environment, private D-Bus,
//! fake prompter; see `common/daemon.rs`) and drives it the way users and
//! applications do: the `sigil` CLI, native IPC, and the Secret Service API.
//! Assertions use the daemon's structured JSON log, so the observability
//! contract (`docs/dev/observability.md`) is tested too.
//!
//! `live` holds `#[ignore]`d checks against the developer's *running* session
//! (`cargo nextest run -p sigil-tests --test e2e --run-ignored only`).

mod cli;
mod idle_wait;
mod live;
mod profile;
mod secret_service;
