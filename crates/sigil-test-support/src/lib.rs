//! Shared dev-only infrastructure for Sigil tests.
//!
//! Crate unit tests and the workspace-root `tests/` framework (`integration`
//! and `e2e` suites) share one implementation of scratch directories, polling,
//! child-process hygiene, CPU accounting, log capture, and hang detection
//! instead of copying helpers per crate.
//!
//! Two modules exist because of a specific failure class (see
//! `docs/dev/postmortems/2026-11-27-ipc-disconnect-watcher-busy-spin.md`): a
//! task that never yields starves the Tokio timer, so an in-test
//! `tokio::time::timeout` can never fire and the test hangs forever at 100%
//! CPU.
//!
//! - [`watchdog`] runs on a plain OS thread, so it cannot be starved by the
//!   runtime. On expiry it dumps per-thread CPU state and kills the process.
//! - [`cpu`] measures process or thread CPU time so a test can assert that a
//!   waiting component is actually idle, which catches busy-spins long before
//!   they turn into hangs.

pub mod cpu;
pub mod dbus;
pub mod fs;
pub mod log;
pub mod poll;
pub mod process;
pub mod temp;
pub mod watchdog;
pub mod workspace;

pub use temp::TestDir;
pub use watchdog::Watchdog;
