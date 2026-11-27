//! Per-test log capture.
//!
//! Call [`init`] at the top of a test to route `tracing` output from the code
//! under test through libtest's capture: it is shown only for failing tests
//! (or always with `--nocapture` / nextest `--no-capture`).
//!
//! The filter honours `RUST_LOG` and defaults to [`DEFAULT_FILTER`], which is
//! quiet for passing runs but keeps Sigil's own `debug` records, so the
//! output of a failing test already contains the request/unlock flow.
//!
//! ```text
//! RUST_LOG=sigil_ipc_server=trace cargo nextest run -p sigil-ipc-server --no-capture
//! ```

use std::sync::Once;

use tracing_subscriber::{fmt, EnvFilter};

/// Filter used when `RUST_LOG` is unset.
pub const DEFAULT_FILTER: &str = "warn,sigil=debug,sigil_ipc_server=debug,sigil_vault=debug,\
sigil_dbus_secrets=debug,sigil_client=debug";

static INIT: Once = Once::new();

/// Install the test subscriber once per process. Safe to call from every test.
pub fn init() {
    INIT.call_once(|| {
        let filter =
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_FILTER));
        let _ = fmt()
            .with_env_filter(filter)
            .with_test_writer()
            .with_target(true)
            .with_thread_names(true)
            .with_ansi(false)
            .try_init();
    });
}
