//! Process observability for the `sigil` binary.
//!
//! One place configures how the daemon and the CLI subcommands log, so every
//! invocation behaves the same under a terminal, `journalctl`, or a test
//! harness. See `docs/dev/observability.md`.
//!
//! - Output goes to **stderr**, so CLI subcommand results on stdout stay
//!   machine-readable and journald captures daemon logs uniformly.
//! - `RUST_LOG` (an `EnvFilter` directive) overrides the verbosity flags.
//! - `SIGIL_LOG_FORMAT=json` emits one JSON object per record, including the
//!   enclosing span fields (`conn`, `pid`, `request`, `flight`, ...).
//! - `NO_COLOR` or a non-TTY stderr disables ANSI color.
//! - A panic hook records the panic as a final attributed `error` record
//!   before the default hook prints the backtrace.

use std::io::IsTerminal;

use tracing_subscriber::{fmt, EnvFilter};

/// Environment variable selecting the log format (`text` or `json`).
pub const FORMAT_ENV: &str = "SIGIL_LOG_FORMAT";

/// Console log format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFormat {
    /// Human-readable, one line per record.
    Text,
    /// Newline-delimited JSON for log aggregation and test assertions.
    Json,
}

impl LogFormat {
    /// Parse a `SIGIL_LOG_FORMAT` value. Unknown values fall back to text.
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some(v) if v.eq_ignore_ascii_case("json") => Self::Json,
            _ => Self::Text,
        }
    }
}

/// Default `EnvFilter` directive for the given CLI verbosity.
///
/// Third-party crates (zbus, tokio) stay at `warn` unless `RUST_LOG` says
/// otherwise, so `-v` surfaces Sigil's own request flow without D-Bus noise.
pub fn default_filter(quiet: bool, verbose: u8) -> &'static str {
    if quiet {
        return "error";
    }
    match verbose {
        0 => "warn,sigil=info,sigil_ipc_server=info,sigil_vault=info,sigil_dbus_secrets=info",
        1 => "warn,sigil=debug,sigil_ipc_server=debug,sigil_vault=debug,sigil_dbus_secrets=debug,sigil_client=debug",
        _ => "info,sigil=trace,sigil_ipc_server=trace,sigil_vault=trace,sigil_dbus_secrets=trace,sigil_client=trace",
    }
}

/// Install the global subscriber and panic hook. Call once, first thing.
pub fn init(quiet: bool, verbose: u8) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(default_filter(quiet, verbose)));
    let format = LogFormat::parse(std::env::var(FORMAT_ENV).ok().as_deref());
    let ansi = std::env::var_os("NO_COLOR").is_none() && std::io::stderr().is_terminal();

    let builder = fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(true);
    let _ = match format {
        LogFormat::Json => builder
            .json()
            .with_current_span(true)
            .with_span_list(false)
            .try_init(),
        LogFormat::Text => builder.with_ansi(ansi).try_init(),
    };

    install_panic_hook();
}

fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info
            .location()
            .map(|l| l.to_string())
            .unwrap_or_else(|| "unknown".into());
        let payload = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| (*s).to_owned())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "non-string panic payload".into());
        let thread = std::thread::current()
            .name()
            .unwrap_or("<unnamed>")
            .to_owned();
        tracing::error!(target: "sigil::panic", %location, %thread, "panic: {payload}");
        default_hook(info);
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_parsing_is_case_insensitive_and_defaults_to_text() {
        assert_eq!(LogFormat::parse(Some("json")), LogFormat::Json);
        assert_eq!(LogFormat::parse(Some(" JSON ")), LogFormat::Json);
        assert_eq!(LogFormat::parse(Some("text")), LogFormat::Text);
        assert_eq!(LogFormat::parse(Some("yaml")), LogFormat::Text);
        assert_eq!(LogFormat::parse(None), LogFormat::Text);
    }

    #[test]
    fn default_filters_are_valid_directives() {
        for (quiet, verbose) in [(true, 0), (false, 0), (false, 1), (false, 2), (false, 9)] {
            let spec = default_filter(quiet, verbose);
            EnvFilter::try_new(spec).unwrap_or_else(|e| panic!("{spec}: {e}"));
        }
        assert_eq!(default_filter(true, 3), "error");
    }
}
