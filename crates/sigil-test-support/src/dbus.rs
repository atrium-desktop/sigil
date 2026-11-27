//! A private D-Bus daemon for tests.
//!
//! The Sigil daemon claims `org.freedesktop.secrets` on the session bus. A
//! test must never talk to the developer's real session or system bus: it
//! could displace their running keyring or lock their real vault. Every test
//! that starts the daemon points both `DBUS_SESSION_BUS_ADDRESS` and
//! `DBUS_SYSTEM_BUS_ADDRESS` at a [`PrivateBus`].

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

use crate::process::{spawn_guarded, ChildGuard};

/// A `dbus-daemon` owned by one test, killed when dropped.
pub struct PrivateBus {
    _child: ChildGuard,
    address: String,
}

impl PrivateBus {
    /// Start a private bus, or `None` when `dbus-daemon` is unavailable so the
    /// caller can skip with a message instead of failing.
    pub fn start() -> Option<Self> {
        let mut child = spawn_guarded(
            Command::new("dbus-daemon")
                .args(["--session", "--nofork", "--nopidfile", "--print-address=1"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null()),
        )
        .ok()?;
        let stdout = child.child_mut().stdout.take()?;
        let mut line = String::new();
        if BufReader::new(stdout).read_line(&mut line).ok()? == 0 {
            return None;
        }
        Some(Self {
            _child: child,
            address: line.trim().to_owned(),
        })
    }

    /// The bus address, in `DBUS_*_BUS_ADDRESS` form.
    pub fn address(&self) -> &str {
        &self.address
    }
}
