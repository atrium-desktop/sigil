//! Hermetic fixture around the production `sigil` daemon binary.
//!
//! Isolation contract (a test must never touch the developer's real session):
//!
//! - The environment is cleared. Only an explicit allowlist is passed, so no
//!   `LISTEN_PID`, real `DBUS_*_BUS_ADDRESS`, `WAYLAND_DISPLAY`, or
//!   `SIGIL_*` from the developer's shell leaks in.
//! - Session *and* system bus point at a private `dbus-daemon`, so the daemon
//!   cannot claim the real `org.freedesktop.secrets` or follow real logind
//!   lock signals.
//! - `SIGIL_PROMPTER` always points at a fake script, so the real GUI
//!   `sigil-prompter` sitting next to the binary is never launched.
//! - The daemon is spawned with `PR_SET_PDEATHSIG` and killed on drop.
//!
//! Observability: the daemon runs with `SIGIL_LOG_FORMAT=json` at `debug`,
//! stderr goes to `<scratch>/daemon.log`, and tests assert on structured
//! events with [`Daemon::wait_for_event`]. If a test panics, the log tail is
//! printed. Set `SIGIL_TEST_KEEP=1` to keep the scratch directory.
//!
//! Without `dbus-daemon` the tests skip; `SIGIL_TEST_REQUIRE_DBUS=1` (set in
//! CI) turns that skip into a failure.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use serde_json::Value;
use sigil_client::{SigilClient, SigilSyncClient};
use sigil_test_support::{
    dbus::PrivateBus,
    fs::write_script,
    poll::wait_until,
    process::{output_with_timeout, spawn_guarded, ChildGuard},
    workspace, TestDir,
};

/// How long the daemon may take to bind its socket and answer `ping`.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
/// Hard ceiling for one CLI invocation.
const CLI_TIMEOUT: Duration = Duration::from_secs(20);
/// Log filter for the daemon under test.
const DAEMON_LOG_FILTER: &str = "warn,sigil=debug,sigil_ipc_server=debug,sigil_vault=debug,\
sigil_dbus_secrets=debug";

/// Builder for [`Daemon`].
pub struct DaemonBuilder {
    label: String,
    password: Option<String>,
    prompter_script: String,
    data_dir: Option<PathBuf>,
}

impl DaemonBuilder {
    /// Reuse an existing vault data directory (for restart-persistence tests).
    pub fn data_dir(mut self, path: PathBuf) -> Self {
        self.data_dir = Some(path);
        self
    }

    /// Start unlocked: the vault is provisioned/unlocked from
    /// `SIGIL_PASSWORD` at boot (the headless CI path).
    pub fn unlocked_with(mut self, password: &str) -> Self {
        self.password = Some(password.to_owned());
        self
    }

    /// `/bin/sh` body of the fake prompter (default: `exit 0`, a dismissal).
    pub fn prompter(mut self, script: &str) -> Self {
        self.prompter_script = script.to_owned();
        self
    }

    /// Spawn the daemon and wait until it answers `ping`.
    ///
    /// Returns `None` (after printing why) when `dbus-daemon` is missing, so
    /// the suite degrades to a skip instead of a false failure.
    pub fn start(self) -> Option<Daemon> {
        let bus = crate::private_bus()?;
        let dir = TestDir::new(&self.label);
        let paths = DaemonPaths {
            home: dir.subdir("home"),
            runtime: dir.subdir("run"),
            data: self.data_dir.unwrap_or_else(|| dir.subdir("vault")),
            socket: dir.join("run/native.sock"),
            log: dir.join("daemon.log"),
            prompter: write_script(dir.path(), "fake-prompter.sh", &self.prompter_script),
        };

        let log = std::fs::File::create(&paths.log).expect("create daemon log");
        let mut cmd = Command::new(workspace::binary("sigil"));
        apply_env(&mut cmd, &paths, bus.address());
        cmd.env("RUST_LOG", DAEMON_LOG_FILTER)
            .env("SIGIL_LOG_FORMAT", "json")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log);
        if let Some(pw) = &self.password {
            cmd.env("SIGIL_PASSWORD", pw);
        }
        let child = spawn_guarded(&mut cmd).expect("spawn sigil daemon");

        let mut daemon = Daemon {
            child,
            paths,
            _bus: bus,
            dir: Some(dir),
        };
        daemon.wait_until_ready();
        Some(daemon)
    }
}

struct DaemonPaths {
    home: PathBuf,
    runtime: PathBuf,
    data: PathBuf,
    socket: PathBuf,
    log: PathBuf,
    prompter: PathBuf,
}

/// The allowlisted environment shared by the daemon and CLI invocations.
fn apply_env(cmd: &mut Command, paths: &DaemonPaths, bus: &str) {
    cmd.env_clear()
        .env(
            "PATH",
            std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()),
        )
        .env("HOME", &paths.home)
        .env("XDG_RUNTIME_DIR", &paths.runtime)
        .env("XDG_DATA_HOME", paths.home.join(".local/share"))
        .env("DBUS_SESSION_BUS_ADDRESS", bus)
        .env("DBUS_SYSTEM_BUS_ADDRESS", bus)
        .env("SIGIL_DATA_DIR", &paths.data)
        .env("SIGIL_SOCKET_PATH", &paths.socket)
        .env("SIGIL_PROMPTER", &paths.prompter)
        // Satisfies the "graphical session" check so interactive unlock is
        // exercised; the fake prompter never touches a display.
        .env("DISPLAY", ":sigil-e2e")
        .env("NO_COLOR", "1");
}

/// A running `sigil` daemon. Terminated (and its log dumped on failure) on drop.
pub struct Daemon {
    child: ChildGuard,
    paths: DaemonPaths,
    _bus: PrivateBus,
    dir: Option<TestDir>,
}

impl Daemon {
    /// Start building a daemon whose scratch directory is tagged `label`.
    pub fn builder(label: &str) -> DaemonBuilder {
        DaemonBuilder {
            label: label.to_owned(),
            password: None,
            prompter_script: "exit 0\n".to_owned(),
            data_dir: None,
        }
    }

    /// The daemon's pid (for CPU accounting).
    pub fn pid(&self) -> u32 {
        self.child.pid()
    }

    /// The native IPC socket.
    pub fn socket(&self) -> &Path {
        &self.paths.socket
    }

    /// The vault data directory.
    pub fn data_dir(&self) -> &Path {
        &self.paths.data
    }

    /// The private bus address the daemon is registered on.
    pub fn bus_address(&self) -> &str {
        self._bus.address()
    }

    /// A native IPC client bound to this daemon.
    pub fn client(&self) -> SigilClient {
        SigilClient::new(&self.paths.socket)
    }

    /// Run the `sigil` CLI against this daemon (same hermetic environment,
    /// no `SIGIL_PASSWORD`, stdin closed).
    pub fn cli(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new(workspace::binary("sigil"));
        apply_env(&mut cmd, &self.paths, self._bus.address());
        cmd.env("RUST_LOG", "warn").args(args);
        output_with_timeout(&mut cmd, CLI_TIMEOUT)
    }

    /// The raw daemon log (stderr).
    pub fn log_text(&self) -> String {
        std::fs::read_to_string(&self.paths.log).unwrap_or_default()
    }

    /// Every JSON log record emitted so far. Non-JSON lines (e.g. a raw panic
    /// message from the default hook) are skipped.
    pub fn events(&self) -> Vec<Value> {
        self.log_text()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    /// Wait until a log record satisfies `pred`, panicking with the log tail
    /// after `timeout`.
    pub fn wait_for_event(
        &self,
        what: &str,
        timeout: Duration,
        mut pred: impl FnMut(&Value) -> bool,
    ) -> Value {
        let mut found = None;
        wait_until(timeout, || {
            found = self.events().into_iter().find(|e| pred(e));
            found.is_some()
        });
        found.unwrap_or_else(|| {
            panic!(
                "daemon never logged {what} within {timeout:?}\n--- daemon log tail ---\n{}",
                tail(&self.log_text(), 60)
            )
        })
    }

    fn wait_until_ready(&mut self) {
        // Synchronous client: `start()` is also called from async tests, where
        // building a nested runtime would panic.
        let probe =
            SigilSyncClient::new(&self.paths.socket).with_timeout(Duration::from_millis(500));
        let socket = self.paths.socket.clone();
        let mut exited = None;
        let ready = wait_until(STARTUP_TIMEOUT, || {
            if let Ok(Some(status)) = self.child.try_wait() {
                exited = Some(status);
                return true;
            }
            socket.exists() && probe.ping().is_ok()
        });
        if let Some(status) = exited {
            panic!(
                "sigil daemon exited during startup ({status})\n--- daemon log ---\n{}",
                tail(&self.log_text(), 80)
            );
        }
        assert!(
            ready,
            "sigil daemon did not answer ping within {STARTUP_TIMEOUT:?}\n--- daemon log ---\n{}",
            tail(&self.log_text(), 80)
        );
        // The native socket is bound *before* the Secret Service name is
        // claimed, so `ping` alone races D-Bus registration. Ready means both.
        self.wait_for_event("D-Bus registration", STARTUP_TIMEOUT, |e| {
            message(e).contains("registered on D-Bus as org.freedesktop.secrets")
        });
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.terminate(Duration::from_secs(2));
        if std::thread::panicking() {
            eprintln!(
                "\n--- sigil daemon log tail ({}) ---\n{}",
                self.paths.log.display(),
                tail(&self.log_text(), 80)
            );
        }
        if std::env::var_os("SIGIL_TEST_KEEP").is_some() {
            if let Some(dir) = self.dir.take() {
                eprintln!(
                    "SIGIL_TEST_KEEP: scratch kept at {}",
                    dir.persist().display()
                );
            }
        }
    }
}

fn tail(text: &str, lines: usize) -> String {
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

/// The `fields.message` of a JSON log record.
pub fn message(event: &Value) -> &str {
    event["fields"]["message"].as_str().unwrap_or_default()
}
