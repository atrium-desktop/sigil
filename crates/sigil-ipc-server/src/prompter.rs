//! Unified single-flight interactive prompter coordinator implementing
//! [`sigil_vault::UnlockCoordinator`], shared by both the Native IPC server
//! (`sigil-ipc-server`) and the D-Bus Secret Service (`sigil-dbus-secrets`).
//!
//! Having a single coordinator per daemon ensures:
//! - Concurrent unlock requests from D-Bus and Native IPC (e.g., Flatpak Chrome
//!   probing both `org.freedesktop.secrets` and `org.freedesktop.portal.Secret`
//!   within milliseconds) share **one** `sigil-prompter` window.
//! - Abnormal prompter exits (non-zero status / signal) are distinguished from
//!   user dismissal (`exit 0`) and trigger a short crash cooldown across both
//!   protocols, preventing fork/log storms.
//! - Waiter cancellation (IPC peer EOF or D-Bus `Prompt.Dismiss`) leaves the
//!   shared prompter alive for remaining waiters and terminates it promptly
//!   once the last waiter leaves.

use sigil_vault::{SigilService, UnlockCoordinator, UnlockOutcome};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tracing::{debug, error, info, warn, Instrument};

static NEXT_FLIGHT_ID: AtomicU64 = AtomicU64::new(1);

/// Default timeout for an interactive unlock prompt before giving up.
pub const DEFAULT_INTERACTIVE_UNLOCK_TIMEOUT: Duration = Duration::from_secs(120);

/// Cooldown after an abnormal `sigil-prompter` exit (non-zero exit code or
/// signal) to prevent a broken prompter from triggering a fork/log storm.
pub const PROMPTER_CRASH_COOLDOWN: Duration = Duration::from_secs(5);

/// Policy controlling whether `sigil-prompter` is spawned when a locked vault
/// is accessed interactively.
#[derive(Clone, Debug)]
pub struct InteractiveUnlockConfig {
    /// When `false`, locked requests immediately return `Unavailable` without
    /// spawning any external process.
    pub enabled: bool,
    /// Optional explicit override for the `sigil-prompter` binary path. When
    /// `None`, resolves `$SIGIL_PROMPTER`, a sibling `sigil-prompter`, then
    /// standard system paths.
    pub prompter_bin: Option<PathBuf>,
    /// When `true` (default), require a graphical session (`WAYLAND_DISPLAY`
    /// or `DISPLAY`, or a live `wayland-*` socket in `$XDG_RUNTIME_DIR`)
    /// before attempting to spawn `sigil-prompter`.
    pub require_display: bool,
    /// Maximum time to wait for the user to complete the unlock prompt.
    pub timeout: Duration,
}

impl Default for InteractiveUnlockConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            prompter_bin: None,
            require_display: true,
            timeout: DEFAULT_INTERACTIVE_UNLOCK_TIMEOUT,
        }
    }
}

/// Discover a live Wayland compositor socket in `$XDG_RUNTIME_DIR` when a
/// systemd user service was socket-activated before `graphical-session.target`
/// exported `WAYLAND_DISPLAY`.
///
/// Stale sockets left behind by a crashed compositor are skipped by checking
/// the companion `wayland-N.lock` file with a non-blocking `flock(LOCK_EX)`:
/// if we can acquire the lock, no live compositor holds it (and we release it
/// immediately on drop); if `EWOULDBLOCK` is returned, a live compositor owns
/// that socket.
pub fn discover_live_wayland_socket() -> Option<std::ffi::OsString> {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")?;
    if runtime_dir.is_empty() {
        return None;
    }
    let runtime_path = PathBuf::from(&runtime_dir);
    let mut candidates: Vec<std::ffi::OsString> = std::fs::read_dir(&runtime_path)
        .ok()?
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name();
            let name_str = name.to_str()?;
            if !name_str.starts_with("wayland-") || name_str.ends_with(".lock") {
                return None;
            }
            let meta = std::fs::metadata(entry.path()).ok()?;
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_socket() {
                return None;
            }
            let lock_path = runtime_path.join(format!("{name_str}.lock"));
            if let Ok(lock_file) = std::fs::OpenOptions::new().read(true).open(&lock_path) {
                use std::os::unix::io::AsRawFd;
                let rc =
                    unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                if rc == 0 {
                    // Acquired the lock -> no live compositor owns this socket.
                    let _ = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN) };
                    return None;
                }
            }
            Some(name)
        })
        .collect();
    candidates.sort();
    candidates.into_iter().next()
}

/// Resolves the `sigil-prompter` executable: `$SIGIL_PROMPTER`, then a sibling
/// binary next to the running daemon, then standard install paths.
pub fn resolve_prompter_bin() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("SIGIL_PROMPTER") {
        let p = PathBuf::from(env_path);
        if p.exists() {
            return Some(p);
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let candidate = parent.join("sigil-prompter");
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }

    for standard_path in ["/usr/bin/sigil-prompter", "/usr/local/bin/sigil-prompter"] {
        let p = PathBuf::from(standard_path);
        if p.exists() {
            return Some(p);
        }
    }

    None
}

enum GraphicalDisplay {
    Inherited,
    WaylandSocket(std::ffi::OsString),
}

fn resolve_graphical_display() -> Option<GraphicalDisplay> {
    if std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
    {
        return Some(GraphicalDisplay::Inherited);
    }
    discover_live_wayland_socket().map(GraphicalDisplay::WaylandSocket)
}

struct SharedFlight {
    waiters: AtomicUsize,
    done_rx: watch::Receiver<Option<UnlockOutcome>>,
    cancel_tx: watch::Sender<bool>,
}

struct WaiterGuard {
    flight: Arc<SharedFlight>,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        if self.flight.waiters.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _ = self.flight.cancel_tx.send(true);
        }
    }
}

fn increment_nonzero(counter: &AtomicUsize) -> bool {
    let mut current = counter.load(Ordering::Acquire);
    while current > 0 {
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
    false
}

/// Single-flight coordinator ensuring at most one interactive `sigil-prompter`
/// window is active at a time across both Native IPC and D-Bus Secret Service.
pub struct PrompterCoordinator {
    socket_path: Option<PathBuf>,
    config: InteractiveUnlockConfig,
    session_locked: Option<watch::Receiver<bool>>,
    flight: Arc<StdMutex<Option<Arc<SharedFlight>>>>,
    last_prompter_failure: Arc<StdMutex<Option<Instant>>>,
}

impl PrompterCoordinator {
    pub fn new(socket_path: Option<PathBuf>, config: InteractiveUnlockConfig) -> Self {
        Self {
            socket_path,
            config,
            session_locked: None,
            flight: Arc::new(StdMutex::new(None)),
            last_prompter_failure: Arc::new(StdMutex::new(None)),
        }
    }

    /// Attach a live session-lock watcher (driven by logind `LockedHint` /
    /// `Session.Lock` / `Session.Unlock`). When `true`, interactive unlock
    /// requests immediately return [`UnlockOutcome::Unavailable`] without
    /// spawning `sigil-prompter` behind the lock screen, and any already-open
    /// prompter is terminated immediately if the session becomes locked.
    pub fn with_session_lock_rx(mut self, rx: watch::Receiver<bool>) -> Self {
        self.session_locked = Some(rx);
        self
    }

    fn is_session_locked(&self) -> bool {
        self.session_locked.as_ref().is_some_and(|rx| *rx.borrow())
    }

    fn in_crash_cooldown(&self) -> bool {
        let guard = self
            .last_prompter_failure
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.is_some_and(|t| t.elapsed() < PROMPTER_CRASH_COOLDOWN)
    }

    /// Join an existing interactive unlock flight or start a new one, racing
    /// completion against the caller-supplied `cancel` future (e.g. IPC socket
    /// EOF or D-Bus `Prompt.Dismiss`).
    ///
    /// Returns `None` if `cancel` resolved before the flight finished.
    pub async fn wait_for_unlock_with<F>(
        &self,
        service: &SigilService,
        window_id: Option<&str>,
        cancel: F,
    ) -> Option<UnlockOutcome>
    where
        F: Future<Output = ()>,
    {
        if !self.config.enabled {
            return Some(UnlockOutcome::Unavailable);
        }
        if !service.is_locked().await {
            return Some(UnlockOutcome::Unlocked);
        }
        if self.is_session_locked() {
            debug!(
                "Interactive unlock skipped: graphical session is locked \
                 (refusing to spawn sigil-prompter behind lock screen)"
            );
            return Some(UnlockOutcome::Unavailable);
        }
        if self.in_crash_cooldown() {
            warn!(
                "Skipping interactive unlock spawn: sigil-prompter failed within the last {}s",
                PROMPTER_CRASH_COOLDOWN.as_secs()
            );
            return Some(UnlockOutcome::PrompterFailed);
        }

        let discovered_wayland = if self.config.require_display {
            match resolve_graphical_display() {
                Some(GraphicalDisplay::Inherited) => None,
                Some(GraphicalDisplay::WaylandSocket(sock)) => Some(sock),
                None => {
                    debug!(
                        "Interactive unlock skipped: no graphical display \
                         (WAYLAND_DISPLAY / DISPLAY unset and no wayland-* socket in XDG_RUNTIME_DIR)"
                    );
                    return Some(UnlockOutcome::Unavailable);
                }
            }
        } else {
            None
        };

        let Some(prompter_bin) = self
            .config
            .prompter_bin
            .clone()
            .or_else(resolve_prompter_bin)
        else {
            warn!(
                "Interactive unlock unavailable: sigil-prompter binary not found \
                 in $SIGIL_PROMPTER, sibling directory, or standard bin paths"
            );
            return Some(UnlockOutcome::Unavailable);
        };

        let win_id = window_id.filter(|s| !s.is_empty()).map(str::to_owned);
        let flight =
            self.join_or_start_flight(service.clone(), prompter_bin, discovered_wayland, win_id);
        let _guard = WaiterGuard {
            flight: Arc::clone(&flight),
        };
        let mut rx = flight.done_rx.clone();

        tokio::select! {
            outcome = wait_flight_result(&mut rx) => Some(outcome),
            _ = cancel => None,
        }
    }

    fn join_or_start_flight(
        &self,
        service: SigilService,
        prompter_bin: PathBuf,
        discovered_wayland: Option<std::ffi::OsString>,
        window_id: Option<String>,
    ) -> Arc<SharedFlight> {
        let mut slot = self.flight.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = slot.as_ref() {
            let not_done = existing.done_rx.borrow().is_none();
            if not_done && increment_nonzero(&existing.waiters) {
                debug!(
                    waiters = existing.waiters.load(Ordering::Acquire),
                    "joined in-flight interactive unlock"
                );
                return Arc::clone(existing);
            }
        }

        let (done_tx, done_rx) = watch::channel(None);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let flight = Arc::new(SharedFlight {
            waiters: AtomicUsize::new(1),
            done_rx,
            cancel_tx,
        });
        *slot = Some(Arc::clone(&flight));

        let flight_slot = Arc::clone(&self.flight);
        let failure_slot = Arc::clone(&self.last_prompter_failure);
        let flight_ref = Arc::clone(&flight);
        let socket_path = self.socket_path.clone();
        let timeout = self.config.timeout;
        let session_locked_rx = self.session_locked.clone();
        let flight_id = NEXT_FLIGHT_ID.fetch_add(1, Ordering::Relaxed);
        let flight_span = tracing::info_span!("unlock.flight", flight = flight_id);

        tokio::spawn(
            async move {
                let started = Instant::now();
                let outcome = run_single_flight_prompter(PrompterFlight {
                    service,
                    socket_path,
                    prompter_bin,
                    discovered_wayland,
                    window_id,
                    timeout,
                    cancel_rx,
                    session_locked_rx,
                })
                .await;

                {
                    let mut fail_guard = failure_slot.lock().unwrap_or_else(|e| e.into_inner());
                    match outcome {
                        UnlockOutcome::PrompterFailed => *fail_guard = Some(Instant::now()),
                        UnlockOutcome::Unlocked => *fail_guard = None,
                        _ => {}
                    }
                }

                {
                    let mut guard = flight_slot.lock().unwrap_or_else(|e| e.into_inner());
                    if guard
                        .as_ref()
                        .is_some_and(|current| Arc::ptr_eq(current, &flight_ref))
                    {
                        *guard = None;
                    }
                }
                info!(
                    outcome = ?outcome,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "interactive unlock flight finished"
                );
                let _ = done_tx.send(Some(outcome));
            }
            .instrument(flight_span),
        );

        flight
    }
}

impl UnlockCoordinator for PrompterCoordinator {
    fn wait_for_unlock<'a>(
        &'a self,
        service: &'a SigilService,
        window_id: Option<&'a str>,
        cancel: Pin<Box<dyn Future<Output = ()> + Send + 'a>>,
    ) -> Pin<Box<dyn Future<Output = Option<UnlockOutcome>> + Send + 'a>> {
        Box::pin(self.wait_for_unlock_with(service, window_id, cancel))
    }
}

async fn wait_flight_result(rx: &mut watch::Receiver<Option<UnlockOutcome>>) -> UnlockOutcome {
    loop {
        if let Some(outcome) = *rx.borrow_and_update() {
            return outcome;
        }
        if rx.changed().await.is_err() {
            return UnlockOutcome::Cancelled;
        }
    }
}

struct PrompterFlight {
    service: SigilService,
    socket_path: Option<PathBuf>,
    prompter_bin: PathBuf,
    discovered_wayland: Option<std::ffi::OsString>,
    window_id: Option<String>,
    timeout: Duration,
    cancel_rx: watch::Receiver<bool>,
    session_locked_rx: Option<watch::Receiver<bool>>,
}

async fn run_single_flight_prompter(flight: PrompterFlight) -> UnlockOutcome {
    let PrompterFlight {
        service,
        socket_path,
        prompter_bin,
        discovered_wayland,
        window_id,
        timeout,
        cancel_rx,
        mut session_locked_rx,
    } = flight;
    let mut cancel_rx = cancel_rx;
    if !service.is_locked().await {
        return UnlockOutcome::Unlocked;
    }
    if *cancel_rx.borrow() {
        return UnlockOutcome::Cancelled;
    }
    if session_locked_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
        debug!("Session locked before prompter spawn; aborting interactive unlock");
        return UnlockOutcome::Unavailable;
    }

    info!(
        "Vault locked; spawning credential prompter {:?}",
        prompter_bin
    );
    let mut cmd = tokio::process::Command::new(&prompter_bin);
    cmd.env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_FDNAMES");
    if let Some(ref sock) = socket_path {
        cmd.env("SIGIL_SOCKET_PATH", sock);
    }
    if let Some(ref wayland_display) = discovered_wayland {
        cmd.env("WAYLAND_DISPLAY", wayland_display);
    }
    if let Some(ref win_id) = window_id {
        cmd.env("WINDOW_ID", win_id);
    }
    cmd.kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            warn!("Failed to spawn sigil-prompter {:?}: {}", prompter_bin, e);
            return UnlockOutcome::Unavailable;
        }
    };

    debug!(prompter_pid = child.id(), "sigil-prompter spawned");

    let start = Instant::now();
    let mut unlocked = false;
    let mut prompter_failed = false;
    let mut session_locked_aborted = false;
    let mut reason = "timeout";

    while start.elapsed() < timeout {
        if *cancel_rx.borrow() {
            debug!("All interactive unlock waiters disconnected; terminating sigil-prompter");
            reason = "all_waiters_disconnected";
            break;
        }
        if session_locked_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            info!("Session became locked while sigil-prompter was open; terminating prompter");
            session_locked_aborted = true;
            reason = "session_locked";
            break;
        }
        if !service.is_locked().await {
            unlocked = true;
            reason = "vault_unlocked";
            break;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                unlocked = !service.is_locked().await;
                if !unlocked && !status.success() {
                    prompter_failed = true;
                    reason = "prompter_failed";
                    error!(%status, "sigil-prompter exited abnormally without unlocking");
                } else {
                    reason = "prompter_exited";
                    debug!(%status, unlocked, "sigil-prompter exited");
                }
                break;
            }
            Ok(None) => {}
            Err(e) => {
                warn!("Failed to poll sigil-prompter exit status: {}", e);
                unlocked = !service.is_locked().await;
                if !unlocked {
                    prompter_failed = true;
                }
                reason = "prompter_wait_failed";
                break;
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            _ = cancel_rx.changed() => {}
            _ = async {
                match session_locked_rx.as_mut() {
                    Some(rx) => {
                        let _ = rx.changed().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }

    if !unlocked {
        let _ = child.kill().await;
        let _ = child.wait().await;
        if !*cancel_rx.borrow() && !session_locked_aborted {
            unlocked = !service.is_locked().await;
        }
    } else {
        // Give a self-closing prompter a brief grace window to exit cleanly;
        // if the vault was unlocked externally (PAM/CLI), kill and reap the
        // stale prompter so no orphaned window or zombie survives.
        let grace = Instant::now();
        let mut reaped = false;
        while grace.elapsed() < Duration::from_millis(200) {
            match child.try_wait() {
                Ok(Some(_)) => {
                    reaped = true;
                    break;
                }
                Ok(None) => tokio::time::sleep(Duration::from_millis(20)).await,
                Err(_) => break,
            }
        }
        if !reaped {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }

    debug!(
        reason,
        unlocked,
        prompter_failed,
        session_locked_aborted,
        waited_ms = start.elapsed().as_millis() as u64,
        "interactive unlock wait ended"
    );
    if unlocked {
        UnlockOutcome::Unlocked
    } else if session_locked_aborted {
        UnlockOutcome::Unavailable
    } else if prompter_failed {
        UnlockOutcome::PrompterFailed
    } else {
        UnlockOutcome::Cancelled
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigil_vault::FileVaultStore;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let unique = format!(
                "sigil-prompter-test-{label}-{}-{}",
                std::process::id(),
                NEXT_FLIGHT_ID.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn session_locked_fast_fails_without_spawning_prompter() {
        let dir = TempDir::new("fast-fail");
        let store = FileVaultStore::new(dir.path());
        let service = SigilService::new(store);
        let (_tx, rx) = watch::channel(true);

        // Point prompter_bin at a real binary: if the coordinator tried to
        // spawn it, it would block for 30s; we assert sub-200ms return and
        // UnlockOutcome::Unavailable while require_display = false.
        let coordinator = PrompterCoordinator::new(
            None,
            InteractiveUnlockConfig {
                enabled: true,
                prompter_bin: Some(PathBuf::from("/bin/sleep")),
                require_display: false,
                timeout: Duration::from_secs(30),
            },
        )
        .with_session_lock_rx(rx);

        let started = Instant::now();
        let outcome = coordinator
            .wait_for_unlock_with(&service, None, std::future::pending())
            .await;
        assert_eq!(outcome, Some(UnlockOutcome::Unavailable));
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "locked session must fast-fail immediately"
        );
    }

    #[tokio::test]
    async fn session_locking_mid_flight_aborts_prompter_immediately() {
        let dir = TempDir::new("mid-flight");
        let store = FileVaultStore::new(dir.path());
        let service = SigilService::new(store);
        let (tx, rx) = watch::channel(false);

        // Spawn a benign long-lived script that simulates an open prompter window.
        let script = dir.path().join("fake-prompter.sh");
        std::fs::write(&script, "#!/bin/sh\nsleep 30\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let coordinator = Arc::new(
            PrompterCoordinator::new(
                None,
                InteractiveUnlockConfig {
                    enabled: true,
                    prompter_bin: Some(script),
                    require_display: false,
                    timeout: Duration::from_secs(30),
                },
            )
            .with_session_lock_rx(rx),
        );

        let coord_clone = Arc::clone(&coordinator);
        let svc_clone = service.clone();
        let waiter = tokio::spawn(async move {
            coord_clone
                .wait_for_unlock_with(&svc_clone, None, std::future::pending())
                .await
        });

        // Give the prompter a moment to start, then lock the session.
        tokio::time::sleep(Duration::from_millis(120)).await;
        let lock_sent = Instant::now();
        tx.send(true).unwrap();

        let outcome = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("prompter should abort promptly on session lock")
            .unwrap();
        assert_eq!(outcome, Some(UnlockOutcome::Unavailable));
        assert!(
            lock_sent.elapsed() < Duration::from_secs(1),
            "mid-flight prompter must terminate immediately when session locks"
        );
    }
}
