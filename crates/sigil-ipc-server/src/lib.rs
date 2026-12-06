use sigil_ipc::{
    check_peer_credentials, encode_response_into, peer_executable_path, read_request,
    write_response, IpcRequest, IpcResponse, LockState, PeerCredentials, MAX_FRAME_SIZE,
};
use sigil_vault::{Namespace, Purpose, Result, SigilError, SigilService, Subject};
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Semaphore};
use tracing::{debug, error, info, trace, warn, Instrument};
use zeroize::Zeroizing;

/// Canonical portal secret namespace guarded by [`PortalPeerPolicy`].
pub const PORTAL_SECRET_NAMESPACE: &str = "atrium.portal.Secret/v1";

/// Maximum concurrent client connections accepted by `NativeIpcServer`
/// (ADR-0009 `[INV-IPC-03]`). Bounds task and file-descriptor exhaustion.
pub const MAX_CONCURRENT_CONNECTIONS: usize = 64;

/// Maximum time a connected peer may take to send a single request frame.
pub const DEFAULT_FRAME_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum time the server spends writing a single response frame.
pub const DEFAULT_FRAME_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default wall-clock budget for an interactive unlock prompt spawned on behalf
/// of a native IPC caller (`GetApplicationSecret`). Kept well below the
/// portal's 300s socket liveness floor so a stalled prompter resolves to a
/// clean `IpcResponse::Cancelled` rather than a transport timeout.
pub const DEFAULT_INTERACTIVE_UNLOCK_TIMEOUT: Duration = Duration::from_secs(120);

/// Authorization policy for `GetApplicationSecret` calls targeting
/// [`PORTAL_SECRET_NAMESPACE`] (ADR-0009 `[INV-IPC-02]`).
///
/// Prevents arbitrary same-UID host processes from bypassing
/// `xdg-desktop-portal-atrium`'s `CallerGuard` and forging `app_id` directly
/// against `native.sock`.
#[derive(Clone, Debug, Default)]
pub enum PortalPeerPolicy {
    /// Admit any peer that already passed `SO_PEERCRED` UID verification.
    /// Used by hermetic unit/client tests and explicit diagnostic overrides.
    #[default]
    AnySameUid,
    /// Admit only `xdg-desktop-portal-atrium` (matched by `/proc/<pid>/exe`
    /// basename) or an explicit allowlist of canonical executable paths.
    VerifyPortalPeer { extra_allowed: Vec<PathBuf> },
    /// Admit only peers whose `/proc/<pid>/exe` resolves to one of the given
    /// canonical paths.
    ExecutableAllowlist(Vec<PathBuf>),
}

impl PortalPeerPolicy {
    /// Production policy derived from the environment:
    /// - If `SIGIL_ALLOW_UNRESTRICTED_PORTAL_IPC=1`, falls back to `AnySameUid`
    ///   (for diagnostics and live integration tests).
    /// - Otherwise returns `VerifyPortalPeer` augmented with any colon-separated
    ///   executable paths from `SIGIL_PORTAL_ALLOWED_EXES`.
    pub fn from_env() -> Self {
        if std::env::var("SIGIL_ALLOW_UNRESTRICTED_PORTAL_IPC").as_deref() == Ok("1") {
            warn!(
                "SIGIL_ALLOW_UNRESTRICTED_PORTAL_IPC=1: disabling portal peer executable \
                 verification on native.sock"
            );
            return Self::AnySameUid;
        }
        let extra_allowed = std::env::var_os("SIGIL_PORTAL_ALLOWED_EXES")
            .map(|raw| {
                std::env::split_paths(&raw)
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(|p| fs::canonicalize(&p).unwrap_or(p))
                    .collect()
            })
            .unwrap_or_default();
        Self::VerifyPortalPeer { extra_allowed }
    }

    fn authorize(&self, namespace: &str, peer: PeerCredentials) -> std::result::Result<(), String> {
        if namespace != PORTAL_SECRET_NAMESPACE {
            return Ok(());
        }
        match self {
            Self::AnySameUid => Ok(()),
            Self::VerifyPortalPeer { extra_allowed } => {
                let Some(exe) = peer_executable_path(peer.pid) else {
                    return Err(format!(
                        "could not verify peer executable for pid {} requesting {namespace}",
                        peer.pid
                    ));
                };
                let canonical = fs::canonicalize(&exe).unwrap_or(exe);
                let is_trusted_system_portal = is_trusted_portal_binary(&canonical);
                let is_extra = extra_allowed.iter().any(|allowed| allowed == &canonical);
                if is_trusted_system_portal || is_extra {
                    Ok(())
                } else {
                    Err(format!(
                        "peer executable '{}' (pid {}) is not a root-owned xdg-desktop-portal-atrium \
                         binary or listed in SIGIL_PORTAL_ALLOWED_EXES for {namespace}",
                        canonical.display(),
                        peer.pid
                    ))
                }
            }
            Self::ExecutableAllowlist(allowed) => {
                let Some(exe) = peer_executable_path(peer.pid) else {
                    return Err(format!(
                        "could not verify peer executable for pid {} requesting {namespace}",
                        peer.pid
                    ));
                };
                let canonical = fs::canonicalize(&exe).unwrap_or(exe);
                if allowed
                    .iter()
                    .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
                    .any(|p| p == canonical)
                {
                    Ok(())
                } else {
                    Err(format!(
                        "peer executable '{}' (pid {}) is not in the allowlist for {namespace}",
                        canonical.display(),
                        peer.pid
                    ))
                }
            }
        }
    }
}

/// Returns `true` only if `canonical` is named `xdg-desktop-portal-atrium`,
/// is owned by `root` (`uid == 0`), and is neither group- nor world-writable.
/// Prevents same-UID attackers from bypassing `VerifyPortalPeer` by copying a
/// binary to `/tmp/xdg-desktop-portal-atrium`.
fn is_trusted_portal_binary(canonical: &Path) -> bool {
    let name_matches = canonical
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            name == "xdg-desktop-portal-atrium" || name.starts_with("xdg-desktop-portal-atrium ")
        });
    if !name_matches {
        return false;
    }
    let Ok(meta) = fs::metadata(canonical) else {
        return false;
    };
    meta.is_file() && meta.uid() == 0 && (meta.mode() & 0o022) == 0
}

/// Policy controlling whether `NativeIpcServer` spawns `sigil-prompter` when
/// `GetApplicationSecret` arrives while the vault is locked.
#[derive(Clone, Debug)]
pub struct InteractiveUnlockConfig {
    /// When `false`, locked `GetApplicationSecret` calls fail closed
    /// immediately without spawning a GUI prompt.
    pub enabled: bool,
    /// Explicit path to the prompter executable. When `None`, the server
    /// resolves `SIGIL_PROMPTER`, a sibling `sigil-prompter`, then standard
    /// system bin directories.
    pub prompter_bin: Option<PathBuf>,
    /// Require `WAYLAND_DISPLAY` or `DISPLAY` before spawning a prompter.
    /// Defaults to `true` so SSH/headless sessions fail fast.
    pub require_display: bool,
    /// Maximum time to wait for the prompter process to unlock the vault.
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

/// Resolves the `sigil-prompter` executable: `$SIGIL_PROMPTER`, then a sibling
/// of the running binary, then `/usr/bin` and `/usr/local/bin`.
pub fn resolve_prompter_bin() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("SIGIL_PROMPTER") {
        if !env_path.is_empty() {
            let p = PathBuf::from(env_path);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let candidate = parent.join("sigil-prompter");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    for standard_path in ["/usr/bin/sigil-prompter", "/usr/local/bin/sigil-prompter"] {
        let p = PathBuf::from(standard_path);
        if p.is_file() {
            return Some(p);
        }
    }

    None
}

/// Monotonic ids correlating log records of one connection / unlock flight.
static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_FLIGHT_ID: AtomicU64 = AtomicU64::new(1);

/// Stable, secret-free name of a request for logs (never logs payloads).
fn request_kind(req: &IpcRequest) -> &'static str {
    match req {
        IpcRequest::GetApplicationSecret { .. } => "get_application_secret",
        IpcRequest::GetLockStatus => "get_lock_status",
        IpcRequest::Lock => "lock",
        IpcRequest::UnlockWithPassword { .. } => "unlock_with_password",
        IpcRequest::RotateSlotPassword { .. } => "rotate_slot_password",
        IpcRequest::RecoverAndSyncWithCurrentPassword { .. } => "recover_and_sync",
        IpcRequest::EnrollRecoveryKey { .. } => "enroll_recovery_key",
        IpcRequest::UnlockWithRecoveryKey { .. } => "unlock_with_recovery_key",
        IpcRequest::Ping => "ping",
    }
}

/// Stable, secret-free name of a response for logs.
fn response_kind(resp: &IpcResponse) -> &'static str {
    match resp {
        IpcResponse::Secret(_) => "secret",
        IpcResponse::LockStatus(_) => "lock_status",
        IpcResponse::Success => "success",
        IpcResponse::Locked => "locked",
        IpcResponse::Desynced => "desynced",
        IpcResponse::Cancelled => "cancelled",
        IpcResponse::AccessDenied(_) => "access_denied",
        IpcResponse::Error(_) => "error",
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum GraphicalDisplay {
    /// `WAYLAND_DISPLAY` is already present in this process's environment.
    Inherited,
    /// Discovered a live Wayland compositor socket in `$XDG_RUNTIME_DIR` when
    /// `sigil.service` was socket-activated before `graphical-session.target`.
    WaylandSocket(std::ffi::OsString),
}

fn resolve_graphical_display() -> Option<GraphicalDisplay> {
    if std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
    {
        return Some(GraphicalDisplay::Inherited);
    }
    sigil_vault::discover_live_wayland_socket().map(GraphicalDisplay::WaylandSocket)
}

/// Shared state for one active single-flight `sigil-prompter` session.
///
/// All concurrent callers waiting on the same locked vault share this flight:
/// - If the user unlocks, every waiter receives `Unlocked`.
/// - If the user dismisses/cancels, every waiter receives `Cancelled` once
///   (no cascading second prompt!).
/// - If one waiter disconnects (`Request.Close`), `waiters` decrements and the
///   prompter stays alive for remaining waiters; only when the *last* waiter
///   leaves (`waiters` reaches `0`) is `cancel_tx` signaled to terminate the
///   prompter immediately.
struct SharedFlight {
    waiters: AtomicUsize,
    done_rx: watch::Receiver<Option<UnlockOutcome>>,
    cancel_tx: watch::Sender<bool>,
}

/// RAII guard tracking one active waiter on a [`SharedFlight`].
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

/// Single-flight coordinator ensuring at most one interactive unlock prompt is
/// active at a time across concurrent native IPC callers.
struct UnlockCoordinator {
    socket_path: PathBuf,
    config: InteractiveUnlockConfig,
    flight: Arc<StdMutex<Option<Arc<SharedFlight>>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnlockOutcome {
    /// Vault is now unlocked.
    Unlocked,
    /// Interactive prompting was attempted and the user dismissed/cancelled or
    /// the prompt timed out without unlocking.
    Cancelled,
    /// Interactive prompting is disabled, headless, or no prompter binary is
    /// available; callers should receive the non-interactive lock/desync code.
    Unavailable,
}

impl UnlockCoordinator {
    fn new(socket_path: PathBuf, config: InteractiveUnlockConfig) -> Self {
        Self {
            socket_path,
            config,
            flight: Arc::new(StdMutex::new(None)),
        }
    }

    /// Join an existing interactive unlock flight or start a new one, racing
    /// completion against this caller's socket EOF (`Request.Close`).
    /// Returns `None` if this caller disconnected before completion.
    async fn wait_for_unlock(
        &self,
        service: &SigilService,
        stream: &UnixStream,
        peer: PeerCredentials,
    ) -> Option<UnlockOutcome> {
        if !self.config.enabled {
            return Some(UnlockOutcome::Unavailable);
        }
        let discovered_wayland = if self.config.require_display {
            match resolve_graphical_display() {
                Some(GraphicalDisplay::Inherited) => None,
                Some(GraphicalDisplay::WaylandSocket(sock)) => Some(sock),
                None => {
                    debug!(
                        "Native IPC interactive unlock skipped: no graphical display \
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
                "Native IPC interactive unlock unavailable: sigil-prompter binary not found \
                 in $SIGIL_PROMPTER, sibling directory, or standard bin paths"
            );
            return Some(UnlockOutcome::Unavailable);
        };

        let flight = self.join_or_start_flight(service.clone(), prompter_bin, discovered_wayland);
        let _guard = WaiterGuard {
            flight: Arc::clone(&flight),
        };
        let mut rx = flight.done_rx.clone();

        tokio::select! {
            outcome = wait_flight_result(&mut rx) => Some(outcome),
            _ = wait_for_peer_disconnect(stream) => {
                debug!(
                    "Peer pid {} disconnected while waiting for interactive unlock",
                    peer.pid
                );
                None
            }
        }
    }

    fn join_or_start_flight(
        &self,
        service: SigilService,
        prompter_bin: PathBuf,
        discovered_wayland: Option<std::ffi::OsString>,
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
        let flight_ref = Arc::clone(&flight);
        let socket_path = self.socket_path.clone();
        let timeout = self.config.timeout;
        let flight_id = NEXT_FLIGHT_ID.fetch_add(1, Ordering::Relaxed);
        let flight_span = tracing::info_span!("unlock.flight", flight = flight_id);

        tokio::spawn(
            async move {
                let started = Instant::now();
                let outcome = run_single_flight_prompter(
                    service,
                    socket_path,
                    prompter_bin,
                    discovered_wayland,
                    timeout,
                    cancel_rx,
                )
                .await;

                // Clear slot before broadcasting so any subsequent caller after
                // this batch starts a fresh flight cleanly.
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

async fn run_single_flight_prompter(
    service: SigilService,
    socket_path: PathBuf,
    prompter_bin: PathBuf,
    discovered_wayland: Option<std::ffi::OsString>,
    timeout: Duration,
    mut cancel_rx: watch::Receiver<bool>,
) -> UnlockOutcome {
    if !service.is_locked().await {
        return UnlockOutcome::Unlocked;
    }
    if *cancel_rx.borrow() {
        return UnlockOutcome::Cancelled;
    }

    info!(
        "Vault locked during GetApplicationSecret; spawning prompter {:?}",
        prompter_bin
    );
    let mut cmd = tokio::process::Command::new(&prompter_bin);
    // Bind the prompter explicitly to this daemon's socket so custom
    // `--socket-path` / isolated instances always receive the unlock frame.
    cmd.env("SIGIL_SOCKET_PATH", &socket_path);
    if let Some(ref wayland_display) = discovered_wayland {
        cmd.env("WAYLAND_DISPLAY", wayland_display);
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
    let mut reason = "timeout";

    while start.elapsed() < timeout {
        if *cancel_rx.borrow() {
            debug!("All interactive unlock waiters disconnected; terminating sigil-prompter");
            reason = "all_waiters_disconnected";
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
                reason = "prompter_exited";
                debug!(%status, unlocked, "sigil-prompter exited");
                break;
            }
            Ok(None) => {}
            Err(e) => {
                debug!("Failed to poll sigil-prompter exit status: {}", e);
                unlocked = !service.is_locked().await;
                reason = "prompter_wait_failed";
                break;
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            _ = cancel_rx.changed() => {}
        }
    }

    if !unlocked {
        let _ = child.kill().await;
        let _ = child.wait().await;
        // Final check in case unlock raced with timeout/exit (only if not cancelled).
        if !*cancel_rx.borrow() {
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
        waited_ms = start.elapsed().as_millis() as u64,
        "interactive unlock wait ended"
    );
    if unlocked {
        UnlockOutcome::Unlocked
    } else {
        UnlockOutcome::Cancelled
    }
}

fn get_systemd_listener() -> Option<UnixListener> {
    if let Ok(pid_str) = std::env::var("LISTEN_PID") {
        if let Ok(pid) = pid_str.parse::<u32>() {
            if pid != std::process::id() {
                return None;
            }
        }
    }
    if let Ok(fds_str) = std::env::var("LISTEN_FDS") {
        if let Ok(fds) = fds_str.parse::<usize>() {
            if fds >= 1 {
                // SD_LISTEN_FDS_START is 3
                let raw_fd = 3;
                unsafe {
                    use std::os::unix::io::FromRawFd;
                    let std_listener = std::os::unix::net::UnixListener::from_raw_fd(raw_fd);
                    std_listener.set_nonblocking(true).ok()?;
                    return UnixListener::from_std(std_listener).ok();
                }
            }
        }
    }
    None
}

struct ConnectionPolicy {
    portal_peer_policy: PortalPeerPolicy,
    frame_read_timeout: Duration,
    frame_write_timeout: Duration,
}

pub struct NativeIpcServer {
    socket_path: PathBuf,
    service: SigilService,
    interactive_unlock: InteractiveUnlockConfig,
    portal_peer_policy: PortalPeerPolicy,
    max_connections: usize,
    frame_read_timeout: Duration,
    frame_write_timeout: Duration,
}

impl NativeIpcServer {
    pub fn new(socket_path: PathBuf, service: SigilService) -> Self {
        Self {
            socket_path,
            service,
            interactive_unlock: InteractiveUnlockConfig::default(),
            portal_peer_policy: PortalPeerPolicy::AnySameUid,
            max_connections: MAX_CONCURRENT_CONNECTIONS,
            frame_read_timeout: DEFAULT_FRAME_READ_TIMEOUT,
            frame_write_timeout: DEFAULT_FRAME_WRITE_TIMEOUT,
        }
    }

    /// Enable or disable interactive `sigil-prompter` spawning when
    /// `GetApplicationSecret` is invoked while the vault is locked.
    pub fn with_interactive_unlock(mut self, enabled: bool) -> Self {
        self.interactive_unlock.enabled = enabled;
        self
    }

    /// Supply an explicit [`InteractiveUnlockConfig`] (prompter binary,
    /// display check, and timeout).
    pub fn with_interactive_unlock_config(mut self, config: InteractiveUnlockConfig) -> Self {
        self.interactive_unlock = config;
        self
    }

    /// Enforce a [`PortalPeerPolicy`] on `GetApplicationSecret` requests under
    /// [`PORTAL_SECRET_NAMESPACE`].
    pub fn with_portal_peer_policy(mut self, policy: PortalPeerPolicy) -> Self {
        self.portal_peer_policy = policy;
        self
    }

    /// Override the maximum number of concurrent accepted connections.
    pub fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = max_connections.max(1);
        self
    }

    /// Override per-frame read/write timeouts (primarily for tests).
    pub fn with_frame_timeouts(mut self, read: Duration, write: Duration) -> Self {
        self.frame_read_timeout = read;
        self.frame_write_timeout = write;
        self
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub async fn run(self) -> Result<()> {
        let listener = if let Some(l) = get_systemd_listener() {
            info!("Native IPC server adopting systemd socket activation on fd 3");
            l
        } else {
            if let Some(parent) = self.socket_path.parent() {
                if !parent.exists() {
                    fs::create_dir_all(parent)?;
                    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
                }
            }

            if self.socket_path.exists() {
                let _ = fs::remove_file(&self.socket_path);
            }

            let l = UnixListener::bind(&self.socket_path)?;
            fs::set_permissions(&self.socket_path, fs::Permissions::from_mode(0o600))?;
            info!(
                "Native IPC server listening on {}",
                self.socket_path.display()
            );
            l
        };

        let coordinator = Arc::new(UnlockCoordinator::new(
            self.socket_path.clone(),
            self.interactive_unlock,
        ));
        let policy = Arc::new(ConnectionPolicy {
            portal_peer_policy: self.portal_peer_policy,
            frame_read_timeout: self.frame_read_timeout,
            frame_write_timeout: self.frame_write_timeout,
        });
        let permits = Arc::new(Semaphore::new(self.max_connections));

        loop {
            match listener.accept().await {
                Ok((stream, _addr)) => {
                    let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                        warn!(
                            "Native IPC connection limit ({}) reached; refusing peer",
                            self.max_connections
                        );
                        // Non-blocking best-effort refusal directly into the
                        // kernel send buffer (MSG_DONTWAIT | MSG_NOSIGNAL) so a
                        // slow peer can never stall the accept() loop.
                        let resp = IpcResponse::Error("server connection limit reached".into());
                        let mut buf = Zeroizing::new([0u8; MAX_FRAME_SIZE]);
                        if let Ok(len) = encode_response_into(&resp, &mut buf) {
                            let _ = unsafe {
                                libc::send(
                                    stream.as_raw_fd(),
                                    buf.as_ptr().cast(),
                                    len,
                                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                                )
                            };
                        }
                        continue;
                    };
                    let service = self.service.clone();
                    let coordinator = Arc::clone(&coordinator);
                    let policy = Arc::clone(&policy);
                    let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
                    let span = tracing::debug_span!(
                        "ipc.conn",
                        conn = conn_id,
                        pid = tracing::field::Empty,
                        uid = tracing::field::Empty
                    );
                    tokio::spawn(
                        async move {
                            let _permit = permit;
                            let opened = Instant::now();
                            let result =
                                handle_connection(stream, service, coordinator, policy).await;
                            match result {
                                Ok(()) => debug!(
                                    elapsed_ms = opened.elapsed().as_millis() as u64,
                                    "connection closed"
                                ),
                                Err(e) => debug!(
                                    elapsed_ms = opened.elapsed().as_millis() as u64,
                                    error = %e,
                                    "connection closed with error"
                                ),
                            }
                        }
                        .instrument(span),
                    );
                }
                Err(e) => {
                    error!("Error accepting IPC connection: {}", e);
                }
            }
        }
    }
}

/// Non-destructively wait until the peer closes its write half (EOF) or
/// encounters a socket error, allowing in-flight interactive waits to abort
/// immediately when the caller cancels (`Request.Close`) without consuming any
/// pipelined request bytes.
///
/// Uses `stream.try_io(Interest::READABLE, ...)` around `MSG_PEEK` so Tokio
/// clears its edge-triggered readiness cache on `WouldBlock` instead of
/// busy-spinning in `stream.readable().await`.
async fn wait_for_peer_disconnect(stream: &UnixStream) {
    let mut spin = ReadinessSpinDetector::new();
    loop {
        if stream.readable().await.is_err() {
            return;
        }
        let peek_res = stream.try_io(tokio::io::Interest::READABLE, || {
            let mut byte = 0u8;
            let rc = unsafe {
                libc::recv(
                    stream.as_raw_fd(),
                    (&mut byte as *mut u8).cast(),
                    1,
                    libc::MSG_PEEK | libc::MSG_DONTWAIT,
                )
            };
            if rc < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(rc as usize)
            }
        });
        match peek_res {
            Ok(0) => return,
            Ok(_) => {
                // Peer has pipelined data waiting in the kernel buffer
                // (preserved untouched by MSG_PEEK); re-check periodically
                // without spinning.
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(ref e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                if spin.record_spurious_wakeup() {
                    // Defence in depth: never let a stale readiness cache turn
                    // this watcher into a 100%-CPU loop that also starves the
                    // runtime's timers (postmortem 2026-11-27).
                    tokio::time::sleep(ReadinessSpinDetector::BACKOFF).await;
                }
                continue;
            }
            Err(_) => return,
        }
    }
}

/// Detects a readiness loop that wakes without making progress.
///
/// `readable().await` followed by `WouldBlock` is normal *occasionally*
/// (spurious wakeups). Hundreds of them within a second mean Tokio's readiness
/// cache is not being cleared, which is a busy-spin. The detector logs it once
/// per connection at `warn` (with the wakeup rate) and asks the caller to back
/// off so the worker returns to the scheduler.
struct ReadinessSpinDetector {
    window_start: Instant,
    wakeups_in_window: u32,
    total_wakeups: u64,
    warned: bool,
}

impl ReadinessSpinDetector {
    const WINDOW: Duration = Duration::from_secs(1);
    const THRESHOLD: u32 = 256;
    const BACKOFF: Duration = Duration::from_millis(10);

    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            wakeups_in_window: 0,
            total_wakeups: 0,
            warned: false,
        }
    }

    /// Record one wakeup that found nothing to read. Returns `true` when the
    /// caller should back off before polling again.
    fn record_spurious_wakeup(&mut self) -> bool {
        self.total_wakeups += 1;
        if self.window_start.elapsed() > Self::WINDOW {
            self.window_start = Instant::now();
            self.wakeups_in_window = 0;
        }
        self.wakeups_in_window += 1;
        trace!(
            total = self.total_wakeups,
            "peer-disconnect watcher woke without data"
        );
        if self.wakeups_in_window < Self::THRESHOLD {
            return false;
        }
        if !self.warned {
            self.warned = true;
            warn!(
                wakeups = self.wakeups_in_window,
                window_ms = Self::WINDOW.as_millis() as u64,
                "readiness spin detected in peer-disconnect watcher; backing off \
                 (Tokio readiness is not being cleared, this is a bug)"
            );
        }
        true
    }
}

struct SecretQuery {
    namespace: String,
    subject: String,
    purpose: String,
}

async fn handle_get_application_secret(
    stream: &UnixStream,
    peer: PeerCredentials,
    policy: &ConnectionPolicy,
    service: &SigilService,
    coordinator: &UnlockCoordinator,
    query: SecretQuery,
) -> Option<IpcResponse> {
    if let Err(reason) = policy.portal_peer_policy.authorize(&query.namespace, peer) {
        warn!("Native IPC AccessDenied: {}", reason);
        return Some(IpcResponse::AccessDenied(reason));
    }

    let ns = Namespace::new(query.namespace);
    let subj = Subject::new(query.subject);
    let purp = Purpose::new(query.purpose);

    match service.derive_app_secret(&ns, &subj, &purp).await {
        Ok(secret) => return Some(IpcResponse::Secret(secret)),
        Err(SigilError::Locked) => {}
        Err(e) => return Some(IpcResponse::Error(e.to_string())),
    }

    // A desynchronized vault cannot be unlocked by `sigil-prompter`'s normal
    // password flow (`sigil recover` is required); report `Desynced` directly
    // rather than trapping the user in an unwinnable prompt and masking the
    // error as `Cancelled`.
    if service.lock_state().await == LockState::Desynced {
        return Some(IpcResponse::Desynced);
    }

    let outcome = coordinator.wait_for_unlock(service, stream, peer).await?;

    Some(match outcome {
        UnlockOutcome::Unlocked => match service.derive_app_secret(&ns, &subj, &purp).await {
            Ok(secret) => IpcResponse::Secret(secret),
            Err(SigilError::Locked) => locked_or_desynced_response(service).await,
            Err(e) => IpcResponse::Error(e.to_string()),
        },
        UnlockOutcome::Cancelled => {
            if service.lock_state().await == LockState::Desynced {
                IpcResponse::Desynced
            } else {
                IpcResponse::Cancelled
            }
        }
        UnlockOutcome::Unavailable => locked_or_desynced_response(service).await,
    })
}

async fn locked_or_desynced_response(service: &SigilService) -> IpcResponse {
    if service.lock_state().await == LockState::Desynced {
        IpcResponse::Desynced
    } else {
        IpcResponse::Locked
    }
}

async fn handle_connection(
    mut stream: UnixStream,
    service: SigilService,
    coordinator: Arc<UnlockCoordinator>,
    policy: Arc<ConnectionPolicy>,
) -> Result<()> {
    let peer = match check_peer_credentials(&stream) {
        Ok(creds) => {
            let span = tracing::Span::current();
            span.record("pid", creds.pid);
            span.record("uid", creds.uid);
            debug!("connection accepted");
            creds
        }
        Err(e) => {
            warn!(error = %e, "rejecting IPC peer: credential check failed");
            let resp = IpcResponse::AccessDenied(e.to_string());
            let _ = tokio::time::timeout(
                policy.frame_write_timeout,
                write_response(&mut stream, &resp),
            )
            .await;
            return Err(SigilError::AccessDenied(e.to_string()));
        }
    };

    loop {
        let req = match tokio::time::timeout(policy.frame_read_timeout, read_request(&mut stream))
            .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(sigil_ipc::IpcError::Io(ref e)))
                if e.kind() == std::io::ErrorKind::UnexpectedEof =>
            {
                break;
            }
            Ok(Err(e)) => return Err(SigilError::InvalidRequest(e.to_string())),
            Err(_) => {
                debug!("Closing idle/slow IPC connection from pid {}", peer.pid);
                break;
            }
        };

        let kind = request_kind(&req);
        let started = Instant::now();
        debug!(request = kind, "request received");

        let resp = match req {
            IpcRequest::Ping => IpcResponse::Success,
            IpcRequest::GetLockStatus => {
                let status = service.lock_state().await;
                IpcResponse::LockStatus(status)
            }
            IpcRequest::Lock => match service.lock().await {
                Ok(_) => IpcResponse::Success,
                Err(e) => IpcResponse::Error(e.to_string()),
            },
            IpcRequest::UnlockWithPassword { password } => {
                match service.unlock_with_password(password.as_str()).await {
                    Ok(_) => IpcResponse::Success,
                    Err(SigilError::AuthenticationRequired(ref msg))
                        if msg.contains("desynchronized") =>
                    {
                        IpcResponse::Desynced
                    }
                    Err(e) => IpcResponse::Error(e.to_string()),
                }
            }
            IpcRequest::RotateSlotPassword {
                old_password,
                new_password,
            } => match service
                .rotate_password(old_password.as_str(), new_password.as_str())
                .await
            {
                Ok(_) => IpcResponse::Success,
                Err(e) => IpcResponse::Error(e.to_string()),
            },
            IpcRequest::RecoverAndSyncWithCurrentPassword {
                recovery_secret,
                new_system_password,
            } => match service
                .recover_and_sync(recovery_secret.as_str(), new_system_password.as_str())
                .await
            {
                Ok(_) => IpcResponse::Success,
                Err(e) => IpcResponse::Error(e.to_string()),
            },
            IpcRequest::EnrollRecoveryKey { recovery_key } => {
                match service.enroll_recovery_key(recovery_key.as_str()).await {
                    Ok(_) => IpcResponse::Success,
                    Err(SigilError::Locked) => IpcResponse::Locked,
                    Err(e) => IpcResponse::Error(e.to_string()),
                }
            }
            IpcRequest::UnlockWithRecoveryKey { recovery_key } => {
                match service
                    .unlock_with_recovery_key(recovery_key.as_str())
                    .await
                {
                    Ok(_) => IpcResponse::Success,
                    Err(e) => IpcResponse::Error(e.to_string()),
                }
            }
            IpcRequest::GetApplicationSecret {
                namespace,
                subject,
                purpose,
            } => {
                let Some(resp) = handle_get_application_secret(
                    &stream,
                    peer,
                    &policy,
                    &service,
                    &coordinator,
                    SecretQuery {
                        namespace,
                        subject,
                        purpose,
                    },
                )
                .await
                else {
                    break;
                };
                resp
            }
        };

        debug!(
            request = kind,
            response = response_kind(&resp),
            elapsed_ms = started.elapsed().as_millis() as u64,
            "request handled"
        );

        if tokio::time::timeout(
            policy.frame_write_timeout,
            write_response(&mut stream, &resp),
        )
        .await
        .is_err()
        {
            debug!("Timed out writing response to pid {}", peer.pid);
            break;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigil_ipc::{read_response, write_request, IpcRequest, IpcResponse};
    use sigil_vault::{FileVaultStore, LockState, SigilService};
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixStream;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Hard per-test ceiling enforced from an OS thread. Every test here
    /// finishes in well under a second; anything near this budget is a hang.
    const WATCHDOG_BUDGET: Duration = Duration::from_secs(20);

    fn unique_temp_dir(label: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sigil_ipc_server_{label}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    async fn wait_for_socket(sock_path: &Path) {
        for _ in 0..100 {
            if sock_path.exists() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("socket {} never appeared", sock_path.display());
    }

    fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_native_ipc_server_flow() {
        let _watchdog =
            sigil_test_support::Watchdog::arm("test_native_ipc_server_flow", WATCHDOG_BUDGET);
        sigil_test_support::log::init();
        let temp_dir = unique_temp_dir("flow");
        let sock_path = temp_dir.join("native.sock");
        let store = FileVaultStore::new(temp_dir.clone());
        store.initialize_with_password("test-pass").unwrap();
        let service = SigilService::new(store.clone());
        service.unlock_with_password("test-pass").await.unwrap();

        let server = NativeIpcServer::new(sock_path.clone(), service.clone());
        tokio::spawn(async move {
            let _ = server.run().await;
        });
        wait_for_socket(&sock_path).await;

        let mut stream = UnixStream::connect(&sock_path).await.unwrap();

        // Ping
        write_request(&mut stream, &IpcRequest::Ping).await.unwrap();
        let resp = read_response(&mut stream).await.unwrap();
        assert!(matches!(resp, IpcResponse::Success));

        // GetLockStatus
        write_request(&mut stream, &IpcRequest::GetLockStatus)
            .await
            .unwrap();
        let resp = read_response(&mut stream).await.unwrap();
        assert!(matches!(resp, IpcResponse::LockStatus(LockState::Unlocked)));

        // GetApplicationSecret
        write_request(
            &mut stream,
            &IpcRequest::GetApplicationSecret {
                namespace: PORTAL_SECRET_NAMESPACE.into(),
                subject: "org.mozilla.Firefox".into(),
                purpose: "master-secret".into(),
            },
        )
        .await
        .unwrap();
        let resp = read_response(&mut stream).await.unwrap();
        assert!(matches!(resp, IpcResponse::Secret(_)));

        // Lock
        write_request(&mut stream, &IpcRequest::Lock).await.unwrap();
        let resp = read_response(&mut stream).await.unwrap();
        assert!(matches!(resp, IpcResponse::Success));

        // GetLockStatus -> Locked
        write_request(&mut stream, &IpcRequest::GetLockStatus)
            .await
            .unwrap();
        let resp = read_response(&mut stream).await.unwrap();
        assert!(matches!(resp, IpcResponse::LockStatus(LockState::Locked)));

        // Desynced vault reports IpcResponse::Desynced on GetApplicationSecret
        store.mark_desynced(true).unwrap();
        write_request(
            &mut stream,
            &IpcRequest::GetApplicationSecret {
                namespace: PORTAL_SECRET_NAMESPACE.into(),
                subject: "org.mozilla.Firefox".into(),
                purpose: "master-secret".into(),
            },
        )
        .await
        .unwrap();
        let resp = read_response(&mut stream).await.unwrap();
        assert!(matches!(resp, IpcResponse::Desynced));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_portal_peer_policy_denies_unauthorized_and_admits_allowlisted_exe() {
        let _watchdog = sigil_test_support::Watchdog::arm(
            "test_portal_peer_policy_denies_unauthorized_and_admits_allowlisted_exe",
            WATCHDOG_BUDGET,
        );
        sigil_test_support::log::init();
        let temp_dir = unique_temp_dir("peer_policy");
        let sock_deny = temp_dir.join("deny.sock");
        let sock_allow = temp_dir.join("allow.sock");
        let store = FileVaultStore::new(temp_dir.clone());
        store.initialize_with_password("test-pass").unwrap();
        let service = SigilService::new(store);
        service.unlock_with_password("test-pass").await.unwrap();

        // Server 1: empty allowlist -> denies this test executable for portal namespace,
        // while still allowing Ping and non-portal namespaces.
        let srv_deny = NativeIpcServer::new(sock_deny.clone(), service.clone())
            .with_portal_peer_policy(PortalPeerPolicy::ExecutableAllowlist(vec![PathBuf::from(
                "/usr/libexec/xdg-desktop-portal-atrium",
            )]));
        tokio::spawn(async move {
            let _ = srv_deny.run().await;
        });
        wait_for_socket(&sock_deny).await;

        let mut stream = UnixStream::connect(&sock_deny).await.unwrap();
        write_request(&mut stream, &IpcRequest::Ping).await.unwrap();
        assert!(matches!(
            read_response(&mut stream).await.unwrap(),
            IpcResponse::Success
        ));
        write_request(
            &mut stream,
            &IpcRequest::GetApplicationSecret {
                namespace: PORTAL_SECRET_NAMESPACE.into(),
                subject: "org.mozilla.Firefox".into(),
                purpose: "master-secret".into(),
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(
                read_response(&mut stream).await.unwrap(),
                IpcResponse::AccessDenied(_)
            ),
            "non-portal peer must be denied access to atrium.portal.Secret/v1"
        );

        // Server 2: allowlists current_exe() -> admits portal namespace.
        let me = std::env::current_exe().unwrap();
        let srv_allow = NativeIpcServer::new(sock_allow.clone(), service)
            .with_portal_peer_policy(PortalPeerPolicy::ExecutableAllowlist(vec![me]));
        tokio::spawn(async move {
            let _ = srv_allow.run().await;
        });
        wait_for_socket(&sock_allow).await;

        let mut stream = UnixStream::connect(&sock_allow).await.unwrap();
        write_request(
            &mut stream,
            &IpcRequest::GetApplicationSecret {
                namespace: PORTAL_SECRET_NAMESPACE.into(),
                subject: "org.mozilla.Firefox".into(),
                purpose: "master-secret".into(),
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_response(&mut stream).await.unwrap(),
            IpcResponse::Secret(_)
        ));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_connection_limit_and_slow_frame_timeout_defense() {
        let _watchdog = sigil_test_support::Watchdog::arm(
            "test_connection_limit_and_slow_frame_timeout_defense",
            WATCHDOG_BUDGET,
        );
        sigil_test_support::log::init();
        let temp_dir = unique_temp_dir("dos_defense");
        let sock_path = temp_dir.join("native.sock");
        let store = FileVaultStore::new(temp_dir.clone());
        let service = SigilService::new(store);

        let server = NativeIpcServer::new(sock_path.clone(), service)
            .with_max_connections(1)
            .with_frame_timeouts(Duration::from_millis(150), Duration::from_millis(150));
        tokio::spawn(async move {
            let _ = server.run().await;
        });
        wait_for_socket(&sock_path).await;

        // Hold slot 1 with a partial header (slow-loris peer).
        let mut slow = UnixStream::connect(&sock_path).await.unwrap();
        slow.write_all(b"SI").await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Second connection hits the 1-connection cap immediately.
        let mut excess = UnixStream::connect(&sock_path).await.unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(2), read_response(&mut excess))
            .await
            .expect("refusal must arrive immediately")
            .unwrap();
        assert!(matches!(resp, IpcResponse::Error(ref msg) if msg.contains("limit")));

        // After the 150ms frame read timeout, the slow peer is evicted and a
        // new healthy client succeeds.
        tokio::time::sleep(Duration::from_millis(220)).await;
        let mut healthy = UnixStream::connect(&sock_path).await.unwrap();
        write_request(&mut healthy, &IpcRequest::Ping)
            .await
            .unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(2), read_response(&mut healthy))
            .await
            .expect("healthy client must succeed after slow peer eviction")
            .unwrap();
        assert!(matches!(resp, IpcResponse::Success));

        drop(slow);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_interactive_unlock_cancelled_when_prompter_exits_locked() {
        let _watchdog = sigil_test_support::Watchdog::arm(
            "test_interactive_unlock_cancelled_when_prompter_exits_locked",
            WATCHDOG_BUDGET,
        );
        sigil_test_support::log::init();
        let temp_dir = unique_temp_dir("cancel");
        let sock_path = temp_dir.join("native.sock");
        let store = FileVaultStore::new(temp_dir.clone());
        store.initialize_with_password("test-pass").unwrap();
        let service = SigilService::new(store);

        let fake_prompter = write_script(&temp_dir, "cancel-prompter.sh", "#!/bin/sh\nexit 0\n");
        let server = NativeIpcServer::new(sock_path.clone(), service)
            .with_interactive_unlock_config(InteractiveUnlockConfig {
                enabled: true,
                prompter_bin: Some(fake_prompter),
                require_display: false,
                timeout: Duration::from_secs(5),
            });
        tokio::spawn(async move {
            let _ = server.run().await;
        });
        wait_for_socket(&sock_path).await;

        let mut stream = UnixStream::connect(&sock_path).await.unwrap();
        write_request(
            &mut stream,
            &IpcRequest::GetApplicationSecret {
                namespace: PORTAL_SECRET_NAMESPACE.into(),
                subject: "org.mozilla.Firefox".into(),
                purpose: "master-secret".into(),
            },
        )
        .await
        .unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), read_response(&mut stream))
            .await
            .expect("must not time out")
            .unwrap();
        assert!(
            matches!(resp, IpcResponse::Cancelled),
            "dismissed prompter must report Cancelled, got {resp:?}"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_interactive_unlock_succeeds_and_deduplicates_concurrent_callers() {
        let _watchdog = sigil_test_support::Watchdog::arm(
            "test_interactive_unlock_succeeds_and_deduplicates_concurrent_callers",
            WATCHDOG_BUDGET,
        );
        sigil_test_support::log::init();
        let temp_dir = unique_temp_dir("unlock_singleflight");
        let sock_path = temp_dir.join("native.sock");
        let spawn_log = temp_dir.join("spawns.log");
        let store = FileVaultStore::new(temp_dir.clone());
        store.initialize_with_password("test-pass").unwrap();
        let service = SigilService::new(store);

        // Script records each spawn and waits briefly while the test harness
        // simulates the user submitting the password via SIGIL_SOCKET_PATH.
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$SIGIL_SOCKET_PATH\" >> '{}'\nexec sleep 2\n",
            spawn_log.display()
        );
        let fake_prompter = write_script(&temp_dir, "unlock-prompter.sh", &script);

        let server = NativeIpcServer::new(sock_path.clone(), service.clone())
            .with_interactive_unlock_config(InteractiveUnlockConfig {
                enabled: true,
                prompter_bin: Some(fake_prompter),
                require_display: false,
                timeout: Duration::from_secs(5),
            });
        tokio::spawn(async move {
            let _ = server.run().await;
        });
        wait_for_socket(&sock_path).await;

        // Fire two concurrent GetApplicationSecret requests while locked.
        let s1 = sock_path.clone();
        let req1 = tokio::spawn(async move {
            let mut stream = UnixStream::connect(&s1).await.unwrap();
            write_request(
                &mut stream,
                &IpcRequest::GetApplicationSecret {
                    namespace: PORTAL_SECRET_NAMESPACE.into(),
                    subject: "org.app.One".into(),
                    purpose: "master-secret".into(),
                },
            )
            .await
            .unwrap();
            read_response(&mut stream).await.unwrap()
        });
        let s2 = sock_path.clone();
        let req2 = tokio::spawn(async move {
            let mut stream = UnixStream::connect(&s2).await.unwrap();
            write_request(
                &mut stream,
                &IpcRequest::GetApplicationSecret {
                    namespace: PORTAL_SECRET_NAMESPACE.into(),
                    subject: "org.app.Two".into(),
                    purpose: "master-secret".into(),
                },
            )
            .await
            .unwrap();
            read_response(&mut stream).await.unwrap()
        });

        // Wait until the prompter has spawned once, then unlock via native IPC
        // just as `sigil-prompter` does over `SIGIL_SOCKET_PATH`.
        for _ in 0..100 {
            if spawn_log.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(spawn_log.exists(), "prompter must have been spawned");
        let client = sigil_client::SigilClient::new(&sock_path);
        client.unlock_with_password("test-pass").await.unwrap();

        let (r1, r2) = tokio::time::timeout(Duration::from_secs(5), async {
            (req1.await.unwrap(), req2.await.unwrap())
        })
        .await
        .expect("both concurrent callers must complete promptly");

        let sec1 = match r1 {
            IpcResponse::Secret(s) => s,
            other => panic!("caller 1 expected Secret, got {other:?}"),
        };
        let sec2 = match r2 {
            IpcResponse::Secret(s) => s,
            other => panic!("caller 2 expected Secret, got {other:?}"),
        };
        assert_eq!(sec1.len(), 32);
        assert_eq!(sec2.len(), 32);
        assert_ne!(sec1.as_slice(), sec2.as_slice());

        // Single-flight guarantee: prompter was spawned exactly once and
        // received the exact SIGIL_SOCKET_PATH of this server.
        let recorded = std::fs::read_to_string(&spawn_log).unwrap();
        let lines: Vec<&str> = recorded.lines().collect();
        assert_eq!(lines, vec![sock_path.to_str().unwrap()]);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_peer_disconnect_cancels_unlock_and_kills_prompter() {
        let _watchdog = sigil_test_support::Watchdog::arm(
            "test_peer_disconnect_cancels_unlock_and_kills_prompter",
            WATCHDOG_BUDGET,
        );
        sigil_test_support::log::init();
        let temp_dir = unique_temp_dir("disconnect_kills_prompter");
        let sock_path = temp_dir.join("native.sock");
        let pid_file = temp_dir.join("prompter.pid");
        let store = FileVaultStore::new(temp_dir.clone());
        store.initialize_with_password("test-pass").unwrap();
        let service = SigilService::new(store);

        let script = format!(
            "#!/bin/sh\nprintf '%d' \"$$\" > '{}'\nexec sleep 30\n",
            pid_file.display()
        );
        let fake_prompter = write_script(&temp_dir, "hang-prompter.sh", &script);

        let server = NativeIpcServer::new(sock_path.clone(), service)
            .with_interactive_unlock_config(InteractiveUnlockConfig {
                enabled: true,
                prompter_bin: Some(fake_prompter),
                require_display: false,
                timeout: Duration::from_secs(30),
            });
        tokio::spawn(async move {
            let _ = server.run().await;
        });
        wait_for_socket(&sock_path).await;

        let mut stream = UnixStream::connect(&sock_path).await.unwrap();
        write_request(
            &mut stream,
            &IpcRequest::GetApplicationSecret {
                namespace: PORTAL_SECRET_NAMESPACE.into(),
                subject: "org.app.Cancel".into(),
                purpose: "master-secret".into(),
            },
        )
        .await
        .unwrap();

        // Wait until the prompter has spawned and recorded its PID.
        let mut prompter_pid: Option<i32> = None;
        for _ in 0..100 {
            if let Ok(content) = std::fs::read_to_string(&pid_file) {
                if let Ok(pid) = content.trim().parse::<i32>() {
                    prompter_pid = Some(pid);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let pid = prompter_pid.expect("prompter must have started");

        // Disconnect the client (simulating Portal Request.Close).
        drop(stream);

        // Verify the prompter process is killed promptly via kill_on_drop(true).
        let mut dead = false;
        for _ in 0..100 {
            let alive = unsafe { libc::kill(pid, 0) } == 0;
            if !alive {
                dead = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            dead,
            "prompter pid {pid} must be killed when client disconnects"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_desynced_vault_returns_desynced_without_spawning_prompter() {
        let _watchdog = sigil_test_support::Watchdog::arm(
            "test_desynced_vault_returns_desynced_without_spawning_prompter",
            WATCHDOG_BUDGET,
        );
        sigil_test_support::log::init();
        let temp_dir = unique_temp_dir("desynced_no_prompt");
        let sock_path = temp_dir.join("native.sock");
        let marker = temp_dir.join("should-not-exist");
        let store = FileVaultStore::new(temp_dir.clone());
        store.initialize_with_password("test-pass").unwrap();
        store.mark_desynced(true).unwrap();
        let service = SigilService::new(store);

        let script = format!("#!/bin/sh\ntouch '{}'\n", marker.display());
        let fake_prompter = write_script(&temp_dir, "desync-prompter.sh", &script);

        let server = NativeIpcServer::new(sock_path.clone(), service)
            .with_interactive_unlock_config(InteractiveUnlockConfig {
                enabled: true,
                prompter_bin: Some(fake_prompter),
                require_display: false,
                timeout: Duration::from_secs(5),
            });
        tokio::spawn(async move {
            let _ = server.run().await;
        });
        wait_for_socket(&sock_path).await;

        let mut stream = UnixStream::connect(&sock_path).await.unwrap();
        write_request(
            &mut stream,
            &IpcRequest::GetApplicationSecret {
                namespace: PORTAL_SECRET_NAMESPACE.into(),
                subject: "org.app.Desync".into(),
                purpose: "master-secret".into(),
            },
        )
        .await
        .unwrap();
        let resp = read_response(&mut stream).await.unwrap();
        assert!(
            matches!(resp, IpcResponse::Desynced),
            "desynced vault must return Desynced, got {resp:?}"
        );
        assert!(
            !marker.exists(),
            "prompter must not be spawned for a desynced vault"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_user_owned_spoofed_portal_binary_is_rejected() {
        let temp_dir = unique_temp_dir("spoof_portal");
        let spoof = write_script(&temp_dir, "xdg-desktop-portal-atrium", "#!/bin/sh\n");
        // Unless tests are running as root, a user-owned binary in /tmp must be
        // rejected even when named `xdg-desktop-portal-atrium`.
        if unsafe { libc::geteuid() } != 0 {
            assert!(
                !is_trusted_portal_binary(&spoof),
                "user-owned binary named xdg-desktop-portal-atrium must not be trusted"
            );
        }
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_concurrent_callers_share_single_cancel_without_reprompting() {
        let _watchdog = sigil_test_support::Watchdog::arm(
            "test_concurrent_callers_share_single_cancel_without_reprompting",
            WATCHDOG_BUDGET,
        );
        sigil_test_support::log::init();
        let temp_dir = unique_temp_dir("shared_cancel");
        let sock_path = temp_dir.join("native.sock");
        let spawn_log = temp_dir.join("spawns.log");
        let store = FileVaultStore::new(temp_dir.clone());
        store.initialize_with_password("test-pass").unwrap();
        let service = SigilService::new(store);

        // Prompter records spawn, pauses briefly so both callers join the same
        // flight, then exits without unlocking (user clicked Cancel).
        let script = format!(
            "#!/bin/sh\nprintf 'spawn\\n' >> '{}'\nsleep 0.25\nexit 0\n",
            spawn_log.display()
        );
        let fake_prompter = write_script(&temp_dir, "shared-cancel.sh", &script);

        let server = NativeIpcServer::new(sock_path.clone(), service)
            .with_interactive_unlock_config(InteractiveUnlockConfig {
                enabled: true,
                prompter_bin: Some(fake_prompter),
                require_display: false,
                timeout: Duration::from_secs(5),
            });
        tokio::spawn(async move {
            let _ = server.run().await;
        });
        wait_for_socket(&sock_path).await;

        let s1 = sock_path.clone();
        let c1 = tokio::spawn(async move {
            let mut stream = UnixStream::connect(&s1).await.unwrap();
            write_request(
                &mut stream,
                &IpcRequest::GetApplicationSecret {
                    namespace: PORTAL_SECRET_NAMESPACE.into(),
                    subject: "org.app.A".into(),
                    purpose: "master-secret".into(),
                },
            )
            .await
            .unwrap();
            read_response(&mut stream).await.unwrap()
        });
        let s2 = sock_path.clone();
        let c2 = tokio::spawn(async move {
            let mut stream = UnixStream::connect(&s2).await.unwrap();
            write_request(
                &mut stream,
                &IpcRequest::GetApplicationSecret {
                    namespace: PORTAL_SECRET_NAMESPACE.into(),
                    subject: "org.app.B".into(),
                    purpose: "master-secret".into(),
                },
            )
            .await
            .unwrap();
            read_response(&mut stream).await.unwrap()
        });

        let (r1, r2) = tokio::time::timeout(Duration::from_secs(5), async {
            (c1.await.unwrap(), c2.await.unwrap())
        })
        .await
        .expect("both callers must finish");
        assert!(matches!(r1, IpcResponse::Cancelled));
        assert!(matches!(r2, IpcResponse::Cancelled));

        let spawns = std::fs::read_to_string(&spawn_log).unwrap();
        assert_eq!(
            spawns.lines().count(),
            1,
            "user cancel must fail both concurrent callers without spawning a second prompt"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_one_peer_disconnecting_does_not_kill_shared_prompter_for_other_peer() {
        let _watchdog = sigil_test_support::Watchdog::arm(
            "test_one_peer_disconnecting_does_not_kill_shared_prompter_for_other_peer",
            WATCHDOG_BUDGET,
        );
        sigil_test_support::log::init();
        let temp_dir = unique_temp_dir("partial_disconnect");
        let sock_path = temp_dir.join("native.sock");
        let pid_file = temp_dir.join("prompter.pid");
        let store = FileVaultStore::new(temp_dir.clone());
        store.initialize_with_password("test-pass").unwrap();
        let service = SigilService::new(store);

        let script = format!(
            "#!/bin/sh\nprintf '%d' \"$$\" > '{}'\nexec sleep 10\n",
            pid_file.display()
        );
        let fake_prompter = write_script(&temp_dir, "shared-prompter.sh", &script);

        let server = NativeIpcServer::new(sock_path.clone(), service)
            .with_interactive_unlock_config(InteractiveUnlockConfig {
                enabled: true,
                prompter_bin: Some(fake_prompter),
                require_display: false,
                timeout: Duration::from_secs(10),
            });
        tokio::spawn(async move {
            let _ = server.run().await;
        });
        wait_for_socket(&sock_path).await;

        // Caller A connects and triggers the shared flight.
        let mut stream_a = UnixStream::connect(&sock_path).await.unwrap();
        write_request(
            &mut stream_a,
            &IpcRequest::GetApplicationSecret {
                namespace: PORTAL_SECRET_NAMESPACE.into(),
                subject: "org.app.A".into(),
                purpose: "master-secret".into(),
            },
        )
        .await
        .unwrap();

        // Wait for prompter PID to appear.
        let mut prompter_pid = None;
        for _ in 0..100 {
            if let Ok(text) = std::fs::read_to_string(&pid_file) {
                if let Ok(pid) = text.trim().parse::<i32>() {
                    prompter_pid = Some(pid);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let pid = prompter_pid.expect("prompter must have spawned");

        // Caller B joins the same flight.
        let s_b = sock_path.clone();
        let caller_b = tokio::spawn(async move {
            let mut stream_b = UnixStream::connect(&s_b).await.unwrap();
            write_request(
                &mut stream_b,
                &IpcRequest::GetApplicationSecret {
                    namespace: PORTAL_SECRET_NAMESPACE.into(),
                    subject: "org.app.B".into(),
                    purpose: "master-secret".into(),
                },
            )
            .await
            .unwrap();
            read_response(&mut stream_b).await.unwrap()
        });
        // Give Caller B a brief moment to register as waiter #2.
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Caller A disconnects (Request.Close), while Caller B is still waiting.
        drop(stream_a);
        tokio::time::sleep(Duration::from_millis(120)).await;

        // The shared prompter must STILL be alive for Caller B!
        assert_eq!(
            unsafe { libc::kill(pid, 0) },
            0,
            "disconnecting one waiter must NOT kill the prompter while another waiter remains"
        );

        // Now unlock the vault -> Caller B succeeds.
        sigil_client::SigilClient::new(&sock_path)
            .unlock_with_password("test-pass")
            .await
            .unwrap();
        let resp_b = tokio::time::timeout(Duration::from_secs(5), caller_b)
            .await
            .expect("caller B must complete")
            .unwrap();
        assert!(matches!(resp_b, IpcResponse::Secret(ref s) if s.len() == 32));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_pipelined_second_request_survives_interactive_unlock() {
        let _watchdog = sigil_test_support::Watchdog::arm(
            "test_pipelined_second_request_survives_interactive_unlock",
            WATCHDOG_BUDGET,
        );
        sigil_test_support::log::init();
        let temp_dir = unique_temp_dir("pipelined_peek");
        let sock_path = temp_dir.join("native.sock");
        let pid_file = temp_dir.join("prompter.pid");
        let store = FileVaultStore::new(temp_dir.clone());
        store.initialize_with_password("test-pass").unwrap();
        let service = SigilService::new(store);

        let script = format!(
            "#!/bin/sh\nprintf '%d' \"$$\" > '{}'\nexec sleep 10\n",
            pid_file.display()
        );
        let fake_prompter = write_script(&temp_dir, "peek-prompter.sh", &script);

        let server = NativeIpcServer::new(sock_path.clone(), service)
            .with_interactive_unlock_config(InteractiveUnlockConfig {
                enabled: true,
                prompter_bin: Some(fake_prompter),
                require_display: false,
                timeout: Duration::from_secs(10),
            });
        tokio::spawn(async move {
            let _ = server.run().await;
        });
        wait_for_socket(&sock_path).await;

        let mut stream = UnixStream::connect(&sock_path).await.unwrap();
        write_request(
            &mut stream,
            &IpcRequest::GetApplicationSecret {
                namespace: PORTAL_SECRET_NAMESPACE.into(),
                subject: "org.app.Pipe".into(),
                purpose: "master-secret".into(),
            },
        )
        .await
        .unwrap();
        // Immediately pipeline a Ping on the same stream while unlock is waiting.
        write_request(&mut stream, &IpcRequest::Ping).await.unwrap();

        for _ in 0..100 {
            if pid_file.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(pid_file.exists());
        tokio::time::sleep(Duration::from_millis(80)).await;

        sigil_client::SigilClient::new(&sock_path)
            .unlock_with_password("test-pass")
            .await
            .unwrap();

        let r1 = tokio::time::timeout(Duration::from_secs(5), read_response(&mut stream))
            .await
            .expect("first response")
            .unwrap();
        assert!(matches!(r1, IpcResponse::Secret(ref s) if s.len() == 32));

        let r2 = tokio::time::timeout(Duration::from_secs(5), read_response(&mut stream))
            .await
            .expect("pipelined Ping response must remain intact (MSG_PEEK)")
            .unwrap();
        assert!(matches!(r2, IpcResponse::Success));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    // ----- wait_for_peer_disconnect ---------------------------------------

    /// Run `wait_for_peer_disconnect` on a dedicated thread with its own
    /// current-thread runtime, after leaving Tokio's readiness cache *set*
    /// (the client sends a frame and the server reads exactly that frame).
    ///
    /// Returns `(returned_early, cpu_utilization)` or `None` if the thread
    /// never reported back, which means the watcher starved its runtime.
    fn run_watcher_with_stale_readiness(
        window: Duration,
        close_peer_after: Option<Duration>,
    ) -> Option<(bool, f64)> {
        use sigil_test_support::cpu::{current_tid, CpuMeter};
        use tokio::io::AsyncReadExt;

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let (mut client, mut server) = UnixStream::pair().unwrap();
                client.write_all(b"SIGL").await.unwrap();
                let mut frame = [0u8; 4];
                server.read_exact(&mut frame).await.unwrap();

                if let Some(after) = close_peer_after {
                    tokio::spawn(async move {
                        tokio::time::sleep(after).await;
                        drop(client);
                    });
                } else {
                    // Keep the peer open (and silent) for the whole window.
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                        drop(client);
                    });
                }

                let meter = CpuMeter::thread(std::process::id(), current_tid()).unwrap();
                let returned = tokio::time::timeout(window, wait_for_peer_disconnect(&server))
                    .await
                    .is_ok();
                let util = meter.sample().unwrap().utilization();
                let _ = tx.send((returned, util));
            });
        });
        rx.recv_timeout(window + Duration::from_secs(5)).ok()
    }

    #[test]
    fn disconnect_watcher_parks_while_peer_is_idle() {
        let _watchdog = sigil_test_support::Watchdog::arm(
            "disconnect_watcher_parks_while_peer_is_idle",
            WATCHDOG_BUDGET,
        );
        let window = Duration::from_millis(400);
        let (returned, util) = run_watcher_with_stale_readiness(window, None).expect(
            "watcher never yielded: it spun on a stale readiness cache and starved \
             the runtime's timer (regression of postmortem 2026-11-27)",
        );
        assert!(
            !returned,
            "watcher must keep waiting while the peer is connected"
        );
        assert!(
            util < 0.25,
            "watcher must park while waiting, used {:.0}% of a core",
            util * 100.0
        );
    }

    #[test]
    fn disconnect_watcher_returns_promptly_on_peer_eof() {
        let _watchdog = sigil_test_support::Watchdog::arm(
            "disconnect_watcher_returns_promptly_on_peer_eof",
            WATCHDOG_BUDGET,
        );
        let (returned, util) = run_watcher_with_stale_readiness(
            Duration::from_secs(2),
            Some(Duration::from_millis(100)),
        )
        .expect("watcher thread never reported");
        assert!(returned, "watcher must observe EOF once the peer closes");
        assert!(util < 0.25, "used {:.0}% of a core", util * 100.0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn disconnect_watcher_does_not_consume_pipelined_bytes() {
        use tokio::io::AsyncReadExt;
        let _watchdog = sigil_test_support::Watchdog::arm(
            "disconnect_watcher_does_not_consume_pipelined_bytes",
            WATCHDOG_BUDGET,
        );
        let (mut client, mut server) = UnixStream::pair().unwrap();
        client.write_all(b"NEXT").await.unwrap();

        let waited = tokio::time::timeout(
            Duration::from_millis(200),
            wait_for_peer_disconnect(&server),
        )
        .await;
        assert!(waited.is_err(), "pipelined data is not a disconnect");

        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"NEXT", "MSG_PEEK must leave the bytes in place");
    }

    #[test]
    fn readiness_spin_detector_trips_only_above_threshold() {
        let mut detector = ReadinessSpinDetector::new();
        for _ in 1..ReadinessSpinDetector::THRESHOLD {
            assert!(!detector.record_spurious_wakeup());
        }
        assert!(detector.record_spurious_wakeup());
        assert!(detector.warned);
    }

    #[test]
    fn log_names_cover_every_variant_without_payloads() {
        assert_eq!(request_kind(&IpcRequest::Ping), "ping");
        assert_eq!(
            response_kind(&IpcResponse::Error("secret detail".into())),
            "error"
        );
    }
}
