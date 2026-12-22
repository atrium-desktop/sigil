use futures_util::StreamExt;
use sigil_vault::SigilService;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

/// Combines independent logind signals (`screen_locked` from `Session.Lock` /
/// `Session.Unlock` / `Session.LockedHint`, and `sleeping` from
/// `Manager.PrepareForSleep`) into a single boolean watch channel consumed by
/// `PrompterCoordinator` (`prompt_suppressed = screen_locked || sleeping`).
///
/// Keeping the two flags orthogonal ensures:
/// - `PrepareForSleep(true)` immediately terminates any open `sigil-prompter`
///   before the machine suspends.
/// - `PrepareForSleep(false)` clears `sleeping` without clobbering
///   `screen_locked` (so wake-behind-lockscreen keeps suppressing prompts until
///   the user unlocks, while wake-without-lockscreen re-enables prompts
///   immediately).
/// - Stream disconnects reset their own flag so suppression can never become
///   permanently stuck if logind restarts.
struct PromptSuppressionState {
    screen_locked: AtomicBool,
    sleeping: AtomicBool,
    tx: watch::Sender<bool>,
}

impl PromptSuppressionState {
    fn new(tx: watch::Sender<bool>) -> Arc<Self> {
        Arc::new(Self {
            screen_locked: AtomicBool::new(false),
            sleeping: AtomicBool::new(false),
            tx,
        })
    }

    fn set_screen_locked(&self, locked: bool) {
        self.screen_locked.store(locked, Ordering::SeqCst);
        self.publish();
    }

    fn set_sleeping(&self, sleeping: bool) {
        self.sleeping.store(sleeping, Ordering::SeqCst);
        self.publish();
    }

    fn publish(&self) {
        let suppressed =
            self.screen_locked.load(Ordering::SeqCst) || self.sleeping.load(Ordering::SeqCst);
        self.tx.send_if_modified(|current| {
            if *current != suppressed {
                *current = suppressed;
                true
            } else {
                false
            }
        });
    }
}

/// Subscribe to logind lifecycle signals:
/// - `Manager.PrepareForSleep(true)` (guarded by a `delay` sleep inhibitor) ->
///   ALWAYS immediately zeroize in-memory master keys before system suspend
///   and suppress interactive prompts while suspending.
/// - `Session.Lock`, `Session.Unlock`, and `Session.LockedHint` ->
///   always maintain `session_locked_tx` so `PrompterCoordinator` refuses to
///   spawn `sigil-prompter` behind the lock screen (fast-failing instead of
///   blocking background clients until they time out and circuit-break).
///   When `lock_on_screen_lock` is `true`, screen lock also immediately
///   zeroizes in-memory keys; by default (`false`), the vault stays unlocked
///   across brief screen locks so background services keep working, and locks
///   on system suspend.
///
/// NOTE: We intentionally do NOT lock on `Session.Active == false` (VT switch).
/// Switching away from a graphical VT and returning does not invoke PAM, so
/// locking on `Active == false` leaves the vault silently locked with no
/// matching unlock event.
pub fn spawn_lock_listener(
    service: SigilService,
    session_locked_tx: watch::Sender<bool>,
    lock_on_screen_lock: bool,
) {
    let suppression = PromptSuppressionState::new(session_locked_tx);
    let sleep_service = service.clone();
    let sleep_suppression = Arc::clone(&suppression);
    tokio::spawn(async move {
        run_sleep_listener(sleep_service, sleep_suppression).await;
    });
    tokio::spawn(async move {
        run_session_lock_listener(service, suppression, lock_on_screen_lock).await;
    });
}

/// Applies the ADR-0014 sleep lifecycle policy (`[INV-LIFE-01]`):
/// `PrepareForSleep(true)` ALWAYS suppresses interactive prompts and zeroizes
/// in-memory keys regardless of `lock_on_screen_lock`.
async fn apply_sleep_event(
    service: &SigilService,
    suppression: &PromptSuppressionState,
    going_to_sleep: bool,
) {
    if going_to_sleep {
        suppression.set_sleeping(true);
        info!("System preparing for sleep — zeroizing in-memory keys and locking vault.");
        if let Err(e) = service.lock().await {
            error!("Error locking vault before sleep: {}", e);
        }
    } else {
        suppression.set_sleeping(false);
    }
}

/// Applies the ADR-0014 screen-lock lifecycle policy (`[INV-LIFE-02]` /
/// `[INV-LIFE-03]`): always tracks `screen_locked` for prompt suppression, and
/// locks the vault only when `lock_on_screen_lock` is explicitly enabled.
async fn apply_screen_lock_event(
    service: &SigilService,
    suppression: &PromptSuppressionState,
    locked: bool,
    lock_on_screen_lock: bool,
    source: &str,
) {
    suppression.set_screen_locked(locked);
    if locked {
        if lock_on_screen_lock {
            info!(
                source,
                "Session locked — zeroizing in-memory keys and locking vault."
            );
            if let Err(e) = service.lock().await {
                error!(source, "Error locking vault on screen lock: {}", e);
            }
        } else {
            debug!(
                source,
                "Session locked (vault remains unlocked per sleep-only lock policy; interactive prompts suppressed)."
            );
        }
    } else {
        debug!(source, "Session unlocked (interactive prompts re-enabled).");
    }
}

async fn acquire_sleep_inhibitor(manager: &zbus::Proxy<'_>) -> Option<zbus::zvariant::OwnedFd> {
    match manager
        .call::<_, _, zbus::zvariant::OwnedFd>(
            "Inhibit",
            &(
                "sleep",
                "sigil",
                "Lock credential vault before system suspend",
                "delay",
            ),
        )
        .await
    {
        Ok(fd) => {
            debug!("Acquired logind sleep delay inhibitor");
            Some(fd)
        }
        Err(e) => {
            warn!("Could not acquire logind sleep delay inhibitor: {}", e);
            None
        }
    }
}

/// System-wide `Manager.PrepareForSleep` listener with a `delay` inhibitor.
/// Runs independently of graphical sessions so headless/TTY/early-boot vaults
/// are also zeroized before suspend/hibernate.
async fn run_sleep_listener(service: SigilService, suppression: Arc<PromptSuppressionState>) {
    let system_bus = match zbus::Connection::system().await {
        Ok(c) => c,
        Err(e) => {
            warn!(
                "Could not connect to system bus for logind sleep listener: {}",
                e
            );
            return;
        }
    };

    let mut backoff = Duration::from_secs(2);
    loop {
        let manager = match zbus::Proxy::new(
            &system_bus,
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
        )
        .await
        {
            Ok(m) => m,
            Err(e) => {
                warn!("logind Manager proxy unavailable ({}); retrying", e);
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };

        let mut sleep_stream = match manager.receive_signal("PrepareForSleep").await {
            Ok(s) => {
                backoff = Duration::from_secs(2);
                s
            }
            Err(e) => {
                warn!(
                    "Failed to subscribe to logind PrepareForSleep ({}); retrying",
                    e
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };

        let mut inhibitor = acquire_sleep_inhibitor(&manager).await;
        info!("Subscribed to logind PrepareForSleep");

        while let Some(sig) = sleep_stream.next().await {
            if let Ok(going_to_sleep) = sig.body().deserialize::<bool>() {
                apply_sleep_event(&service, &suppression, going_to_sleep).await;
                if going_to_sleep {
                    // Release the delay inhibitor so logind may proceed with suspend.
                    inhibitor.take();
                } else if inhibitor.is_none() {
                    inhibitor = acquire_sleep_inhibitor(&manager).await;
                }
            }
        }

        suppression.set_sleeping(false);
        drop(inhibitor);
        warn!("logind PrepareForSleep stream ended; re-subscribing");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

struct ResolvedSession {
    session_path: zbus::zvariant::OwnedObjectPath,
    user_path: Option<zbus::zvariant::OwnedObjectPath>,
}

async fn resolve_session_path(
    system_bus: &zbus::Connection,
) -> Result<ResolvedSession, Box<dyn std::error::Error + Send + Sync>> {
    let manager = zbus::Proxy::new(
        system_bus,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await?;

    let session_id = std::env::var("XDG_SESSION_ID").unwrap_or_default();
    if !session_id.is_empty() {
        let session_path = manager.call("GetSession", &session_id.as_str()).await?;
        return Ok(ResolvedSession {
            session_path,
            user_path: None,
        });
    }
    if let Ok(session_path) = manager
        .call::<_, _, zbus::zvariant::OwnedObjectPath>("GetSessionByPID", &(std::process::id()))
        .await
    {
        return Ok(ResolvedSession {
            session_path,
            user_path: None,
        });
    }
    // Under systemd `user@UID.service`, `sigil` lives outside any login
    // session cgroup so `GetSessionByPID` fails with `NoSessionForPID`.
    // Resolve the user's primary graphical display session via `GetUserByPID`.
    let user_path: zbus::zvariant::OwnedObjectPath =
        manager.call("GetUserByPID", &(std::process::id())).await?;
    let user = zbus::Proxy::new(
        system_bus,
        "org.freedesktop.login1",
        user_path.as_str(),
        "org.freedesktop.login1.User",
    )
    .await?;
    let (display_id, display_path): (String, zbus::zvariant::OwnedObjectPath) =
        user.get_property("Display").await?;
    if display_id.is_empty() {
        return Err("logind user has no active display session".into());
    }
    Ok(ResolvedSession {
        session_path: display_path,
        user_path: Some(user_path),
    })
}

/// Watches the user's active graphical session for `Session.Lock`,
/// `Session.Unlock`, and `Session.LockedHint`. Always updates
/// `suppression` so interactive prompting fast-fails while the screen is
/// locked, and optionally locks the vault when `lock_on_screen_lock` is set.
/// Also monitors `User.Display` so a graphical session restart under a
/// persistent `user@UID.service` automatically rebinds to the new session
/// object path.
async fn run_session_lock_listener(
    service: SigilService,
    suppression: Arc<PromptSuppressionState>,
    lock_on_screen_lock: bool,
) {
    let system_bus = match zbus::Connection::system().await {
        Ok(c) => c,
        Err(e) => {
            warn!(
                "Could not connect to system bus for logind session listener: {}",
                e
            );
            return;
        }
    };

    let mut backoff = Duration::from_secs(2);
    loop {
        let resolved = match resolve_session_path(&system_bus).await {
            Ok(r) => {
                backoff = Duration::from_secs(2);
                r
            }
            Err(e) => {
                suppression.set_screen_locked(false);
                warn!(
                    "logind session not ready ({}); retrying in {}s",
                    e,
                    backoff.as_secs()
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };

        let session = match zbus::Proxy::new(
            &system_bus,
            "org.freedesktop.login1",
            resolved.session_path.as_str(),
            "org.freedesktop.login1.Session",
        )
        .await
        {
            Ok(p) => p,
            Err(e) => {
                suppression.set_screen_locked(false);
                warn!("Failed to create logind Session proxy ({}); retrying", e);
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };

        let mut lock_stream = match session.receive_signal("Lock").await {
            Ok(s) => s,
            Err(e) => {
                suppression.set_screen_locked(false);
                warn!(
                    "Failed to subscribe to logind Session.Lock ({}); retrying",
                    e
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        let mut unlock_stream = match session.receive_signal("Unlock").await {
            Ok(s) => s,
            Err(e) => {
                suppression.set_screen_locked(false);
                warn!(
                    "Failed to subscribe to logind Session.Unlock ({}); retrying",
                    e
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        let mut locked_hint_stream = session.receive_property_changed::<bool>("LockedHint").await;

        // Seed initial session lock state from logind so a daemon started or
        // rebound while the screen is already locked immediately knows not to
        // spawn `sigil-prompter`.
        if let Ok(initial_locked) = session.get_property::<bool>("LockedHint").await {
            suppression.set_screen_locked(initial_locked);
            debug!(
                locked = initial_locked,
                session = %resolved.session_path,
                "Initialized session lock state from logind LockedHint"
            );
        }

        let user_proxy = match resolved.user_path {
            Some(ref up) => zbus::Proxy::new(
                &system_bus,
                "org.freedesktop.login1",
                up.as_str(),
                "org.freedesktop.login1.User",
            )
            .await
            .ok(),
            None => None,
        };
        let mut display_change_stream = match user_proxy {
            Some(ref u) => Some(
                u.receive_property_changed::<(String, zbus::zvariant::OwnedObjectPath)>("Display")
                    .await,
            ),
            None => None,
        };

        info!(
            lock_on_screen_lock,
            "Subscribed to logind Lock/Unlock/LockedHint on {}", resolved.session_path
        );

        loop {
            tokio::select! {
                ev = lock_stream.next() => {
                    if ev.is_none() {
                        break;
                    }
                    apply_screen_lock_event(&service, &suppression, true, lock_on_screen_lock, "Session.Lock").await;
                }
                ev = unlock_stream.next() => {
                    if ev.is_none() {
                        break;
                    }
                    apply_screen_lock_event(&service, &suppression, false, lock_on_screen_lock, "Session.Unlock").await;
                }
                ev = locked_hint_stream.next() => {
                    let Some(prop_change) = ev else {
                        break;
                    };
                    if let Ok(locked) = prop_change.get().await {
                        apply_screen_lock_event(&service, &suppression, locked, lock_on_screen_lock, "Session.LockedHint").await;
                    }
                }
                ev = async {
                    match display_change_stream.as_mut() {
                        Some(s) => s.next().await,
                        None => std::future::pending().await,
                    }
                } => {
                    let Some(prop_change) = ev else {
                        break;
                    };
                    if let Ok((_, new_path)) = prop_change.get().await {
                        if new_path != resolved.session_path {
                            info!(
                                "logind user display session changed ({} -> {}); rebinding lock listener",
                                resolved.session_path, new_path
                            );
                            break;
                        }
                    }
                }
            }
        }
        suppression.set_screen_locked(false);
        warn!("logind session listener rebinding to active display session");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_suppression_combines_screen_lock_and_sleep_orthogonally() {
        let (tx, rx) = watch::channel(false);
        let state = PromptSuppressionState::new(tx);
        assert!(!*rx.borrow());

        // Screen locks -> suppressed
        state.set_screen_locked(true);
        assert!(*rx.borrow());

        // Enters sleep while locked -> still suppressed
        state.set_sleeping(true);
        assert!(*rx.borrow());

        // Wakes from sleep behind lock screen -> still suppressed until screen unlocks
        state.set_sleeping(false);
        assert!(*rx.borrow());

        // Screen unlocks -> re-enabled
        state.set_screen_locked(false);
        assert!(!*rx.borrow());

        // Sleep without lock screen -> suppressed during sleep, immediately re-enabled on wake
        state.set_sleeping(true);
        assert!(*rx.borrow());
        state.set_sleeping(false);
        assert!(!*rx.borrow());
    }

    /// ADR-0014 guardrail (`[INV-LIFE-01]`, `[INV-LIFE-02]`, `[INV-LIFE-03]`):
    /// - Default (`lock_on_screen_lock = false`): screen lock suppresses prompts
    ///   but MUST keep the vault unlocked for background services.
    /// - Opt-in (`lock_on_screen_lock = true`): screen lock both suppresses
    ///   prompts and zeroizes keys.
    /// - `PrepareForSleep(true)`: ALWAYS locks the vault and suppresses prompts.
    #[tokio::test]
    async fn adr0014_eviction_and_prompt_suppression_policy_guardrail() {
        use sigil_vault::FileVaultStore;
        use std::sync::atomic::AtomicU64;

        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "sigil-logind-guardrail-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let store = FileVaultStore::new(&dir);
        let service = SigilService::new(store);
        service
            .unlock_with_password("guardrail-pass")
            .await
            .unwrap();
        assert!(!service.is_locked().await);

        let (tx, rx) = watch::channel(false);
        let suppression = PromptSuppressionState::new(tx);

        // [INV-LIFE-02]: Default policy keeps vault unlocked on screen lock,
        // while [INV-LIFE-03] suppresses interactive prompts.
        apply_screen_lock_event(&service, &suppression, true, false, "Session.LockedHint").await;
        assert!(
            !service.is_locked().await,
            "[INV-LIFE-02] screen lock must NOT lock vault by default"
        );
        assert!(
            *rx.borrow(),
            "[INV-LIFE-03] screen lock must suppress interactive prompts"
        );

        // Unlocking screen re-enables prompts.
        apply_screen_lock_event(&service, &suppression, false, false, "Session.LockedHint").await;
        assert!(!*rx.borrow());

        // [INV-LIFE-01]: Suspend ALWAYS locks vault and suppresses prompts.
        apply_sleep_event(&service, &suppression, true).await;
        assert!(
            service.is_locked().await,
            "[INV-LIFE-01] PrepareForSleep(true) must ALWAYS lock vault"
        );
        assert!(*rx.borrow());

        // Resume clears sleep suppression.
        apply_sleep_event(&service, &suppression, false).await;
        assert!(!*rx.borrow());

        // Re-unlock and verify opt-in `--lock-on-screen-lock` DOES lock vault.
        service
            .unlock_with_password("guardrail-pass")
            .await
            .unwrap();
        assert!(!service.is_locked().await);
        apply_screen_lock_event(&service, &suppression, true, true, "Session.Lock").await;
        assert!(
            service.is_locked().await,
            "opt-in lock_on_screen_lock=true must lock vault on screen lock"
        );
        assert!(*rx.borrow());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
