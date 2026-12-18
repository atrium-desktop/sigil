use futures_util::StreamExt;
use sigil_vault::SigilService;
use std::time::Duration;
use tracing::{debug, error, info, warn};

/// Subscribe to logind `Session.Lock`, `Session.LockedHint == true`, and
/// `Manager.PrepareForSleep(true)` (guarded by a `delay` sleep inhibitor) ->
/// immediately destroy in-memory master keys upon screen lock or system sleep.
///
/// NOTE: We intentionally do NOT lock on `Session.Active == false` (VT switch).
/// Switching away from a graphical VT and returning does not invoke PAM, so
/// locking on `Active == false` leaves the vault silently locked with no
/// matching unlock event. Screen lock (`Session.Lock` / `LockedHint`) and
/// suspend (`PrepareForSleep`) all pair symmetrically with PAM unlock on return.
pub fn spawn_lock_listener(service: SigilService) {
    let sleep_service = service.clone();
    tokio::spawn(async move {
        run_sleep_listener(sleep_service).await;
    });
    tokio::spawn(async move {
        run_session_lock_listener(service).await;
    });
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
async fn run_sleep_listener(service: SigilService) {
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
                if going_to_sleep {
                    info!(
                        "System preparing for sleep — zeroizing in-memory keys and locking vault."
                    );
                    if let Err(e) = service.lock().await {
                        error!("Error locking vault before sleep: {}", e);
                    }
                    // Release the delay inhibitor so logind may proceed with suspend.
                    inhibitor.take();
                } else if inhibitor.is_none() {
                    inhibitor = acquire_sleep_inhibitor(&manager).await;
                }
            }
        }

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

/// Watches the user's active graphical session for `Session.Lock` and
/// `Session.LockedHint == true`. Also monitors `User.Display` so a graphical
/// session restart under a persistent `user@UID.service` automatically
/// rebinds to the new session object path.
async fn run_session_lock_listener(service: SigilService) {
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
                warn!("Failed to create logind Session proxy ({}); retrying", e);
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };

        let mut lock_stream = match session.receive_signal("Lock").await {
            Ok(s) => s,
            Err(e) => {
                warn!(
                    "Failed to subscribe to logind Session.Lock ({}); retrying",
                    e
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        let mut locked_hint_stream = session.receive_property_changed::<bool>("LockedHint").await;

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
            "Subscribed to logind Lock and LockedHint on {}",
            resolved.session_path
        );

        loop {
            tokio::select! {
                ev = lock_stream.next() => {
                    if ev.is_none() {
                        break;
                    }
                    info!("Screen locked — zeroizing in-memory keys and locking vault.");
                    if let Err(e) = service.lock().await {
                        error!("Error locking vault on screen lock: {}", e);
                    }
                }
                ev = locked_hint_stream.next() => {
                    let Some(prop_change) = ev else {
                        break;
                    };
                    if let Ok(locked) = prop_change.get().await {
                        if locked {
                            info!("Session LockedHint set — zeroizing in-memory keys and locking vault.");
                            if let Err(e) = service.lock().await {
                                error!("Error locking vault on LockedHint: {}", e);
                            }
                        }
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
        warn!("logind session listener rebinding to active display session");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
