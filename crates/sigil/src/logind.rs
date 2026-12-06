use futures_util::StreamExt;
use sigil_vault::SigilService;
use tracing::{error, info, warn};

/// Subscribe to logind Session.Lock signal and Active=false property ->
/// immediately destroy in-memory master keys upon screen lock, user switch, or seat deactivation.
pub fn spawn_lock_listener(service: SigilService) {
    tokio::spawn(async move {
        if let Err(e) = run_lock_listener(service).await {
            warn!("logind session listener stopped: {}", e);
        }
    });
}

async fn resolve_session_path(
    system_bus: &zbus::Connection,
) -> Result<zbus::zvariant::OwnedObjectPath, Box<dyn std::error::Error + Send + Sync>> {
    let manager = zbus::Proxy::new(
        system_bus,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await?;

    let session_id = std::env::var("XDG_SESSION_ID").unwrap_or_default();
    if !session_id.is_empty() {
        return Ok(manager.call("GetSession", &session_id.as_str()).await?);
    }
    if let Ok(path) = manager
        .call::<_, _, zbus::zvariant::OwnedObjectPath>("GetSessionByPID", &(std::process::id()))
        .await
    {
        return Ok(path);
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
    Ok(display_path)
}

async fn run_lock_listener(service: SigilService) -> Result<(), Box<dyn std::error::Error>> {
    let system_bus = match zbus::Connection::system().await {
        Ok(c) => c,
        Err(e) => {
            warn!("Could not connect to system bus for logind: {}", e);
            return Ok(());
        }
    };

    // Outer loop survives early-boot activation (before a graphical session is
    // registered with logind) and session restarts without abandoning lock
    // monitoring for the rest of the daemon's lifetime.
    let mut backoff = std::time::Duration::from_secs(2);
    loop {
        let session_path = match resolve_session_path(&system_bus).await {
            Ok(path) => {
                backoff = std::time::Duration::from_secs(2);
                path
            }
            Err(e) => {
                warn!(
                    "logind session not ready ({}); retrying in {}s",
                    e,
                    backoff.as_secs()
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(std::time::Duration::from_secs(30));
                continue;
            }
        };

        let session = zbus::Proxy::new(
            &system_bus,
            "org.freedesktop.login1",
            session_path.as_str(),
            "org.freedesktop.login1.Session",
        )
        .await?;

        info!(
            "Subscribed to logind Lock signal and session activity on {}",
            session_path
        );

        let mut lock_stream = session.receive_signal("Lock").await?;
        let mut active_stream = session.receive_property_changed::<bool>("Active").await;

        loop {
            tokio::select! {
                Some(_) = lock_stream.next() => {
                    info!("Screen locked — zeroizing in-memory keys and locking vault.");
                    if let Err(e) = service.lock().await {
                        error!("Error locking vault on screen lock: {}", e);
                    }
                }
                Some(prop_change) = active_stream.next() => {
                    if let Ok(active) = prop_change.get().await {
                        if !active {
                            info!("Session became inactive (user switched or display suspended) — locking vault.");
                            if let Err(e) = service.lock().await {
                                error!("Error locking vault on session deactivation: {}", e);
                            }
                        }
                    }
                }
                else => break,
            }
        }
        warn!("logind session stream ended; re-resolving active session");
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}
