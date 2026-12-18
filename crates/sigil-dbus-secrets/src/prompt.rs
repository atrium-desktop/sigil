use crate::service::sync_dbus_objects;
use crate::session::SessionMap;
use futures_util::StreamExt;
use rand::rngs::OsRng;
use rand::RngCore;
use sigil_vault::{SigilService, UnlockCoordinator, UnlockOutcome};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{watch, RwLock};
use tracing::{debug, info};
use zbus::interface;
use zbus::zvariant::{Array, OwnedObjectPath, OwnedValue, Value};

/// Metadata tracked for an exported dynamic Prompt so departed D-Bus peers can
/// have their prompts cancelled and deregistered immediately on disconnect.
pub struct ActivePrompt {
    pub owner: Option<String>,
    pub dismissed: Arc<AtomicBool>,
    pub dismiss_tx: watch::Sender<bool>,
}

pub type PromptMap = Arc<RwLock<HashMap<OwnedObjectPath, ActivePrompt>>>;

/// Default idle lifetime before an unstarted dynamic Prompt is reaped from
/// the D-Bus `ObjectServer` so abandoned `Service.Unlock()` calls cannot leak
/// objects indefinitely.
const ABANDONED_PROMPT_TTL: std::time::Duration = std::time::Duration::from_secs(120);

/// Dynamic Secret Service Prompt implementing `org.freedesktop.Secret.Prompt`.
pub struct Prompt {
    pub path: OwnedObjectPath,
    pub target_objects: Vec<OwnedObjectPath>,
    pub service: SigilService,
    pub sessions: SessionMap,
    pub dismissed: Arc<AtomicBool>,
    prompts: PromptMap,
    owner: Option<String>,
    started: Arc<AtomicBool>,
    completed_emitted: Arc<AtomicBool>,
    dismiss_tx: watch::Sender<bool>,
    coordinator: Arc<dyn UnlockCoordinator>,
}

impl Prompt {
    pub fn new(
        path: OwnedObjectPath,
        target_objects: Vec<OwnedObjectPath>,
        service: SigilService,
        sessions: SessionMap,
        prompts: PromptMap,
        coordinator: Arc<dyn UnlockCoordinator>,
        owner: Option<String>,
    ) -> Self {
        let (dismiss_tx, _) = watch::channel(false);
        Self {
            path,
            target_objects,
            service,
            sessions,
            dismissed: Arc::new(AtomicBool::new(false)),
            prompts,
            owner,
            started: Arc::new(AtomicBool::new(false)),
            completed_emitted: Arc::new(AtomicBool::new(false)),
            dismiss_tx,
            coordinator,
        }
    }

    fn verify_owner(&self, sender: Option<&str>) -> zbus::fdo::Result<()> {
        let Some(ref owner) = self.owner else {
            return Ok(());
        };
        if sender == Some(owner.as_str()) {
            Ok(())
        } else {
            Err(zbus::fdo::Error::AccessDenied(format!(
                "D-Bus peer {:?} does not own Secret Service prompt {:?}",
                sender, self.path
            )))
        }
    }
}

#[interface(name = "org.freedesktop.Secret.Prompt")]
impl Prompt {
    async fn prompt(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
        window_id: &str,
    ) -> zbus::fdo::Result<()> {
        self.verify_owner(header.sender().map(|s| s.as_str()))?;
        if self.started.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let path = self.path.clone();
        let target_objects = self.target_objects.clone();
        let service = self.service.clone();
        let sessions = self.sessions.clone();
        let prompts = self.prompts.clone();
        let dismissed = self.dismissed.clone();
        let completed_emitted = self.completed_emitted.clone();
        let mut dismiss_rx = self.dismiss_tx.subscribe();
        let coordinator = Arc::clone(&self.coordinator);
        let conn = conn.clone();
        let win_id = window_id.to_string();

        let task = async move {
            let outcome = coordinator
                .wait_for_unlock(
                    &service,
                    Some(&win_id),
                    Box::pin(async move {
                        loop {
                            if *dismiss_rx.borrow_and_update() {
                                return;
                            }
                            if dismiss_rx.changed().await.is_err() {
                                return;
                            }
                        }
                    }),
                )
                .await;

            let unlocked = matches!(outcome, Some(UnlockOutcome::Unlocked))
                || (!dismissed.load(Ordering::SeqCst) && !service.is_locked().await);

            if unlocked {
                sync_dbus_objects(&conn, &service, &sessions).await;
            }

            let is_dismissed = dismissed.load(Ordering::SeqCst) || !unlocked;
            let result_values: Vec<Value> = if unlocked {
                target_objects
                    .iter()
                    .map(|p| Value::ObjectPath(p.as_ref()))
                    .collect()
            } else {
                Vec::new()
            };

            if !completed_emitted.swap(true, Ordering::AcqRel) {
                let array_val = Value::Array(Array::from(result_values));
                if let Ok(ov) = array_val.try_into_owned() {
                    if let Ok(emitter) =
                        zbus::object_server::SignalEmitter::new(&conn, path.as_ref())
                    {
                        let _ = Prompt::completed(&emitter, is_dismissed, ov).await;
                    }
                }
            }

            tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
            prompts.write().await.remove(&path);
            let _ = conn.object_server().remove::<Prompt, _>(&path).await;
        };

        tokio::spawn(task);

        Ok(())
    }

    async fn dismiss(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> zbus::fdo::Result<()> {
        self.verify_owner(header.sender().map(|s| s.as_str()))?;
        self.dismissed.store(true, Ordering::SeqCst);
        let _ = self.dismiss_tx.send(true);
        if !self.completed_emitted.swap(true, Ordering::AcqRel) {
            let empty = Value::Array(Array::from(Vec::<Value>::new()));
            if let Ok(ov) = empty.try_into_owned() {
                if let Ok(emitter) =
                    zbus::object_server::SignalEmitter::new(conn, self.path.as_ref())
                {
                    let _ = Prompt::completed(&emitter, true, ov).await;
                }
            }
        }
        let conn_clone = conn.clone();
        let path_clone = self.path.clone();
        let prompts_clone = self.prompts.clone();
        let cleanup = async move {
            tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
            prompts_clone.write().await.remove(&path_clone);
            let _ = conn_clone
                .object_server()
                .remove::<Prompt, _>(&path_clone)
                .await;
        };

        tokio::spawn(cleanup);

        Ok(())
    }

    #[zbus(signal)]
    pub async fn completed(
        emitter: &zbus::object_server::SignalEmitter<'_>,
        dismissed: bool,
        result: OwnedValue,
    ) -> zbus::Result<()>;
}

/// Creates and exports a dynamic Prompt on the session bus for unlocking `objects`.
pub async fn create_dynamic_prompt(
    conn: &zbus::Connection,
    service: SigilService,
    sessions: SessionMap,
    prompts: PromptMap,
    target_objects: Vec<OwnedObjectPath>,
    coordinator: Arc<dyn UnlockCoordinator>,
    owner: Option<String>,
) -> zbus::fdo::Result<OwnedObjectPath> {
    let mut rng = OsRng;
    let prompt_id = format!("p_{}", rng.next_u64());
    let prompt_path =
        OwnedObjectPath::try_from(format!("/org/freedesktop/secrets/prompt/{prompt_id}"))
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

    let prompt_obj = Prompt::new(
        prompt_path.clone(),
        target_objects,
        service,
        sessions,
        prompts.clone(),
        coordinator,
        owner.clone(),
    );
    let started = Arc::clone(&prompt_obj.started);
    let dismissed = Arc::clone(&prompt_obj.dismissed);
    let dismiss_tx = prompt_obj.dismiss_tx.clone();

    conn.object_server()
        .at(&prompt_path, prompt_obj)
        .await
        .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

    prompts.write().await.insert(
        prompt_path.clone(),
        ActivePrompt {
            owner,
            dismissed: Arc::clone(&dismissed),
            dismiss_tx,
        },
    );

    // Reap abandoned prompts whose callers stay connected but never invoke
    // `Prompt()` or `Dismiss()`.
    let conn_reap = conn.clone();
    let path_reap = prompt_path.clone();
    let prompts_reap = prompts;
    tokio::spawn(async move {
        tokio::time::sleep(ABANDONED_PROMPT_TTL).await;
        if !started.load(Ordering::Acquire) && !dismissed.load(Ordering::Acquire) {
            prompts_reap.write().await.remove(&path_reap);
            let _ = conn_reap
                .object_server()
                .remove::<Prompt, _>(&path_reap)
                .await;
        }
    });

    info!(
        "Exported dynamic Secret Service Prompt at {:?}",
        prompt_path
    );
    Ok(prompt_path)
}

/// Spawns a background task watching `org.freedesktop.DBus.NameOwnerChanged` so
/// dynamic Prompts belonging to departed D-Bus peers are immediately dismissed
/// (cancelling any active `sigil-prompter` waiter) and deregistered.
pub fn spawn_prompt_reaper(conn: zbus::Connection, prompts: PromptMap) {
    tokio::spawn(async move {
        let Ok(proxy) = zbus::fdo::DBusProxy::new(&conn).await else {
            return;
        };
        let Ok(mut stream) = proxy.receive_name_owner_changed().await else {
            return;
        };
        while let Some(signal) = stream.next().await {
            let Ok(args) = signal.args() else {
                continue;
            };
            if args.new_owner.is_some() {
                continue;
            }
            let departed = args.name.as_str();
            let expired: Vec<(OwnedObjectPath, ActivePrompt)> = {
                let mut guard = prompts.write().await;
                let paths: Vec<OwnedObjectPath> = guard
                    .iter()
                    .filter(|(_, p)| p.owner.as_deref() == Some(departed))
                    .map(|(path, _)| path.clone())
                    .collect();
                let mut removed = Vec::with_capacity(paths.len());
                for path in paths {
                    if let Some(entry) = guard.remove(&path) {
                        removed.push((path, entry));
                    }
                }
                removed
            };
            for (path, entry) in expired {
                entry.dismissed.store(true, Ordering::SeqCst);
                let _ = entry.dismiss_tx.send(true);
                let _ = conn.object_server().remove::<Prompt, _>(&path).await;
                debug!(
                    "Reaped Secret Service prompt {:?} after peer {} disconnected",
                    path, departed
                );
            }
        }
    });
}
