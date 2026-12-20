//! Private control interface. Capture state belongs to one session-bus peer.
use futures_util::StreamExt;
use sigil_dbus_secrets::{sync_dbus_objects, SessionMap};
use sigil_vault::{Capture, SigilService};
use std::sync::Arc;
use tokio::sync::Mutex;
use zbus::{fdo, message::Header, Connection};

struct Pending {
    peer: String,
    name: String,
    previous: String,
    capture: Capture,
}

#[derive(Clone)]
pub struct Manager {
    service: SigilService,
    sessions: SessionMap,
    pending: Arc<Mutex<Option<Pending>>>,
}

fn failed(err: impl std::fmt::Display) -> fdo::Error {
    fdo::Error::Failed(err.to_string())
}

async fn peer(conn: &Connection, header: Header<'_>) -> fdo::Result<String> {
    let sender = header
        .sender()
        .ok_or_else(|| failed("Missing caller identity"))?;
    let bus = fdo::DBusProxy::new(conn).await?;
    let uid = bus.get_connection_unix_user(sender.clone().into()).await?;
    // SAFETY: geteuid takes no pointers and has no preconditions.
    if uid != unsafe { libc::geteuid() } {
        return Err(fdo::Error::AccessDenied("Unexpected caller UID".into()));
    }
    Ok(sender.to_string())
}

impl Manager {
    pub fn new(service: SigilService, sessions: SessionMap) -> Self {
        Self {
            service,
            sessions,
            pending: Default::default(),
        }
    }

    pub async fn watch_disconnects(&self, conn: &Connection) -> zbus::Result<()> {
        let mut stream = fdo::DBusProxy::new(conn)
            .await?
            .receive_name_owner_changed()
            .await?;
        let pending = self.pending.clone();
        let service = self.service.clone();
        let mut locks = service.subscribe_lock();
        let sessions = self.sessions.clone();
        let conn = conn.to_owned();
        tokio::spawn(async move {
            loop {
                let event = tokio::select! {
                    change = locks.changed() => {
                        if change.is_err() { break; }
                        pending.lock().await.take_if(|p| !p.capture.is_current(&service));
                        continue;
                    }
                    event = stream.next() => match event { Some(event) => event, None => break },
                };
                let Ok(args) = event.args() else { continue };
                if args.new_owner.is_none() {
                    let mut slot = pending.lock().await;
                    if let Some(p) = slot.take_if(|p| p.peer == args.name.as_str()) {
                        p.capture.cancel().await;
                        sync_dbus_objects(&conn, &service, &sessions).await;
                    }
                }
            }
            if let Some(p) = pending.lock().await.take() {
                p.capture.cancel().await;
            }
        });
        Ok(())
    }
}

#[zbus::interface(name = "org.atrium.Sigil.Overlay1")]
impl Manager {
    async fn begin(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
        collection: &str,
        name: &str,
        previous: &str,
    ) -> fdo::Result<(u32, u32)> {
        let mut pending = self.pending.lock().await;
        let peer = peer(conn, header).await?;
        pending.take_if(|p| !p.capture.is_current(&self.service));
        if pending.is_some() {
            return Err(failed("Another capture is in progress"));
        }
        let capture = self
            .service
            .begin_capture(collection, name, previous)
            .await
            .map_err(failed)?;
        let counts = capture.counts();
        *pending = Some(Pending {
            peer,
            name: name.into(),
            previous: previous.into(),
            capture,
        });
        Ok(counts)
    }

    async fn review(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<(String, u32)> {
        let caller = peer(conn, header).await?;
        let mut pending = self.pending.lock().await;
        let p = pending
            .as_mut()
            .filter(|p| p.peer == caller)
            .ok_or_else(|| failed("No capture for this peer"))?;
        let (items, excluded) = self
            .service
            .review_capture(&mut p.capture)
            .await
            .map_err(failed)?;
        Ok((serde_json::to_string(&items).map_err(failed)?, excluded))
    }

    async fn cancel(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<()> {
        let caller = peer(conn, header).await?;
        let mut pending = self.pending.lock().await;
        if let Some(p) = pending.take_if(|p| p.peer == caller) {
            p.capture.cancel().await;
            sync_dbus_objects(conn, &self.service, &self.sessions).await;
        }
        Ok(())
    }

    async fn commit(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
        selected: Vec<u32>,
        restore: bool,
    ) -> fdo::Result<()> {
        let caller = peer(conn, header).await?;
        let mut pending = self.pending.lock().await;
        let p = pending
            .take_if(|p| p.peer == caller)
            .ok_or_else(|| failed("No capture for this peer"))?;
        let result = self
            .service
            .commit_capture(p.capture, &p.name, &p.previous, restore, &selected)
            .await;
        sync_dbus_objects(conn, &self.service, &self.sessions).await;
        result.map_err(failed)
    }

    async fn change(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
        name: &str,
        action: &str,
    ) -> fdo::Result<()> {
        peer(conn, header).await?;
        let mut pending = self.pending.lock().await;
        pending.take_if(|p| !p.capture.is_current(&self.service));
        if pending.is_some() {
            return Err(failed("Finish capture before changing activation"));
        }
        self.service
            .change_overlay(name, action)
            .await
            .map_err(failed)?;
        sync_dbus_objects(conn, &self.service, &self.sessions).await;
        Ok(())
    }

    async fn duplicates(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
        collection: &str,
    ) -> fdo::Result<String> {
        peer(conn, header).await?;
        let groups = self
            .service
            .duplicate_groups(collection)
            .await
            .map_err(failed)?;
        serde_json::to_string(&groups).map_err(failed)
    }

    async fn list(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<String> {
        peer(conn, header).await?;
        serde_json::to_string(&self.service.overlay_info().await.map_err(failed)?).map_err(failed)
    }
}
