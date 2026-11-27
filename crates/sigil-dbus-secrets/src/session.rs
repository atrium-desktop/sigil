use crate::crypto::{decrypt_secret_service_aes128, encrypt_secret_service_aes128};
use futures_util::StreamExt;
use sigil_types::SecretBytes;
use sigil_vault::{Result, SigilError};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, info};
use zbus::interface;
use zbus::zvariant::OwnedObjectPath;
use zeroize::Zeroize;

pub type SessionMap = Arc<RwLock<HashMap<OwnedObjectPath, Arc<Session>>>>;

#[derive(Clone)]
pub enum SessionAlgorithm {
    Plain,
    Dh([u8; 16]),
}

impl Drop for SessionAlgorithm {
    fn drop(&mut self) {
        if let SessionAlgorithm::Dh(ref mut key) = self {
            key.zeroize();
        }
    }
}

#[derive(Clone)]
pub struct Session {
    pub id: OwnedObjectPath,
    pub algorithm: SessionAlgorithm,
    /// D-Bus unique bus name of the peer that opened this session.
    /// `None` only for synthetic unit-test sessions without a bus header.
    pub owner: Option<String>,
    /// Shared session table used by `Session.Close` to purge and release keys.
    pub sessions: Option<SessionMap>,
}

impl Session {
    pub fn new_plain(id: OwnedObjectPath) -> Self {
        Self {
            id,
            algorithm: SessionAlgorithm::Plain,
            owner: None,
            sessions: None,
        }
    }

    pub fn new_dh(id: OwnedObjectPath, aes_key: [u8; 16]) -> Self {
        Self {
            id,
            algorithm: SessionAlgorithm::Dh(aes_key),
            owner: None,
            sessions: None,
        }
    }

    /// Enforce that `sender` owns this session (ADR-0009 `[INV-DBUS-01]`).
    pub fn verify_owner(&self, sender: Option<&str>) -> std::result::Result<(), String> {
        let Some(ref owner) = self.owner else {
            return Ok(());
        };
        if sender == Some(owner.as_str()) {
            Ok(())
        } else {
            Err(format!(
                "D-Bus peer {:?} does not own Secret Service session {:?}",
                sender, self.id
            ))
        }
    }

    pub fn encrypt(&self, secret: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        match &self.algorithm {
            SessionAlgorithm::Plain => Ok((Vec::new(), secret.to_vec())),
            SessionAlgorithm::Dh(key) => encrypt_secret_service_aes128(key, secret)
                .map_err(|e| SigilError::CryptoFailure(e.to_string())),
        }
    }

    /// Decrypts incoming secret bytes into a `ZeroizeOnDrop` [`SecretBytes`]
    /// container so plaintext never lingers unscrubbed on the heap.
    pub fn decrypt(&self, iv: &[u8], ciphertext: &[u8]) -> Result<SecretBytes> {
        match &self.algorithm {
            SessionAlgorithm::Plain => Ok(SecretBytes::new(ciphertext.to_vec())),
            SessionAlgorithm::Dh(key) => decrypt_secret_service_aes128(key, iv, ciphertext)
                .map_err(|e| SigilError::CryptoFailure(e.to_string())),
        }
    }
}

#[interface(name = "org.freedesktop.Secret.Session")]
impl Session {
    async fn close(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> zbus::fdo::Result<()> {
        let sender = header.sender().map(|s| s.as_str());
        self.verify_owner(sender)
            .map_err(zbus::fdo::Error::AccessDenied)?;

        if let Some(ref table) = self.sessions {
            table.write().await.remove(&self.id);
        }
        let _ = conn.object_server().remove::<Session, _>(&self.id).await;
        info!(
            "Secret Service Session closed and deregistered: {:?}",
            self.id
        );
        Ok(())
    }
}

/// Spawns a background task watching `org.freedesktop.DBus.NameOwnerChanged`
/// so sessions (and their ephemeral AES keys) belonging to departed D-Bus peers
/// are automatically purged and deregistered (ADR-0009 `[INV-DBUS-01]`).
pub fn spawn_session_reaper(conn: zbus::Connection, sessions: SessionMap) {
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
            // Only care when a peer vanishes (new_owner is empty).
            if args.new_owner.is_some() {
                continue;
            }
            let departed = args.name.as_str();
            let expired: Vec<OwnedObjectPath> = {
                let mut guard = sessions.write().await;
                let mut paths = Vec::new();
                guard.retain(|path, session| {
                    if session.owner.as_deref() == Some(departed) {
                        paths.push(path.clone());
                        false
                    } else {
                        true
                    }
                });
                paths
            };
            for path in expired {
                let _ = conn.object_server().remove::<Session, _>(&path).await;
                debug!(
                    "Reaped Secret Service session {:?} after peer {} disconnected",
                    path, departed
                );
            }
        }
    });
}
