use crate::collection::Collection;
use crate::crypto::DhSession;
use crate::item::{Item, SecretStruct};
use crate::prompt::PromptMap;
use crate::session::{Session, SessionAlgorithm};
use rand::rngs::OsRng;
use rand::RngCore;
use sigil_vault::{NoopUnlockCoordinator, SigilService, UnlockCoordinator};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::info;
use zbus::interface;
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};

fn root_path() -> OwnedObjectPath {
    OwnedObjectPath::from(ObjectPath::from_static_str_unchecked("/"))
}

fn default_collection_path() -> OwnedObjectPath {
    OwnedObjectPath::from(ObjectPath::from_static_str_unchecked(
        "/org/freedesktop/secrets/collection/login",
    ))
}

pub struct SecretServiceDbus {
    pub service: SigilService,
    pub sessions: Arc<RwLock<HashMap<OwnedObjectPath, Arc<Session>>>>,
    pub prompts: PromptMap,
    pub coordinator: Arc<dyn UnlockCoordinator>,
}

impl SecretServiceDbus {
    pub fn new(service: SigilService) -> Self {
        Self {
            service,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            prompts: Arc::new(RwLock::new(HashMap::new())),
            coordinator: Arc::new(NoopUnlockCoordinator),
        }
    }

    pub fn with_prompter_coordinator(mut self, coordinator: Arc<dyn UnlockCoordinator>) -> Self {
        self.coordinator = coordinator;
        self
    }
}

#[interface(name = "org.freedesktop.Secret.Service")]
impl SecretServiceDbus {
    async fn open_session(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
        algorithm: &str,
        input: Value<'_>,
    ) -> zbus::fdo::Result<(OwnedValue, OwnedObjectPath)> {
        let mut rng = OsRng;
        let session_id = format!("s_{}", rng.next_u64());
        let session_path =
            OwnedObjectPath::try_from(format!("/org/freedesktop/secrets/session/{session_id}"))
                .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

        let (output_val, session_algo) = match algorithm {
            "plain" => {
                let v = Value::from("");
                let ov = v
                    .try_into_owned()
                    .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
                (ov, SessionAlgorithm::Plain)
            }
            "dh-ietf1024-sha256-aes128-cbc-pkcs7" => {
                let peer_pub = match input {
                    Value::Array(a) => {
                        let mut bytes = Vec::new();
                        for v in a.iter() {
                            if let Value::U8(b) = v {
                                bytes.push(*b);
                            }
                        }
                        bytes
                    }
                    _ => {
                        return Err(zbus::fdo::Error::InvalidArgs(
                            "Expected array of bytes".into(),
                        ))
                    }
                };

                let dh =
                    DhSession::generate().map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
                let aes_key = dh
                    .derive_shared_key(&peer_pub)
                    .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

                let out_bytes = Value::from(dh.public_key.clone());
                let ov = out_bytes
                    .try_into_owned()
                    .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
                (ov, SessionAlgorithm::Dh(aes_key))
            }
            _ => {
                return Err(zbus::fdo::Error::NotSupported(
                    "Algorithm not supported".into(),
                ))
            }
        };

        let session = Arc::new(Session {
            id: session_path.clone(),
            algorithm: session_algo,
            owner: header.sender().map(|s| s.to_string()),
            sessions: Some(self.sessions.clone()),
        });

        self.sessions
            .write()
            .await
            .insert(session_path.clone(), session.clone());

        conn.object_server()
            .at(&session_path, (*session).clone())
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

        // Ensure all persisted collections and their items are registered on
        // the D-Bus ObjectServer (covers vaults unlocked via PAM/IPC after boot).
        sync_dbus_objects(conn, &self.service, &self.sessions).await;

        info!("Created Secret Service Session: {:?}", session_path);
        Ok((output_val, session_path))
    }

    async fn create_collection(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        properties: HashMap<String, Value<'_>>,
        alias: &str,
    ) -> zbus::fdo::Result<(OwnedObjectPath, OwnedObjectPath)> {
        if alias == "default" {
            return Ok((default_collection_path(), root_path()));
        }
        if !alias.is_empty() {
            return Err(zbus::fdo::Error::NotSupported(
                "Custom Secret Service aliases are not supported".into(),
            ));
        }

        let label = properties
            .get("org.freedesktop.Secret.Collection.Label")
            .and_then(|v| match v {
                Value::Str(s) => Some(s.to_string()),
                _ => None,
            })
            .unwrap_or_else(|| "New Collection".into());

        let mut rng = OsRng;
        let col_id = format!("c_{}", rng.next_u64());
        self.service
            .create_collection(&col_id, &label)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

        let col_path =
            OwnedObjectPath::try_from(format!("/org/freedesktop/secrets/collection/{col_id}"))
                .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

        let col_obj = Collection {
            id: col_id,
            service: self.service.clone(),
            sessions: self.sessions.clone(),
        };

        let _ = conn.object_server().at(&col_path, col_obj).await;

        Ok((col_path, root_path()))
    }

    async fn search_items(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        attributes: HashMap<String, String>,
    ) -> zbus::fdo::Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>)> {
        let (is_locked, matches) = self
            .service
            .search_items_with_lock_state(None, &attributes)
            .await;

        let mut paths = Vec::new();
        for (col_id, item_id) in matches {
            if let Ok(p) = OwnedObjectPath::try_from(format!(
                "/org/freedesktop/secrets/collection/{col_id}/{item_id}"
            )) {
                let item_obj = Item {
                    collection_id: col_id,
                    item_id,
                    service: self.service.clone(),
                    sessions: self.sessions.clone(),
                };
                let _ = conn.object_server().at(&p, item_obj).await;
                paths.push(p);
            }
        }

        if is_locked {
            Ok((Vec::new(), paths))
        } else {
            Ok((paths, Vec::new()))
        }
    }

    async fn unlock(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
        objects: Vec<OwnedObjectPath>,
    ) -> zbus::fdo::Result<(Vec<OwnedObjectPath>, OwnedObjectPath)> {
        let is_locked = self.service.is_locked().await;
        if !is_locked {
            sync_dbus_objects(conn, &self.service, &self.sessions).await;
            return Ok((objects, root_path()));
        }

        let prompt_path = crate::prompt::create_dynamic_prompt(
            conn,
            self.service.clone(),
            self.sessions.clone(),
            self.prompts.clone(),
            objects,
            Arc::clone(&self.coordinator),
            header.sender().map(|s| s.to_string()),
        )
        .await?;
        Ok((Vec::new(), prompt_path))
    }

    async fn lock(
        &self,
        objects: Vec<OwnedObjectPath>,
    ) -> zbus::fdo::Result<(Vec<OwnedObjectPath>, OwnedObjectPath)> {
        let _ = self.service.lock().await;
        Ok((objects, root_path()))
    }

    async fn get_secrets(
        &self,
        #[zbus(header)] header: zbus::message::Header<'_>,
        items: Vec<OwnedObjectPath>,
        session_path: OwnedObjectPath,
    ) -> zbus::fdo::Result<HashMap<OwnedObjectPath, SecretStruct>> {
        let session = {
            let sessions = self.sessions.read().await;
            sessions
                .get(&session_path)
                .cloned()
                .ok_or_else(|| zbus::fdo::Error::InvalidArgs("Session not found".into()))?
        };
        session
            .verify_owner(header.sender().map(|s| s.as_str()))
            .map_err(zbus::fdo::Error::AccessDenied)?;

        let mut secrets = HashMap::new();
        for item_path in items {
            let path_str = item_path.as_str();
            let segments: Vec<&str> = path_str.trim_matches('/').split('/').collect();
            if segments.len() == 6 && segments[3] == "collection" {
                let col_id = segments[4];
                let item_id = segments[5];
                if let Ok(record) = self.service.get_item(col_id, item_id).await {
                    if let Ok(secret) = self.service.get_item_secret(col_id, item_id).await {
                        if let Ok((iv, enc_val)) = session.encrypt(secret.as_slice()) {
                            secrets.insert(
                                item_path.clone(),
                                SecretStruct {
                                    session: session_path.clone(),
                                    parameters: iv,
                                    value: enc_val,
                                    content_type: record.content_type,
                                },
                            );
                        }
                    }
                }
            }
        }

        Ok(secrets)
    }

    async fn read_alias(&self, name: &str) -> zbus::fdo::Result<OwnedObjectPath> {
        if name == "default" {
            Ok(default_collection_path())
        } else {
            Ok(root_path())
        }
    }

    async fn set_alias(&self, name: &str, collection: OwnedObjectPath) -> zbus::fdo::Result<()> {
        if name == "default" && collection.as_str() == "/org/freedesktop/secrets/collection/login" {
            Ok(())
        } else {
            Err(zbus::fdo::Error::NotSupported(
                "Custom Secret Service aliases are not supported".into(),
            ))
        }
    }

    #[zbus(property)]
    async fn collections(&self) -> zbus::fdo::Result<Vec<OwnedObjectPath>> {
        let ids = self.service.get_collection_ids().await;
        let mut paths = Vec::new();
        for id in ids {
            if let Ok(p) =
                OwnedObjectPath::try_from(format!("/org/freedesktop/secrets/collection/{id}"))
            {
                paths.push(p);
            }
        }
        Ok(paths)
    }
}

/// Registers every persisted collection and item on the D-Bus `ObjectServer`.
///
/// Must be called from a method handler or startup task (never from inside a
/// `#[zbus(property)]` getter, where `zbus` holds an `ObjectServer` read lock).
pub async fn sync_dbus_objects(
    conn: &zbus::Connection,
    service: &SigilService,
    sessions: &Arc<RwLock<HashMap<OwnedObjectPath, Arc<Session>>>>,
) {
    let ids = service.get_collection_ids().await;
    for col_id in ids {
        if let Ok(col_path) =
            OwnedObjectPath::try_from(format!("/org/freedesktop/secrets/collection/{col_id}"))
        {
            let col_obj = Collection {
                id: col_id.clone(),
                service: service.clone(),
                sessions: sessions.clone(),
            };
            let _ = conn.object_server().at(&col_path, col_obj).await;
        }

        if let Ok(col) = service.get_collection(&col_id).await {
            for item_id in col.items.keys() {
                if let Ok(item_path) = OwnedObjectPath::try_from(format!(
                    "/org/freedesktop/secrets/collection/{col_id}/{item_id}"
                )) {
                    let item_obj = Item {
                        collection_id: col_id.clone(),
                        item_id: item_id.clone(),
                        service: service.clone(),
                        sessions: sessions.clone(),
                    };
                    let _ = conn.object_server().at(&item_path, item_obj).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigil_vault::FileVaultStore;

    #[tokio::test]
    async fn test_default_alias_resolution() {
        let temp_dir =
            std::env::temp_dir().join(format!("sigil_alias_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let store = FileVaultStore::new(temp_dir.clone());
        let service = SigilService::new(store);
        let secret_service = SecretServiceDbus::new(service);

        let default_alias = secret_service.read_alias("default").await.unwrap();
        assert_eq!(
            default_alias.as_str(),
            "/org/freedesktop/secrets/collection/login"
        );

        let unknown_alias = secret_service.read_alias("custom").await.unwrap();
        assert_eq!(unknown_alias.as_str(), "/");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
