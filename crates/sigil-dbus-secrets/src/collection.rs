use crate::item::{Item, SecretStruct};
use crate::session::Session;
use sigil_vault::SigilService;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use zbus::zvariant::{ObjectPath, OwnedObjectPath, Value};
use zbus::{interface, object_server::SignalEmitter};

#[derive(Clone)]
pub struct Collection {
    pub id: String,
    pub service: SigilService,
    pub sessions: Arc<RwLock<HashMap<OwnedObjectPath, Arc<Session>>>>,
}

#[interface(name = "org.freedesktop.Secret.Collection")]
impl Collection {
    #[zbus(signal)]
    pub(crate) async fn item_created(
        emitter: &SignalEmitter<'_>,
        item: &OwnedObjectPath,
    ) -> zbus::Result<()>;
    #[zbus(signal)]
    pub(crate) async fn item_changed(
        emitter: &SignalEmitter<'_>,
        item: &OwnedObjectPath,
    ) -> zbus::Result<()>;
    #[zbus(signal)]
    pub(crate) async fn item_deleted(
        emitter: &SignalEmitter<'_>,
        item: &OwnedObjectPath,
    ) -> zbus::Result<()>;

    async fn delete(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> zbus::fdo::Result<ObjectPath<'_>> {
        let item_ids: Vec<String> = self
            .service
            .get_collection(&self.id)
            .await
            .map(|c| c.items.into_keys().collect())
            .unwrap_or_default();

        self.service
            .delete_collection(&self.id)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

        for item_id in item_ids {
            if let Ok(item_path) = OwnedObjectPath::try_from(format!(
                "/org/freedesktop/secrets/collection/{}/{item_id}",
                self.id
            )) {
                let _ = conn.object_server().remove::<Item, _>(&item_path).await;
            }
        }

        if let Ok(col_path) =
            OwnedObjectPath::try_from(format!("/org/freedesktop/secrets/collection/{}", self.id))
        {
            let _ = conn
                .object_server()
                .remove::<Collection, _>(&col_path)
                .await;
        }

        Ok(ObjectPath::from_static_str_unchecked("/"))
    }

    async fn search_items(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        attributes: HashMap<String, String>,
    ) -> zbus::fdo::Result<Vec<OwnedObjectPath>> {
        let (_is_locked, matches) = self
            .service
            .search_items_with_lock_state(Some(&self.id), &attributes)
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
        Ok(paths)
    }

    async fn create_item(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
        properties: HashMap<String, Value<'_>>,
        secret: SecretStruct,
        replace: bool,
    ) -> std::result::Result<(OwnedObjectPath, OwnedObjectPath), crate::error::SecretServiceError>
    {
        if self.service.is_locked().await {
            return Err(crate::error::SecretServiceError::IsLocked(
                "Collection is locked".into(),
            ));
        }
        let label = properties
            .get("org.freedesktop.Secret.Item.Label")
            .and_then(|v| match v {
                Value::Str(s) => Some(s.to_string()),
                _ => None,
            })
            .unwrap_or_else(|| "Secret".into());

        let mut attributes = HashMap::new();
        if let Some(Value::Dict(d)) = properties.get("org.freedesktop.Secret.Item.Attributes") {
            for (k, v) in d.iter() {
                if let (Value::Str(ks), Value::Str(vs)) = (k, v) {
                    attributes.insert(ks.to_string(), vs.to_string());
                }
            }
        }

        let session = {
            let sessions = self.sessions.read().await;
            sessions.get(&secret.session).cloned().ok_or_else(|| {
                crate::error::SecretServiceError::InvalidArgs("Session not found".into())
            })?
        };
        session
            .verify_owner(header.sender().map(|s| s.as_str()))
            .map_err(crate::error::SecretServiceError::Failed)?;

        let plain_bytes = session
            .decrypt(&secret.parameters, &secret.value)
            .map_err(|e| crate::error::SecretServiceError::Failed(e.to_string()))?;

        let (item_id, changed) = self
            .service
            .create_item(
                &self.id,
                &label,
                attributes,
                plain_bytes.as_slice(),
                &secret.content_type,
                replace,
            )
            .await?;

        let item_path = OwnedObjectPath::try_from(format!(
            "/org/freedesktop/secrets/collection/{}/{item_id}",
            self.id
        ))
        .map_err(|e| crate::error::SecretServiceError::Failed(e.to_string()))?;

        let item_obj = Item {
            collection_id: self.id.clone(),
            item_id,
            service: self.service.clone(),
            sessions: self.sessions.clone(),
        };

        let _ = conn.object_server().at(&item_path, item_obj).await;

        notify_item(
            conn,
            &self.id,
            &item_path,
            if changed {
                Mutation::Changed
            } else {
                Mutation::Created
            },
        )
        .await;
        let prompt_path = OwnedObjectPath::from(ObjectPath::from_static_str_unchecked("/"));
        Ok((item_path, prompt_path))
    }

    #[zbus(property)]
    async fn items(&self) -> zbus::fdo::Result<Vec<OwnedObjectPath>> {
        let col = self
            .service
            .get_collection(&self.id)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

        let mut paths = Vec::new();
        for item_id in col.items.keys() {
            if let Ok(p) = OwnedObjectPath::try_from(format!(
                "/org/freedesktop/secrets/collection/{}/{item_id}",
                self.id
            )) {
                paths.push(p);
            }
        }
        Ok(paths)
    }

    #[zbus(property)]
    async fn label(&self) -> zbus::fdo::Result<String> {
        let col = self
            .service
            .get_collection(&self.id)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok(col.label)
    }

    #[zbus(property)]
    async fn set_label(&self, new_label: String) -> zbus::Result<()> {
        self.service
            .update_collection_label(&self.id, &new_label)
            .await
            .map_err(|e| zbus::Error::FDO(Box::new(zbus::fdo::Error::Failed(e.to_string()))))?;
        Ok(())
    }

    #[zbus(property)]
    async fn locked(&self) -> zbus::fdo::Result<bool> {
        Ok(self.service.is_locked().await)
    }

    #[zbus(property)]
    async fn created(&self) -> zbus::fdo::Result<u64> {
        let col = self
            .service
            .get_collection(&self.id)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok(col.created_at)
    }

    #[zbus(property)]
    async fn modified(&self) -> zbus::fdo::Result<u64> {
        let col = self
            .service
            .get_collection(&self.id)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok(col.modified_at)
    }
}

pub(crate) enum Mutation {
    Created,
    Changed,
    Deleted,
}

/// Delivery is best effort. A failed notification must not turn a committed
/// write into an error which a client might retry.
pub(crate) async fn notify_item(
    conn: &zbus::Connection,
    id: &str,
    path: &OwnedObjectPath,
    mutation: Mutation,
) {
    let Ok(emitter) = SignalEmitter::new(conn, format!("/org/freedesktop/secrets/collection/{id}"))
    else {
        return;
    };
    let result = match mutation {
        Mutation::Created => Collection::item_created(&emitter, path).await,
        Mutation::Changed => Collection::item_changed(&emitter, path).await,
        Mutation::Deleted => Collection::item_deleted(&emitter, path).await,
    };
    if let Err(error) = result {
        tracing::debug!(%error, "Could not send collection notification");
    }
}
