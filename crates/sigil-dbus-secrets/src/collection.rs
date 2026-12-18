use crate::item::{Item, SecretStruct};
use crate::session::Session;
use rand::RngCore;
use sigil_vault::SigilService;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use zbus::interface;
use zbus::zvariant::{ObjectPath, OwnedObjectPath, Value};

#[derive(Clone)]
pub struct Collection {
    pub id: String,
    pub service: SigilService,
    pub sessions: Arc<RwLock<HashMap<OwnedObjectPath, Arc<Session>>>>,
}

#[interface(name = "org.freedesktop.Secret.Collection")]
impl Collection {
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

        // Per the Secret Service spec, when `replace` is set the service must
        // replace an item that already has the same attribute values instead of
        // creating a duplicate. Reuse the first exact match and drop any other
        // duplicates that a previous buggy implementation may have left behind.
        let mut existing_id: Option<String> = None;
        if replace {
            if let Ok(matches) = self.service.search_items(Some(&self.id), &attributes).await {
                for (col_id, item_id) in matches {
                    if col_id != self.id {
                        continue;
                    }
                    let Ok(record) = self.service.get_item(&col_id, &item_id).await else {
                        continue;
                    };
                    if record.attributes != attributes {
                        continue;
                    }
                    if existing_id.is_none() {
                        existing_id = Some(item_id);
                    } else {
                        let _ = self.service.delete_item(&col_id, &item_id).await;
                    }
                }
            }
        }

        let item_id = existing_id.unwrap_or_else(|| format!("i_{}", rand::thread_rng().next_u64()));

        self.service
            .set_item(
                &self.id,
                &item_id,
                &label,
                attributes,
                plain_bytes.as_slice(),
                &secret.content_type,
                true,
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
