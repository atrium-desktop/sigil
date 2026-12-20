use crate::collection::{notify_item, Mutation};
use crate::session::Session;
use sigil_vault::SigilService;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use zbus::interface;
use zbus::zvariant::{ObjectPath, OwnedObjectPath};

#[derive(serde::Serialize, serde::Deserialize, zbus::zvariant::Type)]
pub struct SecretStruct {
    pub session: OwnedObjectPath,
    pub parameters: Vec<u8>,
    pub value: Vec<u8>,
    pub content_type: String,
}

impl Drop for SecretStruct {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.value.zeroize();
    }
}

pub struct Item {
    pub collection_id: String,
    pub item_id: String,
    pub service: SigilService,
    pub sessions: Arc<RwLock<HashMap<OwnedObjectPath, Arc<Session>>>>,
}

impl Item {
    async fn notify_change(&self, conn: &zbus::Connection) {
        if let Ok(path) = OwnedObjectPath::try_from(format!(
            "/org/freedesktop/secrets/collection/{}/{}",
            self.collection_id, self.item_id
        )) {
            notify_item(conn, &self.collection_id, &path, Mutation::Changed).await;
        }
    }
}

#[interface(name = "org.freedesktop.Secret.Item")]
impl Item {
    async fn delete(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> zbus::fdo::Result<ObjectPath<'_>> {
        self.service
            .delete_item(&self.collection_id, &self.item_id)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

        if let Ok(item_path) = OwnedObjectPath::try_from(format!(
            "/org/freedesktop/secrets/collection/{}/{}",
            self.collection_id, self.item_id
        )) {
            let _ = conn.object_server().remove::<Item, _>(&item_path).await;
            notify_item(conn, &self.collection_id, &item_path, Mutation::Deleted).await;
        }

        Ok(ObjectPath::from_static_str_unchecked("/"))
    }

    // zbus treats the return type of a method as the tuple of D-Bus output
    // arguments. Returning a bare struct therefore serialises its fields as
    // separate out-args (`oayays`), which is not what the Secret Service spec
    // requires. Wrapping it in a one-element tuple forces a single STRUCT
    // (`(oayays)`) on the wire, as mandated by the spec and expected by
    // libsecret/godbus clients such as gh's go-keyring.
    async fn get_secret(
        &self,
        #[zbus(header)] header: zbus::message::Header<'_>,
        session_path: OwnedObjectPath,
    ) -> Result<(SecretStruct,), crate::error::SecretServiceError> {
        let session = {
            let sessions = self.sessions.read().await;
            sessions.get(&session_path).cloned().ok_or_else(|| {
                crate::error::SecretServiceError::InvalidArgs("Session not found".into())
            })?
        };
        session
            .verify_owner(header.sender().map(|s| s.as_str()))
            .map_err(crate::error::SecretServiceError::Failed)?;

        let (secret, content_type) = self
            .service
            .item_payload(&self.collection_id, &self.item_id)
            .await?;

        let (iv, enc_val) = session
            .encrypt(secret.as_slice())
            .map_err(|e| crate::error::SecretServiceError::Failed(e.to_string()))?;

        Ok((SecretStruct {
            session: session_path,
            parameters: iv,
            value: enc_val,
            content_type,
        },))
    }

    async fn set_secret(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
        secret: SecretStruct,
    ) -> zbus::fdo::Result<()> {
        let session = {
            let sessions = self.sessions.read().await;
            sessions
                .get(&secret.session)
                .cloned()
                .ok_or_else(|| zbus::fdo::Error::InvalidArgs("Session not found".into()))?
        };
        session
            .verify_owner(header.sender().map(|s| s.as_str()))
            .map_err(zbus::fdo::Error::AccessDenied)?;

        let plain = session
            .decrypt(&secret.parameters, &secret.value)
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

        self.service
            .update_item_secret(
                &self.collection_id,
                &self.item_id,
                plain.as_slice(),
                &secret.content_type,
            )
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

        self.notify_change(conn).await;
        Ok(())
    }

    #[zbus(property)]
    async fn locked(&self) -> zbus::fdo::Result<bool> {
        Ok(self.service.is_locked().await)
    }

    #[zbus(property)]
    async fn label(&self) -> zbus::fdo::Result<String> {
        let record = self
            .service
            .get_item_metadata(&self.collection_id, &self.item_id)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok(record.label)
    }

    #[zbus(property)]
    async fn set_label(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        new_label: String,
    ) -> zbus::Result<()> {
        self.service
            .update_item_label(&self.collection_id, &self.item_id, &new_label)
            .await
            .map_err(|e| zbus::Error::FDO(Box::new(zbus::fdo::Error::Failed(e.to_string()))))?;
        self.notify_change(conn).await;
        Ok(())
    }

    #[zbus(property)]
    async fn attributes(&self) -> zbus::fdo::Result<HashMap<String, String>> {
        let record = self
            .service
            .get_item_metadata(&self.collection_id, &self.item_id)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok(record.attributes)
    }

    #[zbus(property)]
    async fn set_attributes(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        new_attrs: HashMap<String, String>,
    ) -> zbus::Result<()> {
        self.service
            .update_item_attributes(&self.collection_id, &self.item_id, new_attrs)
            .await
            .map_err(|e| zbus::Error::FDO(Box::new(zbus::fdo::Error::Failed(e.to_string()))))?;
        self.notify_change(conn).await;
        Ok(())
    }

    #[zbus(property)]
    async fn created(&self) -> zbus::fdo::Result<u64> {
        let record = self
            .service
            .get_item_metadata(&self.collection_id, &self.item_id)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok(record.created_at)
    }

    #[zbus(property)]
    async fn modified(&self) -> zbus::fdo::Result<u64> {
        let record = self
            .service
            .get_item_metadata(&self.collection_id, &self.item_id)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok(record.modified_at)
    }
}
