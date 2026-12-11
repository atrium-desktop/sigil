use super::model::{
    CanonicalAttrs, CapturedItem, ProfileError, ProfileItem, ProfileRecord, VaultSnapshot,
    ATTR_NAME, ATTR_SCHEMA, ATTR_TARGET_ATTRS, ATTR_TARGET_COLLECTION, ATTR_TARGET_LABEL,
    PROFILES_COLLECTION_LABEL, SCHEMA_ACTIVE_V1, SCHEMA_ITEM_V1,
};
use sigil_dbus_secrets::{
    decrypt_secret_service_aes128, encrypt_secret_service_aes128, DhSession, SecretStruct,
};
use sigil_types::SecretBytes;
use std::collections::{BTreeMap, HashMap, HashSet};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zeroize::{Zeroize, Zeroizing};

const DBUS_SERVICE: &str = "org.freedesktop.secrets";
const DBUS_SERVICE_PATH: &str = "/org/freedesktop/secrets";
const IFACE_SERVICE: &str = "org.freedesktop.Secret.Service";
const IFACE_COLLECTION: &str = "org.freedesktop.Secret.Collection";
const IFACE_ITEM: &str = "org.freedesktop.Secret.Item";
const IFACE_SESSION: &str = "org.freedesktop.Secret.Session";
const DH_ALGO: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

/// Abstract storage backend for the profile engine (D-Bus in production, in-memory in unit tests).
#[allow(async_fn_in_trait)]
pub trait SecretStoreBackend {
    async fn snapshot_collection(&self, collection_id: &str)
        -> Result<VaultSnapshot, ProfileError>;

    async fn upsert_item(
        &self,
        collection_id: &str,
        label: &str,
        attrs: &CanonicalAttrs,
        content_type: &str,
        secret: &[u8],
    ) -> Result<(), ProfileError>;

    async fn delete_matching_items(
        &self,
        collection_id: &str,
        attrs: &CanonicalAttrs,
    ) -> Result<(), ProfileError>;

    async fn list_profiles(&self) -> Result<Vec<ProfileRecord>, ProfileError>;

    async fn save_profile(&self, profile: &ProfileRecord) -> Result<(), ProfileError>;

    async fn delete_profile(&self, name: &str) -> Result<(), ProfileError>;

    async fn list_active_markers(
        &self,
    ) -> Result<HashMap<(String, CanonicalAttrs), String>, ProfileError>;

    async fn set_active_marker(
        &self,
        target_collection: &str,
        target_attrs: &CanonicalAttrs,
        profile_name: &str,
    ) -> Result<(), ProfileError>;

    async fn clear_active_markers_for_profile(
        &self,
        profile_name: &str,
    ) -> Result<(), ProfileError>;
}

/// Standard `org.freedesktop.secrets` D-Bus client using DH-encrypted sessions.
pub struct DbusSecretStore {
    conn: zbus::Connection,
    session_path: OwnedObjectPath,
    aes_key: Zeroizing<[u8; 16]>,
}

impl DbusSecretStore {
    /// Connects to the active D-Bus session bus (`DBUS_SESSION_BUS_ADDRESS`).
    pub async fn connect_session() -> Result<Self, ProfileError> {
        let conn = zbus::Connection::session()
            .await
            .map_err(|e| ProfileError::Backend(format!("Failed to connect to session bus: {e}")))?;
        Self::from_connection(conn).await
    }

    /// Connects using an existing `zbus::Connection` and negotiates a DH session.
    pub async fn from_connection(conn: zbus::Connection) -> Result<Self, ProfileError> {
        let proxy = zbus::Proxy::new(&conn, DBUS_SERVICE, DBUS_SERVICE_PATH, IFACE_SERVICE)
            .await
            .map_err(|e| ProfileError::Backend(format!("Failed to bind Secret Service: {e}")))?;

        let dh = DhSession::generate()
            .map_err(|e| ProfileError::Backend(format!("DH session generation failed: {e}")))?;
        let input = Value::from(dh.public_key.clone());

        let (output, session_path): (OwnedValue, OwnedObjectPath) = proxy
            .call("OpenSession", &(DH_ALGO, input))
            .await
            .map_err(|e| {
                ProfileError::Backend(format!(
                    "OpenSession failed (is `sigil` running on org.freedesktop.secrets?): {e}"
                ))
            })?;

        let peer_pub: Vec<u8> = output.try_into().map_err(|e| {
            ProfileError::Backend(format!("Invalid DH public key returned by daemon: {e}"))
        })?;
        let mut raw_key = dh
            .derive_shared_key(&peer_pub)
            .map_err(|e| ProfileError::Backend(format!("DH key derivation failed: {e}")))?;
        let aes_key = Zeroizing::new(raw_key);
        raw_key.zeroize();

        Ok(Self {
            conn,
            session_path,
            aes_key,
        })
    }

    /// Explicitly closes the Secret Service D-Bus session.
    pub async fn close(self) {
        if let Ok(proxy) =
            zbus::Proxy::new(&self.conn, DBUS_SERVICE, &self.session_path, IFACE_SESSION).await
        {
            let _: Result<(), _> = proxy.call("Close", &()).await;
        }
    }

    async fn service_proxy(&self) -> Result<zbus::Proxy<'_>, ProfileError> {
        zbus::Proxy::new(&self.conn, DBUS_SERVICE, DBUS_SERVICE_PATH, IFACE_SERVICE)
            .await
            .map_err(|e| ProfileError::Backend(e.to_string()))
    }

    async fn collection_proxy<'a>(
        &'a self,
        path: &'a OwnedObjectPath,
    ) -> Result<zbus::Proxy<'a>, ProfileError> {
        zbus::Proxy::new(&self.conn, DBUS_SERVICE, path.as_str(), IFACE_COLLECTION)
            .await
            .map_err(|e| ProfileError::Backend(e.to_string()))
    }

    async fn item_proxy<'a>(
        &'a self,
        path: &'a OwnedObjectPath,
    ) -> Result<zbus::Proxy<'a>, ProfileError> {
        zbus::Proxy::new(&self.conn, DBUS_SERVICE, path.as_str(), IFACE_ITEM)
            .await
            .map_err(|e| ProfileError::Backend(e.to_string()))
    }

    async fn ensure_unlocked(&self, col_path: &OwnedObjectPath) -> Result<(), ProfileError> {
        let col = self.collection_proxy(col_path).await?;
        let locked: bool = col.get_property("Locked").await.map_err(|e| {
            ProfileError::Backend(format!("Failed to read collection lock state: {e}"))
        })?;
        if locked {
            return Err(ProfileError::VaultLocked);
        }
        Ok(())
    }

    /// Checks whether the default/login collection is locked. Used when
    /// `sigil_profiles` is absent so a freshly-booted locked vault reports
    /// `VaultLocked` instead of pretending no profiles exist.
    async fn ensure_vault_unlocked(&self) -> Result<(), ProfileError> {
        if let Some(login_path) = self.find_collection_path("default").await? {
            self.ensure_unlocked(&login_path).await?;
        } else if let Some(login_path) = self.find_collection_path("login").await? {
            self.ensure_unlocked(&login_path).await?;
        }
        Ok(())
    }

    async fn find_collection_path(
        &self,
        id_or_label: &str,
    ) -> Result<Option<OwnedObjectPath>, ProfileError> {
        let svc = self.service_proxy().await?;
        if id_or_label == "default" {
            let path: OwnedObjectPath = svc
                .call("ReadAlias", &("default",))
                .await
                .map_err(|e| ProfileError::Backend(e.to_string()))?;
            if path.as_str() != "/" {
                return Ok(Some(path));
            }
        }

        let collections: Vec<OwnedObjectPath> = svc
            .get_property("Collections")
            .await
            .map_err(|e| ProfileError::Backend(format!("Failed to list collections: {e}")))?;

        let suffix = format!("/{id_or_label}");
        for path in &collections {
            if path.as_str().ends_with(&suffix) {
                return Ok(Some(path.clone()));
            }
        }

        for path in collections {
            let col = self.collection_proxy(&path).await?;
            if let Ok(label) = col.get_property::<String>("Label").await {
                if label == id_or_label {
                    return Ok(Some(path));
                }
            }
        }

        Ok(None)
    }

    async fn resolve_target_collection(
        &self,
        collection_id: &str,
    ) -> Result<OwnedObjectPath, ProfileError> {
        self.find_collection_path(collection_id)
            .await?
            .ok_or_else(|| ProfileError::Backend(format!("Collection '{collection_id}' not found")))
    }

    async fn get_or_create_profiles_collection(&self) -> Result<OwnedObjectPath, ProfileError> {
        if let Some(path) = self.find_collection_path(PROFILES_COLLECTION_LABEL).await? {
            return Ok(path);
        }

        // Ensure the vault is unlocked before creating the profiles collection.
        self.ensure_vault_unlocked().await?;

        let svc = self.service_proxy().await?;
        let mut props: HashMap<&str, Value<'_>> = HashMap::new();
        props.insert(
            "org.freedesktop.Secret.Collection.Label",
            Value::from(PROFILES_COLLECTION_LABEL),
        );
        let (col_path, prompt): (OwnedObjectPath, OwnedObjectPath) = svc
            .call("CreateCollection", &(props, ""))
            .await
            .map_err(|e| {
                ProfileError::Backend(format!(
                    "Failed to create '{PROFILES_COLLECTION_LABEL}' collection: {e}"
                ))
            })?;
        if col_path.as_str() == "/" {
            return Err(ProfileError::Backend(format!(
                "Secret Service required interactive prompt '{prompt}' to create '{PROFILES_COLLECTION_LABEL}'"
            )));
        }
        Ok(col_path)
    }

    fn encrypt_secret(
        &self,
        secret: &[u8],
        content_type: &str,
    ) -> Result<SecretStruct, ProfileError> {
        let (iv, ciphertext) = encrypt_secret_service_aes128(&self.aes_key, secret)
            .map_err(|e| ProfileError::Backend(format!("Session encryption failed: {e}")))?;
        Ok(SecretStruct {
            session: self.session_path.clone(),
            parameters: iv,
            value: ciphertext,
            content_type: content_type.to_string(),
        })
    }

    fn decrypt_secret(&self, secret: &SecretStruct) -> Result<SecretBytes, ProfileError> {
        decrypt_secret_service_aes128(&self.aes_key, &secret.parameters, &secret.value)
            .map_err(|e| ProfileError::Backend(format!("Session decryption failed: {e}")))
    }

    async fn read_items_by_paths(
        &self,
        paths: Vec<OwnedObjectPath>,
    ) -> Result<Vec<(OwnedObjectPath, CapturedItem)>, ProfileError> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }

        let svc = self.service_proxy().await?;
        let secrets_map: HashMap<OwnedObjectPath, SecretStruct> = svc
            .call("GetSecrets", &(paths.clone(), self.session_path.clone()))
            .await
            .map_err(|e| ProfileError::Backend(format!("GetSecrets failed: {e}")))?;

        let mut results = Vec::with_capacity(paths.len());
        for path in paths {
            let Some(secret_struct) = secrets_map.get(&path) else {
                continue;
            };
            let item = self.item_proxy(&path).await?;
            let label: String = item
                .get_property("Label")
                .await
                .map_err(|e| ProfileError::Backend(format!("Failed to read Item.Label: {e}")))?;
            let raw_attrs: HashMap<String, String> =
                item.get_property("Attributes").await.map_err(|e| {
                    ProfileError::Backend(format!("Failed to read Item.Attributes: {e}"))
                })?;

            let plain = self.decrypt_secret(secret_struct)?;
            let captured = CapturedItem::new(
                label,
                CanonicalAttrs::from_hash_map(raw_attrs),
                secret_struct.content_type.clone(),
                plain,
            );
            results.push((path, captured));
        }

        Ok(results)
    }

    async fn create_item_in_collection(
        &self,
        col_path: &OwnedObjectPath,
        label: &str,
        attrs: &CanonicalAttrs,
        content_type: &str,
        secret: &[u8],
    ) -> Result<OwnedObjectPath, ProfileError> {
        self.ensure_unlocked(col_path).await?;
        let col = self.collection_proxy(col_path).await?;

        let mut props: HashMap<&str, Value<'_>> = HashMap::new();
        props.insert("org.freedesktop.Secret.Item.Label", Value::from(label));
        props.insert(
            "org.freedesktop.Secret.Item.Attributes",
            Value::from(attrs.to_hash_map()),
        );

        let encrypted = self.encrypt_secret(secret, content_type)?;
        let (item_path, prompt): (OwnedObjectPath, OwnedObjectPath) = col
            .call("CreateItem", &(props, encrypted, true))
            .await
            .map_err(|e| ProfileError::Backend(format!("CreateItem failed: {e}")))?;
        if item_path.as_str() == "/" {
            return Err(ProfileError::Backend(format!(
                "Secret Service required interactive prompt '{prompt}' to create item '{label}'"
            )));
        }
        Ok(item_path)
    }
}

impl SecretStoreBackend for DbusSecretStore {
    async fn snapshot_collection(
        &self,
        collection_id: &str,
    ) -> Result<VaultSnapshot, ProfileError> {
        let col_path = self.resolve_target_collection(collection_id).await?;
        self.ensure_unlocked(&col_path).await?;

        let col = self.collection_proxy(&col_path).await?;
        let empty: HashMap<String, String> = HashMap::new();
        let mut paths: Vec<OwnedObjectPath> = col
            .call("SearchItems", &(empty,))
            .await
            .map_err(|e| ProfileError::Backend(format!("SearchItems failed: {e}")))?;
        paths.sort_by(|a, b| a.as_str().cmp(b.as_str()));

        let mut snapshot = VaultSnapshot::empty();
        for (path, item) in self.read_items_by_paths(paths).await? {
            if snapshot
                .items
                .insert(item.attributes.clone(), item)
                .is_some()
            {
                tracing::warn!(
                    collection = collection_id,
                    item_path = path.as_str(),
                    "Duplicate Secret Service item attributes detected during snapshot; keeping deterministic last entry"
                );
            }
        }
        Ok(snapshot)
    }

    async fn upsert_item(
        &self,
        collection_id: &str,
        label: &str,
        attrs: &CanonicalAttrs,
        content_type: &str,
        secret: &[u8],
    ) -> Result<(), ProfileError> {
        let col_path = self.resolve_target_collection(collection_id).await?;
        let _ = self
            .create_item_in_collection(&col_path, label, attrs, content_type, secret)
            .await?;
        Ok(())
    }

    async fn delete_matching_items(
        &self,
        collection_id: &str,
        attrs: &CanonicalAttrs,
    ) -> Result<(), ProfileError> {
        let col_path = self.resolve_target_collection(collection_id).await?;
        self.ensure_unlocked(&col_path).await?;

        let col = self.collection_proxy(&col_path).await?;
        let paths: Vec<OwnedObjectPath> = col
            .call("SearchItems", &(attrs.to_hash_map(),))
            .await
            .map_err(|e| ProfileError::Backend(format!("SearchItems failed: {e}")))?;

        for path in paths {
            let item = self.item_proxy(&path).await?;
            let raw_attrs: HashMap<String, String> = item
                .get_property("Attributes")
                .await
                .map_err(|e| ProfileError::Backend(e.to_string()))?;
            if CanonicalAttrs::from_hash_map(raw_attrs) == *attrs {
                let _: OwnedObjectPath = item
                    .call("Delete", &())
                    .await
                    .map_err(|e| ProfileError::Backend(format!("Item.Delete failed: {e}")))?;
            }
        }
        Ok(())
    }

    async fn list_profiles(&self) -> Result<Vec<ProfileRecord>, ProfileError> {
        let Some(col_path) = self.find_collection_path(PROFILES_COLLECTION_LABEL).await? else {
            self.ensure_vault_unlocked().await?;
            return Ok(Vec::new());
        };
        self.ensure_unlocked(&col_path).await?;

        let col = self.collection_proxy(&col_path).await?;
        let mut filter = HashMap::new();
        filter.insert(ATTR_SCHEMA.to_string(), SCHEMA_ITEM_V1.to_string());
        let paths: Vec<OwnedObjectPath> = col
            .call("SearchItems", &(filter,))
            .await
            .map_err(|e| ProfileError::Backend(format!("SearchItems(profiles) failed: {e}")))?;

        let mut grouped: BTreeMap<String, Vec<ProfileItem>> = BTreeMap::new();
        for (_path, captured) in self.read_items_by_paths(paths).await? {
            let attrs = &captured.attributes.0;
            let Some(name) = attrs.get(ATTR_NAME) else {
                continue;
            };
            let Some(target_collection) = attrs.get(ATTR_TARGET_COLLECTION) else {
                continue;
            };
            let Some(target_label) = attrs.get(ATTR_TARGET_LABEL) else {
                continue;
            };
            let Some(target_attrs_raw) = attrs.get(ATTR_TARGET_ATTRS) else {
                continue;
            };
            let target_attrs = CanonicalAttrs::from_canonical_json(target_attrs_raw)?;

            grouped.entry(name.clone()).or_default().push(ProfileItem {
                target_collection: target_collection.clone(),
                target_label: target_label.clone(),
                target_attrs,
                content_type: captured.content_type,
                secret: captured.secret,
                fingerprint: captured.fingerprint,
            });
        }

        let mut profiles = Vec::with_capacity(grouped.len());
        for (name, mut items) in grouped {
            items.sort_by(|a, b| {
                a.target_collection
                    .cmp(&b.target_collection)
                    .then_with(|| a.target_attrs.cmp(&b.target_attrs))
            });
            profiles.push(ProfileRecord { name, items });
        }
        Ok(profiles)
    }

    async fn save_profile(&self, profile: &ProfileRecord) -> Result<(), ProfileError> {
        // Upsert-then-prune: write/replace all new items first so a mid-flight
        // failure can never leave the profile deleted or empty.
        let col_path = self.get_or_create_profiles_collection().await?;
        let mut kept_paths = HashSet::with_capacity(profile.items.len());

        for item in &profile.items {
            let mut attrs_map = BTreeMap::new();
            attrs_map.insert(ATTR_SCHEMA.to_string(), SCHEMA_ITEM_V1.to_string());
            attrs_map.insert(ATTR_NAME.to_string(), profile.name.clone());
            attrs_map.insert(
                ATTR_TARGET_COLLECTION.to_string(),
                item.target_collection.clone(),
            );
            attrs_map.insert(ATTR_TARGET_LABEL.to_string(), item.target_label.clone());
            attrs_map.insert(
                ATTR_TARGET_ATTRS.to_string(),
                item.target_attrs.to_canonical_json()?,
            );

            let label = format!("sigil profile '{}' ({})", profile.name, item.target_label);
            let path = self
                .create_item_in_collection(
                    &col_path,
                    &label,
                    &CanonicalAttrs(attrs_map),
                    &item.content_type,
                    item.secret.as_slice(),
                )
                .await?;
            kept_paths.insert(path);
        }

        // Now prune any stale items previously owned by this profile name.
        let col = self.collection_proxy(&col_path).await?;
        let mut filter = HashMap::new();
        filter.insert(ATTR_SCHEMA.to_string(), SCHEMA_ITEM_V1.to_string());
        filter.insert(ATTR_NAME.to_string(), profile.name.clone());
        let existing_paths: Vec<OwnedObjectPath> = col
            .call("SearchItems", &(filter,))
            .await
            .map_err(|e| ProfileError::Backend(e.to_string()))?;

        for path in existing_paths {
            if !kept_paths.contains(&path) {
                let item = self.item_proxy(&path).await?;
                let _: OwnedObjectPath = item
                    .call("Delete", &())
                    .await
                    .map_err(|e| ProfileError::Backend(e.to_string()))?;
            }
        }
        Ok(())
    }

    async fn delete_profile(&self, name: &str) -> Result<(), ProfileError> {
        self.delete_profile_items_only(name).await?;
        self.clear_active_markers_for_profile(name).await?;
        Ok(())
    }

    async fn list_active_markers(
        &self,
    ) -> Result<HashMap<(String, CanonicalAttrs), String>, ProfileError> {
        let Some(col_path) = self.find_collection_path(PROFILES_COLLECTION_LABEL).await? else {
            self.ensure_vault_unlocked().await?;
            return Ok(HashMap::new());
        };
        self.ensure_unlocked(&col_path).await?;

        let col = self.collection_proxy(&col_path).await?;
        let mut filter = HashMap::new();
        filter.insert(ATTR_SCHEMA.to_string(), SCHEMA_ACTIVE_V1.to_string());
        let paths: Vec<OwnedObjectPath> = col
            .call("SearchItems", &(filter,))
            .await
            .map_err(|e| ProfileError::Backend(e.to_string()))?;

        let mut markers = HashMap::new();
        for (_path, captured) in self.read_items_by_paths(paths).await? {
            let attrs = &captured.attributes.0;
            let Some(target_col) = attrs.get(ATTR_TARGET_COLLECTION) else {
                continue;
            };
            let Some(target_attrs_raw) = attrs.get(ATTR_TARGET_ATTRS) else {
                continue;
            };
            let target_attrs = CanonicalAttrs::from_canonical_json(target_attrs_raw)?;
            if let Ok(profile_name) = std::str::from_utf8(captured.secret.as_slice()) {
                markers.insert((target_col.clone(), target_attrs), profile_name.to_string());
            }
        }
        Ok(markers)
    }

    async fn set_active_marker(
        &self,
        target_collection: &str,
        target_attrs: &CanonicalAttrs,
        profile_name: &str,
    ) -> Result<(), ProfileError> {
        let col_path = self.get_or_create_profiles_collection().await?;
        let mut attrs_map = BTreeMap::new();
        attrs_map.insert(ATTR_SCHEMA.to_string(), SCHEMA_ACTIVE_V1.to_string());
        attrs_map.insert(
            ATTR_TARGET_COLLECTION.to_string(),
            target_collection.to_string(),
        );
        attrs_map.insert(
            ATTR_TARGET_ATTRS.to_string(),
            target_attrs.to_canonical_json()?,
        );

        let label = format!(
            "sigil active profile marker ({}: {})",
            target_collection,
            target_attrs.display_summary()
        );
        let _ = self
            .create_item_in_collection(
                &col_path,
                &label,
                &CanonicalAttrs(attrs_map),
                "text/plain",
                profile_name.as_bytes(),
            )
            .await?;
        Ok(())
    }

    async fn clear_active_markers_for_profile(
        &self,
        profile_name: &str,
    ) -> Result<(), ProfileError> {
        let Some(col_path) = self.find_collection_path(PROFILES_COLLECTION_LABEL).await? else {
            self.ensure_vault_unlocked().await?;
            return Ok(());
        };
        self.ensure_unlocked(&col_path).await?;

        let col = self.collection_proxy(&col_path).await?;
        let mut filter = HashMap::new();
        filter.insert(ATTR_SCHEMA.to_string(), SCHEMA_ACTIVE_V1.to_string());
        let paths: Vec<OwnedObjectPath> = col
            .call("SearchItems", &(filter,))
            .await
            .map_err(|e| ProfileError::Backend(e.to_string()))?;

        for (path, captured) in self.read_items_by_paths(paths).await? {
            if captured.secret.as_slice() == profile_name.as_bytes() {
                let item = self.item_proxy(&path).await?;
                let _: OwnedObjectPath = item
                    .call("Delete", &())
                    .await
                    .map_err(|e| ProfileError::Backend(e.to_string()))?;
            }
        }
        Ok(())
    }
}

impl DbusSecretStore {
    async fn delete_profile_items_only(&self, name: &str) -> Result<(), ProfileError> {
        let Some(col_path) = self.find_collection_path(PROFILES_COLLECTION_LABEL).await? else {
            self.ensure_vault_unlocked().await?;
            return Ok(());
        };
        self.ensure_unlocked(&col_path).await?;

        let col = self.collection_proxy(&col_path).await?;
        let mut filter = HashMap::new();
        filter.insert(ATTR_SCHEMA.to_string(), SCHEMA_ITEM_V1.to_string());
        filter.insert(ATTR_NAME.to_string(), name.to_string());
        let paths: Vec<OwnedObjectPath> = col
            .call("SearchItems", &(filter,))
            .await
            .map_err(|e| ProfileError::Backend(e.to_string()))?;

        for path in paths {
            let item = self.item_proxy(&path).await?;
            let _: OwnedObjectPath = item
                .call("Delete", &())
                .await
                .map_err(|e| ProfileError::Backend(e.to_string()))?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub mod mock {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct InMemorySecretStore {
        collections: Mutex<HashMap<String, BTreeMap<CanonicalAttrs, CapturedItem>>>,
        profiles: Mutex<BTreeMap<String, ProfileRecord>>,
        active_markers: Mutex<HashMap<(String, CanonicalAttrs), String>>,
    }

    impl InMemorySecretStore {
        pub fn new() -> Self {
            let store = Self::default();
            store
                .collections
                .lock()
                .unwrap()
                .insert("login".to_string(), BTreeMap::new());
            store
        }

        pub fn put_live(
            &self,
            collection: &str,
            label: &str,
            attrs: CanonicalAttrs,
            secret: &[u8],
        ) {
            let mut cols = self.collections.lock().unwrap();
            let col = cols.entry(collection.to_string()).or_default();
            col.insert(
                attrs.clone(),
                CapturedItem::new(
                    label.to_string(),
                    attrs,
                    "text/plain".to_string(),
                    SecretBytes::new(secret.to_vec()),
                ),
            );
        }

        pub fn get_live(&self, collection: &str, attrs: &CanonicalAttrs) -> Option<Vec<u8>> {
            self.collections
                .lock()
                .unwrap()
                .get(collection)
                .and_then(|c| c.get(attrs))
                .map(|i| i.secret.as_slice().to_vec())
        }
    }

    impl SecretStoreBackend for InMemorySecretStore {
        async fn snapshot_collection(
            &self,
            collection_id: &str,
        ) -> Result<VaultSnapshot, ProfileError> {
            let cols = self.collections.lock().unwrap();
            let items = cols.get(collection_id).cloned().ok_or_else(|| {
                ProfileError::Backend(format!("Collection '{collection_id}' not found"))
            })?;
            Ok(VaultSnapshot { items })
        }

        async fn upsert_item(
            &self,
            collection_id: &str,
            label: &str,
            attrs: &CanonicalAttrs,
            content_type: &str,
            secret: &[u8],
        ) -> Result<(), ProfileError> {
            let mut cols = self.collections.lock().unwrap();
            let col = cols.entry(collection_id.to_string()).or_default();
            col.insert(
                attrs.clone(),
                CapturedItem::new(
                    label.to_string(),
                    attrs.clone(),
                    content_type.to_string(),
                    SecretBytes::new(secret.to_vec()),
                ),
            );
            Ok(())
        }

        async fn delete_matching_items(
            &self,
            collection_id: &str,
            attrs: &CanonicalAttrs,
        ) -> Result<(), ProfileError> {
            let mut cols = self.collections.lock().unwrap();
            if let Some(col) = cols.get_mut(collection_id) {
                col.remove(attrs);
            }
            Ok(())
        }

        async fn list_profiles(&self) -> Result<Vec<ProfileRecord>, ProfileError> {
            Ok(self.profiles.lock().unwrap().values().cloned().collect())
        }

        async fn save_profile(&self, profile: &ProfileRecord) -> Result<(), ProfileError> {
            self.profiles
                .lock()
                .unwrap()
                .insert(profile.name.clone(), profile.clone());
            Ok(())
        }

        async fn delete_profile(&self, name: &str) -> Result<(), ProfileError> {
            self.profiles.lock().unwrap().remove(name);
            self.clear_active_markers_for_profile(name).await?;
            Ok(())
        }

        async fn list_active_markers(
            &self,
        ) -> Result<HashMap<(String, CanonicalAttrs), String>, ProfileError> {
            Ok(self.active_markers.lock().unwrap().clone())
        }

        async fn set_active_marker(
            &self,
            target_collection: &str,
            target_attrs: &CanonicalAttrs,
            profile_name: &str,
        ) -> Result<(), ProfileError> {
            self.active_markers.lock().unwrap().insert(
                (target_collection.to_string(), target_attrs.clone()),
                profile_name.to_string(),
            );
            Ok(())
        }

        async fn clear_active_markers_for_profile(
            &self,
            profile_name: &str,
        ) -> Result<(), ProfileError> {
            self.active_markers
                .lock()
                .unwrap()
                .retain(|_, v| v != profile_name);
            Ok(())
        }
    }
}
