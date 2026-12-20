pub mod overlay;
use crate::crypto::{
    decrypt_xchacha20poly1305, derive_app_secret, derive_item_key, encrypt_xchacha20poly1305,
    LockedKeyBox, MasterKey,
};
use crate::domain::{LockState, Namespace, Purpose, Result, SecretBytes, SigilError, Subject};
use crate::store::{FileVaultStore, StoredCollection, StoredItem, StoredVaultData};
use overlay::OverlayMap;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{watch, Mutex, RwLock};
use tracing::info;
use zeroize::Zeroize;

fn current_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Clone, Debug)]
pub struct ItemMetadata {
    pub id: String,
    pub label: String,
    pub attributes: HashMap<String, String>,
    pub content_type: String,
    pub created_at: u64,
    pub modified_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ItemRecord {
    pub id: String,
    pub label: String,
    pub attributes: HashMap<String, String>,
    pub encrypted_secret: Vec<u8>,
    pub content_type: String,
    pub created_at: u64,
    pub modified_at: u64,
}

impl ItemRecord {
    pub fn metadata(&self) -> ItemMetadata {
        ItemMetadata {
            id: self.id.clone(),
            label: self.label.clone(),
            attributes: self.attributes.clone(),
            content_type: self.content_type.clone(),
            created_at: self.created_at,
            modified_at: self.modified_at,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CollectionRecord {
    pub id: String,
    pub label: String,
    pub items: HashMap<String, ItemRecord>,
    pub created_at: u64,
    pub modified_at: u64,
}

fn seal_item(key: &LockedKeyBox, id: &str, secret: &[u8]) -> Result<Vec<u8>> {
    let item_key = derive_item_key(&key.to_master_key(), id);
    Ok(encrypt_xchacha20poly1305(&item_key, secret, b"")?)
}

impl CollectionRecord {
    fn put(
        &mut self,
        key: &LockedKeyBox,
        id: &str,
        label: &str,
        attributes: HashMap<String, String>,
        secret: &[u8],
        content_type: &str,
    ) -> Result<()> {
        let now = current_timestamp();
        let created_at = self.items.get(id).map_or(now, |i| i.created_at);
        let encrypted_secret = seal_item(key, id, secret)?;
        self.items.insert(
            id.into(),
            ItemRecord {
                id: id.into(),
                label: label.into(),
                attributes,
                encrypted_secret,
                content_type: content_type.into(),
                created_at,
                modified_at: now,
            },
        );
        Ok(())
    }
}

struct ServiceInner {
    store: FileVaultStore,
    version: Option<crate::store::file_store::DataVersion>,
    locked_key: Option<LockedKeyBox>,
    collections: HashMap<String, CollectionRecord>,
    overlays: OverlayMap,
    stage: Option<Arc<overlay::Stage>>,
}

#[derive(Clone)]
pub struct SigilService {
    inner: Arc<RwLock<ServiceInner>>,
    write_lock: Arc<Mutex<()>>,
    unlock_tx: Arc<watch::Sender<u64>>,
    lock_tx: Arc<watch::Sender<u64>>,
}

enum Write {
    Application,
    Management,
    Commit,
}

impl SigilService {
    pub fn new(store: FileVaultStore) -> Self {
        let (unlock_tx, _rx) = watch::channel(0u64);
        let mut collections = HashMap::new();
        let now = current_timestamp();
        // Ensure default "login" collection exists in state
        collections.insert(
            "login".to_string(),
            CollectionRecord {
                id: "login".to_string(),
                label: "Login".to_string(),
                items: HashMap::new(),
                created_at: now,
                modified_at: now,
            },
        );

        Self {
            inner: Arc::new(RwLock::new(ServiceInner {
                store,
                version: None,
                locked_key: None,
                collections,
                overlays: Default::default(),
                stage: None,
            })),
            write_lock: Arc::new(Mutex::new(())),
            unlock_tx: Arc::new(unlock_tx),
            lock_tx: Arc::new(watch::channel(0).0),
        }
    }

    /// Subscribes to vault unlock generation updates so listeners (such as the
    /// D-Bus ObjectServer registrar) can react to unlocks from any path (PAM,
    /// native IPC, interactive prompt, or recovery).
    pub fn subscribe_unlock(&self) -> watch::Receiver<u64> {
        self.unlock_tx.subscribe()
    }

    /// Invalidates in-flight work even if the vault was already locked.
    pub fn subscribe_lock(&self) -> watch::Receiver<u64> {
        self.lock_tx.subscribe()
    }

    pub async fn lock_state(&self) -> LockState {
        let inner = self.inner.read().await;
        if inner.locked_key.is_some() {
            LockState::Unlocked
        } else if !inner.store.exists() {
            LockState::Uninitialized
        } else if inner.store.is_desynced() {
            LockState::Desynced
        } else {
            LockState::Locked
        }
    }

    pub async fn is_locked(&self) -> bool {
        let inner = self.inner.read().await;
        inner.locked_key.is_none()
    }

    pub async fn lock(&self) -> Result<()> {
        // Do not wait for a slow filesystem before revoking access.
        let mut inner = self.inner.write().await;
        self.lock_tx
            .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
        if let Some(stage) = inner.stage.take() {
            // Locked searches must see committed metadata, not temporary items.
            if stage.restore(&mut inner.collections).is_err() {
                inner.collections.clear();
            }
        }
        inner.overlays.clear();
        if inner.locked_key.take().is_some() {
            info!("Master key cleared from LockedMemoryBox. Credential service locked.");
        }
        // Wipe all secret payloads while retaining non-secret item metadata
        // (id, label, attributes) so Secret Service `SearchItems` can report
        // matched locked items per the Freedesktop Secret Service spec instead
        // of returning `([], [])` and causing clients like Chromium/libsecret
        // to assume no keyring entry exists.
        for col in inner.collections.values_mut() {
            for item in col.items.values_mut() {
                item.encrypted_secret.zeroize();
                item.encrypted_secret.clear();
                item.encrypted_secret.shrink_to_fit();
            }
        }
        Ok(())
    }

    pub async fn unlock_with_master_key(&self, key: MasterKey) -> Result<()> {
        let epoch = *self.lock_tx.borrow();
        self.finish_unlock(key, epoch).await
    }

    async fn finish_unlock(&self, key: MasterKey, epoch: u64) -> Result<()> {
        let _write = self.write_lock.lock().await;
        let store = {
            let inner = self.inner.read().await;
            inner.store.clone()
        };
        let key_for_load = MasterKey::new(*key.as_bytes());
        let loaded = tokio::task::spawn_blocking(move || store.load_versioned(&key_for_load))
            .await
            .map_err(|e| SigilError::StorageFailure(format!("vault load task failed: {e}")))??;

        let mut inner = self.inner.write().await;
        if *self.lock_tx.borrow() != epoch {
            return Err(SigilError::Cancelled);
        }
        let locked_key = LockedKeyBox::try_new(&key).map_err(|err| {
            SigilError::StorageFailure(format!(
                "Unable to protect master key memory (check RLIMIT_MEMLOCK): {err}"
            ))
        })?;
        let now = current_timestamp();
        if let Some((data, version)) = loaded {
            let mut collections = HashMap::new();
            for col in data.collections {
                let mut items = HashMap::new();
                for item in col.items {
                    if items.contains_key(&item.id) {
                        return Err(SigilError::CorruptData("Duplicate item ID".into()));
                    }
                    items.insert(
                        item.id.clone(),
                        ItemRecord {
                            id: item.id.clone(),
                            label: item.label.clone(),
                            attributes: item.attributes.clone(),
                            encrypted_secret: item.encrypted_secret.clone(),
                            content_type: item.content_type.clone(),
                            created_at: item.created_at,
                            modified_at: item.modified_at,
                        },
                    );
                }
                let col_created = if col.created_at == 0 {
                    now
                } else {
                    col.created_at
                };
                let col_modified = if col.modified_at == 0 {
                    now
                } else {
                    col.modified_at
                };
                if collections.contains_key(&col.id) {
                    return Err(SigilError::CorruptData("Duplicate collection ID".into()));
                }
                collections.insert(
                    col.id.clone(),
                    CollectionRecord {
                        id: col.id,
                        label: col.label,
                        items,
                        created_at: col_created,
                        modified_at: col_modified,
                    },
                );
            }
            let mut overlays = data.overlays;
            overlay::swap_enabled(&mut collections, &mut overlays)?;
            // Ensure default login collection always present
            collections
                .entry("login".to_string())
                .or_insert_with(|| CollectionRecord {
                    id: "login".to_string(),
                    label: "Login".to_string(),
                    items: HashMap::new(),
                    created_at: now,
                    modified_at: now,
                });
            inner.collections = collections;
            inner.overlays = overlays;
            inner.version = Some(version);
        } else if inner.version.is_some() {
            return Err(SigilError::CorruptData(
                "Previously loaded vault disappeared".into(),
            ));
        } else if let Some(stage) = &inner.stage {
            // An empty vault may have no backing file yet.
            if stage.is_clean() {
                let mut original = HashMap::new();
                stage.restore(&mut original)?;
                inner.collections = original;
            }
        }
        inner.stage = None;
        inner.locked_key = Some(locked_key);
        self.unlock_tx.send_modify(|gen| *gen = gen.wrapping_add(1));
        drop(inner);
        info!("Credential service successfully unlocked (key memory-locked).");
        Ok(())
    }

    pub async fn unlock_with_password(&self, password: &str) -> Result<()> {
        let epoch = *self.lock_tx.borrow();
        let store = {
            let inner = self.inner.read().await;
            inner.store.clone()
        };
        let pwd = zeroize::Zeroizing::new(password.to_owned());
        let key = tokio::task::spawn_blocking(move || {
            // Zero-touch automatic provisioning if vault does not exist yet
            if !store.exists() {
                info!(
                    "No existing vault found. Auto-provisioning initial envelope vault with password."
                );
                match store.initialize_with_password(&pwd) {
                    Ok(key) => Ok(key),
                    Err(SigilError::AlreadyExists(_)) => store.unlock_with_password(&pwd),
                    Err(e) => Err(e),
                }
            } else {
                store.unlock_with_password(&pwd)
            }
        })
        .await
        .map_err(|e| SigilError::CryptoFailure(format!("unlock task failed: {e}")))??;
        self.finish_unlock(key, epoch).await
    }

    pub async fn rotate_password(&self, old_password: &str, new_password: &str) -> Result<()> {
        let store = {
            let inner = self.inner.read().await;
            inner.store.clone()
        };
        let old_pwd = zeroize::Zeroizing::new(old_password.to_owned());
        let new_pwd = zeroize::Zeroizing::new(new_password.to_owned());
        tokio::task::spawn_blocking(move || store.rotate_password(&old_pwd, &new_pwd))
            .await
            .map_err(|e| SigilError::CryptoFailure(format!("rotate task failed: {e}")))?
    }

    pub async fn recover_and_sync(&self, recovery_secret: &str, new_password: &str) -> Result<()> {
        let epoch = *self.lock_tx.borrow();
        let store = {
            let inner = self.inner.read().await;
            inner.store.clone()
        };
        let rec = zeroize::Zeroizing::new(recovery_secret.to_owned());
        let new_pwd = zeroize::Zeroizing::new(new_password.to_owned());
        let key = tokio::task::spawn_blocking(move || store.recover_and_sync(&rec, &new_pwd))
            .await
            .map_err(|e| SigilError::CryptoFailure(format!("recovery task failed: {e}")))??;
        self.finish_unlock(key, epoch).await
    }

    /// Enrolls an emergency recovery key into Slot 1 while the vault is unlocked.
    pub async fn enroll_recovery_key(&self, recovery_key: &str) -> Result<()> {
        let (store, volume_key) = {
            let inner = self.inner.read().await;
            let locked_key = inner.locked_key.as_ref().ok_or(SigilError::Locked)?;
            (inner.store.clone(), locked_key.to_master_key())
        };
        let rkey = zeroize::Zeroizing::new(recovery_key.to_owned());
        tokio::task::spawn_blocking(move || store.enroll_recovery_key(&volume_key, &rkey))
            .await
            .map_err(|e| SigilError::CryptoFailure(format!("enroll task failed: {e}")))?
    }

    /// Unlocks the vault using the emergency recovery key from Slot 1.
    pub async fn unlock_with_recovery_key(&self, recovery_key: &str) -> Result<()> {
        let epoch = *self.lock_tx.borrow();
        let store = {
            let inner = self.inner.read().await;
            inner.store.clone()
        };
        let rkey = zeroize::Zeroizing::new(recovery_key.to_owned());
        let key = tokio::task::spawn_blocking(move || store.unseal_slot_with_recovery_key(&rkey))
            .await
            .map_err(|e| {
                SigilError::CryptoFailure(format!("recovery unlock task failed: {e}"))
            })??;
        self.finish_unlock(key, epoch).await
    }

    pub async fn derive_app_secret(
        &self,
        namespace: &Namespace,
        subject: &Subject,
        purpose: &Purpose,
    ) -> Result<SecretBytes> {
        let inner = self.inner.read().await;
        let locked_key = inner.locked_key.as_ref().ok_or(SigilError::Locked)?;

        locked_key.expose_key(|key_bytes| {
            let key = MasterKey::new(*key_bytes);
            Ok(derive_app_secret(
                &key,
                namespace.as_str(),
                subject.as_str(),
                purpose.as_str(),
            ))
        })
    }

    pub async fn get_collection_ids(&self) -> Vec<String> {
        let inner = self.inner.read().await;
        inner.collections.keys().cloned().collect()
    }

    pub async fn get_collection(&self, id: &str) -> Result<CollectionRecord> {
        let inner = self.inner.read().await;
        inner
            .collections
            .get(id)
            .cloned()
            .ok_or_else(|| SigilError::NotFound(format!("Collection {id} not found")))
    }

    pub async fn create_collection(&self, id: &str, label: &str) -> Result<()> {
        // Collection changes are persisted under the master key; while locked
        // they could only live in memory and would be discarded by the next
        // unlock, which reloads the vault from disk.
        self.mutate_and_persist(|collections, _| {
            if collections.contains_key(id) {
                return Err(SigilError::AlreadyExists(format!(
                    "Collection {id} already exists"
                )));
            }
            let now = current_timestamp();
            collections.insert(
                id.to_string(),
                CollectionRecord {
                    id: id.to_string(),
                    label: label.to_string(),
                    items: HashMap::new(),
                    created_at: now,
                    modified_at: now,
                },
            );
            Ok(())
        })
        .await
    }

    pub async fn update_collection_label(&self, id: &str, new_label: &str) -> Result<()> {
        self.mutate_and_persist(|collections, _| {
            let col = collections
                .get_mut(id)
                .ok_or_else(|| SigilError::NotFound(format!("Collection {id} not found")))?;
            col.label = new_label.to_string();
            col.modified_at = current_timestamp();
            Ok(())
        })
        .await
    }

    pub async fn update_item_label(
        &self,
        collection_id: &str,
        item_id: &str,
        new_label: &str,
    ) -> Result<()> {
        self.mutate_and_persist(|collections, _| {
            let col = collections.get_mut(collection_id).ok_or_else(|| {
                SigilError::NotFound(format!("Collection {collection_id} not found"))
            })?;
            let item = col
                .items
                .get_mut(item_id)
                .ok_or_else(|| SigilError::NotFound(format!("Item {item_id} not found")))?;
            let now = current_timestamp();
            item.label = new_label.to_string();
            item.modified_at = now;
            col.modified_at = now;
            Ok(())
        })
        .await
    }

    pub async fn update_item_attributes(
        &self,
        collection_id: &str,
        item_id: &str,
        new_attributes: HashMap<String, String>,
    ) -> Result<()> {
        self.transact(Write::Application, |collections, overlays, _| {
            overlay::check_rekey(
                collections,
                overlays,
                collection_id,
                item_id,
                &new_attributes,
            )?;
            let col = collections.get_mut(collection_id).ok_or_else(|| {
                SigilError::NotFound(format!("Collection {collection_id} not found"))
            })?;
            let item = col
                .items
                .get_mut(item_id)
                .ok_or_else(|| SigilError::NotFound(format!("Item {item_id} not found")))?;
            let now = current_timestamp();
            item.attributes = new_attributes;
            item.modified_at = now;
            col.modified_at = now;
            Ok(())
        })
        .await
    }

    pub async fn delete_collection(&self, id: &str) -> Result<()> {
        self.mutate_and_persist(|collections, _| {
            if collections.remove(id).is_none() {
                return Err(SigilError::NotFound(format!("Collection {id} not found")));
            }
            Ok(())
        })
        .await
    }

    /// Returns non-secret item metadata (label, attributes, timestamps) even
    /// while the vault is locked so Secret Service clients can inspect locked
    /// search results prior to calling `Service.Unlock`.
    pub async fn get_item_metadata(
        &self,
        collection_id: &str,
        item_id: &str,
    ) -> Result<ItemMetadata> {
        let inner = self.inner.read().await;
        let col = inner
            .collections
            .get(collection_id)
            .ok_or_else(|| SigilError::NotFound(format!("Collection {collection_id} not found")))?;
        col.items
            .get(item_id)
            .map(ItemRecord::metadata)
            .ok_or_else(|| SigilError::NotFound(format!("Item {item_id} not found")))
    }

    pub async fn get_item(&self, collection_id: &str, item_id: &str) -> Result<ItemRecord> {
        let inner = self.inner.read().await;
        if inner.locked_key.is_none() {
            return Err(SigilError::Locked);
        }
        let col = inner
            .collections
            .get(collection_id)
            .ok_or_else(|| SigilError::NotFound(format!("Collection {collection_id} not found")))?;
        col.items
            .get(item_id)
            .cloned()
            .ok_or_else(|| SigilError::NotFound(format!("Item {item_id} not found")))
    }

    pub async fn get_item_secret(&self, collection_id: &str, item_id: &str) -> Result<SecretBytes> {
        self.item_payload(collection_id, item_id)
            .await
            .map(|(bytes, _)| bytes)
    }

    /// Read the value and its content type under the same view lock.
    pub async fn item_payload(
        &self,
        collection_id: &str,
        item_id: &str,
    ) -> Result<(SecretBytes, String)> {
        let inner = self.inner.read().await;
        let locked_key = inner.locked_key.as_ref().ok_or(SigilError::Locked)?;
        let col = inner
            .collections
            .get(collection_id)
            .ok_or_else(|| SigilError::NotFound(format!("Collection {collection_id} not found")))?;
        let item = col
            .items
            .get(item_id)
            .ok_or_else(|| SigilError::NotFound(format!("Item {item_id} not found")))?;

        locked_key.expose_key(|key_bytes| {
            let volume_key = MasterKey::new(*key_bytes);
            let item_key = derive_item_key(&volume_key, &item.id);
            let decrypted = decrypt_xchacha20poly1305(&item_key, &item.encrypted_secret, b"")?;
            Ok((decrypted, item.content_type.clone()))
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn set_item(
        &self,
        collection_id: &str,
        item_id: &str,
        label: &str,
        attributes: HashMap<String, String>,
        secret: &[u8],
        content_type: &str,
        replace: bool,
    ) -> Result<()> {
        self.transact(Write::Application, |collections, overlays, locked_key| {
            overlay::check_rekey(collections, overlays, collection_id, item_id, &attributes)?;
            let col = collections.get_mut(collection_id).ok_or_else(|| {
                SigilError::NotFound(format!("Collection {collection_id} not found"))
            })?;
            if !replace && col.items.contains_key(item_id) {
                return Err(SigilError::AlreadyExists(format!(
                    "Item {item_id} already exists"
                )));
            }
            col.put(locked_key, item_id, label, attributes, secret, content_type)
        })
        .await
    }

    /// Resolve exact replace targets and commit the mutation in one writer turn.
    pub async fn create_item(
        &self,
        collection_id: &str,
        label: &str,
        attributes: HashMap<String, String>,
        secret: &[u8],
        content_type: &str,
        replace: bool,
    ) -> Result<(String, bool)> {
        self.transact(Write::Application, |collections, _, locked_key| {
            let col = collections.get_mut(collection_id).ok_or_else(|| {
                SigilError::NotFound(format!("Collection {collection_id} not found"))
            })?;
            let existing = if replace {
                let mut matches = col
                    .items
                    .values()
                    .filter(|item| item.attributes == attributes);
                let first = matches.next().map(|item| item.id.clone());
                if matches.next().is_some() {
                    return Err(SigilError::AlreadyExists(
                        "Multiple items match the replacement attributes".into(),
                    ));
                }
                first
            } else {
                None
            };
            let changed = existing.is_some();
            let id = existing.unwrap_or_else(|| loop {
                let id = format!("i_{}", rand::random::<u64>());
                if !col.items.contains_key(&id) {
                    break id;
                }
            });
            col.put(locked_key, &id, label, attributes, secret, content_type)?;
            Ok((id, changed))
        })
        .await
    }

    /// SetSecret may neither resurrect a deleted item nor roll back its metadata.
    pub async fn update_item_secret(
        &self,
        collection_id: &str,
        item_id: &str,
        secret: &[u8],
        content_type: &str,
    ) -> Result<()> {
        self.mutate_and_persist(|collections, key| {
            let item = collections
                .get_mut(collection_id)
                .and_then(|col| col.items.get_mut(item_id))
                .ok_or_else(|| SigilError::NotFound(format!("Item {item_id} not found")))?;
            item.encrypted_secret = seal_item(key, item_id, secret)?;
            item.content_type = content_type.to_string();
            item.modified_at = current_timestamp();
            Ok(())
        })
        .await
    }

    pub async fn delete_item(&self, collection_id: &str, item_id: &str) -> Result<()> {
        self.mutate_and_persist(|collections, _| {
            let col = collections.get_mut(collection_id).ok_or_else(|| {
                SigilError::NotFound(format!("Collection {collection_id} not found"))
            })?;
            if col.items.remove(item_id).is_none() {
                return Err(SigilError::NotFound(format!("Item {item_id} not found")));
            }
            Ok(())
        })
        .await
    }

    /// Searches items by attributes regardless of lock state, returning
    /// `(is_locked, matches)` so the Secret Service D-Bus adapter can place
    /// results into `(unlocked, locked)` per the Freedesktop specification.
    pub async fn search_items_with_lock_state(
        &self,
        collection_id: Option<&str>,
        attributes: &HashMap<String, String>,
    ) -> (bool, Vec<(String, String)>) {
        let inner = self.inner.read().await;
        let is_locked = inner.locked_key.is_none();

        let mut matches = Vec::new();
        let target_collections: Vec<&CollectionRecord> = match collection_id {
            Some(id) => inner.collections.get(id).into_iter().collect(),
            None => inner.collections.values().collect(),
        };

        for col in target_collections {
            for item in col.items.values() {
                let all_match = attributes
                    .iter()
                    .all(|(k, v)| item.attributes.get(k).map(|iv| iv == v).unwrap_or(false));
                if all_match {
                    matches.push((col.id.clone(), item.id.clone()));
                }
            }
        }

        (is_locked, matches)
    }

    pub async fn search_items(
        &self,
        collection_id: Option<&str>,
        attributes: &HashMap<String, String>,
    ) -> Result<Vec<(String, String)>> {
        let (is_locked, matches) = self
            .search_items_with_lock_state(collection_id, attributes)
            .await;
        if is_locked {
            return Err(SigilError::Locked);
        }
        Ok(matches)
    }

    /// Executes a vault mutation without blocking the Tokio runtime on disk I/O
    /// and without leaving dirty in-memory state if persistence fails.
    async fn mutate_and_persist<F>(&self, mutate: F) -> Result<()>
    where
        F: FnOnce(&mut HashMap<String, CollectionRecord>, &LockedKeyBox) -> Result<()>,
    {
        self.transact(Write::Application, |collections, _, key| {
            mutate(collections, key)
        })
        .await
    }

    // The runtime index contains the effective view. Disk always contains
    // Origin plus separate working copies, committed in the same envelope.
    async fn transact<F, T>(&self, operation: Write, mutate: F) -> Result<T>
    where
        F: FnOnce(
            &mut HashMap<String, CollectionRecord>,
            &mut OverlayMap,
            &LockedKeyBox,
        ) -> Result<T>,
    {
        let write_guard = self.write_lock.clone().lock_owned().await;
        let (store, version, master_key, next_collections, next_overlays, vault_data, result) = {
            let mut inner = self.inner.write().await;
            let locked_key = inner.locked_key.as_ref().ok_or(SigilError::Locked)?;
            if matches!(operation, Write::Management) && inner.stage.is_some() {
                return Err(SigilError::InvalidRequest(
                    "Finish capture before changing overlays".into(),
                ));
            }
            let mut next = inner.collections.clone();
            // The clean view is volatile and has no overlay owners. Publish
            // successful edits under this lock without ever submitting a save.
            if matches!(operation, Write::Application)
                && inner.stage.as_ref().is_some_and(|s| s.is_clean())
            {
                let result = mutate(&mut next, &mut OverlayMap::new(), locked_key)?;
                inner.collections = next;
                return Ok(result);
            }
            let mut overlays = inner.overlays.clone();
            let result = mutate(&mut next, &mut overlays, locked_key)?;
            let projection = inner
                .stage
                .as_ref()
                .filter(|_| matches!(operation, Write::Application));
            let data = if overlays.is_empty() && projection.is_none() {
                build_stored_vault_data(&next, OverlayMap::new())
            } else {
                let mut origin = next.clone();
                if let Some(stage) = projection {
                    stage.restore(&mut origin)?;
                }
                let mut stored_overlays = overlays.clone();
                overlay::swap_enabled(&mut origin, &mut stored_overlays)?;
                build_stored_vault_data(&origin, stored_overlays)
            };
            (
                inner.store.clone(),
                inner.version,
                locked_key.to_master_key(),
                next,
                overlays,
                data,
                result,
            )
        };
        // Once submitted, the blocking task owns both the writer permit and
        // publication. Cancelling the caller must not detach a stale disk write.
        let shared = self.inner.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let _guard = write_guard;
            let committed = store.save_if_current(&master_key, &vault_data, version)?;
            let mut inner = shared.blocking_write();
            inner.version = Some(committed);
            if inner.locked_key.is_some() {
                inner.collections = next_collections;
                inner.overlays = next_overlays;
                if matches!(operation, Write::Commit) {
                    inner.stage = None;
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| SigilError::StorageFailure(format!("vault save task failed: {e}")))??;
        Ok(result)
    }

    /// Exports the entire unlocked vault into an encrypted, portable backup archive.
    pub async fn export_vault_archive(&self, export_password: &str) -> Result<Vec<u8>> {
        let (collections, mut overlays, master_key) = {
            let inner = self.inner.read().await;
            let locked_key = inner.locked_key.as_ref().ok_or(SigilError::Locked)?;
            let mut origin = inner.collections.clone();
            if let Some(stage) = &inner.stage {
                stage.restore(&mut origin)?;
            }
            let mut overlays = inner.overlays.clone();
            overlay::swap_enabled(&mut origin, &mut overlays)?;
            (origin, overlays, locked_key.to_master_key())
        };

        let mut export_cols = Vec::new();
        for col in collections.values() {
            let mut export_items = Vec::new();
            for item in col.items.values() {
                let item_key = derive_item_key(&master_key, &item.id);
                let secret = decrypt_xchacha20poly1305(&item_key, &item.encrypted_secret, b"")?;
                export_items.push(DecryptedExportItem {
                    id: item.id.clone(),
                    label: item.label.clone(),
                    attributes: item.attributes.clone(),
                    secret: secret.as_slice().to_vec(),
                    content_type: item.content_type.clone(),
                    created_at: item.created_at,
                    modified_at: item.modified_at,
                });
            }
            export_cols.push(DecryptedExportCollection {
                id: col.id.clone(),
                label: col.label.clone(),
                items: export_items,
                created_at: col.created_at,
                modified_at: col.modified_at,
            });
        }

        let salt = crate::crypto::generate_salt(crate::crypto::DEFAULT_SALT_LEN);
        let kdf_params = crate::crypto::KdfParams::default();
        let export_pwd = zeroize::Zeroizing::new(export_password.to_owned());
        let salt_for_kdf = salt.clone();
        let params_for_kdf = kdf_params;
        let derived_key = tokio::task::spawn_blocking(move || {
            crate::crypto::derive_key_argon2id(
                export_pwd.as_bytes(),
                &salt_for_kdf,
                &params_for_kdf,
            )
        })
        .await
        .map_err(|e| SigilError::CryptoFailure(format!("export KDF task failed: {e}")))??;

        let version = if overlays.is_empty() { 1 } else { 2 };
        overlay::rewrap(&mut overlays, &master_key, &derived_key)?;
        let payload = VaultArchivePayload {
            exported_at: current_timestamp(),
            collections: export_cols,
            overlays,
        };

        let payload_bytes = zeroize::Zeroizing::new(serde_json::to_vec(&payload).map_err(|e| {
            SigilError::StorageFailure(format!("Export serialization failed: {e}"))
        })?);

        let encrypted_payload =
            encrypt_xchacha20poly1305(&derived_key, &payload_bytes, archive_context(version)?)?;

        let envelope = VaultBackupEnvelope {
            format: "sigil-backup".into(),
            version,
            salt_hex: sigil_types::encode_hex(&salt),
            kdf_params,
            encrypted_payload,
        };

        serde_json::to_vec_pretty(&envelope)
            .map_err(|e| SigilError::StorageFailure(format!("Envelope serialization failed: {e}")))
    }

    /// Imports credentials from an encrypted backup archive into the active vault.
    pub async fn import_vault_archive(
        &self,
        archive_bytes: &[u8],
        export_password: &str,
    ) -> Result<usize> {
        if self.is_locked().await {
            return Err(SigilError::Locked);
        }

        let envelope: VaultBackupEnvelope = serde_json::from_slice(archive_bytes)
            .map_err(|e| SigilError::CorruptData(format!("Invalid backup archive format: {e}")))?;

        if envelope.format != "sigil-backup" {
            return Err(SigilError::CorruptData(
                "Unsupported backup archive format or version".into(),
            ));
        }

        let salt = sigil_types::decode_hex(&envelope.salt_hex)
            .map_err(|e| SigilError::CorruptData(format!("Invalid salt in backup: {e}")))?;

        let export_pwd = zeroize::Zeroizing::new(export_password.to_owned());
        let kdf_params = envelope.kdf_params;
        let derived_key = tokio::task::spawn_blocking(move || {
            crate::crypto::derive_key_argon2id(export_pwd.as_bytes(), &salt, &kdf_params)
        })
        .await
        .map_err(|e| SigilError::CryptoFailure(format!("import KDF task failed: {e}")))??;
        let mut decrypted_payload = decrypt_xchacha20poly1305(
            &derived_key,
            &envelope.encrypted_payload,
            archive_context(envelope.version)?,
        )?;

        let payload: VaultArchivePayload = serde_json::from_slice(decrypted_payload.as_slice())
            .map_err(|e| SigilError::CorruptData(format!("Corrupt archive payload: {e}")))?;
        decrypted_payload.zeroize();

        let imported_count = payload.collections.iter().map(|col| col.items.len()).sum();
        self.transact(Write::Management, |collections, overlays, key| {
            if !overlays.is_empty() {
                return Err(SigilError::InvalidRequest(
                    "Restore into a vault without existing overlays".into(),
                ));
            }
            let master = key.to_master_key();
            for col in payload.collections {
                let dest = collections
                    .entry(col.id.clone())
                    .or_insert_with(|| CollectionRecord {
                        id: col.id,
                        label: col.label,
                        items: HashMap::new(),
                        created_at: col.created_at,
                        modified_at: col.modified_at,
                    });
                for mut item in col.items {
                    let item_key = derive_item_key(&master, &item.id);
                    let encrypted_secret = encrypt_xchacha20poly1305(&item_key, &item.secret, b"")?;
                    dest.items.insert(
                        item.id.clone(),
                        ItemRecord {
                            id: std::mem::take(&mut item.id),
                            label: std::mem::take(&mut item.label),
                            attributes: std::mem::take(&mut item.attributes),
                            encrypted_secret,
                            content_type: std::mem::take(&mut item.content_type),
                            created_at: item.created_at,
                            modified_at: item.modified_at,
                        },
                    );
                }
            }
            *overlays = payload.overlays;
            overlay::rewrap(overlays, &derived_key, &master)?;
            overlay::swap_enabled(collections, overlays)
        })
        .await?;
        Ok(imported_count)
    }
}

fn build_stored_vault_data(
    collections: &HashMap<String, CollectionRecord>,
    overlays: OverlayMap,
) -> StoredVaultData {
    let mut collections_data = Vec::with_capacity(collections.len());
    for col in collections.values() {
        let mut items_data = Vec::with_capacity(col.items.len());
        for item in col.items.values() {
            items_data.push(StoredItem {
                id: item.id.clone(),
                label: item.label.clone(),
                attributes: item.attributes.clone(),
                encrypted_secret: item.encrypted_secret.clone(),
                content_type: item.content_type.clone(),
                created_at: item.created_at,
                modified_at: item.modified_at,
            });
        }
        collections_data.push(StoredCollection {
            id: col.id.clone(),
            label: col.label.clone(),
            items: items_data,
            created_at: col.created_at,
            modified_at: col.modified_at,
        });
    }
    StoredVaultData {
        version: if overlays.is_empty() {
            crate::store::CURRENT_VAULT_VERSION
        } else {
            crate::store::model::OVERLAY_PAYLOAD_VERSION
        },
        collections: collections_data,
        overlays,
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct DecryptedExportItem {
    id: String,
    label: String,
    attributes: HashMap<String, String>,
    secret: Vec<u8>,
    content_type: String,
    created_at: u64,
    modified_at: u64,
}

impl Drop for DecryptedExportItem {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct DecryptedExportCollection {
    id: String,
    label: String,
    items: Vec<DecryptedExportItem>,
    created_at: u64,
    modified_at: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct VaultArchivePayload {
    exported_at: u64,
    collections: Vec<DecryptedExportCollection>,
    #[serde(default, skip_serializing_if = "OverlayMap::is_empty")]
    overlays: OverlayMap,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct VaultBackupEnvelope {
    format: String,
    version: u32,
    salt_hex: String,
    kdf_params: crate::crypto::KdfParams,
    encrypted_payload: Vec<u8>,
}

fn archive_context(version: u32) -> Result<&'static [u8]> {
    match version {
        1 => Ok(b"sigil-backup-v1"),
        2 => Ok(b"sigil-backup-v2"),
        _ => Err(SigilError::CorruptData(
            "Unsupported archive version".into(),
        )),
    }
}

#[cfg(test)]
mod transaction_tests {
    use super::*;

    struct Fixture(std::path::PathBuf);

    impl Fixture {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("sigil-write-{}", rand::random::<u64>())))
        }
        fn store(&self) -> FileVaultStore {
            FileVaultStore::new(self.0.clone())
        }
        fn service(&self) -> SigilService {
            SigilService::new(self.store())
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn cancelled_request_does_not_orphan_a_disk_write() {
        let tmp = Fixture::new();
        let service = tmp.service();
        let key = MasterKey::generate();
        service
            .unlock_with_master_key(MasterKey::new(*key.as_bytes()))
            .await
            .unwrap();
        let disk_lock = tmp.store().acquire_exclusive_lock().unwrap();
        // First poll submits the save, which cannot finish before we drop the flock.
        {
            let request = service.create_collection("first", "First");
            tokio::pin!(request);
            tokio::select! {
                biased;
                _ = &mut request => panic!("write finished while the vault file was locked"),
                _ = std::future::ready(()) => {}
            }
        }
        assert!(service.write_lock.try_lock().is_err());
        drop(disk_lock);
        service.create_collection("second", "Second").await.unwrap();
        service.lock().await.unwrap();
        service.unlock_with_master_key(key).await.unwrap();
        assert!(service.get_collection("first").await.is_ok());
        assert!(service.get_collection("second").await.is_ok());
    }

    #[tokio::test]
    async fn lock_supersedes_an_unlock_waiting_for_the_writer() {
        let tmp = Fixture::new();
        let service = tmp.service();
        let writer = service.write_lock.lock().await;
        let unlock = service.unlock_with_master_key(MasterKey::generate());
        tokio::pin!(unlock);
        tokio::select! {
            biased;
            _ = &mut unlock => panic!("unexpected unlock"),
            _ = std::future::ready(()) => {}
        }
        service.lock().await.unwrap();
        drop(writer);
        assert!(matches!(unlock.await, Err(SigilError::Cancelled)));
        assert!(service.is_locked().await);
    }

    #[tokio::test]
    async fn stale_service_cannot_overwrite_a_newer_commit() {
        let tmp = Fixture::new();
        let a = tmp.service();
        let b = tmp.service();
        let key = MasterKey::generate();
        a.unlock_with_master_key(MasterKey::new(*key.as_bytes()))
            .await
            .unwrap();
        a.create_collection("baseline", "Baseline").await.unwrap();
        b.unlock_with_master_key(MasterKey::new(*key.as_bytes()))
            .await
            .unwrap();
        a.create_collection("newer", "Newer").await.unwrap();
        assert!(matches!(
            b.create_collection("stale", "Stale").await,
            Err(SigilError::StorageFailure(_))
        ));
        assert!(b.get_collection("stale").await.is_err());
        b.lock().await.unwrap();
        b.unlock_with_master_key(key).await.unwrap();
        assert!(b.get_collection("newer").await.is_ok());
        assert!(b.get_collection("stale").await.is_err());
    }

    #[tokio::test]
    async fn concurrent_replacements_share_one_item_and_stale_updates_fail() {
        let tmp = Fixture::new();
        let service = tmp.service();
        service
            .unlock_with_master_key(MasterKey::generate())
            .await
            .unwrap();
        let attrs = HashMap::from([("name".into(), "demo".into())]);
        let (one, two) = tokio::join!(
            service.create_item("login", "one", attrs.clone(), b"a", "text/plain", true),
            service.create_item(
                "login",
                "two",
                attrs,
                b"b",
                "application/octet-stream",
                true
            )
        );
        let (id, first) = one.unwrap();
        let (other, second) = two.unwrap();
        assert_eq!(id, other);
        assert_ne!(first, second);
        assert_eq!(
            service.get_collection("login").await.unwrap().items.len(),
            1
        );
        service
            .update_item_label("login", &id, "updated")
            .await
            .unwrap();
        service
            .update_item_secret("login", &id, b"c", "text/plain")
            .await
            .unwrap();
        assert_eq!(
            service.get_item_metadata("login", &id).await.unwrap().label,
            "updated"
        );
        service.delete_item("login", &id).await.unwrap();
        assert!(matches!(
            service
                .update_item_secret("login", &id, b"d", "text/plain")
                .await,
            Err(SigilError::NotFound(_))
        ));
        assert!(service
            .get_collection("login")
            .await
            .unwrap()
            .items
            .is_empty());
    }
}
