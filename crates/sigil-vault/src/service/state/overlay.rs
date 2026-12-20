//! Overlay operations run under the same writer lock as ordinary vault edits.
//! Only metadata and review indices cross the management interface.
use super::{CollectionRecord, ItemRecord, SigilService};
use crate::{Result, SigilError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

type Collections = HashMap<String, CollectionRecord>;
type Attributes = HashMap<String, String>;
type Key = BTreeMap<String, String>;
pub type OverlayMap = BTreeMap<String, Overlay>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Overlay {
    collection: String,
    enabled: bool,
    entries: Vec<Entry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Entry {
    attrs: Attributes,
    // An absent item is distinct from a present item with an empty payload.
    seed: Option<ItemRecord>,
    // Disk: working copy. Memory: the other side of the active view.
    parked: Option<ItemRecord>,
}

#[derive(Serialize, Deserialize)]
pub struct OverlayInfo {
    pub name: String,
    pub collection: String,
    pub enabled: bool,
    pub targets: Vec<String>,
}

fn invalid(msg: &str) -> SigilError {
    SigilError::InvalidRequest(msg.into())
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn key(attrs: &Attributes) -> Key {
    attrs.clone().into_iter().collect()
}

fn describe(attrs: &Attributes) -> String {
    key(attrs)
        .into_iter()
        .map(|(k, v)| format!("{}={}", k.escape_debug(), v.escape_debug()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn owner<'a>(map: &'a OverlayMap, collection: &str, attrs: &Attributes) -> Option<&'a str> {
    map.iter()
        .find(|(_, o)| {
            o.enabled && o.collection == collection && o.entries.iter().any(|e| e.attrs == *attrs)
        })
        .map(|(name, _)| name.as_str())
}

pub(super) fn check_rekey(
    cols: &Collections,
    map: &OverlayMap,
    collection: &str,
    id: &str,
    attrs: &Attributes,
) -> Result<()> {
    if let Some(item) = cols.get(collection).and_then(|c| c.items.get(id)) {
        if item.attributes != *attrs
            && (owner(map, collection, attrs).is_some()
                || owner(map, collection, &item.attributes).is_some())
        {
            return Err(invalid(
                "Disable the overlay before changing a covered item's attributes",
            ));
        }
    }
    Ok(())
}

impl Overlay {
    // This involution is also used to derive the on-disk origin without
    // modifying the live index. The caller always operates on a private copy.
    fn swap(&mut self, cols: &mut Collections) -> Result<()> {
        let col = cols
            .get_mut(&self.collection)
            .ok_or_else(|| invalid("Overlay collection unavailable"))?;
        let mut incoming = Vec::new();
        for entry in &mut self.entries {
            let mut matches = col.items.values().filter(|i| i.attributes == entry.attrs);
            let id = matches.next().map(|i| i.id.clone());
            if matches.next().is_some() {
                return Err(invalid("Ambiguous overlay target"));
            }
            let outgoing = id.and_then(|id| col.items.remove(&id));
            if let Some(item) = std::mem::replace(&mut entry.parked, outgoing) {
                incoming.push(item);
            }
        }
        for item in incoming {
            if col.items.insert(item.id.clone(), item).is_some() {
                return Err(invalid("Overlay item identity conflict"));
            }
        }
        Ok(())
    }
}

pub(super) fn swap_enabled(cols: &mut Collections, map: &mut OverlayMap) -> Result<()> {
    let mut active = BTreeSet::new();
    for (name, overlay) in map {
        if !valid_name(name)
            || overlay.entries.is_empty()
            || !cols.contains_key(&overlay.collection)
        {
            return Err(invalid("Missing or invalid overlay definition"));
        }
        let mut seen = BTreeSet::new();
        for e in &overlay.entries {
            let k = key(&e.attrs);
            if !seen.insert(k.clone())
                || (overlay.enabled && !active.insert((overlay.collection.clone(), k)))
            {
                return Err(invalid("Overlapping overlay targets"));
            }
            for item in e.seed.iter().chain(&e.parked) {
                if item.attributes != e.attrs || item.encrypted_secret.is_empty() {
                    return Err(invalid("Invalid overlay item"));
                }
            }
        }
        if overlay.enabled {
            overlay.swap(cols)?;
        }
    }
    Ok(())
}

// A duplicate key is excluded on both sides of the diff, even if the other
// snapshot contains exactly one item with that key.
type Snapshot = BTreeMap<Key, Option<ItemRecord>>;
fn snapshot(col: &CollectionRecord) -> Snapshot {
    let mut result = Snapshot::new();
    for item in col.items.values() {
        result
            .entry(key(&item.attributes))
            .and_modify(|slot| *slot = None)
            .or_insert_with(|| Some(item.clone()));
    }
    result
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub enum ChangeKind {
    Added,
    Modified,
    Deleted,
}

#[derive(Serialize, Deserialize)]
pub struct ReviewItem {
    pub kind: ChangeKind,
    pub label: String,
    pub attributes: BTreeMap<String, String>,
}

pub struct Capture {
    collection: String,
    generation: u64,
    lock_epoch: u64,
    source: std::sync::Weak<tokio::sync::watch::Sender<u64>>,
    before: Snapshot,
    reviewed: Vec<(Key, Option<ItemRecord>)>,
}

impl Capture {
    pub fn counts(&self) -> (u32, u32) {
        let conflicts = self.before.values().filter(|i| i.is_none()).count();
        ((self.before.len() - conflicts) as u32, conflicts as u32)
    }

    pub fn is_current(&self, service: &SigilService) -> bool {
        self.source
            .ptr_eq(&std::sync::Arc::downgrade(&service.lock_tx))
            && self.lock_epoch == *service.lock_tx.borrow()
            && self.generation == *service.unlock_tx.borrow()
    }

    fn check(&self, service: &SigilService) -> Result<()> {
        if !self.is_current(service) {
            return Err(invalid("Vault session changed. Restart capture"));
        }
        Ok(())
    }
}

impl SigilService {
    pub async fn begin_capture(
        &self,
        collection: &str,
        name: &str,
        previous: &str,
    ) -> Result<Capture> {
        let inner = self.inner.read().await;
        inner.locked_key.as_ref().ok_or(SigilError::Locked)?;
        if !valid_name(name)
            || (!previous.is_empty() && (!valid_name(previous) || name == previous))
        {
            return Err(invalid("Invalid or conflicting overlay names"));
        }
        if inner.overlays.contains_key(name) || inner.overlays.contains_key(previous) {
            return Err(invalid(
                "Overlay already exists. Delete it explicitly before recapturing",
            ));
        }
        let col = inner
            .collections
            .get(collection)
            .ok_or_else(|| invalid("Unknown collection"))?;
        if col.label == "sigil_profiles" || collection == "sigil_profiles" {
            return Err(invalid(
                "Legacy profile storage cannot be an overlay target",
            ));
        }
        Ok(Capture {
            collection: collection.into(),
            generation: *self.unlock_tx.borrow(),
            lock_epoch: *self.lock_tx.borrow(),
            source: std::sync::Arc::downgrade(&self.lock_tx),
            before: snapshot(col),
            reviewed: Vec::new(),
        })
    }

    pub async fn review_capture(&self, capture: &mut Capture) -> Result<(Vec<ReviewItem>, u32)> {
        let inner = self.inner.read().await;
        inner.locked_key.as_ref().ok_or(SigilError::Locked)?;
        capture.check(self)?;
        let col = inner
            .collections
            .get(&capture.collection)
            .ok_or_else(|| invalid("Collection unavailable"))?;
        let after = snapshot(col);
        let mut lines = Vec::new();
        let mut excluded = 0;
        capture.reviewed.clear();
        for k in capture
            .before
            .keys()
            .chain(after.keys())
            .collect::<BTreeSet<_>>()
        {
            let pair = (capture.before.get(k), after.get(k));
            let (kind, item) = match pair {
                (Some(None), _) | (_, Some(None)) => {
                    excluded += 1;
                    continue;
                }
                (None, Some(Some(new))) => (ChangeKind::Added, new),
                (Some(Some(old)), None) => (ChangeKind::Deleted, old),
                (Some(Some(old)), Some(Some(new))) if old != new => (ChangeKind::Modified, new),
                _ => continue,
            };
            if owner(&inner.overlays, &capture.collection, &item.attributes).is_some() {
                excluded += 1;
                continue;
            }
            lines.push(ReviewItem {
                kind,
                label: item.label.clone(),
                attributes: k.clone(),
            });
            capture
                .reviewed
                .push((k.clone(), after.get(k).cloned().flatten()));
        }
        Ok((lines, excluded))
    }

    pub async fn commit_capture(
        &self,
        capture: Capture,
        name: &str,
        previous: &str,
        restore: bool,
        indices: &[u32],
    ) -> Result<()> {
        self.transact(|cols, map, _| {
            capture.check(self)?;
            if indices.is_empty()
                || !valid_name(name)
                || (!previous.is_empty() && (!valid_name(previous) || name == previous))
            {
                return Err(invalid("Invalid overlay selection or name"));
            }
            if map.contains_key(name) || map.contains_key(previous) {
                return Err(invalid("Overlay already exists"));
            }
            let col = cols
                .get(&capture.collection)
                .ok_or_else(|| invalid("Collection unavailable"))?;
            let now = snapshot(col);
            let mut entries = vec![];
            let mut prior = vec![];
            for i in indices.iter().copied().collect::<BTreeSet<_>>() {
                let (k, current) = capture
                    .reviewed
                    .get(i as usize)
                    .ok_or_else(|| invalid("Invalid selection"))?;
                let attrs: Attributes = k.clone().into_iter().collect();
                let unchanged = match current {
                    Some(_) => now.get(k) == Some(current),
                    None => !now.contains_key(k),
                };
                if !unchanged || owner(map, &capture.collection, &attrs).is_some() {
                    return Err(invalid("Target changed during review. Restart capture"));
                }
                let old = capture.before.get(k).cloned().flatten();
                if !previous.is_empty() {
                    prior.push(Entry {
                        attrs: attrs.clone(),
                        seed: old.clone(),
                        parked: old.clone(),
                    });
                }
                entries.push(Entry {
                    attrs,
                    seed: current.clone(),
                    parked: old,
                });
            }
            let mut overlay = Overlay {
                collection: capture.collection.clone(),
                entries,
                enabled: !restore,
            };
            if restore {
                overlay.swap(cols)?;
            }
            map.insert(name.into(), overlay);
            if !previous.is_empty() {
                map.insert(
                    previous.into(),
                    Overlay {
                        collection: capture.collection,
                        entries: prior,
                        enabled: false,
                    },
                );
            }
            Ok(())
        })
        .await
    }

    pub async fn overlay_info(&self) -> Result<Vec<OverlayInfo>> {
        let inner = self.inner.read().await;
        inner.locked_key.as_ref().ok_or(SigilError::Locked)?;
        Ok(inner
            .overlays
            .iter()
            .map(|(name, o)| OverlayInfo {
                name: name.clone(),
                collection: o.collection.clone(),
                enabled: o.enabled,
                targets: o
                    .entries
                    .iter()
                    .map(|e| {
                        format!(
                            "{} ({})",
                            e.seed
                                .as_ref()
                                .map(|item| item.label.escape_debug().to_string())
                                .unwrap_or_else(|| "[absent]".into()),
                            describe(&e.attrs)
                        )
                    })
                    .collect(),
            })
            .collect())
    }

    pub async fn change_overlay(&self, name: &str, action: &str) -> Result<()> {
        self.transact(|cols, map, _| {
            let mut overlay = map
                .remove(name)
                .ok_or_else(|| invalid("Overlay not found"))?;
            let enable = match action {
                "enable" => true,
                "disable" | "delete" => false,
                _ => return Err(invalid("Unknown overlay operation")),
            };
            if enable != overlay.enabled {
                if enable {
                    for e in &overlay.entries {
                        if let Some(other) = owner(map, &overlay.collection, &e.attrs) {
                            return Err(invalid(&format!(
                                "Target conflict with enabled overlay '{other}'. Disable it first"
                            )));
                        }
                    }
                }
                overlay.swap(cols)?;
                overlay.enabled = enable;
            }
            if action != "delete" {
                map.insert(name.into(), overlay);
            }
            Ok(())
        })
        .await
    }
}

/// Portable archives cannot depend on the source vault's volume key.
pub(super) fn rewrap(
    map: &mut OverlayMap,
    from: &crate::MasterKey,
    to: &crate::MasterKey,
) -> Result<()> {
    for entry in map.values_mut().flat_map(|o| &mut o.entries) {
        for item in entry.seed.iter_mut().chain(&mut entry.parked) {
            let from_key = crate::derive_item_key(from, &item.id);
            let to_key = crate::derive_item_key(to, &item.id);
            let plain = crate::decrypt_xchacha20poly1305(&from_key, &item.encrypted_secret, b"")?;
            item.encrypted_secret =
                crate::encrypt_xchacha20poly1305(&to_key, plain.as_slice(), b"")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FileVaultStore, MasterKey};

    struct Temp(std::path::PathBuf);

    impl Temp {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("sigil-overlay-{}", rand::random::<u64>())))
        }
        fn service(&self) -> SigilService {
            SigilService::new(FileVaultStore::new(self.0.clone()))
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn put(service: &SigilService, id: &str, target: &str, value: &[u8]) -> Result<()> {
        service
            .set_item(
                "login",
                id,
                target,
                HashMap::from([("service".into(), target.into())]),
                value,
                "text/plain",
                true,
            )
            .await
    }

    async fn read(service: &SigilService, id: &str) -> Vec<u8> {
        service
            .get_item_secret("login", id)
            .await
            .unwrap()
            .as_slice()
            .to_vec()
    }

    async fn add(service: &SigilService, target: &str) {
        put(service, target, target, b"origin").await.unwrap();
        let mut capture = service.begin_capture("login", target, "").await.unwrap();
        put(service, target, target, b"seed").await.unwrap();
        assert_eq!(
            service.review_capture(&mut capture).await.unwrap().0.len(),
            1
        );
        service
            .commit_capture(capture, target, "", false, &[0])
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn independent_overlays_survive_lock_restart_and_portable_backup() {
        let tmp = Temp::new();
        let service = tmp.service();
        let k = MasterKey::generate();
        let key = || MasterKey::new(*k.as_bytes());
        service.unlock_with_master_key(key()).await.unwrap();
        add(&service, "a").await;
        add(&service, "b").await;
        put(&service, "a", "a", b"working").await.unwrap();
        put(&service, "c", "c", b"other").await.unwrap();
        service.lock().await.unwrap();
        assert!(service.overlay_info().await.is_err());
        assert!(service.change_overlay("a", "disable").await.is_err());
        service.unlock_with_master_key(key()).await.unwrap();
        assert_eq!(read(&service, "a").await, b"working");
        assert_eq!(read(&service, "b").await, b"seed");
        drop(service);
        let service = tmp.service();
        service.unlock_with_master_key(key()).await.unwrap();
        let info = service.overlay_info().await.unwrap();
        assert_eq!(info.len(), 2);
        assert!(info.iter().all(|o| o.enabled));
        let data = FileVaultStore::new(tmp.0.clone()).load(&key()).unwrap();
        let wire = serde_json::to_value(&data).unwrap();
        assert_eq!(wire["version"], 3);
        assert!(wire.get("collections").is_none());
        assert!(wire["origin"].is_array());
        assert_eq!(
            serde_json::from_value::<crate::StoredVaultData>(wire).unwrap(),
            data
        );
        let archive = service.export_vault_archive("test-export").await.unwrap();
        let other = Temp::new();
        let restored = other.service();
        restored
            .unlock_with_master_key(MasterKey::generate())
            .await
            .unwrap();
        restored
            .import_vault_archive(&archive, "test-export")
            .await
            .unwrap();
        for s in [&service, &restored] {
            assert_eq!(read(s, "a").await, b"working");
            s.change_overlay("a", "disable").await.unwrap();
            assert_eq!(read(s, "a").await, b"origin");
            assert_eq!(read(s, "b").await, b"seed");
            s.change_overlay("b", "delete").await.unwrap();
            assert_eq!(read(s, "b").await, b"origin");
            s.change_overlay("a", "enable").await.unwrap();
            assert_eq!(read(s, "a").await, b"working");
            assert_eq!(read(s, "c").await, b"other");
        }
    }

    #[tokio::test]
    async fn stale_review_duplicate_keys_and_rekey_are_safe() {
        let tmp = Temp::new();
        let service = tmp.service();
        service
            .unlock_with_master_key(MasterKey::generate())
            .await
            .unwrap();
        let mut pending = service.begin_capture("login", "demo", "").await.unwrap();
        put(&service, "a", "a", b"initial").await.unwrap();
        service.review_capture(&mut pending).await.unwrap();
        put(&service, "a", "a", b"late").await.unwrap();
        assert!(service
            .commit_capture(pending, "demo", "", false, &[0])
            .await
            .is_err());
        assert!(service.overlay_info().await.unwrap().is_empty());
        assert_eq!(read(&service, "a").await, b"late");
        add(&service, "a").await;
        assert!(put(&service, "a", "b", b"renamed").await.is_err());
        assert!(put(&service, "dup", "a", b"duplicate").await.is_err());
        assert!(service.delete_collection("login").await.is_err());
        assert_eq!(read(&service, "a").await, b"seed");
        service.change_overlay("a", "disable").await.unwrap();
        put(&service, "dup", "a", b"duplicate").await.unwrap();
        assert!(service.change_overlay("a", "enable").await.is_err());
        assert!(!service.overlay_info().await.unwrap()[0].enabled);
        assert_eq!(read(&service, "dup").await, b"duplicate");
        assert_eq!(read(&service, "a").await, b"origin");
    }
}
