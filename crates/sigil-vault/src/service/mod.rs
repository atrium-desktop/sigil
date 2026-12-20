pub use state::overlay::{
    Capture, ChangeKind, DuplicateGroup, OverlayInfo, OverlayMap, ReviewItem,
};
pub mod state;

pub use state::{CollectionRecord, ItemMetadata, ItemRecord, SigilService};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MasterKey;
    use crate::domain::{LockState, Namespace, Purpose, SigilError, Subject};
    use crate::store::FileVaultStore;
    use std::collections::HashMap;

    #[tokio::test]
    async fn collection_changes_are_refused_while_locked() {
        let temp_dir =
            std::env::temp_dir().join(format!("sigil_svc_locked_cols_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let service = SigilService::new(FileVaultStore::new(temp_dir.clone()));
        let key = MasterKey::generate();
        let key_bytes = *key.as_bytes();

        service.unlock_with_master_key(key).await.unwrap();
        service.create_collection("work", "Work").await.unwrap();
        service.lock().await.unwrap();

        use crate::domain::SigilError;
        assert!(matches!(
            service.create_collection("new", "New").await,
            Err(SigilError::Locked)
        ));
        assert!(matches!(
            service.update_collection_label("work", "Renamed").await,
            Err(SigilError::Locked)
        ));
        assert!(matches!(
            service.delete_collection("work").await,
            Err(SigilError::Locked)
        ));

        // Nothing changed on disk or in memory: unlock reloads the same state.
        service
            .unlock_with_master_key(MasterKey::new(key_bytes))
            .await
            .unwrap();
        let ids = service.get_collection_ids().await;
        assert!(ids.contains(&"work".to_string()));
        assert!(!ids.contains(&"new".to_string()));
        assert_eq!(service.get_collection("work").await.unwrap().label, "Work");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_service_lifecycle_and_crud() {
        let temp_dir = std::env::temp_dir().join(format!("sigil_svc_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);

        let store = FileVaultStore::new(temp_dir.clone());
        let service = SigilService::new(store);

        assert!(service.is_locked().await);

        // Derive secret while locked fails
        let res = service
            .derive_app_secret(
                &Namespace::new("xdg-portal"),
                &Subject::new("org.mozilla.Firefox"),
                &Purpose::new("master-secret"),
            )
            .await;
        assert!(res.is_err());

        // Unlock
        let key = MasterKey::generate();
        service.unlock_with_master_key(key).await.unwrap();
        assert!(!service.is_locked().await);

        // Derive secret succeeds
        let sec = service
            .derive_app_secret(
                &Namespace::new("xdg-portal"),
                &Subject::new("org.mozilla.Firefox"),
                &Purpose::new("master-secret"),
            )
            .await
            .unwrap();
        assert_eq!(sec.len(), 32);

        // Item CRUD
        service
            .set_item(
                "login",
                "item-1",
                "Test Label",
                HashMap::from([("service".into(), "github.com".into())]),
                b"my-password",
                "text/plain",
                false,
            )
            .await
            .unwrap();

        let item = service.get_item("login", "item-1").await.unwrap();
        assert_eq!(item.label, "Test Label");
        let secret = service.get_item_secret("login", "item-1").await.unwrap();
        assert_eq!(secret.as_slice(), b"my-password");

        // Search
        let matches = service
            .search_items(
                None,
                &HashMap::from([("service".into(), "github.com".into())]),
            )
            .await
            .unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0], ("login".into(), "item-1".into()));

        // Lock
        service.lock().await.unwrap();
        assert!(service.is_locked().await);
        assert!(service.get_item("login", "item-1").await.is_err());
        assert!(service.get_item_secret("login", "item-1").await.is_err());

        // Locked metadata index remains searchable for Secret Service `SearchItems`
        let (is_locked, locked_matches) = service
            .search_items_with_lock_state(
                None,
                &HashMap::from([("service".into(), "github.com".into())]),
            )
            .await;
        assert!(is_locked);
        assert_eq!(locked_matches, vec![("login".into(), "item-1".into())]);
        let meta = service.get_item_metadata("login", "item-1").await.unwrap();
        assert_eq!(meta.label, "Test Label");

        // Cleanup
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_auto_provision_rotate_and_recover() {
        let temp_dir = std::env::temp_dir().join(format!("sigil_svc_auto_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);

        let store = FileVaultStore::new(temp_dir.clone());
        let service = SigilService::new(store.clone());

        assert_eq!(service.lock_state().await, LockState::Uninitialized);

        // Auto-provision via unlock_with_password
        service
            .unlock_with_password("my-initial-pwd")
            .await
            .unwrap();
        assert_eq!(service.lock_state().await, LockState::Unlocked);

        // Store an item and save
        service
            .set_item(
                "login",
                "vault-secret",
                "My Secret",
                HashMap::new(),
                b"confidential-data",
                "text/plain",
                false,
            )
            .await
            .unwrap();

        // Lock
        service.lock().await.unwrap();
        assert_eq!(service.lock_state().await, LockState::Locked);

        // Rotate password
        service
            .rotate_password("my-initial-pwd", "my-new-pwd")
            .await
            .unwrap();

        // Old password fails
        assert!(service
            .unlock_with_password("my-initial-pwd")
            .await
            .is_err());

        // New password unlocks
        service.unlock_with_password("my-new-pwd").await.unwrap();
        assert_eq!(service.lock_state().await, LockState::Unlocked);
        let item = service.get_item("login", "vault-secret").await.unwrap();
        assert_eq!(item.label, "My Secret");
        let secret = service
            .get_item_secret("login", "vault-secret")
            .await
            .unwrap();
        assert_eq!(secret.as_slice(), b"confidential-data");

        // Simulate desync
        service.lock().await.unwrap();
        store.mark_desynced(true).unwrap();
        assert_eq!(service.lock_state().await, LockState::Desynced);

        // Recover and sync with new session password
        service
            .recover_and_sync("my-new-pwd", "recovered-pwd")
            .await
            .unwrap();
        assert_eq!(service.lock_state().await, LockState::Unlocked);
        assert!(!store.is_desynced());

        // Test recovery key enrollment in Slot 1
        let rkey = crate::crypto::generate_recovery_key();
        service.enroll_recovery_key(&rkey).await.unwrap();

        // Lock vault
        service.lock().await.unwrap();
        assert_eq!(service.lock_state().await, LockState::Locked);

        // Unlock with recovery key (typo-tolerant / normalized)
        let typo_key = rkey.to_lowercase().replace('-', " ");
        service.unlock_with_recovery_key(&typo_key).await.unwrap();
        assert_eq!(service.lock_state().await, LockState::Unlocked);

        // Verify data accessible
        let secret = service
            .get_item_secret("login", "vault-secret")
            .await
            .unwrap();
        assert_eq!(secret.as_slice(), b"confidential-data");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_toctou_init_guard_desync_error_and_metadata_updates() {
        let temp_dir = std::env::temp_dir().join(format!("sigil_svc_guard_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);

        let store = FileVaultStore::new(temp_dir.clone());
        store.initialize_with_password("first-pass").unwrap();

        // Second direct initialization must fail closed rather than overwriting Slot 0.
        assert!(matches!(
            store.initialize_with_password("second-pass"),
            Err(SigilError::AlreadyExists(_))
        ));

        let service = SigilService::new(store.clone());

        // Locked import must fail closed immediately with SigilError::Locked.
        assert!(matches!(
            service.import_vault_archive(b"not-even-json", "pwd").await,
            Err(SigilError::Locked)
        ));

        // Desynced vault must return typed SigilError::Desynced on failed unlock.
        store.mark_desynced(true).unwrap();
        assert!(matches!(
            service.unlock_with_password("wrong-pass").await,
            Err(SigilError::Desynced)
        ));
        store.mark_desynced(false).unwrap();

        // Unlock, create item, update label & attributes atomically, and verify
        // secret survives lock + reload from disk intact.
        service.unlock_with_password("first-pass").await.unwrap();
        service
            .set_item(
                "login",
                "meta-item",
                "Initial Label",
                HashMap::from([("k".into(), "v1".into())]),
                b"untouched-secret",
                "text/plain",
                false,
            )
            .await
            .unwrap();

        service
            .update_item_label("login", "meta-item", "Renamed Label")
            .await
            .unwrap();
        service
            .update_item_attributes(
                "login",
                "meta-item",
                HashMap::from([("k".into(), "v2".into())]),
            )
            .await
            .unwrap();

        service.lock().await.unwrap();
        service.unlock_with_password("first-pass").await.unwrap();

        let item = service.get_item("login", "meta-item").await.unwrap();
        assert_eq!(item.label, "Renamed Label");
        assert_eq!(item.attributes.get("k").map(String::as_str), Some("v2"));
        let secret = service.get_item_secret("login", "meta-item").await.unwrap();
        assert_eq!(secret.as_slice(), b"untouched-secret");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
