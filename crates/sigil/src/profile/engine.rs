use super::diff::{evaluate_profile_state, find_profile_matching_fingerprint};
use super::model::{
    validate_profile_name, DiffEntry, DiffKind, ProfileError, ProfileItem, ProfileItemSummary,
    ProfileRecord, ProfileSummary,
};
use super::store::SecretStoreBackend;
use std::collections::{BTreeSet, HashMap};

/// Planned sync-back of a refreshed live credential to its owning active profile.
#[derive(Clone, Debug)]
pub struct SyncBackAction {
    pub profile_name: String,
    pub item: ProfileItem,
}

/// Complete validated execution plan for `sigil profile use <NAME>`.
#[derive(Clone, Debug)]
pub struct UsePlan {
    pub target_profile: ProfileRecord,
    pub sync_backs: Vec<SyncBackAction>,
}

/// Result summary of `sigil profile record`.
#[derive(Clone, Debug)]
pub struct RecordOutcome {
    pub saved_profile: String,
    pub saved_previous: Option<String>,
    pub synced_previous_profiles: Vec<String>,
    pub item_count: usize,
    pub restored: bool,
}

/// Result summary of `sigil profile use`.
#[derive(Clone, Debug)]
pub struct UseOutcome {
    pub profile_name: String,
    pub applied_items: usize,
    pub synced_profiles: Vec<String>,
}

pub struct ProfileEngine<B: SecretStoreBackend> {
    store: B,
}

impl<B: SecretStoreBackend> ProfileEngine<B> {
    pub fn new(store: B) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &B {
        &self.store
    }

    pub fn into_store(self) -> B {
        self.store
    }

    /// Returns whether any modified item in `selected` has an untracked pre-change credential
    /// (neither matched by a saved profile fingerprint nor owned by a known active profile).
    pub async fn has_untracked_previous(
        &self,
        target_collection: &str,
        selected: &[DiffEntry],
    ) -> Result<bool, ProfileError> {
        let profiles = self.store.list_profiles().await?;
        let active_markers = self.store.list_active_markers().await?;
        for entry in selected {
            if let Some(before) = &entry.before {
                let owned_by_active = active_markers
                    .get(&(target_collection.to_string(), before.attributes.clone()))
                    .is_some_and(|owner| profiles.iter().any(|p| &p.name == owner));
                if owned_by_active {
                    continue;
                }
                if find_profile_matching_fingerprint(
                    &profiles,
                    target_collection,
                    &before.attributes,
                    &before.fingerprint,
                )
                .is_none()
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Encapsulates selected diff entries into a named profile (and optionally saves pre-change values / restores live vault).
    pub async fn save_recorded_diff(
        &self,
        name: &str,
        target_collection: &str,
        selected: &[DiffEntry],
        save_previous_as: Option<&str>,
        restore: bool,
        force: bool,
    ) -> Result<RecordOutcome, ProfileError> {
        validate_profile_name(name)?;
        if selected.is_empty() {
            return Err(ProfileError::EmptySelection);
        }

        let existing = self.store.list_profiles().await?;
        if !force && existing.iter().any(|p| p.name == name) {
            return Err(ProfileError::AlreadyExists(name.to_string()));
        }

        if let Some(prev_name) = save_previous_as {
            validate_profile_name(prev_name)?;
            if prev_name == name {
                return Err(ProfileError::SamePreviousName(prev_name.to_string()));
            }
            if !force && existing.iter().any(|p| p.name == prev_name) {
                return Err(ProfileError::AlreadyExists(prev_name.to_string()));
            }
        }

        // Optionally save the pre-change baseline as a second profile, or
        // automatically sync back refreshed tokens to the previously active profile.
        let mut saved_previous = None;
        let mut synced_previous_profiles = BTreeSet::new();
        if let Some(prev_name) = save_previous_as {
            let prev_items: Vec<ProfileItem> = selected
                .iter()
                .filter_map(|entry| {
                    entry
                        .before
                        .as_ref()
                        .map(|b| ProfileItem::from_captured(target_collection, b))
                })
                .collect();
            if !prev_items.is_empty() {
                let prev_record = ProfileRecord {
                    name: prev_name.to_string(),
                    items: prev_items,
                };
                self.store.save_profile(&prev_record).await?;
                saved_previous = Some(prev_name.to_string());
            }
        } else {
            let active_markers = self.store.list_active_markers().await?;
            let mut sync_updates: HashMap<String, Vec<ProfileItem>> = HashMap::new();
            for entry in selected {
                let Some(before) = &entry.before else {
                    continue;
                };
                let key = (target_collection.to_string(), before.attributes.clone());
                let Some(owner_name) = active_markers.get(&key) else {
                    continue;
                };
                if owner_name == name {
                    continue;
                }
                let Some(owner_record) = existing.iter().find(|p| &p.name == owner_name) else {
                    continue;
                };
                let already_current = owner_record.items.iter().any(|it| {
                    it.target_collection == target_collection
                        && it.target_attrs == before.attributes
                        && it.fingerprint == before.fingerprint
                });
                if !already_current {
                    sync_updates
                        .entry(owner_name.clone())
                        .or_default()
                        .push(ProfileItem::from_captured(target_collection, before));
                }
            }
            for (owner_name, updates) in sync_updates {
                if let Some(mut record) = existing.iter().find(|p| p.name == owner_name).cloned() {
                    for updated in updates {
                        if let Some(slot) = record.items.iter_mut().find(|it| {
                            it.target_collection == updated.target_collection
                                && it.target_attrs == updated.target_attrs
                        }) {
                            *slot = updated;
                        } else {
                            record.items.push(updated);
                        }
                    }
                    self.store.save_profile(&record).await?;
                    synced_previous_profiles.insert(owner_name);
                }
            }
        }

        // Encapsulate the new post-change values.
        let new_items: Vec<ProfileItem> = selected
            .iter()
            .map(|entry| ProfileItem::from_captured(target_collection, &entry.after))
            .collect();
        let new_record = ProfileRecord {
            name: name.to_string(),
            items: new_items,
        };
        self.store.save_profile(&new_record).await?;

        if restore {
            for entry in selected {
                match (&entry.kind, &entry.before) {
                    (DiffKind::Modified, Some(before)) => {
                        self.store
                            .upsert_item(
                                target_collection,
                                &before.label,
                                &before.attributes,
                                &before.content_type,
                                before.secret.as_slice(),
                            )
                            .await?;
                    }
                    (DiffKind::Added, None) => {
                        self.store
                            .delete_matching_items(target_collection, &entry.after.attributes)
                            .await?;
                    }
                    _ => {}
                }
            }
            if let Some(prev_name) = &saved_previous {
                for entry in selected {
                    if let Some(before) = &entry.before {
                        self.store
                            .set_active_marker(target_collection, &before.attributes, prev_name)
                            .await?;
                    }
                }
            }
        } else {
            for item in &new_record.items {
                self.store
                    .set_active_marker(&item.target_collection, &item.target_attrs, name)
                    .await?;
            }
        }

        Ok(RecordOutcome {
            saved_profile: name.to_string(),
            saved_previous,
            synced_previous_profiles: synced_previous_profiles.into_iter().collect(),
            item_count: new_record.items.len(),
            restored: restore,
        })
    }

    /// Validates and builds an execution plan for `sigil profile use <NAME>`.
    pub async fn plan_use(
        &self,
        name: &str,
        no_sync: bool,
        force: bool,
    ) -> Result<UsePlan, ProfileError> {
        validate_profile_name(name)?;
        let profiles = self.store.list_profiles().await?;
        let target_profile = profiles
            .iter()
            .find(|p| p.name == name)
            .cloned()
            .ok_or_else(|| ProfileError::NotFound(name.to_string()))?;

        let active_markers = self.store.list_active_markers().await?;
        let mut live_snapshots = HashMap::new();
        for item in &target_profile.items {
            if !live_snapshots.contains_key(&item.target_collection) {
                let snap = self
                    .store
                    .snapshot_collection(&item.target_collection)
                    .await?;
                live_snapshots.insert(item.target_collection.clone(), snap);
            }
        }

        let mut sync_backs = Vec::new();
        for target_item in &target_profile.items {
            let live_item = live_snapshots
                .get(&target_item.target_collection)
                .and_then(|snap| snap.items.get(&target_item.target_attrs));

            let Some(live) = live_item else {
                // Target key currently absent in live vault -> safe to write.
                continue;
            };

            if live.fingerprint == target_item.fingerprint {
                // Already identical to target profile.
                continue;
            }

            let key = (
                target_item.target_collection.clone(),
                target_item.target_attrs.clone(),
            );
            let active_owner = active_markers
                .get(&key)
                .filter(|owner| profiles.iter().any(|p| &p.name == *owner))
                .cloned();

            if let Some(owner_name) = active_owner {
                if owner_name != name && !no_sync {
                    // Check if the live credential has been refreshed compared to stored owner snapshot.
                    let owner_matches_live = profiles
                        .iter()
                        .find(|p| p.name == owner_name)
                        .is_some_and(|p| {
                            p.items.iter().any(|it| {
                                it.target_collection == target_item.target_collection
                                    && it.target_attrs == target_item.target_attrs
                                    && it.fingerprint == live.fingerprint
                            })
                        });
                    if !owner_matches_live {
                        sync_backs.push(SyncBackAction {
                            profile_name: owner_name,
                            item: ProfileItem::from_captured(&target_item.target_collection, live),
                        });
                    }
                }
                continue;
            }

            // No active marker for this key: check if the live value already matches any saved profile.
            if find_profile_matching_fingerprint(
                &profiles,
                &target_item.target_collection,
                &target_item.target_attrs,
                &live.fingerprint,
            )
            .is_some()
            {
                continue;
            }

            // Live credential is completely untracked -> guard against silent clobber.
            if !force {
                return Err(ProfileError::UntrackedLiveCredential {
                    collection: target_item.target_collection.clone(),
                    label: live.label.clone(),
                    attrs: live.attributes.display_summary(),
                });
            }
        }

        Ok(UsePlan {
            target_profile,
            sync_backs,
        })
    }

    /// Executes a validated `UsePlan`, syncing back refreshed tokens and applying target items.
    pub async fn apply_use(&self, plan: &UsePlan) -> Result<UseOutcome, ProfileError> {
        let mut synced_profiles = BTreeSet::new();

        if !plan.sync_backs.is_empty() {
            let profiles = self.store.list_profiles().await?;
            let mut by_profile: HashMap<String, Vec<&ProfileItem>> = HashMap::new();
            for sb in &plan.sync_backs {
                by_profile
                    .entry(sb.profile_name.clone())
                    .or_default()
                    .push(&sb.item);
            }

            for (prof_name, updates) in by_profile {
                if let Some(mut record) = profiles.iter().find(|p| p.name == prof_name).cloned() {
                    for updated in updates {
                        if let Some(existing) = record.items.iter_mut().find(|it| {
                            it.target_collection == updated.target_collection
                                && it.target_attrs == updated.target_attrs
                        }) {
                            *existing = updated.clone();
                        } else {
                            record.items.push(updated.clone());
                        }
                    }
                    self.store.save_profile(&record).await?;
                    synced_profiles.insert(prof_name);
                }
            }
        }

        for item in &plan.target_profile.items {
            self.store
                .upsert_item(
                    &item.target_collection,
                    &item.target_label,
                    &item.target_attrs,
                    &item.content_type,
                    item.secret.as_slice(),
                )
                .await?;
            self.store
                .set_active_marker(
                    &item.target_collection,
                    &item.target_attrs,
                    &plan.target_profile.name,
                )
                .await?;
        }

        Ok(UseOutcome {
            profile_name: plan.target_profile.name.clone(),
            applied_items: plan.target_profile.items.len(),
            synced_profiles: synced_profiles.into_iter().collect(),
        })
    }

    pub async fn list(&self) -> Result<Vec<ProfileSummary>, ProfileError> {
        let profiles = self.store.list_profiles().await?;
        let active_markers = self.store.list_active_markers().await?;

        let mut live_snapshots = HashMap::new();
        for profile in &profiles {
            for item in &profile.items {
                if !live_snapshots.contains_key(&item.target_collection) {
                    if let Ok(snap) = self
                        .store
                        .snapshot_collection(&item.target_collection)
                        .await
                    {
                        live_snapshots.insert(item.target_collection.clone(), snap);
                    }
                }
            }
        }

        let summaries = profiles
            .iter()
            .map(|p| {
                let state = evaluate_profile_state(p, &live_snapshots, &active_markers);
                ProfileSummary {
                    name: p.name.clone(),
                    state,
                    items: p
                        .items
                        .iter()
                        .map(|it| ProfileItemSummary {
                            target_collection: it.target_collection.clone(),
                            target_label: it.target_label.clone(),
                            target_attrs: it.target_attrs.clone(),
                            content_type: it.content_type.clone(),
                            fingerprint: it.fingerprint.clone(),
                        })
                        .collect(),
                }
            })
            .collect();

        Ok(summaries)
    }

    pub async fn show(&self, name: &str) -> Result<ProfileSummary, ProfileError> {
        validate_profile_name(name)?;
        let summaries = self.list().await?;
        summaries
            .into_iter()
            .find(|s| s.name == name)
            .ok_or_else(|| ProfileError::NotFound(name.to_string()))
    }

    pub async fn delete(&self, name: &str) -> Result<(), ProfileError> {
        validate_profile_name(name)?;
        let profiles = self.store.list_profiles().await?;
        if !profiles.iter().any(|p| p.name == name) {
            return Err(ProfileError::NotFound(name.to_string()));
        }
        self.store.delete_profile(name).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::diff::compute_diff;
    use crate::profile::model::{CanonicalAttrs, ProfileState};
    use crate::profile::store::mock::InMemorySecretStore;
    use std::collections::BTreeMap;

    fn attrs(pairs: &[(&str, &str)]) -> CanonicalAttrs {
        let mut map = BTreeMap::new();
        for (k, v) in pairs {
            map.insert((*k).to_string(), (*v).to_string());
        }
        CanonicalAttrs(map)
    }

    #[tokio::test]
    async fn record_diff_encapsulates_new_and_previous_and_switches_with_syncback() {
        let store = InMemorySecretStore::new();
        let agy_key = attrs(&[("service", "gemini"), ("username", "antigravity")]);

        // Pre-existing Account A in live vault.
        store.put_live(
            "login",
            "Password for 'antigravity' on 'gemini'",
            agy_key.clone(),
            b"token-a-v1",
        );

        let engine = ProfileEngine::new(store);
        let before = engine.store().snapshot_collection("login").await.unwrap();

        // Simulate user logging into Account B while recording.
        engine.store().put_live(
            "login",
            "Password for 'antigravity' on 'gemini'",
            agy_key.clone(),
            b"token-b-v1",
        );
        let after = engine.store().snapshot_collection("login").await.unwrap();

        let diff = compute_diff(&before, &after);
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].kind, DiffKind::Modified);
        assert!(engine.has_untracked_previous("login", &diff).await.unwrap());

        // Save both new (agy-b) and previous (agy-a).
        let outcome = engine
            .save_recorded_diff("agy-b", "login", &diff, Some("agy-a"), false, false)
            .await
            .unwrap();
        assert_eq!(outcome.saved_profile, "agy-b");
        assert_eq!(outcome.saved_previous.as_deref(), Some("agy-a"));
        assert_eq!(outcome.item_count, 1);

        // List should show agy-b active and agy-a inactive.
        let list = engine.list().await.unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "agy-a");
        assert_eq!(list[0].state, ProfileState::Inactive);
        assert_eq!(list[1].name, "agy-b");
        assert_eq!(list[1].state, ProfileState::Active);

        // Simulate OAuth token refresh in-place while agy-b is active.
        engine.store().put_live(
            "login",
            "Password for 'antigravity' on 'gemini'",
            agy_key.clone(),
            b"token-b-refreshed",
        );
        let show_b = engine.show("agy-b").await.unwrap();
        assert_eq!(show_b.state, ProfileState::ActiveModified);

        // Switch to agy-a -> must sync back token-b-refreshed into agy-b before applying token-a-v1!
        let plan = engine.plan_use("agy-a", false, false).await.unwrap();
        assert_eq!(plan.sync_backs.len(), 1);
        assert_eq!(plan.sync_backs[0].profile_name, "agy-b");
        let use_out = engine.apply_use(&plan).await.unwrap();
        assert_eq!(use_out.synced_profiles, vec!["agy-b".to_string()]);
        assert_eq!(
            engine.store().get_live("login", &agy_key).as_deref(),
            Some(&b"token-a-v1"[..])
        );

        // Switch back to agy-b -> must restore the REFRESHED token-b-refreshed!
        let plan_b = engine.plan_use("agy-b", false, false).await.unwrap();
        assert!(plan_b.sync_backs.is_empty());
        engine.apply_use(&plan_b).await.unwrap();
        assert_eq!(
            engine.store().get_live("login", &agy_key).as_deref(),
            Some(&b"token-b-refreshed"[..])
        );
    }

    #[tokio::test]
    async fn use_refuses_to_clobber_untracked_live_credential_without_force() {
        let store = InMemorySecretStore::new();
        let agy_key = attrs(&[("service", "gemini"), ("username", "antigravity")]);
        let engine = ProfileEngine::new(store);

        let before = engine.store().snapshot_collection("login").await.unwrap();
        engine
            .store()
            .put_live("login", "agy", agy_key.clone(), b"token-a");
        let after = engine.store().snapshot_collection("login").await.unwrap();
        let diff = compute_diff(&before, &after);
        engine
            .save_recorded_diff("agy-a", "login", &diff, None, true, false)
            .await
            .unwrap();

        // With --restore on an Added item, live vault should have been cleaned up.
        assert!(engine.store().get_live("login", &agy_key).is_none());

        // Now an untracked credential appears in live vault with no active marker.
        engine
            .store()
            .put_live("login", "agy", agy_key.clone(), b"untracked-secret");

        let err = engine.plan_use("agy-a", false, false).await.unwrap_err();
        assert!(matches!(err, ProfileError::UntrackedLiveCredential { .. }));

        // With --force, overwrite proceeds.
        let plan = engine.plan_use("agy-a", false, true).await.unwrap();
        engine.apply_use(&plan).await.unwrap();
        assert_eq!(
            engine.store().get_live("login", &agy_key).as_deref(),
            Some(&b"token-a"[..])
        );
    }

    #[tokio::test]
    async fn record_with_restore_keeps_previous_live_credential_intact() {
        let store = InMemorySecretStore::new();
        let agy_key = attrs(&[("service", "gemini"), ("username", "antigravity")]);
        store.put_live("login", "agy", agy_key.clone(), b"token-work");

        let engine = ProfileEngine::new(store);
        let before = engine.store().snapshot_collection("login").await.unwrap();
        engine
            .store()
            .put_live("login", "agy", agy_key.clone(), b"token-personal");
        let after = engine.store().snapshot_collection("login").await.unwrap();

        let diff = compute_diff(&before, &after);
        let out = engine
            .save_recorded_diff("personal", "login", &diff, Some("work"), true, false)
            .await
            .unwrap();
        assert!(out.restored);
        assert_eq!(
            engine.store().get_live("login", &agy_key).as_deref(),
            Some(&b"token-work"[..])
        );
        assert_eq!(
            engine.show("work").await.unwrap().state,
            ProfileState::Active
        );
        assert_eq!(
            engine.show("personal").await.unwrap().state,
            ProfileState::Inactive
        );
    }

    #[tokio::test]
    async fn record_auto_syncs_refreshed_active_profile_without_prompting_as_untracked() {
        let store = InMemorySecretStore::new();
        let agy_key = attrs(&[("service", "gemini"), ("username", "antigravity")]);
        let engine = ProfileEngine::new(store);

        // Record initial profile `work`.
        let before_0 = engine.store().snapshot_collection("login").await.unwrap();
        engine
            .store()
            .put_live("login", "agy", agy_key.clone(), b"token-work-v1");
        let after_0 = engine.store().snapshot_collection("login").await.unwrap();
        engine
            .save_recorded_diff(
                "work",
                "login",
                &compute_diff(&before_0, &after_0),
                None,
                false,
                false,
            )
            .await
            .unwrap();

        // Simulate in-place OAuth token refresh on active `work` BEFORE recording `personal`.
        engine
            .store()
            .put_live("login", "agy", agy_key.clone(), b"token-work-refreshed");

        let before_1 = engine.store().snapshot_collection("login").await.unwrap();
        engine
            .store()
            .put_live("login", "agy", agy_key.clone(), b"token-personal-v1");
        let after_1 = engine.store().snapshot_collection("login").await.unwrap();
        let diff_1 = compute_diff(&before_1, &after_1);

        // `work` owns the active marker, so `before_1` must NOT be treated as untracked!
        assert!(!engine
            .has_untracked_previous("login", &diff_1)
            .await
            .unwrap());

        let out = engine
            .save_recorded_diff("personal", "login", &diff_1, None, false, false)
            .await
            .unwrap();
        assert_eq!(out.synced_previous_profiles, vec!["work".to_string()]);

        // Switching back to `work` must restore `token-work-refreshed` (not stale v1!).
        let plan = engine.plan_use("work", false, false).await.unwrap();
        engine.apply_use(&plan).await.unwrap();
        assert_eq!(
            engine.store().get_live("login", &agy_key).as_deref(),
            Some(&b"token-work-refreshed"[..])
        );
    }
}
