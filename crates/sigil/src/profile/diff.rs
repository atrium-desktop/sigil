use super::model::{
    CanonicalAttrs, DiffEntry, DiffKind, ProfileRecord, ProfileState, SecretFingerprint,
    VaultSnapshot,
};
use std::collections::HashMap;

/// Computes deterministic added/modified credential differences between two snapshots.
pub fn compute_diff(before: &VaultSnapshot, after: &VaultSnapshot) -> Vec<DiffEntry> {
    let mut entries = Vec::new();
    for (attrs, after_item) in &after.items {
        match before.items.get(attrs) {
            None => entries.push(DiffEntry {
                kind: DiffKind::Added,
                before: None,
                after: after_item.clone(),
            }),
            Some(before_item) => {
                if before_item.fingerprint != after_item.fingerprint
                    || before_item.label != after_item.label
                    || before_item.content_type != after_item.content_type
                {
                    entries.push(DiffEntry {
                        kind: DiffKind::Modified,
                        before: Some(before_item.clone()),
                        after: after_item.clone(),
                    });
                }
            }
        }
    }
    entries
}

/// Returns the first saved profile that already stores an identical `(collection, attrs, fingerprint)`.
pub fn find_profile_matching_fingerprint<'a>(
    profiles: &'a [ProfileRecord],
    target_collection: &str,
    target_attrs: &CanonicalAttrs,
    fingerprint: &SecretFingerprint,
) -> Option<&'a str> {
    for profile in profiles {
        if profile.items.iter().any(|item| {
            item.target_collection == target_collection
                && &item.target_attrs == target_attrs
                && &item.fingerprint == fingerprint
        }) {
            return Some(profile.name.as_str());
        }
    }
    None
}

/// Evaluates whether a profile is currently active in the live vault.
pub fn evaluate_profile_state(
    profile: &ProfileRecord,
    live_snapshots: &HashMap<String, VaultSnapshot>,
    active_markers: &HashMap<(String, CanonicalAttrs), String>,
) -> ProfileState {
    if profile.items.is_empty() {
        return ProfileState::Inactive;
    }

    let mut all_present = true;
    let mut all_exact_match = true;
    let mut all_marked_active = true;

    for item in &profile.items {
        let live_item = live_snapshots
            .get(&item.target_collection)
            .and_then(|snap| snap.items.get(&item.target_attrs));

        match live_item {
            Some(live) => {
                if live.fingerprint != item.fingerprint {
                    all_exact_match = false;
                }
            }
            None => {
                all_present = false;
                all_exact_match = false;
            }
        }

        let marker = active_markers
            .get(&(item.target_collection.clone(), item.target_attrs.clone()))
            .map(String::as_str);
        if marker != Some(profile.name.as_str()) {
            all_marked_active = false;
        }
    }

    if all_present && all_exact_match {
        ProfileState::Active
    } else if all_present && all_marked_active {
        ProfileState::ActiveModified
    } else {
        ProfileState::Inactive
    }
}
