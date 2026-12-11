use sha2::{Digest, Sha256};
use sigil_types::SecretBytes;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use thiserror::Error;

pub const PROFILES_COLLECTION_LABEL: &str = "sigil_profiles";
pub const ATTR_SCHEMA: &str = "sigil.profile.schema";
pub const SCHEMA_ITEM_V1: &str = "v1";
pub const SCHEMA_ACTIVE_V1: &str = "v1-active";
pub const ATTR_NAME: &str = "sigil.profile.name";
pub const ATTR_TARGET_COLLECTION: &str = "sigil.profile.target_collection";
pub const ATTR_TARGET_LABEL: &str = "sigil.profile.target_label";
pub const ATTR_TARGET_ATTRS: &str = "sigil.profile.target_attrs";

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error(
        "Invalid profile name '{0}': must be 1..=64 chars of [a-zA-Z0-9._-] and not start with '-'"
    )]
    InvalidName(String),

    #[error("Profile '{0}' already exists (pass --force to overwrite)")]
    AlreadyExists(String),

    #[error("--save-previous name '{0}' must differ from the new profile name")]
    SamePreviousName(String),

    #[error("Profile '{0}' not found")]
    NotFound(String),

    #[error("No credential changes were selected to encapsulate")]
    EmptySelection,

    #[error("Vault is locked. Run `sigil unlock` first.")]
    VaultLocked,

    #[error(
        "Live credential '{label}' ({attrs}) in '{collection}' is not tracked by any saved profile. \
         Record/save it first or pass --force to overwrite."
    )]
    UntrackedLiveCredential {
        collection: String,
        label: String,
        attrs: String,
    },

    #[error("Secret Service error: {0}")]
    Backend(String),

    #[error("Profile metadata serialization error: {0}")]
    Serialization(String),

    #[error("Operation cancelled")]
    Cancelled,
}

/// Validates a user-facing profile name.
pub fn validate_profile_name(name: &str) -> Result<(), ProfileError> {
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('-')
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(ProfileError::InvalidName(name.to_string()));
    }
    Ok(())
}

/// Canonical, deterministically ordered Secret Service attribute map.
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct CanonicalAttrs(pub BTreeMap<String, String>);

impl CanonicalAttrs {
    pub fn from_hash_map(map: HashMap<String, String>) -> Self {
        Self(map.into_iter().collect())
    }

    pub fn to_hash_map(&self) -> HashMap<String, String> {
        self.0.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }

    pub fn to_canonical_json(&self) -> Result<String, ProfileError> {
        serde_json::to_string(&self.0).map_err(|e| ProfileError::Serialization(e.to_string()))
    }

    pub fn from_canonical_json(raw: &str) -> Result<Self, ProfileError> {
        let map: BTreeMap<String, String> =
            serde_json::from_str(raw).map_err(|e| ProfileError::Serialization(e.to_string()))?;
        Ok(Self(map))
    }

    pub fn display_summary(&self) -> String {
        if self.0.is_empty() {
            return "<no attributes>".to_string();
        }
        self.0
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Non-secret SHA-256 fingerprint of a secret payload.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct SecretFingerprint(String);

impl SecretFingerprint {
    pub fn from_secret(secret: &[u8]) -> Self {
        let digest = Sha256::digest(secret);
        let mut hex = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        Self(hex)
    }

    pub fn short(&self) -> String {
        let prefix = &self.0[..self.0.len().min(12)];
        format!("sha256:{prefix}")
    }
}

impl fmt::Display for SecretFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.0)
    }
}

/// A single Secret Service item captured in memory (secret zeroized on drop).
#[derive(Clone)]
pub struct CapturedItem {
    pub label: String,
    pub attributes: CanonicalAttrs,
    pub content_type: String,
    pub secret: SecretBytes,
    pub fingerprint: SecretFingerprint,
}

impl CapturedItem {
    pub fn new(
        label: String,
        attributes: CanonicalAttrs,
        content_type: String,
        secret: SecretBytes,
    ) -> Self {
        let fingerprint = SecretFingerprint::from_secret(secret.as_slice());
        Self {
            label,
            attributes,
            content_type,
            secret,
            fingerprint,
        }
    }
}

impl fmt::Debug for CapturedItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturedItem")
            .field("label", &self.label)
            .field("attributes", &self.attributes)
            .field("content_type", &self.content_type)
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

/// Point-in-time snapshot of a Secret Service collection.
#[derive(Clone, Debug)]
pub struct VaultSnapshot {
    pub items: BTreeMap<CanonicalAttrs, CapturedItem>,
}

impl VaultSnapshot {
    pub fn empty() -> Self {
        Self {
            items: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiffKind {
    Added,
    Modified,
}

impl fmt::Display for DiffKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DiffKind::Added => write!(f, "+added"),
            DiffKind::Modified => write!(f, "~modified"),
        }
    }
}

/// A detected difference between pre- and post-login collection snapshots.
#[derive(Clone, Debug)]
pub struct DiffEntry {
    pub kind: DiffKind,
    pub before: Option<CapturedItem>,
    pub after: CapturedItem,
}

/// One encapsulated credential item belonging to a named profile.
#[derive(Clone)]
pub struct ProfileItem {
    pub target_collection: String,
    pub target_label: String,
    pub target_attrs: CanonicalAttrs,
    pub content_type: String,
    pub secret: SecretBytes,
    pub fingerprint: SecretFingerprint,
}

impl ProfileItem {
    pub fn from_captured(target_collection: &str, item: &CapturedItem) -> Self {
        Self {
            target_collection: target_collection.to_string(),
            target_label: item.label.clone(),
            target_attrs: item.attributes.clone(),
            content_type: item.content_type.clone(),
            secret: item.secret.clone(),
            fingerprint: item.fingerprint.clone(),
        }
    }
}

impl fmt::Debug for ProfileItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileItem")
            .field("target_collection", &self.target_collection)
            .field("target_label", &self.target_label)
            .field("target_attrs", &self.target_attrs)
            .field("content_type", &self.content_type)
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

/// Complete named profile record.
#[derive(Clone, Debug)]
pub struct ProfileRecord {
    pub name: String,
    pub items: Vec<ProfileItem>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileState {
    Active,
    ActiveModified,
    Inactive,
}

impl fmt::Display for ProfileState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProfileState::Active => write!(f, "active"),
            ProfileState::ActiveModified => write!(f, "active (modified)"),
            ProfileState::Inactive => write!(f, "-"),
        }
    }
}

/// Non-secret metadata view of a single item in a profile.
#[derive(Clone, Debug)]
pub struct ProfileItemSummary {
    pub target_collection: String,
    pub target_label: String,
    pub target_attrs: CanonicalAttrs,
    pub content_type: String,
    pub fingerprint: SecretFingerprint,
}

/// Non-secret summary view of a profile for `list` and `show`.
#[derive(Clone, Debug)]
pub struct ProfileSummary {
    pub name: String,
    pub state: ProfileState,
    pub items: Vec<ProfileItemSummary>,
}
