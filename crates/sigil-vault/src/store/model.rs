use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const CURRENT_VAULT_VERSION: u32 = 2;

/// Format v2 metadata manifest for the envelope vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMeta {
    #[serde(default = "default_vault_version")]
    pub version: u32,
    pub vault_uuid: String,
    pub created_at: u64,
    pub modified_at: u64,
    pub active_slots: Vec<u32>,
    #[serde(default)]
    pub desync_detected: bool,
}

impl Default for VaultMeta {
    fn default() -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self {
            version: CURRENT_VAULT_VERSION,
            vault_uuid: format!("vault_{now}"),
            created_at: now,
            modified_at: now,
            active_slots: vec![0],
            desync_detected: false,
        }
    }
}

/// Format v2/v3 item representation with per-item AEAD encrypted secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredItem {
    pub id: String,
    pub label: String,
    pub attributes: HashMap<String, String>,
    #[serde(default)]
    pub encrypted_secret: Vec<u8>,
    pub content_type: String,
    pub created_at: u64,
    pub modified_at: u64,
}

impl StoredItem {
    pub fn is_encrypted(&self) -> bool {
        !self.encrypted_secret.is_empty()
    }
}

/// In-memory representation of a collection in the vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCollection {
    pub id: String,
    pub label: String,
    pub items: Vec<StoredItem>,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub modified_at: u64,
}

/// The envelope and key slots remain v2. Overlay-bearing payloads use a
/// distinct required field so a v2 reader cannot silently drop activation.
pub const OVERLAY_PAYLOAD_VERSION: u32 = 3;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Payload")]
pub struct StoredVaultData {
    pub version: u32,
    pub collections: Vec<StoredCollection>,
    pub overlays: crate::service::OverlayMap,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    #[serde(default = "default_vault_version")]
    version: u32,
    collections: Option<Vec<StoredCollection>>,
    origin: Option<Vec<StoredCollection>>,
    overlays: Option<crate::service::OverlayMap>,
}

impl TryFrom<Payload> for StoredVaultData {
    type Error = &'static str;

    fn try_from(data: Payload) -> Result<Self, Self::Error> {
        let (collections, overlays) =
            match (data.version, data.collections, data.origin, data.overlays) {
                // Accept existing v2 data, including the initial overlay preview.
                (CURRENT_VAULT_VERSION, Some(cols), None, overlays) => {
                    (cols, overlays.unwrap_or_default())
                }
                (OVERLAY_PAYLOAD_VERSION, None, Some(origin), Some(map)) if !map.is_empty() => {
                    (origin, map)
                }
                _ => return Err("Unsupported or incomplete vault payload"),
            };
        Ok(Self {
            version: data.version,
            collections,
            overlays,
        })
    }
}

impl Serialize for StoredVaultData {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        if self.overlays.is_empty() {
            let mut data = serializer.serialize_struct("Vault", 2)?;
            data.serialize_field("version", &CURRENT_VAULT_VERSION)?;
            data.serialize_field("collections", &self.collections)?;
            data.end()
        } else {
            let mut data = serializer.serialize_struct("Vault", 3)?;
            data.serialize_field("version", &OVERLAY_PAYLOAD_VERSION)?;
            data.serialize_field("origin", &self.collections)?;
            data.serialize_field("overlays", &self.overlays)?;
            data.end()
        }
    }
}

fn default_vault_version() -> u32 {
    CURRENT_VAULT_VERSION
}

impl Default for StoredVaultData {
    fn default() -> Self {
        Self {
            version: CURRENT_VAULT_VERSION,
            collections: Vec::new(),
            overlays: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuse_incomplete_or_unknown_payloads() {
        for invalid in [
            r#"{"version":3,"origin":[]}"#,
            r#"{"version":3,"collections":[],"overlays":{}}"#,
            r#"{"version":3,"origin":[],"overlays":{}}"#,
            r#"{"version":9,"collections":[]}"#,
            r#"{"version":2,"collections":[],"origin":[]}"#,
        ] {
            assert!(serde_json::from_str::<StoredVaultData>(invalid).is_err());
        }
        let plain = serde_json::to_value(StoredVaultData::default()).unwrap();
        assert_eq!(plain, serde_json::json!({"version":2,"collections":[]}));
    }
}
