//! Typed CSP 0.19.0 data model structs: StoreMetadata, CraftMetadata, CraftManifest, CraftIndex, CraftTombstone, CraftsCatalog, Audience.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::canonical::to_canonical_json_bytes;
use super::uri::{CraftUri, StoreUri};
use super::verify::sha256_prefixed;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudienceScope {
    Public,
    Personal,
    Shared,
    Organization,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Audience {
    pub scope: AudienceScope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreCurator {
    pub uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreMetadata {
    pub csp_spec: String,
    pub uri: StoreUri,
    pub name: String,
    pub description: String,
    pub guidelines: String,
    pub tags: Vec<String>,
    pub curator: StoreCurator,
}

impl StoreMetadata {
    /// SHA-256 of RFC 8785 canonical JSON of store metadata excluding `csp_spec`.
    pub fn metadata_digest(&self) -> Result<String, String> {
        let val = serde_json::to_value(self).map_err(|err| err.to_string())?;
        store_metadata_digest_from_value(&val)
    }
}

pub fn store_metadata_digest_from_value(value: &Value) -> Result<String, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "store metadata must be a JSON object".to_string())?;
    let mut without_spec = Map::with_capacity(obj.len());
    for (k, v) in obj {
        if k != "csp_spec" {
            without_spec.insert(k.clone(), v.clone());
        }
    }
    let canon = to_canonical_json_bytes(&Value::Object(without_spec))?;
    Ok(sha256_prefixed(&canon))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleEvent {
    pub at: String,
    pub by: String,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaced_by: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletionRecord {
    pub at: String,
    pub by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionPublication {
    pub published_at: String,
    pub by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked: Option<LifecycleEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted: Option<DeletionRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CraftIndex {
    pub csp_spec: String,
    pub id: String,
    pub default_revision_digest: String,
    pub updated_at: String,
    pub deprecated: Option<LifecycleEvent>,
    pub revisions: BTreeMap<String, RevisionPublication>,
    pub raw_value: Value,
}

impl CraftIndex {
    pub fn index_digest(&self) -> Result<String, String> {
        let canon = to_canonical_json_bytes(&self.raw_value)?;
        Ok(sha256_prefixed(&canon))
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, String> {
        to_canonical_json_bytes(&self.raw_value)
    }

    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("csp_spec".into(), Value::String(self.csp_spec.clone()));
        obj.insert("id".into(), Value::String(self.id.clone()));
        obj.insert(
            "default_revision_digest".into(),
            Value::String(self.default_revision_digest.clone()),
        );
        obj.insert("updated_at".into(), Value::String(self.updated_at.clone()));
        if let Some(dep) = &self.deprecated {
            obj.insert(
                "deprecated".into(),
                serde_json::to_value(dep).expect("valid deprecation"),
            );
        }
        let mut revs = Map::new();
        for (digest, pub_rec) in &self.revisions {
            revs.insert(
                digest.clone(),
                serde_json::to_value(pub_rec).expect("valid publication"),
            );
        }
        obj.insert("revisions".into(), Value::Object(revs));
        Value::Object(obj)
    }

    pub fn is_default_revoked(&self) -> bool {
        self.revisions
            .get(&self.default_revision_digest)
            .is_some_and(|r| r.revoked.is_some())
    }

    pub fn unpinned_uri(&self, store: &StoreUri) -> CraftUri {
        CraftUri {
            store: store.clone(),
            id: self.id.clone(),
            digest: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CraftTombstone {
    pub csp_spec: String,
    pub id: String,
    pub updated_at: String,
    pub deleted: DeletionRecord,
    pub raw_value: Value,
}

impl CraftTombstone {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, String> {
        to_canonical_json_bytes(&self.raw_value)
    }

    pub fn index_digest(&self) -> Result<String, String> {
        let canon = self.canonical_bytes()?;
        Ok(sha256_prefixed(&canon))
    }

    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("csp_spec".into(), Value::String(self.csp_spec.clone()));
        obj.insert("id".into(), Value::String(self.id.clone()));
        obj.insert("updated_at".into(), Value::String(self.updated_at.clone()));
        obj.insert(
            "deleted".into(),
            serde_json::to_value(&self.deleted).expect("valid deletion"),
        );
        Value::Object(obj)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredIndex {
    Index(CraftIndex),
    Tombstone(CraftTombstone),
}

impl StoredIndex {
    pub fn id(&self) -> &str {
        match self {
            StoredIndex::Index(i) => &i.id,
            StoredIndex::Tombstone(t) => &t.id,
        }
    }

    pub fn updated_at(&self) -> &str {
        match self {
            StoredIndex::Index(i) => &i.updated_at,
            StoredIndex::Tombstone(t) => &t.updated_at,
        }
    }

    pub fn index_digest(&self) -> Result<String, String> {
        match self {
            StoredIndex::Index(i) => i.index_digest(),
            StoredIndex::Tombstone(t) => t.index_digest(),
        }
    }

    pub fn to_json_value(&self) -> Value {
        match self {
            StoredIndex::Index(i) => i.to_json_value(),
            StoredIndex::Tombstone(t) => t.to_json_value(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRecord {
    pub sha256: String,
    pub size: u64,
    pub media_type: String,
    pub executable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CraftManifest {
    pub digest: String,
    pub files: BTreeMap<String, FileRecord>,
    pub raw_value: Value,
}

impl CraftManifest {
    /// Return sorted paths that were added, removed, or changed in size/sha256/media_type/executable.
    pub fn changed_paths(&self, previous: &CraftManifest) -> Vec<String> {
        let mut keys = std::collections::BTreeSet::new();
        keys.extend(self.files.keys().cloned());
        keys.extend(previous.files.keys().cloned());
        keys.into_iter()
            .filter(|k| self.files.get(k) != previous.files.get(k))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CraftMetadata {
    pub id: String,
    pub name: String,
    pub description: String,
    pub kinds: Vec<String>,
    pub authors: Vec<String>,
    pub tags: Option<Vec<String>>,
    pub applicability_contexts: Option<Vec<String>>,
    pub exclusion_contexts: Option<Vec<String>>,
    pub preference_keys: Vec<String>,
    pub unknown_fields: Vec<String>,
    pub document: Map<String, Value>,
}

impl CraftMetadata {
    pub const KNOWN_TOP_LEVEL_KEYS: &[&str] = &[
        "csp_spec",
        "id",
        "name",
        "description",
        "kinds",
        "applicability_contexts",
        "provenance",
        "exclusion_contexts",
        "tags",
        "preferences",
        "effort",
        "evidence",
        "funding",
        "related_crafts",
        "extensions",
    ];

    pub fn known_document(&self) -> Map<String, Value> {
        self.document
            .iter()
            .filter(|(k, _)| Self::KNOWN_TOP_LEVEL_KEYS.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn is_intention(&self) -> bool {
        self.kinds.iter().any(|k| k == "intention")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogSummary {
    pub default_revision_digest: String,
    pub default_revision_name: String,
    pub default_revision_revoked: bool,
    pub updated_at: String,
    pub description: String,
    pub authors: Vec<String>,
    pub kinds: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applicability_contexts: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclusion_contexts: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deprecated: Option<LifecycleEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressedCraftSummary {
    pub id: String,
    pub uri: String,
    #[serde(flatten)]
    pub summary: CatalogSummary,
}
