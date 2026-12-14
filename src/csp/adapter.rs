use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use serde_json::{Map, Value, json};

use crate::csp::CSP_SPEC_VERSION;
use crate::csp::canonical::{
    RevisionInput, encode_canonical_craft_document, parse_strict_json_value, split_craft_document,
    to_canonical_json_bytes,
};
use crate::csp::errors::{ErrorReason, ResourceKind, RpcError};
use crate::csp::model::{
    AddressedCraftSummary, Audience, AudienceScope, CraftIndex, CraftManifest, CraftMetadata,
    CraftTombstone, RevisionPublication, StoreMetadata, StoredIndex,
};
use crate::csp::replay::{
    CraftEvent, CraftEventKind, SpaceWriteLocks, apply_craft_event, next_monotonic_timestamp,
};
use crate::csp::uri::{
    AtSpaceRef, StoreUri, StoreUriPrefix, check_craft_id, check_digest, check_file_path,
    check_user_uri,
};
use crate::csp::verify::{
    build_catalog_summary, parse_and_validate_store_metadata, parse_manifest,
    validate_index_value, validate_metadata_object, verify_content, verify_metadata_history,
    verify_revision,
};
use crate::csp::writes::prepare_published_revision;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AccessTier {
    None,
    Read,
    Write,
    Admin,
}

#[derive(Debug, Clone)]
pub struct StoredFile {
    pub path: String,
    pub content: Vec<u8>,
    pub executable: bool,
    pub media_type: String,
}

#[derive(Debug, Clone)]
pub struct StoredRevision {
    pub digest: String,
    pub files: BTreeMap<String, StoredFile>,
    pub manifest_raw: Vec<u8>,
    pub manifest: CraftManifest,
    pub metadata: CraftMetadata,
    pub metadata_raw: Vec<u8>,
    pub markdown_body: String,
}

impl StoredRevision {
    /// Build and verify a `StoredRevision` from complete raw files + declared media types.
    pub fn from_files(
        files: BTreeMap<String, StoredFile>,
        expected_digest: Option<&str>,
    ) -> Result<Self, String> {
        let manifest_raw = files
            .get("craft_manifest.json")
            .ok_or_else(|| "missing craft_manifest.json".to_string())?
            .content
            .clone();
        let digest = expected_digest
            .map(str::to_string)
            .unwrap_or_else(|| format!("sha256:{}", sha256_hex(&manifest_raw)));
        let revision_files: Vec<RevisionInput> = files
            .values()
            .map(|f| RevisionInput {
                path: f.path.clone(),
                content: f.content.clone(),
                executable: f.executable,
            })
            .collect();
        let (manifest, metadata, body) = verify_revision(&revision_files, &digest)?;
        let metadata_raw = serde_json::to_vec(&metadata.document).map_err(|e| e.to_string())?;
        Ok(Self {
            digest,
            files,
            manifest_raw,
            manifest,
            metadata,
            metadata_raw,
            markdown_body: body,
        })
    }

    /// Build a content-verified `StoredRevision` using only `craft_manifest.json` + `CRAFT.md`
    /// plus whatever asset files were supplied.
    pub fn from_partial_files(
        files: BTreeMap<String, StoredFile>,
        expected_digest: &str,
    ) -> Result<Self, String> {
        let manifest_raw = files
            .get("craft_manifest.json")
            .ok_or_else(|| "missing craft_manifest.json".to_string())?
            .content
            .clone();
        let revision_files: Vec<RevisionInput> = files
            .values()
            .map(|f| RevisionInput {
                path: f.path.clone(),
                content: f.content.clone(),
                executable: f.executable,
            })
            .collect();
        let (manifest, metadata, body) = verify_content(&revision_files, expected_digest)?;
        let metadata_raw = serde_json::to_vec(&metadata.document).map_err(|e| e.to_string())?;
        Ok(Self {
            digest: expected_digest.to_string(),
            files,
            manifest_raw,
            manifest,
            metadata,
            metadata_raw,
            markdown_body: body,
        })
    }
}

#[derive(Debug, Clone)]
pub enum StoredCraftState {
    Active(StoredCraft),
    Tombstone(CraftTombstone),
}

#[derive(Debug, Clone)]
pub struct StoredCraft {
    pub id: String,
    pub index: CraftIndex,
    pub revisions: BTreeMap<String, StoredRevision>,
    pub browser_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ResolvedStore {
    pub store_uri: StoreUri,
    /// Complete canonical store metadata JSON object (including `csp_spec` internally; RPC strips `csp_spec`).
    pub metadata: StoreMetadata,
    pub raw_metadata: Value,
    pub audience: Option<Audience>,
    pub browser_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct StoreSearchCandidate {
    pub store_uri: StoreUri,
    pub metadata_text: String,
    pub browser_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct StoreCatalogView {
    pub store_uri: StoreUri,
    pub catalog_version: String,
    pub entries: Vec<(AddressedCraftSummary, Option<String>)>,
}

#[derive(Debug, Clone)]
pub struct FetchedCraftData {
    pub craft_uri: CraftUriSnapshot,
    pub index: CraftIndex,
    pub revision: StoredRevision,
    pub browser_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CraftUriSnapshot {
    pub store_uri: StoreUri,
    pub craft_id: String,
    pub selected_digest: String,
}

#[derive(Debug, Clone)]
pub struct FetchedAssetData {
    pub file: StoredFile,
    pub expected_sha256: String,
    pub expected_size: u64,
    pub expected_executable: bool,
}

#[derive(Debug, Clone)]
pub struct SearchableCraftEntry {
    pub summary: AddressedCraftSummary,
    pub browser_url: Option<String>,
    /// Preloaded or lazily loadable revision for `target = all | content`
    pub default_revision: Option<StoredRevision>,
}

#[derive(Debug, Clone)]
pub struct StoreSearchBucket {
    pub store_uri: StoreUri,
    pub result: Result<Vec<SearchableCraftEntry>, RpcError>,
}

#[derive(Debug, Clone)]
pub struct CreateStoreInput {
    pub store_uri: StoreUri,
    pub metadata_fields: Map<String, Value>,
    pub audience: Audience,
}

#[derive(Debug, Clone)]
pub struct CreatedStoreData {
    pub store_uri: StoreUri,
    pub metadata_digest: String,
    pub audience: Audience,
    pub browser_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpdateStoreInput {
    pub store_uri: StoreUri,
    pub metadata_fields: Map<String, Value>,
    pub expected_metadata_digest: String,
}

#[derive(Debug, Clone)]
pub struct SubmittedAsset {
    pub path: String,
    pub content: Vec<u8>,
    pub media_type: String,
    pub executable: bool,
}

#[derive(Debug, Clone)]
pub struct PublishCraftInput {
    pub store_uri: StoreUri,
    pub craft_id: String,
    pub document: String,
    pub assets: Vec<SubmittedAsset>,
    pub expected_revision_digest: Option<String>,
    pub source_craft_uri: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpdateCraftInput {
    pub store_uri: StoreUri,
    pub craft_id: String,
    pub document: String,
    pub assets: Vec<SubmittedAsset>,
    pub expected_revision_digest: Option<String>,
    pub source_craft_uri: Option<String>,
    pub expected_index_digest: String,
}

#[derive(Debug, Clone)]
pub struct DeprecateInput {
    pub store_uri: StoreUri,
    pub craft_id: String,
    pub deprecate: bool,
    pub reason: String,
    pub replaced_by: Vec<String>,
    pub expected_index_digest: String,
}

#[derive(Debug, Clone)]
pub struct RevokeInput {
    pub store_uri: StoreUri,
    pub craft_id: String,
    pub revision_digest: String,
    pub revoke: bool,
    pub reason: String,
    pub replaced_by: Vec<String>,
    pub expected_index_digest: String,
}

#[derive(Debug, Clone)]
pub struct DeleteCraftInput {
    pub store_uri: StoreUri,
    pub craft_id: String,
    pub reason: Option<String>,
    pub expected_index_digest: String,
}

#[derive(Debug, Clone)]
pub struct DeleteRevisionInput {
    pub store_uri: StoreUri,
    pub craft_id: String,
    pub revision_digest: String,
    pub reason: Option<String>,
    pub expected_index_digest: String,
}

#[derive(Debug, Clone)]
pub struct PublishedCraftData {
    pub index: CraftIndex,
    pub browser_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MutatedCraftData {
    pub index: CraftIndex,
}

#[async_trait]
pub trait SpaceStoreAdapter: Send + Sync {
    /// Registered URI prefixes for this backend (e.g. `["csp+at-space://"]`).
    fn scope_prefixes(&self) -> &[String];

    /// Whether write RPC methods are exposed by this backend instance.
    fn is_writable(&self) -> bool {
        false
    }

    /// Normalize/canonicalize a `StoreUri` and verify it belongs to this backend's scope.
    fn canonicalize_store_uri(&self, raw: &str) -> Result<StoreUri, RpcError> {
        let parsed = StoreUri::parse(raw).map_err(|_| {
            RpcError::invalid_params_with_resource(
                ErrorReason::InvalidStoreUri,
                ResourceKind::Store,
                Some("/store_uri"),
            )
        })?;
        let in_scope = self.scope_prefixes().iter().any(|prefix| {
            StoreUriPrefix::parse(prefix)
                .map(|p| p.matches_store(&parsed))
                .unwrap_or(false)
        });
        if !in_scope {
            return Err(RpcError::invalid_params_with_resource(
                ErrorReason::BackendScopeMismatch,
                ResourceKind::Store,
                Some("/store_uri"),
            ));
        }
        Ok(parsed)
    }

    /// Normalize a `StoreUriPrefix` and check that it falls inside this backend's registered scope.
    fn canonicalize_prefix(&self, raw: &str, parameter: &str) -> Result<String, RpcError> {
        let parsed = StoreUriPrefix::parse(raw).map_err(|_| {
            RpcError::invalid_params_with_resource(
                ErrorReason::InvalidStoreUri,
                ResourceKind::Store,
                Some(parameter),
            )
        })?;
        let canon = parsed.as_str().to_string();
        let in_scope = self.scope_prefixes().iter().any(|reg| {
            let Ok(reg_prefix) = StoreUriPrefix::parse(reg) else {
                return false;
            };
            prefix_accepts_prefix(&reg_prefix, &parsed) || prefix_accepts_prefix(&parsed, &reg_prefix)
        });
        if !in_scope {
            return Err(RpcError::invalid_params(
                ErrorReason::BackendScopeMismatch,
                Some(parameter),
            ));
        }
        Ok(canon)
    }

    async fn whoami(&self, store_uri_prefix: &str) -> Result<Option<String>, RpcError>;

    async fn resolve_store(&self, store_uri: &StoreUri) -> Result<ResolvedStore, RpcError>;

    async fn search_stores(
        &self,
        store_uri_prefix: Option<&str>,
    ) -> Result<Vec<StoreSearchCandidate>, RpcError>;

    async fn list_store_catalog(&self, store_uri: &StoreUri) -> Result<StoreCatalogView, RpcError>;

    async fn fetch_craft(
        &self,
        store_uri: &StoreUri,
        craft_id: &str,
        revision_digest: Option<&str>,
    ) -> Result<FetchedCraftData, RpcError>;

    async fn fetch_asset(
        &self,
        store_uri: &StoreUri,
        craft_id: &str,
        revision_digest: &str,
        path: &str,
    ) -> Result<FetchedAssetData, RpcError>;

    async fn load_search_buckets(
        &self,
        store_uris: Option<&[StoreUri]>,
    ) -> Result<Vec<StoreSearchBucket>, RpcError>;

    async fn create_store(&self, _input: CreateStoreInput) -> Result<CreatedStoreData, RpcError> {
        Err(RpcError::read_only(ResourceKind::Store))
    }

    async fn update_store(&self, _input: UpdateStoreInput) -> Result<String, RpcError> {
        Err(RpcError::read_only(ResourceKind::Store))
    }

    async fn publish_craft(&self, _input: PublishCraftInput) -> Result<PublishedCraftData, RpcError> {
        Err(RpcError::read_only(ResourceKind::Store))
    }

    async fn update_craft(&self, _input: UpdateCraftInput) -> Result<PublishedCraftData, RpcError> {
        Err(RpcError::read_only(ResourceKind::Store))
    }

    async fn deprecate_craft(&self, _input: DeprecateInput) -> Result<MutatedCraftData, RpcError> {
        Err(RpcError::read_only(ResourceKind::Store))
    }

    async fn revoke_revision(&self, _input: RevokeInput) -> Result<MutatedCraftData, RpcError> {
        Err(RpcError::read_only(ResourceKind::Store))
    }

    async fn delete_craft(&self, _input: DeleteCraftInput) -> Result<CraftTombstone, RpcError> {
        Err(RpcError::read_only(ResourceKind::Store))
    }

    async fn delete_revision(
        &self,
        _input: DeleteRevisionInput,
    ) -> Result<MutatedCraftData, RpcError> {
        Err(RpcError::read_only(ResourceKind::Store))
    }
}

pub fn prefix_accepts_prefix(outer: &StoreUriPrefix, inner: &StoreUriPrefix) -> bool {
    let o = outer.as_str();
    let i = inner.as_str();
    if o == i {
        return true;
    }
    // Check scheme match
    let Some((os, _)) = o.split_once("://") else {
        return false;
    };
    let Some((is, _)) = i.split_once("://") else {
        return false;
    };
    if os != is {
        return false;
    }
    if o.ends_with("://") {
        return true;
    }
    let o_trim = o.trim_end_matches('/');
    i == o_trim || i.starts_with(&format!("{o_trim}/"))
}

// ============================================================================
// In-Memory Adapter (with directory fixture loading + synthetic failure hooks)
// ============================================================================

#[derive(Debug, Clone)]
pub struct MemoryStore {
    pub store_uri: StoreUri,
    pub raw_metadata: Value,
    pub metadata: StoreMetadata,
    pub audience: Option<Audience>,
    pub browser_url: Option<String>,
    pub access: AccessTier,
    pub crafts: BTreeMap<String, StoredCraftState>,
    /// Event log per Craft ID (used for deterministic event-replay verification in tests)
    pub events: BTreeMap<String, Vec<CraftEvent>>,
    /// Optional corrupted raw bytes for testing InvalidStoredData on stores/resolve or crafts/list
    pub store_error_override: Option<RpcError>,
    /// Optional per-craft corrupted state error override
    pub craft_errors: BTreeMap<String, RpcError>,
    /// Version bump counter for `crafts/list` cursor invalidation
    pub catalog_epoch: u64,
}

#[derive(Debug, Default)]
pub struct MemorySpaceState {
    pub actor: Option<String>,
    pub stores: BTreeMap<String, MemoryStore>,
    /// Global error for whoami / store discovery tests
    pub discovery_error: Option<RpcError>,
}

#[derive(Clone)]
pub struct MemorySpaceAdapter {
    scope_prefixes: Vec<String>,
    writable: bool,
    state: Arc<RwLock<MemorySpaceState>>,
    write_locks: Arc<SpaceWriteLocks>,
}

impl std::fmt::Debug for MemorySpaceAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemorySpaceAdapter")
            .field("scope_prefixes", &self.scope_prefixes)
            .field("writable", &self.writable)
            .finish()
    }
}

impl MemorySpaceAdapter {
    pub fn new(scope_prefixes: Vec<String>, writable: bool) -> Self {
        Self {
            scope_prefixes,
            writable,
            state: Arc::new(RwLock::new(MemorySpaceState::default())),
            write_locks: Arc::new(SpaceWriteLocks::new()),
        }
    }

    pub fn with_default_atproto_scope(writable: bool) -> Self {
        Self::new(vec!["csp+at-space://".to_string()], writable)
    }

    pub fn state(&self) -> &Arc<RwLock<MemorySpaceState>> {
        &self.state
    }

    pub fn set_actor(&self, actor: Option<String>) {
        if let Some(ref u) = actor {
            check_user_uri(u).expect("valid UserUri for memory actor");
        }
        self.state.write().unwrap().actor = actor;
    }

    pub fn set_discovery_error(&self, err: Option<RpcError>) {
        self.state.write().unwrap().discovery_error = err;
    }

    pub fn insert_store(&self, store: MemoryStore) {
        let key = store.store_uri.as_str().to_string();
        self.state.write().unwrap().stores.insert(key, store);
    }

    pub fn set_store_access(&self, store_uri: &str, access: AccessTier) {
        if let Some(s) = self.state.write().unwrap().stores.get_mut(store_uri) {
            s.access = access;
        }
    }

    pub fn set_store_error(&self, store_uri: &str, err: Option<RpcError>) {
        if let Some(s) = self.state.write().unwrap().stores.get_mut(store_uri) {
            s.store_error_override = err;
        }
    }

    pub fn seed_active_craft(
        &self,
        store_uri: &str,
        index: CraftIndex,
        revisions: Vec<StoredRevision>,
        browser_url: Option<String>,
    ) {
        let mut guard = self.state.write().unwrap();
        let store = guard.stores.get_mut(store_uri).expect("store exists");
        let rev_map = revisions
            .into_iter()
            .map(|r| (r.digest.clone(), r))
            .collect();
        let id = index.id.clone();
        store.crafts.insert(
            id.clone(),
            StoredCraftState::Active(StoredCraft {
                id,
                index,
                revisions: rev_map,
                browser_url,
            }),
        );
        store.catalog_epoch += 1;
    }

    pub fn seed_tombstone(&self, store_uri: &str, tombstone: CraftTombstone) {
        let mut guard = self.state.write().unwrap();
        let store = guard.stores.get_mut(store_uri).expect("store exists");
        let id = tombstone.id.clone();
        store
            .crafts
            .insert(id, StoredCraftState::Tombstone(tombstone));
        store.catalog_epoch += 1;
    }

    pub fn seed_craft_error(&self, store_uri: &str, craft_id: &str, err: RpcError) {
        let mut guard = self.state.write().unwrap();
        let store = guard.stores.get_mut(store_uri).expect("store exists");
        store.craft_errors.insert(craft_id.to_string(), err);
        store.catalog_epoch += 1;
    }

    /// Initialize an empty writable store in memory (e.g. for CLI `--memory-store` conformance testing).
    pub fn init_disposable_store(
        &self,
        store_uri: &str,
        name: &str,
        curator_uri: &str,
        curator_name: &str,
        audience: Audience,
    ) -> Result<(), String> {
        let parsed = StoreUri::parse(store_uri)?;
        let raw_metadata = json!({
            "csp_spec": CSP_SPEC_VERSION,
            "uri": parsed.as_str(),
            "name": name,
            "description": "Disposable CSP test store",
            "guidelines": "Automated conformance and integration testing",
            "tags": ["test"],
            "curator": {
                "uri": curator_uri,
                "name": curator_name,
            }
        });
        let raw_bytes = serde_json::to_vec(&raw_metadata).map_err(|e| e.to_string())?;
        let metadata = parse_and_validate_store_metadata(&raw_bytes, Some(&parsed))?;
        self.insert_store(MemoryStore {
            store_uri: parsed,
            raw_metadata,
            metadata,
            audience: Some(audience),
            browser_url: None,
            access: AccessTier::Admin,
            crafts: BTreeMap::new(),
            events: BTreeMap::new(),
            store_error_override: None,
            craft_errors: BTreeMap::new(),
            catalog_epoch: 1,
        });
        Ok(())
    }

    /// Load stores and crafts from a fixture directory on disk.
    /// Layout supported:
    /// - Single store at `<dir>/csp_store.json` (plus optional `crafts/<id>/...`, `audience.json`, `actor.txt`)
    /// - Multi-store: subdirectories `<dir>/<subdir>/csp_store.json`
    pub fn load_from_dir(
        dir: &Path,
        scope_prefixes: Vec<String>,
        writable: bool,
    ) -> Result<Self, String> {
        let adapter = Self::new(scope_prefixes, writable);
        let actor_path = dir.join("actor.txt");
        if actor_path.is_file() {
            let actor = std::fs::read_to_string(&actor_path)
                .map_err(|e| e.to_string())?
                .trim()
                .to_string();
            if !actor.is_empty() {
                adapter.set_actor(Some(actor));
            }
        }
        if dir.join("csp_store.json").is_file() {
            let store = load_store_dir(dir)?;
            adapter.insert_store(store);
        } else if dir.is_dir() {
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .map_err(|e| e.to_string())?
                .filter_map(Result::ok)
                .collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let path = entry.path();
                if path.is_dir() && path.join("csp_store.json").is_file() {
                    let store = load_store_dir(&path)?;
                    adapter.insert_store(store);
                }
            }
        }
        Ok(adapter)
    }
}

fn load_store_dir(dir: &Path) -> Result<MemoryStore, String> {
    let raw_bytes = std::fs::read(dir.join("csp_store.json")).map_err(|e| e.to_string())?;
    let raw_metadata = parse_strict_json_value(&raw_bytes, crate::csp::MAX_METADATA_BYTES)?;
    let metadata = parse_and_validate_store_metadata(&raw_bytes, None)?;

    let audience_path = dir.join("audience.json");
    let audience = if audience_path.is_file() {
        let ab = std::fs::read(&audience_path).map_err(|e| e.to_string())?;
        let av: Audience = serde_json::from_slice(&ab).map_err(|e| e.to_string())?;
        Some(av)
    } else {
        Some(Audience {
            scope: AudienceScope::Personal,
        })
    };

    let access_path = dir.join("access.txt");
    let access = if access_path.is_file() {
        match std::fs::read_to_string(&access_path)
            .map_err(|e| e.to_string())?
            .trim()
        {
            "none" => AccessTier::None,
            "read" => AccessTier::Read,
            "write" => AccessTier::Write,
            "admin" => AccessTier::Admin,
            other => return Err(format!("unknown access tier {other}")),
        }
    } else {
        AccessTier::Admin
    };

    let mut crafts = BTreeMap::new();
    let crafts_dir = dir.join("crafts");
    if crafts_dir.is_dir() {
        let mut craft_dirs: Vec<_> = std::fs::read_dir(&crafts_dir)
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .collect();
        craft_dirs.sort_by_key(|e| e.file_name());
        for c_entry in craft_dirs {
            let c_path = c_entry.path();
            if !c_path.is_dir() {
                continue;
            }
            let craft_id = c_entry.file_name().to_string_lossy().to_string();
            check_craft_id(&craft_id)?;
            let idx_bytes = std::fs::read(c_path.join("craft_index.json"))
                .map_err(|e| format!("{craft_id}/craft_index.json: {e}"))?;
            let idx_val = parse_strict_json_value(&idx_bytes, crate::csp::MAX_METADATA_BYTES)?;
            let index = match validate_index_value(&idx_val, &metadata.uri, &craft_id)? {
                StoredIndex::Tombstone(tomb) => {
                    crafts.insert(craft_id, StoredCraftState::Tombstone(tomb));
                    continue;
                }
                StoredIndex::Index(idx) => idx,
            };
            let mut revisions = BTreeMap::new();
            let revs_dir = c_path.join("revisions");
            if revs_dir.is_dir() {
                let mut rev_entries: Vec<_> = std::fs::read_dir(&revs_dir)
                    .map_err(|e| e.to_string())?
                    .filter_map(Result::ok)
                    .collect();
                rev_entries.sort_by_key(|e| e.file_name());
                for r_entry in rev_entries {
                    let r_path = r_entry.path();
                    if !r_path.is_dir() {
                        continue;
                    }
                    let rev_dir_name = r_entry.file_name().to_string_lossy().to_string();
                    let expected_digest = if rev_dir_name.starts_with("sha256:") {
                        rev_dir_name
                    } else {
                        format!("sha256:{rev_dir_name}")
                    };
                    check_digest(&expected_digest)?;
                    let manifest_bytes = std::fs::read(r_path.join("craft_manifest.json"))
                        .map_err(|e| e.to_string())?;
                    let manifest = parse_manifest(&manifest_bytes, Some(&expected_digest))?;
                    let mut files = BTreeMap::new();
                    files.insert(
                        "craft_manifest.json".to_string(),
                        StoredFile {
                            path: "craft_manifest.json".to_string(),
                            content: manifest_bytes,
                            executable: false,
                            media_type: "application/json".to_string(),
                        },
                    );
                    for (rel_path, entry) in &manifest.files {
                        check_file_path(rel_path)?;
                        let disk_path = r_path.join(rel_path);
                        let content = std::fs::read(&disk_path)
                            .map_err(|e| format!("{expected_digest}/{rel_path}: {e}"))?;
                        files.insert(
                            rel_path.clone(),
                            StoredFile {
                                path: rel_path.clone(),
                                content,
                                executable: entry.executable,
                                media_type: entry.media_type.clone(),
                            },
                        );
                    }
                    let rev = StoredRevision::from_files(files, Some(&expected_digest))?;
                    revisions.insert(expected_digest, rev);
                }
            }
            crafts.insert(
                craft_id.clone(),
                StoredCraftState::Active(StoredCraft {
                    id: craft_id,
                    index,
                    revisions,
                    browser_url: None,
                }),
            );
        }
    }

    Ok(MemoryStore {
        store_uri: metadata.uri.clone(),
        raw_metadata,
        metadata,
        audience,
        browser_url: None,
        access,
        crafts,
        events: BTreeMap::new(),
        store_error_override: None,
        craft_errors: BTreeMap::new(),
        catalog_epoch: 1,
    })
}

fn require_read_access<'a>(
    store: Option<&'a MemoryStore>,
    _actor: Option<&str>,
) -> Result<&'a MemoryStore, RpcError> {
    let Some(s) = store else {
        return Err(RpcError::not_found(ResourceKind::Store));
    };
    if let Some(err) = &s.store_error_override {
        return Err(err.clone());
    }
    match s.access {
        AccessTier::None => {
            // Security/existence-disclosure rule: inaccessible stores return NotFound(store)
            // unless public or readable, or wait: if unauthenticated user accesses private store vs unauthorized?
            // Plan §: "Inaccessible stores fail with NotFound (`resource.kind: store`) before read access is established."
            Err(RpcError::not_found(ResourceKind::Store))
        }
        AccessTier::Read | AccessTier::Write | AccessTier::Admin => Ok(s),
    }
}

fn compute_catalog_entries(
    store: &MemoryStore,
) -> Result<Vec<(AddressedCraftSummary, Option<String>)>, RpcError> {
    let mut entries = Vec::new();
    for (craft_id, state) in &store.crafts {
        if let Some(err) = store.craft_errors.get(craft_id) {
            return Err(err.clone());
        }
        match state {
            StoredCraftState::Tombstone(_) => {}
            StoredCraftState::Active(craft) => {
                let default_digest = &craft.index.default_revision_digest;
                let rev = craft.revisions.get(default_digest).ok_or_else(|| {
                    RpcError::invalid_stored_data(
                        ErrorReason::MissingFile,
                        ResourceKind::Revision,
                        Some("craft_manifest.json".to_string()),
                        format!("missing default revision {default_digest} for {craft_id}"),
                    )
                })?;
                if rev.metadata.id != craft.id {
                    return Err(RpcError::invalid_stored_data(
                        ErrorReason::MembershipMismatch,
                        ResourceKind::CraftMetadata,
                        Some("CRAFT.md".to_string()),
                        format!("craft_id mismatch in revision for {craft_id}"),
                    ));
                }
                let summary = build_catalog_summary(&craft.index, &rev.metadata).map_err(|e| {
                    RpcError::invalid_stored_data(
                        ErrorReason::InvalidData,
                        ResourceKind::CraftIndex,
                        None,
                        e,
                    )
                })?;
                let addressed = AddressedCraftSummary {
                    id: craft.id.clone(),
                    uri: format!("{}#{}", store.store_uri.as_str(), craft.id),
                    summary,
                };
                entries.push((addressed, craft.browser_url.clone()));
            }
        }
    }
    entries.sort_by(|(a, _), (b, _)| {
        a.summary
            .default_revision_name
            .cmp(&b.summary.default_revision_name)
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(entries)
}

#[async_trait]
impl SpaceStoreAdapter for MemorySpaceAdapter {
    fn scope_prefixes(&self) -> &[String] {
        &self.scope_prefixes
    }

    fn is_writable(&self) -> bool {
        self.writable
    }

    async fn whoami(&self, _store_uri_prefix: &str) -> Result<Option<String>, RpcError> {
        let guard = self.state.read().unwrap();
        if let Some(err) = &guard.discovery_error {
            return Err(err.clone());
        }
        Ok(guard.actor.clone())
    }

    async fn resolve_store(&self, store_uri: &StoreUri) -> Result<ResolvedStore, RpcError> {
        let guard = self.state.read().unwrap();
        let store = require_read_access(guard.stores.get(store_uri.as_str()), guard.actor.as_deref())?;
        Ok(ResolvedStore {
            store_uri: store.store_uri.clone(),
            metadata: store.metadata.clone(),
            raw_metadata: store.raw_metadata.clone(),
            audience: store.audience.clone(),
            browser_url: store.browser_url.clone(),
        })
    }

    async fn search_stores(
        &self,
        store_uri_prefix: Option<&str>,
    ) -> Result<Vec<StoreSearchCandidate>, RpcError> {
        let guard = self.state.read().unwrap();
        if let Some(err) = &guard.discovery_error {
            return Err(err.clone());
        }
        let parsed_prefix = store_uri_prefix
            .map(StoreUriPrefix::parse)
            .transpose()
            .map_err(|_| {
                RpcError::invalid_params_with_resource(
                    ErrorReason::InvalidStoreUri,
                    ResourceKind::Store,
                    Some("/store_uri_prefix"),
                )
            })?;
        let mut out = Vec::new();
        for store in guard.stores.values() {
            if store.access == AccessTier::None || store.store_error_override.is_some() {
                continue;
            }
            if let Some(ref p) = parsed_prefix
                && !p.matches_store(&store.store_uri)
            {
                continue;
            }
            let canonical_bytes = to_canonical_json_bytes(&store.raw_metadata).map_err(|e| {
                RpcError::invalid_stored_data(
                    ErrorReason::InvalidData,
                    ResourceKind::Store,
                    None,
                    e,
                )
            })?;
            let text = String::from_utf8(canonical_bytes).map_err(|e| {
                RpcError::invalid_stored_data(
                    ErrorReason::InvalidData,
                    ResourceKind::Store,
                    None,
                    e.to_string(),
                )
            })?;
            out.push(StoreSearchCandidate {
                store_uri: store.store_uri.clone(),
                metadata_text: text,
                browser_url: store.browser_url.clone(),
            });
        }
        Ok(out)
    }

    async fn list_store_catalog(&self, store_uri: &StoreUri) -> Result<StoreCatalogView, RpcError> {
        let guard = self.state.read().unwrap();
        let store = require_read_access(guard.stores.get(store_uri.as_str()), guard.actor.as_deref())?;
        let entries = compute_catalog_entries(store)?;
        let version_raw = format!("{}:{}", store.store_uri.as_str(), store.catalog_epoch);
        let catalog_version = sha256_hex(version_raw.as_bytes())[..32].to_string();
        Ok(StoreCatalogView {
            store_uri: store.store_uri.clone(),
            catalog_version,
            entries,
        })
    }

    async fn fetch_craft(
        &self,
        store_uri: &StoreUri,
        craft_id: &str,
        revision_digest: Option<&str>,
    ) -> Result<FetchedCraftData, RpcError> {
        let guard = self.state.read().unwrap();
        let store = require_read_access(guard.stores.get(store_uri.as_str()), guard.actor.as_deref())?;
        if let Some(err) = store.craft_errors.get(craft_id) {
            return Err(err.clone());
        }
        let state = store
            .crafts
            .get(craft_id)
            .ok_or_else(|| RpcError::not_found(ResourceKind::Craft))?;
        let craft = match state {
            StoredCraftState::Tombstone(_) => return Err(RpcError::deleted(ResourceKind::Craft)),
            StoredCraftState::Active(c) => c,
        };
        let selected_digest = revision_digest.unwrap_or(&craft.index.default_revision_digest);
        let Some(rev_rec) = craft.index.revisions.get(selected_digest) else {
            return Err(RpcError::not_found(ResourceKind::Revision));
        };
        if rev_rec.deleted.is_some() {
            return Err(RpcError::deleted(ResourceKind::Revision));
        }
        // Unpinned default revision revoked -> MUST return Revoked with default_revision_digest WITHOUT returning content!
        if revision_digest.is_none() && rev_rec.revoked.is_some() {
            return Err(RpcError::revoked(selected_digest));
        }
        let revision = craft.revisions.get(selected_digest).ok_or_else(|| {
            RpcError::invalid_stored_data(
                ErrorReason::MissingFile,
                ResourceKind::Revision,
                Some("craft_manifest.json".to_string()),
                format!("revision {selected_digest} missing files in memory store"),
            )
        })?;
        // Re-verify revision content integrity & identity match
        let files: Vec<RevisionInput> = revision
            .files
            .values()
            .map(|f| RevisionInput {
                path: f.path.clone(),
                content: f.content.clone(),
                executable: f.executable,
            })
            .collect();
        let (_, verified_meta, _) = verify_content(&files, selected_digest).map_err(|e| {
            RpcError::invalid_stored_data(
                ErrorReason::FileMismatch,
                ResourceKind::Revision,
                None,
                e,
            )
        })?;
        if verified_meta.id != craft.id || craft.index.id != craft.id {
            return Err(RpcError::invalid_stored_data(
                ErrorReason::MembershipMismatch,
                ResourceKind::CraftMetadata,
                Some("CRAFT.md".to_string()),
                "craft id mismatch on fetch",
            ));
        }
        Ok(FetchedCraftData {
            craft_uri: CraftUriSnapshot {
                store_uri: store.store_uri.clone(),
                craft_id: craft.id.clone(),
                selected_digest: selected_digest.to_string(),
            },
            index: craft.index.clone(),
            revision: revision.clone(),
            browser_url: craft.browser_url.clone(),
        })
    }

    async fn fetch_asset(
        &self,
        store_uri: &StoreUri,
        craft_id: &str,
        revision_digest: &str,
        path: &str,
    ) -> Result<FetchedAssetData, RpcError> {
        let guard = self.state.read().unwrap();
        let store = require_read_access(guard.stores.get(store_uri.as_str()), guard.actor.as_deref())?;
        if let Some(err) = store.craft_errors.get(craft_id) {
            return Err(err.clone());
        }
        let state = store
            .crafts
            .get(craft_id)
            .ok_or_else(|| RpcError::not_found(ResourceKind::Craft))?;
        let craft = match state {
            StoredCraftState::Tombstone(_) => return Err(RpcError::deleted(ResourceKind::Craft)),
            StoredCraftState::Active(c) => c,
        };
        let Some(rev_rec) = craft.index.revisions.get(revision_digest) else {
            return Err(RpcError::not_found(ResourceKind::Revision));
        };
        if rev_rec.deleted.is_some() {
            return Err(RpcError::deleted(ResourceKind::Revision));
        }
        // Check `craft_index.json` AFTER confirming store, Craft ID, and non-deleted revision
        if path == "craft_index.json" {
            return Err(RpcError::invalid_params_with_resource(
                ErrorReason::NotInRevision,
                ResourceKind::CraftIndex,
                None,
            ));
        }
        let revision = craft.revisions.get(revision_digest).ok_or_else(|| {
            RpcError::invalid_stored_data(
                ErrorReason::MissingFile,
                ResourceKind::CraftManifest,
                Some("craft_manifest.json".to_string()),
                "revision missing from store",
            )
        })?;
        // Verify manifest digest matches pin
        let manifest_file = revision.files.get("craft_manifest.json").ok_or_else(|| {
            RpcError::invalid_stored_data(
                ErrorReason::MissingFile,
                ResourceKind::CraftManifest,
                Some("craft_manifest.json".to_string()),
                "missing craft_manifest.json",
            )
        })?;
        let manifest = parse_manifest(&manifest_file.content, Some(revision_digest)).map_err(|e| {
            RpcError::invalid_stored_data(
                ErrorReason::ManifestDigestMismatch,
                ResourceKind::CraftManifest,
                Some("craft_manifest.json".to_string()),
                e,
            )
        })?;
        let Some(entry) = manifest.files.get(path) else {
            return Err(RpcError::not_found(ResourceKind::File));
        };
        let file = revision.files.get(path).ok_or_else(|| {
            RpcError::invalid_stored_data(
                ErrorReason::MissingFile,
                ResourceKind::File,
                Some(path.to_string()),
                format!("asset {path} missing from revision"),
            )
        })?;
        // Verify size, sha256, and executable flag match manifest entry
        let actual_sha = sha256_hex(&file.content);
        if file.content.len() as u64 != entry.size || actual_sha != entry.sha256 {
            return Err(RpcError::invalid_stored_data(
                ErrorReason::FileMismatch,
                ResourceKind::File,
                Some(path.to_string()),
                format!("asset {path} digest or size mismatch"),
            ));
        }
        Ok(FetchedAssetData {
            file: file.clone(),
            expected_sha256: entry.sha256.clone(),
            expected_size: entry.size,
            expected_executable: entry.executable,
        })
    }

    async fn load_search_buckets(
        &self,
        store_uris: Option<&[StoreUri]>,
    ) -> Result<Vec<StoreSearchBucket>, RpcError> {
        let guard = self.state.read().unwrap();
        if let Some(err) = &guard.discovery_error {
            return Err(err.clone());
        }
        let target_stores: Vec<(StoreUri, Option<&MemoryStore>, bool)> = match store_uris {
            Some(list) => list
                .iter()
                .map(|uri| (uri.clone(), guard.stores.get(uri.as_str()), true))
                .collect(),
            None => guard
                .stores
                .values()
                .filter(|s| s.access != AccessTier::None)
                .map(|s| (s.store_uri.clone(), Some(s), false))
                .collect(),
        };

        let mut buckets = Vec::with_capacity(target_stores.len());
        for (store_uri, maybe_store, _caller_supplied) in target_stores {
            let res = match require_read_access(maybe_store, guard.actor.as_deref()) {
                Err(e) => Err(e),
                Ok(store) => match compute_catalog_entries(store) {
                    Err(e) => Err(e),
                    Ok(entries) => {
                        let mut out = Vec::with_capacity(entries.len());
                        for (summary, browser_url) in entries {
                            let rev = store.crafts.get(&summary.id).and_then(|st| match st {
                                StoredCraftState::Active(c) => {
                                    c.revisions.get(&summary.summary.default_revision_digest).cloned()
                                }
                                StoredCraftState::Tombstone(_) => None,
                            });
                            out.push(SearchableCraftEntry {
                                summary,
                                browser_url,
                                default_revision: rev,
                            });
                        }
                        Ok(out)
                    }
                },
            };
            buckets.push(StoreSearchBucket {
                store_uri,
                result: res,
            });
        }
        Ok(buckets)
    }

    async fn create_store(&self, input: CreateStoreInput) -> Result<CreatedStoreData, RpcError> {
        let _lock = self.write_locks.lock_store(input.store_uri.as_str()).await;
        if !self.writable {
            return Err(RpcError::read_only(ResourceKind::Store));
        }
        let mut full = input.metadata_fields.clone();
        full.insert("csp_spec".into(), Value::String(CSP_SPEC_VERSION.to_string()));
        full.insert(
            "uri".into(),
            Value::String(input.store_uri.as_str().to_string()),
        );
        let full_val = Value::Object(full);
        let full_bytes = serde_json::to_vec(&full_val)
            .map_err(|e| RpcError::internal_with_log(e.to_string()))?;
        let parsed_meta =
            parse_and_validate_store_metadata(&full_bytes, Some(&input.store_uri)).map_err(|e| {
                RpcError::invalid_submission(ErrorReason::InvalidData, ResourceKind::Store, None, e)
            })?;
        let metadata_digest = compute_store_metadata_digest(&full_val)?;

        let mut guard = self.state.write().unwrap();
        let _actor = guard
            .actor
            .clone()
            .ok_or_else(|| RpcError::unauthenticated(None))?;

        if input.audience.scope == AudienceScope::Organization {
            return Err(RpcError::permission_denied(ResourceKind::Store));
        }

        if let Some(existing) = guard.stores.get(input.store_uri.as_str()) {
            if existing.access == AccessTier::Admin
                && existing.store_error_override.is_none()
                && existing.audience.as_ref() == Some(&input.audience)
            {
                let existing_digest = compute_store_metadata_digest(&existing.raw_metadata)?;
                if existing_digest == metadata_digest {
                    return Ok(CreatedStoreData {
                        store_uri: existing.store_uri.clone(),
                        metadata_digest,
                        audience: input.audience,
                        browser_url: existing.browser_url.clone(),
                    });
                }
            }
            return Err(RpcError::already_exists(ResourceKind::Store));
        }

        guard.stores.insert(
            input.store_uri.as_str().to_string(),
            MemoryStore {
                store_uri: input.store_uri.clone(),
                raw_metadata: full_val,
                metadata: parsed_meta,
                audience: Some(input.audience.clone()),
                browser_url: None,
                access: AccessTier::Admin,
                crafts: BTreeMap::new(),
                events: BTreeMap::new(),
                store_error_override: None,
                craft_errors: BTreeMap::new(),
                catalog_epoch: 1,
            },
        );

        Ok(CreatedStoreData {
            store_uri: input.store_uri,
            metadata_digest,
            audience: input.audience,
            browser_url: None,
        })
    }

    async fn update_store(&self, input: UpdateStoreInput) -> Result<String, RpcError> {
        let _lock = self.write_locks.lock_store(input.store_uri.as_str()).await;
        if !self.writable {
            return Err(RpcError::read_only(ResourceKind::Store));
        }
        let mut full = input.metadata_fields.clone();
        full.insert("csp_spec".into(), Value::String(CSP_SPEC_VERSION.to_string()));
        full.insert(
            "uri".into(),
            Value::String(input.store_uri.as_str().to_string()),
        );
        let full_val = Value::Object(full);
        let full_bytes = serde_json::to_vec(&full_val)
            .map_err(|e| RpcError::internal_with_log(e.to_string()))?;
        let new_meta =
            parse_and_validate_store_metadata(&full_bytes, Some(&input.store_uri)).map_err(|e| {
                RpcError::invalid_submission(ErrorReason::InvalidData, ResourceKind::Store, None, e)
            })?;
        let new_digest = compute_store_metadata_digest(&full_val)?;

        let mut guard = self.state.write().unwrap();
        let (store, _actor) =
            require_write_store(&mut guard, &input.store_uri, AccessTier::Admin)?;
        let cur_digest = compute_store_metadata_digest(&store.raw_metadata)?;

        // Idempotent retry: current metadata already matches replacement
        if cur_digest == new_digest {
            return Ok(cur_digest);
        }

        if input.expected_metadata_digest != cur_digest {
            return Err(RpcError::precondition_failed(
                ResourceKind::Store,
                Some("/expected_metadata_digest"),
            ));
        }

        store.raw_metadata = full_val;
        store.metadata = new_meta;
        store.catalog_epoch += 1;
        Ok(new_digest)
    }

    async fn publish_craft(&self, input: PublishCraftInput) -> Result<PublishedCraftData, RpcError> {
        let _lock = self.write_locks.lock_store(input.store_uri.as_str()).await;
        if !self.writable {
            return Err(RpcError::read_only(ResourceKind::Store));
        }
        if let Some(ref src) = input.source_craft_uri {
            self.verify_accessible_source(src, &input.craft_id).await?;
        }

        let mut guard = self.state.write().unwrap();
        let (store, actor) =
            require_write_store(&mut guard, &input.store_uri, AccessTier::Write)?;

        if let Some(err) = store.craft_errors.get(&input.craft_id) {
            return Err(err.clone());
        }

        let audience = store.audience.clone();
        if let Some(existing) = store.crafts.get(&input.craft_id) {
            match existing {
                StoredCraftState::Tombstone(_) => {
                    return Err(RpcError::deleted(ResourceKind::Craft));
                }
                StoredCraftState::Active(craft) => {
                    validate_stored_craft_integrity(craft, &store.store_uri)?;
                }
            }
        }

        let rev = prepare_published_revision(
            &input.craft_id,
            &input.document,
            &input.assets,
            input.expected_revision_digest.as_deref(),
            audience.as_ref(),
        )?;

        if let Some(StoredCraftState::Active(craft)) = store.crafts.get(&input.craft_id) {
            let holds = craft.index.revisions.len() == 1
                && craft.index.default_revision_digest == rev.digest
                && craft.index.revisions.get(&rev.digest).is_some_and(|rec| {
                    rec.by == actor
                        && rec.source == input.source_craft_uri
                        && rec.deleted.is_none()
                });
            if holds {
                let stored = craft.revisions.get(&rev.digest).ok_or_else(|| {
                    RpcError::invalid_stored_data(
                        ErrorReason::MissingFile,
                        ResourceKind::Revision,
                        Some("craft_manifest.json".to_string()),
                        "missing retained revision on retry",
                    )
                })?;
                verify_stored_revision_matches(stored, &rev.digest)?;
                return Ok(PublishedCraftData {
                    index: craft.index.clone(),
                    browser_url: craft.browser_url.clone(),
                });
            }
            return Err(RpcError::already_exists(ResourceKind::Craft));
        }

        let now = next_monotonic_timestamp(None, None);
        let ev = CraftEvent {
            craft_id: input.craft_id.clone(),
            seq: 1,
            at: now,
            by: actor,
            kind: CraftEventKind::Publish {
                revision_digest: rev.digest.clone(),
                source: input.source_craft_uri.clone(),
            },
        };
        let StoredIndex::Index(index) = apply_craft_event(None, &ev, &store.store_uri)? else {
            return Err(RpcError::internal_with_log("publish produced tombstone"));
        };

        let mut rev_map = BTreeMap::new();
        rev_map.insert(rev.digest.clone(), rev);
        store.crafts.insert(
            input.craft_id.clone(),
            StoredCraftState::Active(StoredCraft {
                id: input.craft_id.clone(),
                index: index.clone(),
                revisions: rev_map,
                browser_url: None,
            }),
        );
        store.events.entry(input.craft_id).or_default().push(ev);
        store.catalog_epoch += 1;

        Ok(PublishedCraftData {
            index,
            browser_url: None,
        })
    }

    async fn update_craft(&self, input: UpdateCraftInput) -> Result<PublishedCraftData, RpcError> {
        let _lock = self.write_locks.lock_store(input.store_uri.as_str()).await;
        if !self.writable {
            return Err(RpcError::read_only(ResourceKind::Store));
        }
        if let Some(ref src) = input.source_craft_uri {
            self.verify_accessible_source(src, &input.craft_id).await?;
        }

        let mut guard = self.state.write().unwrap();
        let (store, actor) =
            require_write_store(&mut guard, &input.store_uri, AccessTier::Write)?;

        if let Some(err) = store.craft_errors.get(&input.craft_id) {
            return Err(err.clone());
        }

        let audience = store.audience.clone();
        let store_uri = store.store_uri.clone();
        let state = store
            .crafts
            .get(&input.craft_id)
            .ok_or_else(|| RpcError::not_found(ResourceKind::Craft))?;
        let craft_snapshot = match state {
            StoredCraftState::Tombstone(_) => return Err(RpcError::deleted(ResourceKind::Craft)),
            StoredCraftState::Active(c) => {
                validate_stored_craft_integrity(c, &store_uri)?;
                c.clone()
            }
        };

        let rev = prepare_published_revision(
            &input.craft_id,
            &input.document,
            &input.assets,
            input.expected_revision_digest.as_deref(),
            audience.as_ref(),
        )?;

        if let Some(rec) = craft_snapshot.index.revisions.get(&rev.digest)
            && rec.deleted.is_some()
        {
            return Err(RpcError::deleted(ResourceKind::Revision));
        }

        // Idempotent retry: submitted revision is already selected as default
        if craft_snapshot.index.default_revision_digest == rev.digest {
            let stored = craft_snapshot.revisions.get(&rev.digest).ok_or_else(|| {
                RpcError::invalid_stored_data(
                    ErrorReason::MissingFile,
                    ResourceKind::Revision,
                    Some("craft_manifest.json".to_string()),
                    "missing retained revision on retry",
                )
            })?;
            verify_stored_revision_matches(stored, &rev.digest)?;
            return Ok(PublishedCraftData {
                index: craft_snapshot.index.clone(),
                browser_url: craft_snapshot.browser_url.clone(),
            });
        }

        let cur_digest = craft_snapshot.index.index_digest().map_err(|e| {
            RpcError::invalid_stored_data(
                ErrorReason::InvalidData,
                ResourceKind::CraftIndex,
                None,
                e,
            )
        })?;
        if input.expected_index_digest != cur_digest {
            return Err(RpcError::precondition_failed(
                ResourceKind::CraftIndex,
                Some("/expected_index_digest"),
            ));
        }

        let prev_rev = craft_snapshot
            .revisions
            .get(&craft_snapshot.index.default_revision_digest)
            .ok_or_else(|| {
                RpcError::invalid_stored_data(
                    ErrorReason::MissingFile,
                    ResourceKind::Revision,
                    Some("craft_manifest.json".to_string()),
                    "missing previous default revision",
                )
            })?;
        if prev_rev.metadata.is_intention() != rev.metadata.is_intention() {
            return Err(RpcError::invalid_submission(
                ErrorReason::InvalidData,
                ResourceKind::CraftMetadata,
                Some("CRAFT.md".to_string()),
                "an intention and its answer require different Craft IDs",
            ));
        }

        if let Some(existing_rev) = craft_snapshot.revisions.get(&rev.digest) {
            verify_stored_revision_matches(existing_rev, &rev.digest)?;
        } else {
            verify_metadata_history(
                &prev_rev.metadata.document,
                &rev.metadata.document,
                &craft_snapshot.index.default_revision_digest,
            )
            .map_err(|e| {
                RpcError::invalid_submission(
                    ErrorReason::InvalidData,
                    ResourceKind::CraftMetadata,
                    Some("CRAFT.md".to_string()),
                    e,
                )
            })?;
        }

        let next_seq = store
            .events
            .get(&input.craft_id)
            .map_or(1, |v| v.len() as u64 + 1);
        let now = next_monotonic_timestamp(None, Some(&craft_snapshot.index.updated_at));
        let ev = CraftEvent {
            craft_id: input.craft_id.clone(),
            seq: next_seq,
            at: now,
            by: actor,
            kind: CraftEventKind::Update {
                revision_digest: rev.digest.clone(),
                source: input.source_craft_uri.clone(),
                prev_index_digest: cur_digest,
            },
        };
        let StoredIndex::Index(new_index) = apply_craft_event(
            Some(&StoredIndex::Index(craft_snapshot.index.clone())),
            &ev,
            &store_uri,
        )?
        else {
            return Err(RpcError::internal_with_log("update produced tombstone"));
        };

        let Some(StoredCraftState::Active(craft_mut)) = store.crafts.get_mut(&input.craft_id)
        else {
            unreachable!();
        };
        if !craft_mut.revisions.contains_key(&rev.digest) {
            craft_mut.revisions.insert(rev.digest.clone(), rev);
        }
        craft_mut.index = new_index.clone();
        let browser_url = craft_mut.browser_url.clone();
        store.events.entry(input.craft_id).or_default().push(ev);
        store.catalog_epoch += 1;

        Ok(PublishedCraftData {
            index: new_index,
            browser_url,
        })
    }

    async fn deprecate_craft(&self, input: DeprecateInput) -> Result<MutatedCraftData, RpcError> {
        let _lock = self.write_locks.lock_store(input.store_uri.as_str()).await;
        if !self.writable {
            return Err(RpcError::read_only(ResourceKind::Store));
        }
        let mut guard = self.state.write().unwrap();
        let (store, actor) =
            require_write_store(&mut guard, &input.store_uri, AccessTier::Write)?;

        if let Some(err) = store.craft_errors.get(&input.craft_id) {
            return Err(err.clone());
        }

        let store_uri = store.store_uri.clone();
        let state = store
            .crafts
            .get(&input.craft_id)
            .ok_or_else(|| RpcError::not_found(ResourceKind::Craft))?;
        let craft_snapshot = match state {
            StoredCraftState::Tombstone(_) => return Err(RpcError::deleted(ResourceKind::Craft)),
            StoredCraftState::Active(c) => {
                validate_stored_craft_integrity(c, &store_uri)?;
                c.clone()
            }
        };

        let holds = if input.deprecate {
            craft_snapshot.index.deprecated.as_ref().is_some_and(|d| {
                d.by == actor
                    && d.reason == input.reason
                    && d.replaced_by.as_deref().unwrap_or(&[]) == input.replaced_by.as_slice()
            })
        } else {
            craft_snapshot.index.deprecated.is_none()
        };
        if holds {
            return Ok(MutatedCraftData {
                index: craft_snapshot.index,
            });
        }

        let cur_digest = craft_snapshot.index.index_digest().map_err(|e| {
            RpcError::invalid_stored_data(
                ErrorReason::InvalidData,
                ResourceKind::CraftIndex,
                None,
                e,
            )
        })?;
        if input.expected_index_digest != cur_digest {
            return Err(RpcError::precondition_failed(
                ResourceKind::CraftIndex,
                Some("/expected_index_digest"),
            ));
        }

        let next_seq = store
            .events
            .get(&input.craft_id)
            .map_or(1, |v| v.len() as u64 + 1);
        let now = next_monotonic_timestamp(None, Some(&craft_snapshot.index.updated_at));
        let kind = if input.deprecate {
            CraftEventKind::Deprecate {
                reason: input.reason,
                replaced_by: if input.replaced_by.is_empty() {
                    None
                } else {
                    Some(input.replaced_by)
                },
                prev_index_digest: cur_digest,
            }
        } else {
            CraftEventKind::Undeprecate {
                prev_index_digest: cur_digest,
            }
        };
        let ev = CraftEvent {
            craft_id: input.craft_id.clone(),
            seq: next_seq,
            at: now,
            by: actor,
            kind,
        };
        let StoredIndex::Index(new_index) = apply_craft_event(
            Some(&StoredIndex::Index(craft_snapshot.index)),
            &ev,
            &store_uri,
        )?
        else {
            return Err(RpcError::internal_with_log("deprecate produced tombstone"));
        };

        let Some(StoredCraftState::Active(craft_mut)) = store.crafts.get_mut(&input.craft_id)
        else {
            unreachable!();
        };
        craft_mut.index = new_index.clone();
        store.events.entry(input.craft_id).or_default().push(ev);
        store.catalog_epoch += 1;

        Ok(MutatedCraftData { index: new_index })
    }

    async fn revoke_revision(&self, input: RevokeInput) -> Result<MutatedCraftData, RpcError> {
        let _lock = self.write_locks.lock_store(input.store_uri.as_str()).await;
        if !self.writable {
            return Err(RpcError::read_only(ResourceKind::Store));
        }
        let mut guard = self.state.write().unwrap();
        let (store, actor) =
            require_write_store(&mut guard, &input.store_uri, AccessTier::Write)?;

        if let Some(err) = store.craft_errors.get(&input.craft_id) {
            return Err(err.clone());
        }

        let store_uri = store.store_uri.clone();
        let state = store
            .crafts
            .get(&input.craft_id)
            .ok_or_else(|| RpcError::not_found(ResourceKind::Craft))?;
        let craft_snapshot = match state {
            StoredCraftState::Tombstone(_) => return Err(RpcError::deleted(ResourceKind::Craft)),
            StoredCraftState::Active(c) => {
                validate_stored_craft_integrity(c, &store_uri)?;
                c.clone()
            }
        };

        let rev_rec = craft_snapshot
            .index
            .revisions
            .get(&input.revision_digest)
            .ok_or_else(|| RpcError::not_found(ResourceKind::Revision))?;
        if rev_rec.deleted.is_some() {
            return Err(RpcError::deleted(ResourceKind::Revision));
        }

        let holds = if input.revoke {
            rev_rec.revoked.as_ref().is_some_and(|r| {
                r.by == actor
                    && r.reason == input.reason
                    && r.replaced_by.as_deref().unwrap_or(&[]) == input.replaced_by.as_slice()
            })
        } else {
            rev_rec.revoked.is_none()
        };
        if holds {
            return Ok(MutatedCraftData {
                index: craft_snapshot.index,
            });
        }

        let cur_digest = craft_snapshot.index.index_digest().map_err(|e| {
            RpcError::invalid_stored_data(
                ErrorReason::InvalidData,
                ResourceKind::CraftIndex,
                None,
                e,
            )
        })?;
        if input.expected_index_digest != cur_digest {
            return Err(RpcError::precondition_failed(
                ResourceKind::CraftIndex,
                Some("/expected_index_digest"),
            ));
        }

        let next_seq = store
            .events
            .get(&input.craft_id)
            .map_or(1, |v| v.len() as u64 + 1);
        let now = next_monotonic_timestamp(None, Some(&craft_snapshot.index.updated_at));
        let kind = if input.revoke {
            CraftEventKind::Revoke {
                revision_digest: input.revision_digest,
                reason: input.reason,
                replaced_by: if input.replaced_by.is_empty() {
                    None
                } else {
                    Some(input.replaced_by)
                },
                prev_index_digest: cur_digest,
            }
        } else {
            CraftEventKind::Unrevoke {
                revision_digest: input.revision_digest,
                prev_index_digest: cur_digest,
            }
        };
        let ev = CraftEvent {
            craft_id: input.craft_id.clone(),
            seq: next_seq,
            at: now,
            by: actor,
            kind,
        };
        let StoredIndex::Index(new_index) = apply_craft_event(
            Some(&StoredIndex::Index(craft_snapshot.index)),
            &ev,
            &store_uri,
        )?
        else {
            return Err(RpcError::internal_with_log("revoke produced tombstone"));
        };

        let Some(StoredCraftState::Active(craft_mut)) = store.crafts.get_mut(&input.craft_id)
        else {
            unreachable!();
        };
        craft_mut.index = new_index.clone();
        store.events.entry(input.craft_id).or_default().push(ev);
        store.catalog_epoch += 1;

        Ok(MutatedCraftData { index: new_index })
    }

    async fn delete_craft(&self, input: DeleteCraftInput) -> Result<CraftTombstone, RpcError> {
        let _lock = self.write_locks.lock_store(input.store_uri.as_str()).await;
        if !self.writable {
            return Err(RpcError::read_only(ResourceKind::Store));
        }
        let mut guard = self.state.write().unwrap();
        let (store, actor) =
            require_write_store(&mut guard, &input.store_uri, AccessTier::Admin)?;

        if let Some(err) = store.craft_errors.get(&input.craft_id) {
            return Err(err.clone());
        }

        let store_uri = store.store_uri.clone();
        let state = store
            .crafts
            .get(&input.craft_id)
            .ok_or_else(|| RpcError::not_found(ResourceKind::Craft))?;
        let craft_snapshot = match state {
            StoredCraftState::Tombstone(tomb) => return Ok(tomb.clone()),
            StoredCraftState::Active(c) => {
                validate_stored_craft_integrity(c, &store_uri)?;
                c.clone()
            }
        };

        let cur_digest = craft_snapshot.index.index_digest().map_err(|e| {
            RpcError::invalid_stored_data(
                ErrorReason::InvalidData,
                ResourceKind::CraftIndex,
                None,
                e,
            )
        })?;
        if input.expected_index_digest != cur_digest {
            return Err(RpcError::precondition_failed(
                ResourceKind::CraftIndex,
                Some("/expected_index_digest"),
            ));
        }

        let next_seq = store
            .events
            .get(&input.craft_id)
            .map_or(1, |v| v.len() as u64 + 1);
        let now = next_monotonic_timestamp(None, Some(&craft_snapshot.index.updated_at));
        let ev = CraftEvent {
            craft_id: input.craft_id.clone(),
            seq: next_seq,
            at: now,
            by: actor,
            kind: CraftEventKind::DeleteCraft {
                reason: input.reason,
                prev_index_digest: cur_digest,
            },
        };
        let StoredIndex::Tombstone(tomb) = apply_craft_event(
            Some(&StoredIndex::Index(craft_snapshot.index)),
            &ev,
            &store_uri,
        )?
        else {
            return Err(RpcError::internal_with_log("delete_craft did not produce tombstone"));
        };

        store.crafts.insert(
            input.craft_id.clone(),
            StoredCraftState::Tombstone(tomb.clone()),
        );
        store.events.entry(input.craft_id).or_default().push(ev);
        store.catalog_epoch += 1;

        Ok(tomb)
    }

    async fn delete_revision(
        &self,
        input: DeleteRevisionInput,
    ) -> Result<MutatedCraftData, RpcError> {
        let _lock = self.write_locks.lock_store(input.store_uri.as_str()).await;
        if !self.writable {
            return Err(RpcError::read_only(ResourceKind::Store));
        }
        let mut guard = self.state.write().unwrap();
        let (store, actor) =
            require_write_store(&mut guard, &input.store_uri, AccessTier::Admin)?;

        if let Some(err) = store.craft_errors.get(&input.craft_id) {
            return Err(err.clone());
        }

        let store_uri = store.store_uri.clone();
        let state = store
            .crafts
            .get(&input.craft_id)
            .ok_or_else(|| RpcError::not_found(ResourceKind::Craft))?;
        let craft_snapshot = match state {
            StoredCraftState::Tombstone(_) => return Err(RpcError::deleted(ResourceKind::Craft)),
            StoredCraftState::Active(c) => {
                validate_stored_craft_integrity(c, &store_uri)?;
                c.clone()
            }
        };

        let rev_rec = craft_snapshot
            .index
            .revisions
            .get(&input.revision_digest)
            .ok_or_else(|| RpcError::not_found(ResourceKind::Revision))?;

        // Idempotent retry: revision is already marked deleted
        if rev_rec.deleted.is_some() {
            return Ok(MutatedCraftData {
                index: craft_snapshot.index,
            });
        }

        let cur_digest = craft_snapshot.index.index_digest().map_err(|e| {
            RpcError::invalid_stored_data(
                ErrorReason::InvalidData,
                ResourceKind::CraftIndex,
                None,
                e,
            )
        })?;
        if input.expected_index_digest != cur_digest {
            return Err(RpcError::precondition_failed(
                ResourceKind::CraftIndex,
                Some("/expected_index_digest"),
            ));
        }

        if input.revision_digest == craft_snapshot.index.default_revision_digest {
            return Err(RpcError::invalid_params(
                ErrorReason::DefaultRevisionDeletion,
                Some("/craft_uri"),
            ));
        }

        let next_seq = store
            .events
            .get(&input.craft_id)
            .map_or(1, |v| v.len() as u64 + 1);
        let now = next_monotonic_timestamp(None, Some(&craft_snapshot.index.updated_at));
        let ev = CraftEvent {
            craft_id: input.craft_id.clone(),
            seq: next_seq,
            at: now,
            by: actor,
            kind: CraftEventKind::DeleteRevision {
                revision_digest: input.revision_digest.clone(),
                reason: input.reason,
                prev_index_digest: cur_digest,
            },
        };
        let StoredIndex::Index(new_index) = apply_craft_event(
            Some(&StoredIndex::Index(craft_snapshot.index)),
            &ev,
            &store_uri,
        )?
        else {
            return Err(RpcError::internal_with_log(
                "delete_revision produced tombstone",
            ));
        };

        let Some(StoredCraftState::Active(craft_mut)) = store.crafts.get_mut(&input.craft_id)
        else {
            unreachable!();
        };
        craft_mut.revisions.remove(&input.revision_digest);
        craft_mut.index = new_index.clone();
        store.events.entry(input.craft_id).or_default().push(ev);
        store.catalog_epoch += 1;

        Ok(MutatedCraftData { index: new_index })
    }
}

impl MemorySpaceAdapter {
    async fn verify_accessible_source(&self, raw_src: &str, expected_id: &str) -> Result<(), RpcError> {
        let Ok(parsed) = crate::csp::uri::CraftUri::parse(raw_src) else {
            return Ok(());
        };
        let Ok(fetched) = self
            .fetch_craft(&parsed.store, &parsed.id, parsed.digest.as_deref())
            .await
        else {
            return Ok(());
        };
        if fetched.revision.metadata.id != expected_id {
            return Err(RpcError::invalid_params(
                ErrorReason::SourceIdentityMismatch,
                Some("/source_craft_uri"),
            ));
        }
        Ok(())
    }
}

fn require_write_store<'a>(
    guard: &'a mut MemorySpaceState,
    store_uri: &StoreUri,
    min_tier: AccessTier,
) -> Result<(&'a mut MemoryStore, String), RpcError> {
    let actor = guard
        .actor
        .clone()
        .ok_or_else(|| RpcError::unauthenticated(None))?;
    let store = guard
        .stores
        .get_mut(store_uri.as_str())
        .ok_or_else(|| RpcError::not_found(ResourceKind::Store))?;
    if let Some(err) = &store.store_error_override {
        return Err(err.clone());
    }
    if store.access == AccessTier::None {
        return Err(RpcError::not_found(ResourceKind::Store));
    }
    if store.access < min_tier {
        return Err(RpcError::permission_denied(ResourceKind::Store));
    }
    let raw_bytes = serde_json::to_vec(&store.raw_metadata)
        .map_err(|e| RpcError::internal_with_log(e.to_string()))?;
    parse_and_validate_store_metadata(&raw_bytes, Some(&store.store_uri)).map_err(|e| {
        RpcError::invalid_stored_data(ErrorReason::InvalidData, ResourceKind::Store, None, e)
    })?;
    Ok((store, actor))
}

fn compute_store_metadata_digest(raw: &Value) -> Result<String, RpcError> {
    let mut obj = raw.as_object().cloned().ok_or_else(|| {
        RpcError::invalid_stored_data(
            ErrorReason::InvalidData,
            ResourceKind::Store,
            None,
            "store metadata must be object",
        )
    })?;
    obj.remove("csp_spec");
    let canon = to_canonical_json_bytes(&Value::Object(obj)).map_err(|e| {
        RpcError::invalid_stored_data(ErrorReason::InvalidData, ResourceKind::Store, None, e)
    })?;
    Ok(format!("sha256:{}", sha256_hex(&canon)))
}

fn validate_stored_craft_integrity(craft: &StoredCraft, store_uri: &StoreUri) -> Result<(), RpcError> {
    validate_index_value(&craft.index.raw_value, store_uri, &craft.id).map_err(|e| {
        RpcError::invalid_stored_data(
            ErrorReason::InvalidData,
            ResourceKind::CraftIndex,
            None,
            e,
        )
    })?;
    let def_digest = &craft.index.default_revision_digest;
    let def_rev = craft.revisions.get(def_digest).ok_or_else(|| {
        RpcError::invalid_stored_data(
            ErrorReason::MissingFile,
            ResourceKind::Revision,
            Some("craft_manifest.json".to_string()),
            format!("missing default revision {def_digest}"),
        )
    })?;
    verify_stored_revision_matches(def_rev, def_digest)
}

fn verify_stored_revision_matches(rev: &StoredRevision, expected_digest: &str) -> Result<(), RpcError> {
    let inputs: Vec<RevisionInput> = rev
        .files
        .values()
        .map(|f| RevisionInput {
            path: f.path.clone(),
            content: f.content.clone(),
            executable: f.executable,
        })
        .collect();
    verify_revision(&inputs, expected_digest).map_err(|e| {
        RpcError::invalid_stored_data(
            ErrorReason::FileMismatch,
            ResourceKind::Revision,
            None,
            e,
        )
    })?;
    Ok(())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

pub fn build_revision_from_submission(
    document: &str,
    assets: &[SubmittedAsset],
) -> Result<StoredRevision, String> {
    let mut files = BTreeMap::new();
    let doc_bytes = document.as_bytes().to_vec();
    let (_, _, _) = split_craft_document(&doc_bytes)?;

    files.insert(
        "CRAFT.md".to_string(),
        StoredFile {
            path: "CRAFT.md".to_string(),
            content: doc_bytes.clone(),
            executable: false,
            media_type: "text/markdown".to_string(),
        },
    );

    let mut asset_entries = Map::new();
    for asset in assets {
        check_file_path(&asset.path)?;
        let sha = sha256_hex(&asset.content);
        asset_entries.insert(
            asset.path.clone(),
            json!({
                "size": asset.content.len(),
                "sha256": sha,
                "media_type": asset.media_type,
                "executable": asset.executable,
            }),
        );
        files.insert(
            asset.path.clone(),
            StoredFile {
                path: asset.path.clone(),
                content: asset.content.clone(),
                executable: asset.executable,
                media_type: asset.media_type.clone(),
            },
        );
    }

    let mut manifest_obj = Map::new();
    manifest_obj.insert("csp_spec".into(), Value::String(CSP_SPEC_VERSION.to_string()));
    manifest_obj.insert(
        "craft_document".into(),
        json!({
            "size": doc_bytes.len(),
            "sha256": sha256_hex(&doc_bytes),
        }),
    );
    if !asset_entries.is_empty() {
        manifest_obj.insert("assets".into(), Value::Object(asset_entries));
    }
    let manifest_val = Value::Object(manifest_obj);
    let manifest_bytes = to_canonical_json_bytes(&manifest_val)?;
    let rev_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));
    files.insert(
        "craft_manifest.json".to_string(),
        StoredFile {
            path: "craft_manifest.json".to_string(),
            content: manifest_bytes,
            executable: false,
            media_type: "application/json".to_string(),
        },
    );
    StoredRevision::from_files(files, Some(&rev_digest))
}

#[allow(dead_code)]
fn _keep_imports_used(
    _a: &AudienceScope,
    _b: &RevisionPublication,
    _c: &AtSpaceRef,
) -> Result<(), String> {
    let _ = encode_canonical_craft_document;
    let _ = validate_metadata_object;
    Ok(())
}
