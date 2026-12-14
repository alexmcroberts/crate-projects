//! AT Protocol Spaces (`com.atproto.space.*` / `com.atproto.memberspace.*`) CSP 0.19.0 adapter.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use async_trait::async_trait;
use atproto_identity::key::{KeyData, KeyType, generate_key, to_public};
use atproto_space::{
    SpaceUri,
    policy::{MemberPolicy, POLICY_RECORD_COLLECTION, POLICY_RECORD_KEY, Policy},
};
use atproto_space_client::{
    CreateRecord, CreateSpace, KemKeySource, ListSpaces, PutRecord, SpaceAccess,
    SpaceClientError, SpaceCredentialGrant, SpaceHosts, WriterEntry, create_record,
    create_space, delete_record, get_blob_streaming, get_record, get_repo_streaming,
    kem_key_from_document, list_members, list_spaces, list_writers, put_record,
    space_read_credential,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::io::AsyncReadExt as _;
use url::Url;

use crate::csp::{
    CSP_SPEC_VERSION, CRAFT_DOCUMENT_FILENAME, CRAFT_MANIFEST_FILENAME, MAX_DOCUMENT_BYTES,
    MAX_FILE_BYTES, MAX_MANIFEST_BYTES,
    adapter::{
        CreatedStoreData, CreateStoreInput, DeleteCraftInput, DeleteRevisionInput, DeprecateInput,
        FetchedAssetData, FetchedCraftData, MutatedCraftData, PublishCraftInput,
        PublishedCraftData, ResolvedStore, RevokeInput, SearchableCraftEntry, SpaceStoreAdapter,
        StoreCatalogView, StoreSearchBucket, StoreSearchCandidate, StoredFile, StoredRevision,
        UpdateCraftInput, UpdateStoreInput, prefix_accepts_prefix, sha256_hex,
    },
    auth::{
        ActiveAtProtoSession, ActiveCredentials, AuthError, CSP_EVENT_COLLECTION,
        CSP_META_COLLECTION, CSP_REVISION_COLLECTION, CSP_SPACE_TYPE, CspAuthManager,
        CspHttpClient, normalize_origin, upload_blob_with_auth,
    },
    canonical::{RevisionInput, to_canonical_json_bytes},
    errors::{CspErrorCode, ErrorReason, ResourceKind, RpcError},
    model::{
        AddressedCraftSummary, Audience, AudienceScope, CraftIndex, CraftTombstone, StoreMetadata,
        StoredIndex,
    },
    replay::{
        CraftEvent, CraftEventKind, SpaceWriteLocks, apply_craft_event, next_monotonic_timestamp,
        replay_craft_events,
    },
    search::is_searchable_media_type,
    uri::{AtSpaceRef, CraftUri, StoreUri, StoreUriPrefix, check_digest, check_file_path},
    verify::{
        build_catalog_summary, parse_and_validate_store_metadata, parse_manifest,
        verify_metadata_history, verify_revision,
    },
    writes::prepare_published_revision,
};
use crate::shared::check_did;

const MAX_SPACE_REPO_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SNAPSHOT_RECORDS: usize = 50_000;
const MAX_SNAPSHOT_BYTES: usize = 128 * 1024 * 1024;
const MAX_WRITERS: usize = 1_000;
const INLINE_MANIFEST_LIMIT: usize = 200_000;
const INLINE_DOCUMENT_LIMIT: usize = 200_000;
const INLINE_SINGLE_ASSET_LIMIT: usize = 32 * 1024;
const INLINE_TOTAL_ASSET_LIMIT: usize = 384 * 1024;

#[derive(Debug, Clone, Deserialize, Serialize)]
struct RevisionAssetRecord {
    path: String,
    size: u64,
    sha256: String,
    media_type: String,
    #[serde(default)]
    executable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inline_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blob: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct RevisionRecordPayload {
    #[serde(rename = "$type")]
    record_type: String,
    craft_id: String,
    revision_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    manifest_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    manifest_blob: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    document: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    document_blob: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    assets: Vec<RevisionAssetRecord>,
}

#[derive(Debug, Clone)]
struct LoadedRevisionRecord {
    writer_did: String,
    writer_pds: Url,
    payload: RevisionRecordPayload,
}

#[derive(Debug, Clone)]
struct StoreSnapshot {
    store_uri: StoreUri,
    space_ref: AtSpaceRef,
    space_uri: SpaceUri,
    grant: SpaceCredentialGrant,
    raw_metadata: Value,
    metadata: StoreMetadata,
    audience: Option<Audience>,
    initial_audience: Option<AudienceScope>,
    metadata_version: u64,
    crafts: BTreeMap<String, Result<ReplayedCraft, RpcError>>,
    events_by_craft: BTreeMap<String, Vec<(String, String, CraftEvent)>>,
    revisions_by_digest: BTreeMap<String, Vec<LoadedRevisionRecord>>,
    catalog_epoch_hash: String,
}

#[derive(Debug, Clone)]
enum ReplayedCraft {
    Active(CraftIndex),
    Tombstone(CraftTombstone),
}

struct CspKemCache {
    http: CspHttpClient,
    cache: Mutex<HashMap<String, KeyData>>,
}

impl CspKemCache {
    fn new(http: CspHttpClient) -> Self {
        Self {
            http,
            cache: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl KemKeySource for CspKemCache {
    async fn kem_key(&self, did: &str, refresh: bool) -> anyhow::Result<KeyData> {
        if !refresh
            && let Some(cached) = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(did)
                .cloned()
        {
            return Ok(cached);
        }
        let doc = self
            .http
            .resolve_did(did)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let key = kem_key_from_document(&doc)?;
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(did.to_owned(), key.clone());
        Ok(key)
    }
}

pub struct AtProtoSpaceAdapter {
    auth: Arc<CspAuthManager>,
    scope_prefixes: Vec<String>,
    writable: bool,
    write_locks: Arc<SpaceWriteLocks>,
    kem_cache: Arc<CspKemCache>,
    known_stores: Arc<RwLock<BTreeSet<StoreUri>>>,
}

impl AtProtoSpaceAdapter {
    pub fn new(
        auth: Arc<CspAuthManager>,
        scope_prefixes: Vec<String>,
        writable: bool,
        known_stores: Vec<StoreUri>,
    ) -> Self {
        let kem_cache = Arc::new(CspKemCache::new(auth.http().clone()));
        Self {
            auth,
            scope_prefixes,
            writable,
            write_locks: Arc::new(SpaceWriteLocks::new()),
            kem_cache,
            known_stores: Arc::new(RwLock::new(known_stores.into_iter().collect())),
        }
    }

    pub fn auth(&self) -> &Arc<CspAuthManager> {
        &self.auth
    }

    pub fn add_known_store(&self, uri: StoreUri) {
        self.known_stores.write().unwrap().insert(uri);
    }

    fn space_http(&self) -> &atproto_space_client::reqwest::Client {
        self.auth.http().space_reqwest()
    }

    async fn resolve_authority_pds(&self, authority_did: &str) -> Result<Url, RpcError> {
        let doc = self
            .auth
            .http()
            .resolve_did(authority_did)
            .await
            .map_err(|err| match err {
                AuthError::Identity(_) | AuthError::PolicyRejected(_) => {
                    RpcError::not_found(ResourceKind::Store)
                }
                AuthError::Transport(m) => RpcError::unavailable(None, Some(5), m),
                other => RpcError::unavailable(None, Some(5), other.to_string()),
            })?;
        let endpoint = doc
            .service_endpoint("atproto_pds")
            .ok_or_else(|| RpcError::not_found(ResourceKind::Store))?;
        let url = Url::parse(endpoint).map_err(|_| RpcError::not_found(ResourceKind::Store))?;
        self.auth
            .http()
            .validate_url(&url)
            .map_err(|_| RpcError::not_found(ResourceKind::Store))?;
        normalize_origin(&url).map_err(|_| RpcError::not_found(ResourceKind::Store))
    }

    async fn resolve_writer_pds(&self, writer_did: &str) -> Result<Url, RpcError> {
        let doc = self
            .auth
            .http()
            .resolve_did(writer_did)
            .await
            .map_err(|e| {
                RpcError::unavailable(None, Some(5), format!("writer DID resolve failed: {e}"))
            })?;
        let endpoint = doc.service_endpoint("atproto_pds").ok_or_else(|| {
            RpcError::invalid_stored_data(
                ErrorReason::InvalidData,
                ResourceKind::Store,
                None,
                format!("writer {writer_did} missing atproto_pds"),
            )
        })?;
        let url = Url::parse(endpoint).map_err(|e| {
            RpcError::invalid_stored_data(
                ErrorReason::InvalidData,
                ResourceKind::Store,
                None,
                format!("writer {writer_did} invalid PDS URL: {e}"),
            )
        })?;
        self.auth.http().validate_url(&url).map_err(|e| {
            RpcError::invalid_stored_data(
                ErrorReason::InvalidData,
                ResourceKind::Store,
                None,
                format!("writer {writer_did} rejected PDS URL: {e}"),
            )
        })?;
        normalize_origin(&url).map_err(|e| RpcError::internal_with_log(e.to_string()))
    }

    async fn optional_active_session(&self) -> Result<Option<ActiveAtProtoSession>, RpcError> {
        match self.auth.active_session(None).await {
            Ok(sess) => Ok(Some(sess)),
            Err(AuthError::NotAuthenticated(_)) => Ok(None),
            Err(AuthError::Storage(m) | AuthError::OAuth(m) | AuthError::PolicyRejected(m)) => {
                Err(RpcError::unauthenticated_with_log(m))
            }
            Err(AuthError::Transport(m)) => Err(RpcError::unavailable(None, Some(5), m)),
            Err(other) => Err(RpcError::unavailable(None, Some(5), other.to_string())),
        }
    }

    async fn require_active_session(&self) -> Result<ActiveAtProtoSession, RpcError> {
        match self.auth.active_session(None).await {
            Ok(sess) => Ok(sess),
            Err(
                AuthError::NotAuthenticated(_)
                | AuthError::Storage(_)
                | AuthError::OAuth(_)
                | AuthError::PolicyRejected(_),
            ) => Err(RpcError::unauthenticated(None)),
            Err(AuthError::Transport(m)) => Err(RpcError::unavailable(None, Some(5), m)),
            Err(other) => Err(RpcError::unavailable(None, Some(5), other.to_string())),
        }
    }

    async fn acquire_space_credential(
        &self,
        space: &SpaceUri,
        authority_pds: &Url,
        session: Option<&ActiveAtProtoSession>,
    ) -> Result<SpaceCredentialGrant, RpcError> {
        let mut active = session.cloned();
        for attempt in 0..2 {
            let res = match active.as_ref() {
                Some(ActiveAtProtoSession {
                    pds_url,
                    credentials:
                        ActiveCredentials::OAuth {
                            access_token,
                            dpop_key,
                            ..
                        },
                    ..
                }) => {
                    space_read_credential(
                        self.space_http(),
                        SpaceHosts {
                            member_pds: pds_url.as_str(),
                            authority: authority_pds.as_str(),
                        },
                        dpop_key,
                        access_token,
                        space,
                        None,
                    )
                    .await
                }
                Some(ActiveAtProtoSession {
                    pds_url,
                    credentials: ActiveCredentials::TestBearer { access_jwt },
                    ..
                }) => {
                    self.bearer_authorize_space_sync(
                        space,
                        authority_pds,
                        Some((pds_url, access_jwt.as_str())),
                    )
                    .await
                }
                None => {
                    self.bearer_authorize_space_sync(space, authority_pds, None)
                        .await
                }
            };

            match res {
                Ok(grant) => {
                    if grant.claims.iss != space.space_did
                        || grant.claims.sub != space.to_string()
                    {
                        return Err(RpcError::not_found(ResourceKind::Store));
                    }
                    return Ok(grant);
                }
                Err(err) if attempt == 0 && err.is_auth_failure() => {
                    if let Some(prev) = active.as_ref() {
                        let failed = prev.access_token_str().to_owned();
                        if let Ok(refreshed) = self.auth.active_session(Some(&failed)).await {
                            active = Some(refreshed);
                            continue;
                        }
                    }
                    return Err(RpcError::not_found(ResourceKind::Store));
                }
                Err(err) => return Err(map_space_access_error(&err)),
            }
        }
        Err(RpcError::not_found(ResourceKind::Store))
    }

    async fn bearer_authorize_space_sync(
        &self,
        space: &SpaceUri,
        authority_pds: &Url,
        member_bearer: Option<(&Url, &str)>,
    ) -> Result<SpaceCredentialGrant, SpaceClientError> {
        let delegation_token = if let Some((member_pds, jwt)) = member_bearer {
            let mut url = member_pds
                .join("xrpc/com.atproto.space.getDelegationToken")
                .map_err(|e| SpaceClientError::InvalidRequest {
                    reason: e.to_string(),
                })?;
            url.query_pairs_mut()
                .append_pair("space", &space.to_string());
            let resp = self
                .auth
                .http()
                .reqwest
                .get(url)
                .bearer_auth(jwt)
                .send()
                .await
                .map_err(|e| SpaceClientError::Transport {
                    url: member_pds.to_string(),
                    reason: e.to_string(),
                })?;
            if !resp.status().is_success() {
                return Err(SpaceClientError::Transport {
                    url: member_pds.to_string(),
                    reason: format!("getDelegationToken HTTP {}", resp.status()),
                });
            }
            let body: Value =
                resp.text()
                    .await
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or(Value::Null);
            let tok = body["token"]
                .as_str()
                .ok_or_else(|| SpaceClientError::UnexpectedResponse {
                    method: "com.atproto.space.getDelegationToken".into(),
                    reason: "missing token field".into(),
                })?
                .to_owned();
            Some(tok)
        } else {
            None
        };

        let key = generate_key(KeyType::P256Private).map_err(|e| {
            SpaceClientError::InvalidRequest {
                reason: format!("key generation failed: {e}"),
            }
        })?;
        let public_key = to_public(&key).map_err(|e| SpaceClientError::InvalidRequest {
            reason: format!("public key encoding failed: {e}"),
        })?;

        let auth_url = authority_pds
            .join("xrpc/com.atproto.space.authorizeSpaceSync")
            .map_err(|e| SpaceClientError::InvalidRequest {
                reason: e.to_string(),
            })?;
        let mut req_body = Map::new();
        req_body.insert("space".into(), Value::String(space.to_string()));
        req_body.insert(
            "credentialKey".into(),
            Value::String(public_key.to_string()),
        );
        if let Some(tok) = delegation_token {
            req_body.insert("delegationToken".into(), Value::String(tok));
        }

        let resp = self
            .auth
            .http()
            .reqwest
            .post(auth_url.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(
                serde_json::to_vec(&Value::Object(req_body)).map_err(|e| {
                    SpaceClientError::InvalidRequest {
                        reason: e.to_string(),
                    }
                })?,
            )
            .send()
            .await
            .map_err(|e| SpaceClientError::Transport {
                url: auth_url.to_string(),
                reason: e.to_string(),
            })?;

        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            if matches!(status.as_u16(), 400 | 401 | 403 | 404) {
                return Err(SpaceClientError::InvalidCredential {
                    host: authority_pds.to_string(),
                    reason: format!("Space authority refused access ({status}): {text}"),
                });
            }
            return Err(SpaceClientError::Transport {
                url: auth_url.to_string(),
                reason: format!("HTTP {status}: {text}"),
            });
        }

        let parsed: Value = serde_json::from_str(&text).map_err(|e| {
            SpaceClientError::UnexpectedResponse {
                method: "com.atproto.space.authorizeSpaceSync".into(),
                reason: e.to_string(),
            }
        })?;
        let cred = parsed["credential"].as_str().ok_or_else(|| {
            SpaceClientError::UnexpectedResponse {
                method: "com.atproto.space.authorizeSpaceSync".into(),
                reason: "missing credential field".into(),
            }
        })?;
        SpaceCredentialGrant::from_parts(cred.to_owned(), key)
    }

    async fn load_store_snapshot(&self, store_uri: &StoreUri) -> Result<StoreSnapshot, RpcError> {
        let space_ref = AtSpaceRef::parse(store_uri.as_str()).map_err(|_| {
            RpcError::invalid_params_with_resource(
                ErrorReason::InvalidStoreUri,
                ResourceKind::Store,
                Some("/store_uri"),
            )
        })?;
        let space_uri = SpaceUri::parse(&space_ref.atproto_space_uri()).map_err(|_| {
            RpcError::invalid_params_with_resource(
                ErrorReason::InvalidStoreUri,
                ResourceKind::Store,
                Some("/store_uri"),
            )
        })?;

        let authority_pds = self.resolve_authority_pds(&space_ref.authority_did).await?;
        let session_opt = self.optional_active_session().await?;
        let grant = self
            .acquire_space_credential(&space_uri, &authority_pds, session_opt.as_ref())
            .await?;

        // Enumerate active writers via listWriters on authority PDS.
        let mut access =
            SpaceAccess::credential(self.space_http(), authority_pds.as_str(), &grant);
        access.limits.timeout = Duration::from_secs(20);
        access.limits.max_response_bytes = MAX_SPACE_REPO_BYTES;

        let mut writers = BTreeMap::<String, bool>::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        for _ in 0..100 {
            let page = list_writers(access, &space_uri, cursor.as_deref(), Some(100))
                .await
                .map_err(|e| map_space_access_error(&e))?;
            for entry in page.repos {
                let Some(repo) = entry.repo() else { continue };
                check_did(repo).map_err(|e| {
                    RpcError::invalid_stored_data(
                        ErrorReason::InvalidData,
                        ResourceKind::Store,
                        None,
                        format!("invalid writer DID in space: {e}"),
                    )
                })?;
                writers.insert(
                    repo.to_owned(),
                    matches!(entry, WriterEntry::RepoWrite { .. }),
                );
            }
            if writers.len() > MAX_WRITERS {
                return Err(RpcError::unavailable(
                    None,
                    Some(10),
                    "space writer count exceeded bound",
                ));
            }
            match page.cursor {
                None => break,
                Some(next) if !next.is_empty() && seen_cursors.insert(next.clone()) => {
                    cursor = Some(next);
                }
                _ => {
                    return Err(RpcError::unavailable(
                        None,
                        Some(5),
                        "writer list cursor repeated or empty",
                    ));
                }
            }
        }
        // Always include the authority repo as active unless explicitly marked otherwise.
        writers.entry(space_ref.authority_did.clone()).or_insert(true);

        let mut total_bytes = 0usize;
        let mut total_records = 0usize;
        let mut policy_public_read: Option<bool> = None;
        let mut store_meta_versions = BTreeMap::new();
        let mut events_by_craft: BTreeMap<String, Vec<(String, String, CraftEvent)>> =
            BTreeMap::new();
        let mut revisions_by_digest: BTreeMap<String, Vec<LoadedRevisionRecord>> = BTreeMap::new();
        let mut repo_head_parts: Vec<String> = Vec::new();

        // Sync both active writers (`#repoWrite`) and removed historical writers (`#repoRemoved`),
        // since historical Craft revisions/events remain in removed writers' repos until reclaimed.
        for (writer_did, is_active) in writers {
            let writer_pds = if writer_did == space_ref.authority_did {
                authority_pds.clone()
            } else {
                match self.resolve_writer_pds(&writer_did).await {
                    Ok(url) => url,
                    Err(_) if !is_active => continue,
                    Err(e) => return Err(e),
                }
            };
            let mut repo_access = SpaceAccess::credential(
                self.space_http(),
                writer_pds.as_str(),
                &grant,
            )
            .with_kem_keys(&*self.kem_cache);
            repo_access.limits.timeout = Duration::from_secs(30);
            repo_access.limits.max_response_bytes = MAX_SPACE_REPO_BYTES;

            let stream = get_repo_streaming(repo_access, &space_uri, &writer_did).await;
            let mut snapshot = match stream {
                Ok(s) => s,
                Err(err) if err.is_repo_not_found() => continue,
                Err(err)
                    if !is_active
                        && (err.is_space_not_found()
                            || err.is_not_authorized()
                            || err.is_account_not_authorized()) =>
                {
                    continue;
                }
                Err(err) => return Err(map_space_read_error(&err, ResourceKind::Store)),
            };

            repo_head_parts.push(format!("{writer_did}:{}", snapshot.commit.rev));

            while let Some(rec) = snapshot.records.next_record().await.map_err(|e| {
                RpcError::invalid_stored_data(
                    ErrorReason::InvalidData,
                    ResourceKind::Store,
                    None,
                    format!("space CAR integrity verification failed for {writer_did}: {e}"),
                )
            })? {
                total_records += 1;
                total_bytes += rec.collection.len()
                    + rec.rkey.len()
                    + writer_did.len()
                    + rec.value.len();
                if total_records > MAX_SNAPSHOT_RECORDS || total_bytes > MAX_SNAPSHOT_BYTES {
                    return Err(RpcError::unavailable(
                        None,
                        Some(10),
                        "space snapshot exceeded safety limit",
                    ));
                }

                let decoded = rec.decode_value().map_err(|e| {
                    RpcError::invalid_stored_data(
                        ErrorReason::InvalidData,
                        ResourceKind::Store,
                        None,
                        format!("invalid DAG-CBOR record in {writer_did}: {e}"),
                    )
                })?;
                let val = atproto_dasl::atproto_json::json_from_ipld(&decoded);

                match rec.collection.as_str() {
                    POLICY_RECORD_COLLECTION
                        if rec.rkey == POLICY_RECORD_KEY
                            && writer_did == space_ref.authority_did =>
                    {
                        let inner = val.get("policy").unwrap_or(&val);
                        if let Ok(pol) = Policy::from_value(inner) {
                            policy_public_read = Some(pol.is_public_read());
                        }
                    }
                    CSP_META_COLLECTION if writer_did == space_ref.authority_did => {
                        if let Some(version) = store_meta_version(&rec.rkey) {
                            store_meta_versions.insert(version, val);
                        }
                    }
                    CSP_REVISION_COLLECTION => {
                        let rev_payload: RevisionRecordPayload = serde_json::from_value(val)
                            .map_err(|e| {
                                RpcError::invalid_stored_data(
                                    ErrorReason::InvalidData,
                                    ResourceKind::Revision,
                                    None,
                                    format!("invalid revision record in {writer_did}/{}: {e}", rec.rkey),
                                )
                            })?;
                        let expected_digest = format!("sha256:{}", rec.rkey);
                        if rev_payload.record_type != CSP_REVISION_COLLECTION
                            || rev_payload.revision_digest != expected_digest
                        {
                            return Err(RpcError::invalid_stored_data(
                                ErrorReason::ManifestDigestMismatch,
                                ResourceKind::Revision,
                                Some("craft_manifest.json".to_string()),
                                format!(
                                    "revision record {} mismatched digest {}",
                                    rec.rkey, rev_payload.revision_digest
                                ),
                            ));
                        }
                        revisions_by_digest
                            .entry(expected_digest)
                            .or_default()
                            .push(LoadedRevisionRecord {
                                writer_did: writer_did.clone(),
                                writer_pds: writer_pds.clone(),
                                payload: rev_payload,
                            });
                    }
                    CSP_EVENT_COLLECTION => {
                        let ev: CraftEvent = parse_event_record(&val).map_err(|e| {
                            RpcError::invalid_stored_data(
                                ErrorReason::InvalidData,
                                ResourceKind::CraftIndex,
                                None,
                                format!("invalid event record in {writer_did}/{}: {e}", rec.rkey),
                            )
                        })?;
                        // A writer may append events to its own repo, but only the
                        // authority can delete. Ignore these events entirely so they
                        // cannot hide a craft or take a slot in its replay sequence.
                        if writer_did != space_ref.authority_did && is_deletion_event(&ev) {
                            continue;
                        }
                        let expected_author = format!("atproto/{writer_did}");
                        if ev.by != expected_author {
                            return Err(RpcError::invalid_stored_data(
                                ErrorReason::MembershipMismatch,
                                ResourceKind::CraftIndex,
                                None,
                                format!(
                                    "event author {} mismatches writer repo {writer_did}",
                                    ev.by
                                ),
                            ));
                        }
                        events_by_craft
                            .entry(ev.craft_id.clone())
                            .or_default()
                            .push((writer_did.clone(), rec.rkey.clone(), ev));
                    }
                    _ => {}
                }
            }
        }

        let version_count = store_meta_versions.len() as u64;
        let (metadata_version, store_meta_val) = store_meta_versions
            .pop_last()
            .ok_or_else(|| RpcError::not_found(ResourceKind::Store))?;
        if metadata_version != version_count - 1 {
            return Err(RpcError::invalid_stored_data(
                ErrorReason::InvalidData,
                ResourceKind::Store,
                None,
                "store metadata versions are not contiguous",
            ));
        }
        let (raw_metadata, metadata, initial_audience) =
            parse_store_meta_record(&store_meta_val, &space_ref.canonical_uri)?;

        // If authority didn't publish policy record and caller is authority, query getSpace directly.
        if policy_public_read.is_none()
            && let Some(ref active) = session_opt
            && active.did.as_str() == space_ref.authority_did
            && let Ok(space_sess) = active.space_session(self.space_http())
            && let Ok(info) = atproto_space_client::get_space(space_sess, &space_uri).await
            && let Policy::Member(mp) = info.policy
        {
            policy_public_read = Some(mp.public_read);
        }

        let audience = self
            .derive_audience(
                session_opt.as_ref(),
                &space_ref.authority_did,
                &space_uri,
                policy_public_read,
                initial_audience,
            )
            .await;

        let mut crafts = BTreeMap::new();
        for (craft_id, evs) in &events_by_craft {
            let plain_events: Vec<CraftEvent> = evs.iter().map(|(_, _, e)| e.clone()).collect();
            let replayed = replay_craft_events(&plain_events, &space_ref.canonical_uri).map(
                |idx| match idx {
                    StoredIndex::Index(i) => ReplayedCraft::Active(i),
                    StoredIndex::Tombstone(t) => ReplayedCraft::Tombstone(t),
                },
            );
            crafts.insert(craft_id.clone(), replayed);
        }

        repo_head_parts.sort();
        let catalog_epoch_hash = sha256_hex(repo_head_parts.join("|").as_bytes())[..32].to_string();

        self.add_known_store(space_ref.canonical_uri.clone());

        Ok(StoreSnapshot {
            store_uri: space_ref.canonical_uri.clone(),
            space_ref,
            space_uri,
            grant,
            raw_metadata,
            metadata,
            audience,
            initial_audience,
            metadata_version,
            crafts,
            events_by_craft,
            revisions_by_digest,
            catalog_epoch_hash,
        })
    }

    async fn derive_audience(
        &self,
        session: Option<&ActiveAtProtoSession>,
        authority_did: &str,
        space_uri: &SpaceUri,
        public_read: Option<bool>,
        initial_audience: Option<AudienceScope>,
    ) -> Option<Audience> {
        match public_read {
            Some(true) => Some(Audience {
                scope: AudienceScope::Public,
            }),
            Some(false) => {
                if let Some(active) = session
                    && active.did.as_str() == authority_did
                {
                    if let Ok(space_sess) = active.space_session(self.space_http()) {
                        match list_members(space_sess, space_uri, None, Some(1)).await {
                            Ok(page) if !page.members.is_empty() => {
                                return Some(Audience {
                                    scope: AudienceScope::Shared,
                                });
                            }
                            Ok(_) => {
                                if initial_audience == Some(AudienceScope::Shared) {
                                    return Some(Audience {
                                        scope: AudienceScope::Shared,
                                    });
                                }
                                return Some(Audience {
                                    scope: AudienceScope::Personal,
                                });
                            }
                            Err(_) => return None,
                        }
                    }
                    return None;
                }
                // Non-authority reader reached a non-public store -> shared with other members.
                Some(Audience {
                    scope: AudienceScope::Shared,
                })
            }
            None => None,
        }
    }

    async fn fetch_space_blob(
        &self,
        writer_pds: &Url,
        grant: &SpaceCredentialGrant,
        space_uri: &SpaceUri,
        writer_did: &str,
        blob_val: &Value,
        max_bytes: usize,
        path_for_error: Option<String>,
    ) -> Result<Vec<u8>, RpcError> {
        let cid = blob_val
            .get("ref")
            .and_then(|r| r.get("$link"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                RpcError::invalid_stored_data(
                    ErrorReason::InvalidData,
                    ResourceKind::File,
                    path_for_error.clone(),
                    "blob entry missing ref.$link CID",
                )
            })?;
        let mut access =
            SpaceAccess::credential(self.space_http(), writer_pds.as_str(), grant);
        access.limits.timeout = Duration::from_secs(60);
        access.limits.max_response_bytes = (max_bytes as u64).saturating_add(4096);

        let stream = get_blob_streaming(access, space_uri, writer_did, cid)
            .await
            .map_err(|e| map_space_read_error(&e, ResourceKind::File))?;
        let mut buf = Vec::new();
        stream
            .body
            .take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .await
            .map_err(|e| {
                RpcError::invalid_stored_data(
                    ErrorReason::FileMismatch,
                    ResourceKind::File,
                    path_for_error.clone(),
                    format!("blob stream read failed for {cid}: {e}"),
                )
            })?;
        if buf.len() > max_bytes {
            return Err(RpcError::invalid_stored_data(
                ErrorReason::FileMismatch,
                ResourceKind::File,
                path_for_error,
                format!("blob {cid} exceeded {max_bytes} byte limit"),
            ));
        }
        Ok(buf)
    }

    fn select_revision_record<'a>(
        &self,
        snapshot: &'a StoreSnapshot,
        index: &CraftIndex,
        digest: &str,
    ) -> Result<&'a LoadedRevisionRecord, RpcError> {
        let candidates = snapshot.revisions_by_digest.get(digest).ok_or_else(|| {
            RpcError::invalid_stored_data(
                ErrorReason::MissingFile,
                ResourceKind::Revision,
                Some(CRAFT_MANIFEST_FILENAME.to_string()),
                format!("revision {digest} record missing from writer repos"),
            )
        })?;
        if let Some(pub_rec) = index.revisions.get(digest)
            && let Some(author_did) = pub_rec.by.strip_prefix("atproto/")
            && let Some(found) = candidates.iter().find(|r| r.writer_did == author_did)
        {
            return Ok(found);
        }
        Ok(&candidates[0])
    }

    async fn materialize_partial_revision(
        &self,
        snapshot: &StoreSnapshot,
        loaded: &LoadedRevisionRecord,
        digest: &str,
        fetch_searchable_text_blobs: bool,
    ) -> Result<StoredRevision, RpcError> {
        let p = &loaded.payload;
        let manifest_raw = if let Some(ref json_str) = p.manifest_json {
            json_str.as_bytes().to_vec()
        } else if let Some(ref blob) = p.manifest_blob {
            self.fetch_space_blob(
                &loaded.writer_pds,
                &snapshot.grant,
                &snapshot.space_uri,
                &loaded.writer_did,
                blob,
                MAX_MANIFEST_BYTES,
                Some(CRAFT_MANIFEST_FILENAME.to_string()),
            )
            .await?
        } else {
            return Err(RpcError::invalid_stored_data(
                ErrorReason::MissingFile,
                ResourceKind::CraftManifest,
                Some(CRAFT_MANIFEST_FILENAME.to_string()),
                "revision record missing manifest_json and manifest_blob",
            ));
        };

        let manifest = parse_manifest(&manifest_raw, Some(digest)).map_err(|e| {
            RpcError::invalid_stored_data(
                ErrorReason::ManifestDigestMismatch,
                ResourceKind::CraftManifest,
                Some(CRAFT_MANIFEST_FILENAME.to_string()),
                e,
            )
        })?;

        let doc_raw = if let Some(ref doc_str) = p.document {
            doc_str.as_bytes().to_vec()
        } else if let Some(ref blob) = p.document_blob {
            self.fetch_space_blob(
                &loaded.writer_pds,
                &snapshot.grant,
                &snapshot.space_uri,
                &loaded.writer_did,
                blob,
                MAX_DOCUMENT_BYTES,
                Some(CRAFT_DOCUMENT_FILENAME.to_string()),
            )
            .await?
        } else {
            return Err(RpcError::invalid_stored_data(
                ErrorReason::MissingFile,
                ResourceKind::CraftMetadata,
                Some(CRAFT_DOCUMENT_FILENAME.to_string()),
                "revision record missing document and document_blob",
            ));
        };

        let mut files = BTreeMap::new();
        files.insert(
            CRAFT_MANIFEST_FILENAME.to_string(),
            StoredFile {
                path: CRAFT_MANIFEST_FILENAME.to_string(),
                content: manifest_raw,
                executable: false,
                media_type: "application/json".to_string(),
            },
        );
        files.insert(
            CRAFT_DOCUMENT_FILENAME.to_string(),
            StoredFile {
                path: CRAFT_DOCUMENT_FILENAME.to_string(),
                content: doc_raw,
                executable: false,
                media_type: "text/markdown".to_string(),
            },
        );

        if fetch_searchable_text_blobs {
            for asset_rec in &p.assets {
                let Some(entry) = manifest.files.get(&asset_rec.path) else {
                    continue;
                };
                if !is_searchable_media_type(&entry.media_type)
                    || entry.size > MAX_DOCUMENT_BYTES as u64
                {
                    continue;
                }
                let bytes = self
                    .load_asset_record_bytes(snapshot, loaded, asset_rec)
                    .await?;
                files.insert(
                    asset_rec.path.clone(),
                    StoredFile {
                        path: asset_rec.path.clone(),
                        content: bytes,
                        executable: entry.executable,
                        media_type: entry.media_type.clone(),
                    },
                );
            }
        }

        StoredRevision::from_partial_files(files, digest).map_err(|e| {
            RpcError::invalid_stored_data(
                ErrorReason::FileMismatch,
                ResourceKind::Revision,
                None,
                e,
            )
        })
    }

    async fn load_asset_record_bytes(
        &self,
        snapshot: &StoreSnapshot,
        loaded: &LoadedRevisionRecord,
        asset_rec: &RevisionAssetRecord,
    ) -> Result<Vec<u8>, RpcError> {
        if let Some(ref b64) = asset_rec.inline_base64 {
            BASE64_STANDARD.decode(b64).map_err(|e| {
                RpcError::invalid_stored_data(
                    ErrorReason::InvalidData,
                    ResourceKind::File,
                    Some(asset_rec.path.clone()),
                    format!("invalid base64 for inline asset {}: {e}", asset_rec.path),
                )
            })
        } else if let Some(ref blob) = asset_rec.blob {
            self.fetch_space_blob(
                &loaded.writer_pds,
                &snapshot.grant,
                &snapshot.space_uri,
                &loaded.writer_did,
                blob,
                MAX_FILE_BYTES,
                Some(asset_rec.path.clone()),
            )
            .await
        } else {
            Err(RpcError::invalid_stored_data(
                ErrorReason::MissingFile,
                ResourceKind::File,
                Some(asset_rec.path.clone()),
                format!("asset {} missing inline_base64 and blob", asset_rec.path),
            ))
        }
    }

    async fn write_revision_record(
        &self,
        session: &ActiveAtProtoSession,
        space_uri: &SpaceUri,
        craft_id: &str,
        rev: &StoredRevision,
    ) -> Result<(), RpcError> {
        let rev_hex = rev
            .digest
            .strip_prefix("sha256:")
            .ok_or_else(|| RpcError::internal_with_log("revision digest missing sha256 prefix"))?;

        let space_sess = session
            .space_session(self.space_http())
            .map_err(|e| RpcError::unauthenticated_with_log(e.to_string()))?;

        // Check if immutable revision record is already written in caller's own Space repo.
        let access = SpaceAccess::session(
            self.space_http(),
            session.pds_url.as_str(),
            space_sess.dpop_key,
            space_sess.access_token,
        );
        if let Ok(existing) = get_record(
            access,
            space_uri,
            session.did.as_str(),
            CSP_REVISION_COLLECTION,
            rev_hex,
        )
        .await
            && existing
                .value
                .get("revision_digest")
                .and_then(Value::as_str)
                == Some(rev.digest.as_str())
        {
            return Ok(());
        }

        let manifest_str = String::from_utf8(rev.manifest_raw.clone())
            .map_err(|e| RpcError::internal_with_log(e.to_string()))?;
        let (manifest_json, manifest_blob) = if manifest_str.len() <= INLINE_MANIFEST_LIMIT {
            (Some(manifest_str), None)
        } else {
            let blob = upload_blob_with_auth(
                self.auth.http(),
                session,
                "application/json",
                rev.manifest_raw.clone(),
            )
            .await
            .map_err(map_auth_write_error)?;
            (None, Some(blob))
        };

        let doc_bytes = &rev
            .files
            .get(CRAFT_DOCUMENT_FILENAME)
            .ok_or_else(|| RpcError::internal_with_log("missing CRAFT.md in prepared revision"))?
            .content;
        let doc_str = String::from_utf8(doc_bytes.clone())
            .map_err(|e| RpcError::internal_with_log(e.to_string()))?;
        let (document, document_blob) = if doc_str.len() <= INLINE_DOCUMENT_LIMIT {
            (Some(doc_str), None)
        } else {
            let blob = upload_blob_with_auth(
                self.auth.http(),
                session,
                "text/markdown",
                doc_bytes.clone(),
            )
            .await
            .map_err(map_auth_write_error)?;
            (None, Some(blob))
        };

        let mut inline_used = 0usize;
        let mut assets_out = Vec::new();
        for (path, file) in &rev.files {
            if path == CRAFT_MANIFEST_FILENAME || path == CRAFT_DOCUMENT_FILENAME {
                continue;
            }
            check_file_path(path).map_err(|e| RpcError::internal_with_log(e))?;
            let sha = sha256_hex(&file.content);
            let (inline_base64, blob) = if file.content.len() <= INLINE_SINGLE_ASSET_LIMIT
                && inline_used + file.content.len() <= INLINE_TOTAL_ASSET_LIMIT
            {
                inline_used += file.content.len();
                (Some(BASE64_STANDARD.encode(&file.content)), None)
            } else {
                let uploaded = upload_blob_with_auth(
                    self.auth.http(),
                    session,
                    &file.media_type,
                    file.content.clone(),
                )
                .await
                .map_err(map_auth_write_error)?;
                (None, Some(uploaded))
            };
            assets_out.push(RevisionAssetRecord {
                path: path.clone(),
                size: file.content.len() as u64,
                sha256: sha,
                media_type: file.media_type.clone(),
                executable: file.executable,
                inline_base64,
                blob,
            });
        }

        let payload = RevisionRecordPayload {
            record_type: CSP_REVISION_COLLECTION.to_owned(),
            craft_id: craft_id.to_owned(),
            revision_digest: rev.digest.clone(),
            manifest_json,
            manifest_blob,
            document,
            document_blob,
            assets: assets_out,
        };
        let record_val =
            serde_json::to_value(payload).map_err(|e| RpcError::internal_with_log(e.to_string()))?;

        put_record(
            space_sess,
            &PutRecord {
                space: space_uri,
                repo: session.did.as_str(),
                collection: CSP_REVISION_COLLECTION,
                rkey: rev_hex,
                validate: Some(false),
                record: &record_val,
            },
        )
        .await
        .map_err(|e| map_space_write_error(&e))?;

        Ok(())
    }

    async fn commit_craft_event(
        &self,
        session: &ActiveAtProtoSession,
        space_uri: &SpaceUri,
        event: &CraftEvent,
    ) -> Result<(), RpcError> {
        let rkey = event_rkey(&event.craft_id, event.seq)?;
        let record_val = build_event_record_value(event)?;
        let space_sess = session
            .space_session(self.space_http())
            .map_err(|e| RpcError::unauthenticated_with_log(e.to_string()))?;

        let created = create_record(
            space_sess,
            &CreateRecord {
                space: space_uri,
                repo: session.did.as_str(),
                collection: CSP_EVENT_COLLECTION,
                rkey: Some(&rkey),
                validate: Some(false),
                record: &record_val,
            },
        )
        .await;

        match created {
            Ok(_) => Ok(()),
            Err(err) if is_record_already_exists(&err) => {
                Err(RpcError::precondition_failed(
                    ResourceKind::CraftIndex,
                    Some("/expected_index_digest"),
                ))
            }
            Err(err) => Err(map_space_write_error(&err)),
        }
    }

    async fn verify_no_concurrent_fork(
        &self,
        session: &ActiveAtProtoSession,
        snapshot_before: &StoreSnapshot,
        committed_event: &CraftEvent,
    ) -> Result<(), RpcError> {
        // For single-user personal stores with only the authority, seq collision within the same
        // writer repo is already prevented by `createRecord` + `SpaceWriteLocks`.
        if !is_deletion_event(committed_event)
            && snapshot_before.audience.as_ref().map(|a| a.scope) == Some(AudienceScope::Personal)
        {
            return Ok(());
        }
        let fresh = self.load_store_snapshot(&snapshot_before.store_uri).await?;
        let Some(evs) = fresh.events_by_craft.get(&committed_event.craft_id) else {
            return Ok(());
        };
        let mut same_seq: Vec<&CraftEvent> = evs
            .iter()
            .map(|(_, _, e)| e)
            .filter(|e| e.seq == committed_event.seq)
            .collect();
        if same_seq.len() <= 1 {
            return Ok(());
        }
        same_seq.sort_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.at.cmp(&b.at)).then_with(|| a.by.cmp(&b.by)));
        if same_seq.first().is_some_and(|w| w.by != committed_event.by) {
            // Best-effort cleanup of our losing concurrent fork event before reporting PreconditionFailed.
            if let Ok(rkey) = event_rkey(&committed_event.craft_id, committed_event.seq)
                && let Ok(space_sess) = session.space_session(self.space_http())
            {
                let _ = delete_record(
                    space_sess,
                    &snapshot_before.space_uri,
                    session.did.as_str(),
                    CSP_EVENT_COLLECTION,
                    &rkey,
                )
                .await;
            }
            return Err(RpcError::precondition_failed(
                ResourceKind::CraftIndex,
                Some("/expected_index_digest"),
            ));
        }
        Ok(())
    }

    async fn verify_accessible_source(
        &self,
        raw_src: &str,
        expected_id: &str,
    ) -> Result<(), RpcError> {
        let Ok(parsed) = CraftUri::parse(raw_src) else {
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

    fn require_craft_snapshot<'a>(
        &self,
        snapshot: &'a StoreSnapshot,
        craft_id: &str,
    ) -> Result<&'a CraftIndex, RpcError> {
        let res = snapshot
            .crafts
            .get(craft_id)
            .ok_or_else(|| RpcError::not_found(ResourceKind::Craft))?;
        match res {
            Ok(ReplayedCraft::Tombstone(_)) => Err(RpcError::deleted(ResourceKind::Craft)),
            Ok(ReplayedCraft::Active(idx)) => Ok(idx),
            Err(err) => Err(err.clone()),
        }
    }
}

#[async_trait]
impl SpaceStoreAdapter for AtProtoSpaceAdapter {
    fn scope_prefixes(&self) -> &[String] {
        &self.scope_prefixes
    }

    fn is_writable(&self) -> bool {
        self.writable
    }

    fn canonicalize_store_uri(&self, raw: &str) -> Result<StoreUri, RpcError> {
        let parsed = AtSpaceRef::parse(raw).map_err(|_| {
            RpcError::invalid_params_with_resource(
                ErrorReason::InvalidStoreUri,
                ResourceKind::Store,
                Some("/store_uri"),
            )
        })?;
        let in_scope = self.scope_prefixes.iter().any(|prefix| {
            StoreUriPrefix::parse(prefix)
                .map(|p| p.matches_store(&parsed.canonical_uri))
                .unwrap_or(false)
        });
        if !in_scope {
            return Err(RpcError::invalid_params_with_resource(
                ErrorReason::BackendScopeMismatch,
                ResourceKind::Store,
                Some("/store_uri"),
            ));
        }
        Ok(parsed.canonical_uri)
    }

    fn canonicalize_prefix(&self, raw: &str, parameter: &str) -> Result<String, RpcError> {
        let parsed = StoreUriPrefix::parse(raw).map_err(|_| {
            RpcError::invalid_params_with_resource(
                ErrorReason::InvalidStoreUri,
                ResourceKind::Store,
                Some(parameter),
            )
        })?;
        let canon = parsed.as_str().to_string();
        let in_scope = self.scope_prefixes.iter().any(|reg| {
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

    async fn whoami(&self, _store_uri_prefix: &str) -> Result<Option<String>, RpcError> {
        match self.optional_active_session().await? {
            Some(sess) => Ok(Some(format!("atproto/{}", sess.did.as_str()))),
            None => Ok(None),
        }
    }

    async fn resolve_store(&self, store_uri: &StoreUri) -> Result<ResolvedStore, RpcError> {
        let snap = self.load_store_snapshot(store_uri).await?;
        Ok(ResolvedStore {
            store_uri: snap.store_uri,
            metadata: snap.metadata,
            raw_metadata: snap.raw_metadata,
            audience: snap.audience,
            browser_url: None,
        })
    }

    async fn search_stores(
        &self,
        store_uri_prefix: Option<&str>,
    ) -> Result<Vec<StoreSearchCandidate>, RpcError> {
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

        let mut candidates = BTreeSet::<StoreUri>::new();

        // Include any explicitly configured or previously resolved stores matching the prefix.
        for uri in self.known_stores.read().unwrap().iter() {
            if parsed_prefix.as_ref().is_none_or(|p| p.matches_store(uri)) {
                candidates.insert(uri.clone());
            }
        }

        // If prefix explicitly names a concrete store URI, also attempt direct resolution.
        if let Some(prefix_str) = store_uri_prefix
            && let Ok(exact) = AtSpaceRef::parse(prefix_str.trim_end_matches('/'))
            && parsed_prefix
                .as_ref()
                .is_none_or(|p| p.matches_store(&exact.canonical_uri))
        {
            candidates.insert(exact.canonical_uri);
        }

        if let Some(session) = self.optional_active_session().await?
            && let Ok(space_sess) = session.space_session(self.space_http())
        {
            let authority_filter = store_uri_prefix.and_then(|p| {
                let rest = p.strip_prefix("csp+at-space://")?;
                let first = rest.split('/').next()?;
                (!first.is_empty() && check_did(first).is_ok()).then_some(first.to_owned())
            });

            let mut cursor: Option<String> = None;
            let mut seen_cursors = BTreeSet::new();
            for _ in 0..50 {
                let page = list_spaces(
                    space_sess,
                    &ListSpaces {
                        space_type: Some(CSP_SPACE_TYPE),
                        authority: authority_filter.as_deref(),
                        cursor: cursor.as_deref(),
                        limit: Some(100),
                    },
                )
                .await
                .map_err(|e| map_space_access_error(&e))?;

                for s in page.spaces {
                    if let Ok(parsed_space) = SpaceUri::parse(&s.space)
                        && parsed_space.space_type.as_str() == CSP_SPACE_TYPE
                        && let Ok(aref) =
                            AtSpaceRef::from_parts(&parsed_space.space_did, parsed_space.space_key.as_str())
                        && parsed_prefix
                            .as_ref()
                            .is_none_or(|p| p.matches_store(&aref.canonical_uri))
                    {
                        candidates.insert(aref.canonical_uri);
                    }
                }
                match page.cursor {
                    None => break,
                    Some(next) if !next.is_empty() && seen_cursors.insert(next.clone()) => {
                        cursor = Some(next);
                    }
                    _ => break,
                }
            }
        }

        let mut out = Vec::new();
        for uri in candidates {
            let resolved = match self.resolve_store(&uri).await {
                Ok(r) => r,
                Err(RpcError::Csp {
                    code: CspErrorCode::NotFound | CspErrorCode::Deleted,
                    ..
                }) => continue,
                Err(_) => continue,
            };
            let canonical_bytes = to_canonical_json_bytes(&resolved.raw_metadata).map_err(|e| {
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
                store_uri: resolved.store_uri,
                metadata_text: text,
                browser_url: resolved.browser_url,
            });
        }
        Ok(out)
    }

    async fn list_store_catalog(&self, store_uri: &StoreUri) -> Result<StoreCatalogView, RpcError> {
        let snap = self.load_store_snapshot(store_uri).await?;
        let mut entries = Vec::new();
        for (craft_id, res) in &snap.crafts {
            let index = match res {
                Ok(ReplayedCraft::Tombstone(_)) => continue,
                Ok(ReplayedCraft::Active(idx)) => idx,
                Err(err) => return Err(err.clone()),
            };
            let loaded = self.select_revision_record(
                &snap,
                index,
                &index.default_revision_digest,
            )?;
            let rev = self
                .materialize_partial_revision(&snap, loaded, &index.default_revision_digest, false)
                .await?;
            if rev.metadata.id != *craft_id {
                return Err(RpcError::invalid_stored_data(
                    ErrorReason::MembershipMismatch,
                    ResourceKind::CraftMetadata,
                    Some(CRAFT_DOCUMENT_FILENAME.to_string()),
                    format!("craft_id mismatch in default revision for {craft_id}"),
                ));
            }
            let summary = build_catalog_summary(index, &rev.metadata).map_err(|e| {
                RpcError::invalid_stored_data(
                    ErrorReason::InvalidData,
                    ResourceKind::CraftIndex,
                    None,
                    e,
                )
            })?;
            entries.push((
                AddressedCraftSummary {
                    id: craft_id.clone(),
                    uri: format!("{}#{craft_id}", snap.store_uri.as_str()),
                    summary,
                },
                None,
            ));
        }
        entries.sort_by(|(a, _), (b, _)| {
            a.summary
                .default_revision_name
                .cmp(&b.summary.default_revision_name)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(StoreCatalogView {
            store_uri: snap.store_uri,
            catalog_version: snap.catalog_epoch_hash,
            entries,
        })
    }

    async fn fetch_craft(
        &self,
        store_uri: &StoreUri,
        craft_id: &str,
        revision_digest: Option<&str>,
    ) -> Result<FetchedCraftData, RpcError> {
        let snap = self.load_store_snapshot(store_uri).await?;
        let index = self.require_craft_snapshot(&snap, craft_id)?;

        let selected_digest = revision_digest.unwrap_or(&index.default_revision_digest);
        let Some(rev_rec) = index.revisions.get(selected_digest) else {
            return Err(RpcError::not_found(ResourceKind::Revision));
        };
        if rev_rec.deleted.is_some() {
            return Err(RpcError::deleted(ResourceKind::Revision));
        }
        if revision_digest.is_none() && rev_rec.revoked.is_some() {
            return Err(RpcError::revoked(selected_digest));
        }

        let loaded = self.select_revision_record(&snap, index, selected_digest)?;
        let rev = self
            .materialize_partial_revision(&snap, loaded, selected_digest, false)
            .await?;
        if rev.metadata.id != index.id {
            return Err(RpcError::invalid_stored_data(
                ErrorReason::MembershipMismatch,
                ResourceKind::CraftMetadata,
                Some(CRAFT_DOCUMENT_FILENAME.to_string()),
                "craft id mismatch on fetch",
            ));
        }

        let index_cloned = index.clone();
        let craft_id = index_cloned.id.clone();
        let selected_digest_owned = selected_digest.to_owned();

        Ok(FetchedCraftData {
            craft_uri: crate::csp::adapter::CraftUriSnapshot {
                store_uri: snap.store_uri,
                craft_id,
                selected_digest: selected_digest_owned,
            },
            index: index_cloned,
            revision: rev,
            browser_url: None,
        })
    }

    async fn fetch_asset(
        &self,
        store_uri: &StoreUri,
        craft_id: &str,
        revision_digest: &str,
        path: &str,
    ) -> Result<FetchedAssetData, RpcError> {
        let snap = self.load_store_snapshot(store_uri).await?;
        let index = self.require_craft_snapshot(&snap, craft_id)?;
        let Some(rev_rec) = index.revisions.get(revision_digest) else {
            return Err(RpcError::not_found(ResourceKind::Revision));
        };
        if rev_rec.deleted.is_some() {
            return Err(RpcError::deleted(ResourceKind::Revision));
        }
        if path == "craft_index.json" {
            return Err(RpcError::invalid_params_with_resource(
                ErrorReason::NotInRevision,
                ResourceKind::CraftIndex,
                None,
            ));
        }

        let loaded = self.select_revision_record(&snap, index, revision_digest)?;
        let rev = self
            .materialize_partial_revision(&snap, loaded, revision_digest, false)
            .await?;
        let Some(entry) = rev.manifest.files.get(path) else {
            return Err(RpcError::not_found(ResourceKind::File));
        };
        let asset_rec = loaded
            .payload
            .assets
            .iter()
            .find(|a| a.path == path)
            .ok_or_else(|| {
                RpcError::invalid_stored_data(
                    ErrorReason::MissingFile,
                    ResourceKind::File,
                    Some(path.to_owned()),
                    format!("asset {path} missing from revision record"),
                )
            })?;
        let bytes = self
            .load_asset_record_bytes(&snap, loaded, asset_rec)
            .await?;
        if bytes.len() as u64 != entry.size || sha256_hex(&bytes) != entry.sha256 {
            return Err(RpcError::invalid_stored_data(
                ErrorReason::FileMismatch,
                ResourceKind::File,
                Some(path.to_owned()),
                format!("asset {path} digest or size mismatch"),
            ));
        }
        Ok(FetchedAssetData {
            file: StoredFile {
                path: path.to_owned(),
                content: bytes,
                executable: entry.executable,
                media_type: entry.media_type.clone(),
            },
            expected_sha256: entry.sha256.clone(),
            expected_size: entry.size,
            expected_executable: entry.executable,
        })
    }

    async fn load_search_buckets(
        &self,
        store_uris: Option<&[StoreUri]>,
    ) -> Result<Vec<StoreSearchBucket>, RpcError> {
        let targets: Vec<StoreUri> = match store_uris {
            Some(list) => list.to_vec(),
            None => self
                .search_stores(None)
                .await?
                .into_iter()
                .map(|c| c.store_uri)
                .collect(),
        };

        let mut buckets = Vec::with_capacity(targets.len());
        for uri in targets {
            let result = match self.load_store_snapshot(&uri).await {
                Err(e) => Err(e),
                Ok(snap) => {
                    let mut entries = Vec::new();
                    let mut craft_err: Option<RpcError> = None;
                    for (craft_id, res) in &snap.crafts {
                        let index = match res {
                            Ok(ReplayedCraft::Tombstone(_)) => continue,
                            Ok(ReplayedCraft::Active(idx)) => idx,
                            Err(e) => {
                                craft_err = Some(e.clone());
                                break;
                            }
                        };
                        let loaded = match self.select_revision_record(
                            &snap,
                            index,
                            &index.default_revision_digest,
                        ) {
                            Ok(l) => l,
                            Err(e) => {
                                craft_err = Some(e);
                                break;
                            }
                        };
                        let rev = match self
                            .materialize_partial_revision(
                                &snap,
                                loaded,
                                &index.default_revision_digest,
                                true,
                            )
                            .await
                        {
                            Ok(r) => r,
                            Err(e) => {
                                craft_err = Some(e);
                                break;
                            }
                        };
                        if rev.metadata.id != *craft_id {
                            craft_err = Some(RpcError::invalid_stored_data(
                                ErrorReason::MembershipMismatch,
                                ResourceKind::CraftMetadata,
                                Some(CRAFT_DOCUMENT_FILENAME.to_string()),
                                format!("craft_id mismatch in search for {craft_id}"),
                            ));
                            break;
                        }
                        let summary = match build_catalog_summary(index, &rev.metadata) {
                            Ok(s) => s,
                            Err(e) => {
                                craft_err = Some(RpcError::invalid_stored_data(
                                    ErrorReason::InvalidData,
                                    ResourceKind::CraftIndex,
                                    None,
                                    e,
                                ));
                                break;
                            }
                        };
                        entries.push(SearchableCraftEntry {
                            summary: AddressedCraftSummary {
                                id: craft_id.clone(),
                                uri: format!("{}#{craft_id}", snap.store_uri.as_str()),
                                summary,
                            },
                            browser_url: None,
                            default_revision: Some(rev),
                        });
                    }
                    match craft_err {
                        Some(e) => Err(e),
                        None => {
                            entries.sort_by(|a, b| {
                                a.summary
                                    .summary
                                    .default_revision_name
                                    .cmp(&b.summary.summary.default_revision_name)
                                    .then_with(|| a.summary.id.cmp(&b.summary.id))
                            });
                            Ok(entries)
                        }
                    }
                }
            };
            buckets.push(StoreSearchBucket {
                store_uri: uri,
                result,
            });
        }
        Ok(buckets)
    }

    async fn create_store(&self, input: CreateStoreInput) -> Result<CreatedStoreData, RpcError> {
        let _lock = self.write_locks.lock_store(input.store_uri.as_str()).await;
        if !self.writable {
            return Err(RpcError::read_only(ResourceKind::Store));
        }
        if input.audience.scope == AudienceScope::Organization {
            return Err(RpcError::permission_denied(ResourceKind::Store));
        }

        let space_ref = AtSpaceRef::parse(input.store_uri.as_str()).map_err(|_| {
            RpcError::invalid_params_with_resource(
                ErrorReason::InvalidStoreUri,
                ResourceKind::Store,
                Some("/store_uri"),
            )
        })?;
        let session = self.require_active_session().await?;
        if session.did.as_str() != space_ref.authority_did {
            return Err(RpcError::permission_denied(ResourceKind::Store));
        }

        let mut full = input.metadata_fields.clone();
        full.insert("csp_spec".into(), Value::String(CSP_SPEC_VERSION.to_owned()));
        full.insert(
            "uri".into(),
            Value::String(space_ref.canonical_uri.as_str().to_owned()),
        );
        let full_val = Value::Object(full);
        let full_bytes = serde_json::to_vec(&full_val)
            .map_err(|e| RpcError::internal_with_log(e.to_string()))?;
        let _parsed_meta = parse_and_validate_store_metadata(&full_bytes, Some(&space_ref.canonical_uri))
            .map_err(|e| {
                RpcError::invalid_submission(ErrorReason::InvalidData, ResourceKind::Store, None, e)
            })?;
        let metadata_digest = compute_store_metadata_digest(&full_val)?;

        let policy = Policy::Member(MemberPolicy {
            public_read: input.audience.scope == AudienceScope::Public,
            public_write: false,
            allowed_apps: None,
            publish_policy: true,
            publish_members: false,
        });
        let space_sess = session
            .space_session(self.space_http())
            .map_err(|e| RpcError::unauthenticated_with_log(e.to_string()))?;

        let result = CreatedStoreData {
            store_uri: space_ref.canonical_uri.clone(),
            metadata_digest,
            audience: input.audience,
            browser_url: None,
        };
        let store_meta_record = build_store_meta_record_value(
            &full_val,
            &result.metadata_digest,
            Some(result.audience.scope),
        )?;
        let created_space = create_space(
            space_sess,
            &CreateSpace {
                space_type: CSP_SPACE_TYPE,
                skey: Some(&space_ref.skey),
                policy: policy.clone(),
            },
        )
        .await;

        let space_uri = match created_space {
            Ok(uri) => uri,
            Err(err) if err.is_space_already_exists() => {
                match self.load_store_snapshot(&result.store_uri).await {
                    Ok(existing) => {
                        check_store_create_retry(&existing, &result)?;
                        return Ok(result);
                    }
                    Err(RpcError::Csp {
                        code: CspErrorCode::NotFound,
                        ..
                    }) => {}
                    Err(err) => return Err(err),
                }

                // createSpace can succeed before storeMeta is written. Resume only
                // on a compatible Space, without changing its policy or members.
                let uri = SpaceUri::parse(&space_ref.atproto_space_uri())
                    .map_err(|e| RpcError::internal_with_log(e.to_string()))?;
                let info = atproto_space_client::get_space(space_sess, &uri)
                    .await
                    .map_err(|e| map_space_write_error(&e))?;
                if info.policy != policy
                    || (result.audience.scope == AudienceScope::Personal
                        && !list_members(space_sess, &uri, None, Some(1))
                            .await
                            .map_err(|e| map_space_write_error(&e))?
                            .members
                            .is_empty())
                {
                    return Err(RpcError::already_exists(ResourceKind::Store));
                }
                uri
            }
            Err(err) => return Err(map_space_write_error(&err)),
        };

        // A concurrent initializer can only win once, and cannot be overwritten.
        match create_record(
            space_sess,
            &CreateRecord {
                space: &space_uri,
                repo: session.did.as_str(),
                collection: CSP_META_COLLECTION,
                rkey: Some("self"),
                validate: Some(false),
                record: &store_meta_record,
            },
        )
        .await
        {
            Ok(_) => {}
            Err(err) if is_record_already_exists(&err) => {
                let existing = self.load_store_snapshot(&result.store_uri).await?;
                check_store_create_retry(&existing, &result)?;
            }
            Err(err) => return Err(map_space_write_error(&err)),
        }

        self.add_known_store(result.store_uri.clone());
        Ok(result)
    }

    async fn update_store(&self, input: UpdateStoreInput) -> Result<String, RpcError> {
        let _lock = self.write_locks.lock_store(input.store_uri.as_str()).await;
        if !self.writable {
            return Err(RpcError::read_only(ResourceKind::Store));
        }
        let session = self.require_active_session().await?;
        let snap = self.load_store_snapshot(&input.store_uri).await?;
        if session.did.as_str() != snap.space_ref.authority_did {
            return Err(RpcError::permission_denied(ResourceKind::Store));
        }

        let mut full = input.metadata_fields.clone();
        full.insert("csp_spec".into(), Value::String(CSP_SPEC_VERSION.to_owned()));
        full.insert(
            "uri".into(),
            Value::String(snap.store_uri.as_str().to_owned()),
        );
        let full_val = Value::Object(full);
        let full_bytes = serde_json::to_vec(&full_val)
            .map_err(|e| RpcError::internal_with_log(e.to_string()))?;
        let _new_meta = parse_and_validate_store_metadata(&full_bytes, Some(&snap.store_uri))
            .map_err(|e| {
                RpcError::invalid_submission(ErrorReason::InvalidData, ResourceKind::Store, None, e)
            })?;
        let new_digest = compute_store_metadata_digest(&full_val)?;
        let cur_digest = compute_store_metadata_digest(&snap.raw_metadata)?;

        if cur_digest == new_digest {
            return Ok(cur_digest);
        }
        if input.expected_metadata_digest != cur_digest {
            return Err(RpcError::precondition_failed(
                ResourceKind::Store,
                Some("/expected_metadata_digest"),
            ));
        }

        let space_sess = session
            .space_session(self.space_http())
            .map_err(|e| RpcError::unauthenticated_with_log(e.to_string()))?;
        let record_val =
            build_store_meta_record_value(&full_val, &new_digest, snap.initial_audience)?;
        // The Spaces protocol has atomic createRecord but no conditional putRecord.
        // Each update from this snapshot must claim the same next key, even across
        // backend processes. The original `self` record is version zero.
        let next_key = format!("v{}", snap.metadata_version + 1);
        match create_record(
            space_sess,
            &CreateRecord {
                space: &snap.space_uri,
                repo: session.did.as_str(),
                collection: CSP_META_COLLECTION,
                rkey: Some(&next_key),
                validate: Some(false),
                record: &record_val,
            },
        )
        .await
        {
            Ok(_) => Ok(new_digest),
            Err(err) if is_record_already_exists(&err) => {
                let current = self.load_store_snapshot(&snap.store_uri).await?;
                if compute_store_metadata_digest(&current.raw_metadata)? == new_digest {
                    Ok(new_digest)
                } else {
                    Err(RpcError::precondition_failed(
                        ResourceKind::Store,
                        Some("/expected_metadata_digest"),
                    ))
                }
            }
            Err(err) => Err(map_space_write_error(&err)),
        }
    }

    async fn publish_craft(&self, input: PublishCraftInput) -> Result<PublishedCraftData, RpcError> {
        let _lock = self.write_locks.lock_store(input.store_uri.as_str()).await;
        if !self.writable {
            return Err(RpcError::read_only(ResourceKind::Store));
        }
        if let Some(ref src) = input.source_craft_uri {
            self.verify_accessible_source(src, &input.craft_id).await?;
        }
        let session = self.require_active_session().await?;
        let actor = format!("atproto/{}", session.did.as_str());
        let snap = self.load_store_snapshot(&input.store_uri).await?;

        if let Some(existing) = snap.crafts.get(&input.craft_id) {
            match existing {
                Err(err) => return Err(err.clone()),
                Ok(ReplayedCraft::Tombstone(_)) => {
                    return Err(RpcError::deleted(ResourceKind::Craft));
                }
                Ok(ReplayedCraft::Active(idx)) => {
                    let loaded =
                        self.select_revision_record(&snap, idx, &idx.default_revision_digest)?;
                    let _ = self
                        .materialize_partial_revision(&snap, loaded, &idx.default_revision_digest, false)
                        .await?;
                }
            }
        }

        let rev = prepare_published_revision(
            &input.craft_id,
            &input.document,
            &input.assets,
            input.expected_revision_digest.as_deref(),
            snap.audience.as_ref(),
        )?;

        if let Some(Ok(ReplayedCraft::Active(idx))) = snap.crafts.get(&input.craft_id) {
            let holds = idx.revisions.len() == 1
                && idx.default_revision_digest == rev.digest
                && idx.revisions.get(&rev.digest).is_some_and(|rec| {
                    rec.by == actor
                        && rec.source == input.source_craft_uri
                        && rec.deleted.is_none()
                });
            if holds {
                let loaded = self.select_revision_record(&snap, idx, &rev.digest)?;
                self.verify_full_revision_matches(&snap, loaded, &rev.digest)
                    .await?;
                return Ok(PublishedCraftData {
                    index: idx.clone(),
                    browser_url: None,
                });
            }
            return Err(RpcError::already_exists(ResourceKind::Craft));
        }

        self.write_revision_record(&session, &snap.space_uri, &input.craft_id, &rev)
            .await?;

        let now = next_monotonic_timestamp(None, None);
        let ev = CraftEvent {
            craft_id: input.craft_id.clone(),
            seq: 1,
            at: now,
            by: actor,
            kind: CraftEventKind::Publish {
                revision_digest: rev.digest.clone(),
                source: input.source_craft_uri,
            },
        };
        let StoredIndex::Index(new_index) = apply_craft_event(None, &ev, &snap.store_uri)? else {
            return Err(RpcError::internal_with_log("publish produced tombstone"));
        };

        self.commit_craft_event(&session, &snap.space_uri, &ev)
            .await?;
        self.verify_no_concurrent_fork(&session, &snap, &ev).await?;

        Ok(PublishedCraftData {
            index: new_index,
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
        let session = self.require_active_session().await?;
        let actor = format!("atproto/{}", session.did.as_str());
        let snap = self.load_store_snapshot(&input.store_uri).await?;
        let index = self.require_craft_snapshot(&snap, &input.craft_id)?.clone();

        let rev = prepare_published_revision(
            &input.craft_id,
            &input.document,
            &input.assets,
            input.expected_revision_digest.as_deref(),
            snap.audience.as_ref(),
        )?;

        if let Some(rec) = index.revisions.get(&rev.digest)
            && rec.deleted.is_some()
        {
            return Err(RpcError::deleted(ResourceKind::Revision));
        }

        if index.default_revision_digest == rev.digest {
            let loaded = self.select_revision_record(&snap, &index, &rev.digest)?;
            self.verify_full_revision_matches(&snap, loaded, &rev.digest)
                .await?;
            return Ok(PublishedCraftData {
                index,
                browser_url: None,
            });
        }

        let cur_digest = index.index_digest().map_err(|e| {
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

        let prev_loaded =
            self.select_revision_record(&snap, &index, &index.default_revision_digest)?;
        let prev_rev = self
            .materialize_partial_revision(
                &snap,
                prev_loaded,
                &index.default_revision_digest,
                false,
            )
            .await?;

        if prev_rev.metadata.is_intention() != rev.metadata.is_intention() {
            return Err(RpcError::invalid_submission(
                ErrorReason::InvalidData,
                ResourceKind::CraftMetadata,
                Some(CRAFT_DOCUMENT_FILENAME.to_string()),
                "an intention and its answer require different Craft IDs",
            ));
        }

        if let Some(existing_loaded) = snap.revisions_by_digest.get(&rev.digest).and_then(|v| v.first())
            && index.revisions.contains_key(&rev.digest)
        {
            self.verify_full_revision_matches(&snap, existing_loaded, &rev.digest)
                .await?;
        } else {
            verify_metadata_history(
                &prev_rev.metadata.document,
                &rev.metadata.document,
                &index.default_revision_digest,
            )
            .map_err(|e| {
                RpcError::invalid_submission(
                    ErrorReason::InvalidData,
                    ResourceKind::CraftMetadata,
                    Some(CRAFT_DOCUMENT_FILENAME.to_string()),
                    e,
                )
            })?;
        }

        self.write_revision_record(&session, &snap.space_uri, &input.craft_id, &rev)
            .await?;

        let next_seq = snap
            .events_by_craft
            .get(&input.craft_id)
            .and_then(|v| v.iter().map(|(_, _, e)| e.seq).max())
            .unwrap_or(0)
            + 1;
        let now = next_monotonic_timestamp(None, Some(&index.updated_at));
        let ev = CraftEvent {
            craft_id: input.craft_id.clone(),
            seq: next_seq,
            at: now,
            by: actor,
            kind: CraftEventKind::Update {
                revision_digest: rev.digest.clone(),
                source: input.source_craft_uri,
                prev_index_digest: cur_digest,
            },
        };
        let StoredIndex::Index(new_index) =
            apply_craft_event(Some(&StoredIndex::Index(index)), &ev, &snap.store_uri)?
        else {
            return Err(RpcError::internal_with_log("update produced tombstone"));
        };

        self.commit_craft_event(&session, &snap.space_uri, &ev)
            .await?;
        self.verify_no_concurrent_fork(&session, &snap, &ev).await?;

        Ok(PublishedCraftData {
            index: new_index,
            browser_url: None,
        })
    }

    async fn deprecate_craft(&self, input: DeprecateInput) -> Result<MutatedCraftData, RpcError> {
        let _lock = self.write_locks.lock_store(input.store_uri.as_str()).await;
        if !self.writable {
            return Err(RpcError::read_only(ResourceKind::Store));
        }
        let session = self.require_active_session().await?;
        let actor = format!("atproto/{}", session.did.as_str());
        let snap = self.load_store_snapshot(&input.store_uri).await?;
        let index = self.require_craft_snapshot(&snap, &input.craft_id)?.clone();

        let holds = if input.deprecate {
            index.deprecated.as_ref().is_some_and(|d| {
                d.by == actor
                    && d.reason == input.reason
                    && d.replaced_by.as_deref().unwrap_or(&[]) == input.replaced_by.as_slice()
            })
        } else {
            index.deprecated.is_none()
        };
        if holds {
            return Ok(MutatedCraftData { index });
        }

        let cur_digest = index.index_digest().map_err(|e| {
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

        let next_seq = snap
            .events_by_craft
            .get(&input.craft_id)
            .and_then(|v| v.iter().map(|(_, _, e)| e.seq).max())
            .unwrap_or(0)
            + 1;
        let now = next_monotonic_timestamp(None, Some(&index.updated_at));
        let kind = if input.deprecate {
            CraftEventKind::Deprecate {
                reason: input.reason,
                replaced_by: (!input.replaced_by.is_empty()).then_some(input.replaced_by),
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
        let StoredIndex::Index(new_index) =
            apply_craft_event(Some(&StoredIndex::Index(index)), &ev, &snap.store_uri)?
        else {
            return Err(RpcError::internal_with_log("deprecate produced tombstone"));
        };

        self.commit_craft_event(&session, &snap.space_uri, &ev)
            .await?;
        self.verify_no_concurrent_fork(&session, &snap, &ev).await?;

        Ok(MutatedCraftData { index: new_index })
    }

    async fn revoke_revision(&self, input: RevokeInput) -> Result<MutatedCraftData, RpcError> {
        let _lock = self.write_locks.lock_store(input.store_uri.as_str()).await;
        if !self.writable {
            return Err(RpcError::read_only(ResourceKind::Store));
        }
        let session = self.require_active_session().await?;
        let actor = format!("atproto/{}", session.did.as_str());
        let snap = self.load_store_snapshot(&input.store_uri).await?;
        let index = self.require_craft_snapshot(&snap, &input.craft_id)?.clone();

        let rev_rec = index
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
            return Ok(MutatedCraftData { index });
        }

        let cur_digest = index.index_digest().map_err(|e| {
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

        let next_seq = snap
            .events_by_craft
            .get(&input.craft_id)
            .and_then(|v| v.iter().map(|(_, _, e)| e.seq).max())
            .unwrap_or(0)
            + 1;
        let now = next_monotonic_timestamp(None, Some(&index.updated_at));
        let kind = if input.revoke {
            CraftEventKind::Revoke {
                revision_digest: input.revision_digest,
                reason: input.reason,
                replaced_by: (!input.replaced_by.is_empty()).then_some(input.replaced_by),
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
        let StoredIndex::Index(new_index) =
            apply_craft_event(Some(&StoredIndex::Index(index)), &ev, &snap.store_uri)?
        else {
            return Err(RpcError::internal_with_log("revoke produced tombstone"));
        };

        self.commit_craft_event(&session, &snap.space_uri, &ev)
            .await?;
        self.verify_no_concurrent_fork(&session, &snap, &ev).await?;

        Ok(MutatedCraftData { index: new_index })
    }

    async fn delete_craft(&self, input: DeleteCraftInput) -> Result<CraftTombstone, RpcError> {
        let _lock = self.write_locks.lock_store(input.store_uri.as_str()).await;
        if !self.writable {
            return Err(RpcError::read_only(ResourceKind::Store));
        }
        let session = self.require_active_session().await?;
        let actor = format!("atproto/{}", session.did.as_str());
        let snap = self.load_store_snapshot(&input.store_uri).await?;
        if session.did.as_str() != snap.space_ref.authority_did {
            return Err(RpcError::permission_denied(ResourceKind::Store));
        }

        let state = snap
            .crafts
            .get(&input.craft_id)
            .ok_or_else(|| RpcError::not_found(ResourceKind::Craft))?;
        let index = match state {
            Ok(ReplayedCraft::Tombstone(tomb)) => return Ok(tomb.clone()),
            Ok(ReplayedCraft::Active(idx)) => idx.clone(),
            Err(e) => return Err(e.clone()),
        };

        let cur_digest = index.index_digest().map_err(|e| {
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

        let next_seq = snap
            .events_by_craft
            .get(&input.craft_id)
            .and_then(|v| v.iter().map(|(_, _, e)| e.seq).max())
            .unwrap_or(0)
            + 1;
        let now = next_monotonic_timestamp(None, Some(&index.updated_at));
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
        let StoredIndex::Tombstone(tomb) =
            apply_craft_event(Some(&StoredIndex::Index(index)), &ev, &snap.store_uri)?
        else {
            return Err(RpcError::internal_with_log(
                "delete_craft did not produce tombstone",
            ));
        };

        // Tombstones hide content in CSP. Keep the revision records: even a
        // winning snapshot cannot rule out a late event from another writer.
        self.commit_craft_event(&session, &snap.space_uri, &ev)
            .await?;
        self.verify_no_concurrent_fork(&session, &snap, &ev).await?;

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
        let session = self.require_active_session().await?;
        let actor = format!("atproto/{}", session.did.as_str());
        let snap = self.load_store_snapshot(&input.store_uri).await?;
        if session.did.as_str() != snap.space_ref.authority_did {
            return Err(RpcError::permission_denied(ResourceKind::Store));
        }
        let index = self.require_craft_snapshot(&snap, &input.craft_id)?.clone();

        let rev_rec = index
            .revisions
            .get(&input.revision_digest)
            .ok_or_else(|| RpcError::not_found(ResourceKind::Revision))?;
        if rev_rec.deleted.is_some() {
            return Ok(MutatedCraftData { index });
        }

        let cur_digest = index.index_digest().map_err(|e| {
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
        if input.revision_digest == index.default_revision_digest {
            return Err(RpcError::invalid_params(
                ErrorReason::DefaultRevisionDeletion,
                Some("/craft_uri"),
            ));
        }

        let next_seq = snap
            .events_by_craft
            .get(&input.craft_id)
            .and_then(|v| v.iter().map(|(_, _, e)| e.seq).max())
            .unwrap_or(0)
            + 1;
        let now = next_monotonic_timestamp(None, Some(&index.updated_at));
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
        let StoredIndex::Index(new_index) =
            apply_craft_event(Some(&StoredIndex::Index(index)), &ev, &snap.store_uri)?
        else {
            return Err(RpcError::internal_with_log(
                "delete_revision produced tombstone",
            ));
        };

        self.commit_craft_event(&session, &snap.space_uri, &ev)
            .await?;
        self.verify_no_concurrent_fork(&session, &snap, &ev).await?;

        Ok(MutatedCraftData { index: new_index })
    }
}

impl AtProtoSpaceAdapter {
    async fn verify_full_revision_matches(
        &self,
        snap: &StoreSnapshot,
        loaded: &LoadedRevisionRecord,
        expected_digest: &str,
    ) -> Result<(), RpcError> {
        let partial = self
            .materialize_partial_revision(snap, loaded, expected_digest, false)
            .await?;
        let mut files = partial.files;
        for asset_rec in &loaded.payload.assets {
            if !partial.manifest.files.contains_key(&asset_rec.path) {
                return Err(RpcError::invalid_stored_data(
                    ErrorReason::InvalidData,
                    ResourceKind::Revision,
                    Some(asset_rec.path.clone()),
                    "revision record includes file absent from craft_manifest.json",
                ));
            }
            let bytes = self
                .load_asset_record_bytes(snap, loaded, asset_rec)
                .await?;
            let entry = &partial.manifest.files[&asset_rec.path];
            files.insert(
                asset_rec.path.clone(),
                StoredFile {
                    path: asset_rec.path.clone(),
                    content: bytes,
                    executable: entry.executable,
                    media_type: entry.media_type.clone(),
                },
            );
        }
        let inputs: Vec<RevisionInput> = files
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
}

fn event_rkey(craft_id: &str, seq: u64) -> Result<String, RpcError> {
    let suffix = craft_id
        .strip_prefix("craft_")
        .ok_or_else(|| RpcError::internal_with_log("invalid craft_id for event rkey"))?;
    Ok(format!("{suffix}-{seq:08}"))
}

fn is_deletion_event(event: &CraftEvent) -> bool {
    matches!(
        event.kind,
        CraftEventKind::DeleteCraft { .. } | CraftEventKind::DeleteRevision { .. }
    )
}

fn build_event_record_value(ev: &CraftEvent) -> Result<Value, RpcError> {
    let mut obj = match serde_json::to_value(ev) {
        Ok(Value::Object(m)) => m,
        Ok(_) => return Err(RpcError::internal_with_log("event did not serialize as object")),
        Err(e) => return Err(RpcError::internal_with_log(e.to_string())),
    };
    obj.insert(
        "$type".into(),
        Value::String(CSP_EVENT_COLLECTION.to_owned()),
    );
    Ok(Value::Object(obj))
}

fn parse_event_record(val: &Value) -> Result<CraftEvent, String> {
    let ty = val.get("$type").and_then(Value::as_str).unwrap_or("");
    if ty != CSP_EVENT_COLLECTION {
        return Err(format!("unexpected event $type `{ty}`"));
    }
    serde_json::from_value(val.clone()).map_err(|e| format!("invalid event fields: {e}"))
}

fn store_meta_version(rkey: &str) -> Option<u64> {
    if rkey == "self" {
        return Some(0);
    }
    let suffix = rkey.strip_prefix('v')?;
    if !matches!(suffix.as_bytes().first(), Some(b'1'..=b'9')) {
        return None;
    }
    suffix.parse().ok()
}

fn check_store_create_retry(
    existing: &StoreSnapshot,
    requested: &CreatedStoreData,
) -> Result<(), RpcError> {
    if compute_store_metadata_digest(&existing.raw_metadata)? == requested.metadata_digest
        && existing.audience.as_ref() == Some(&requested.audience)
    {
        Ok(())
    } else {
        Err(RpcError::already_exists(ResourceKind::Store))
    }
}

fn build_store_meta_record_value(
    raw_metadata: &Value,
    metadata_digest: &str,
    initial_audience: Option<AudienceScope>,
) -> Result<Value, RpcError> {
    let mut obj = raw_metadata
        .as_object()
        .cloned()
        .ok_or_else(|| RpcError::internal_with_log("store metadata must be object"))?;
    obj.insert(
        "$type".into(),
        Value::String(CSP_META_COLLECTION.to_owned()),
    );
    obj.insert(
        "metadata_digest".into(),
        Value::String(metadata_digest.to_owned()),
    );
    if let Some(aud) = initial_audience {
        let aud_str = match aud {
            AudienceScope::Personal => "personal",
            AudienceScope::Shared => "shared",
            AudienceScope::Public => "public",
            AudienceScope::Organization => "organization",
        };
        obj.insert("initial_audience".into(), Value::String(aud_str.to_owned()));
    }
    Ok(Value::Object(obj))
}

fn parse_store_meta_record(
    val: &Value,
    expected_uri: &StoreUri,
) -> Result<(Value, StoreMetadata, Option<AudienceScope>), RpcError> {
    let obj = val.as_object().ok_or_else(|| {
        RpcError::invalid_stored_data(
            ErrorReason::InvalidData,
            ResourceKind::Store,
            None,
            "storeMeta record is not a JSON object",
        )
    })?;
    let ty = obj.get("$type").and_then(Value::as_str).unwrap_or("");
    if ty != CSP_META_COLLECTION {
        return Err(RpcError::invalid_stored_data(
            ErrorReason::InvalidData,
            ResourceKind::Store,
            None,
            format!("unexpected storeMeta $type `{ty}`"),
        ));
    }

    let stored_digest = obj
        .get("metadata_digest")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let initial_audience = match obj.get("initial_audience").and_then(Value::as_str) {
        Some("personal") => Some(AudienceScope::Personal),
        Some("shared") => Some(AudienceScope::Shared),
        Some("public") => Some(AudienceScope::Public),
        Some("organization") => Some(AudienceScope::Organization),
        Some(other) => {
            return Err(RpcError::invalid_stored_data(
                ErrorReason::InvalidData,
                ResourceKind::Store,
                None,
                format!("invalid initial_audience `{other}` in storeMeta"),
            ));
        }
        None => None,
    };

    let mut clean = obj.clone();
    clean.remove("$type");
    clean.remove("metadata_digest");
    clean.remove("initial_audience");
    let raw_metadata = Value::Object(clean);
    let raw_bytes = serde_json::to_vec(&raw_metadata)
        .map_err(|e| RpcError::internal_with_log(e.to_string()))?;
    let metadata = parse_and_validate_store_metadata(&raw_bytes, Some(expected_uri)).map_err(|e| {
        RpcError::invalid_stored_data(ErrorReason::InvalidData, ResourceKind::Store, None, e)
    })?;

    if let Some(ref d) = stored_digest {
        check_digest(d).map_err(|e| {
            RpcError::invalid_stored_data(ErrorReason::InvalidData, ResourceKind::Store, None, e)
        })?;
        let computed = compute_store_metadata_digest(&raw_metadata)?;
        if &computed != d {
            return Err(RpcError::invalid_stored_data(
                ErrorReason::ManifestDigestMismatch,
                ResourceKind::Store,
                None,
                format!("storeMeta metadata_digest mismatch: stored {d} != computed {computed}"),
            ));
        }
    }

    Ok((raw_metadata, metadata, initial_audience))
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

fn is_record_already_exists(err: &SpaceClientError) -> bool {
    matches!(err, SpaceClientError::Refused { error, .. } if error.to_string().contains("RecordAlreadyExists"))
}

fn map_space_access_error(err: &SpaceClientError) -> RpcError {
    if err.is_space_not_found()
        || err.is_space_deleted()
        || err.is_not_authorized()
        || err.is_account_not_authorized()
        || err.is_credential_revoked()
        || matches!(err, SpaceClientError::InvalidCredential { .. })
    {
        return RpcError::not_found(ResourceKind::Store);
    }
    if err.is_auth_failure() {
        return RpcError::unauthenticated(None);
    }
    RpcError::unavailable(None, Some(5), err.to_string())
}

fn map_space_read_error(err: &SpaceClientError, resource: ResourceKind) -> RpcError {
    if err.is_space_not_found() || err.is_space_deleted() || err.is_credential_revoked() {
        return RpcError::not_found(ResourceKind::Store);
    }
    if err.is_repo_not_found() || matches!(err, SpaceClientError::Refused { error, .. } if error.to_string().contains("BlobNotFound")) {
        return RpcError::not_found(resource);
    }
    if err.is_not_authorized() || err.is_account_not_authorized() {
        return RpcError::not_found(ResourceKind::Store);
    }
    if err.is_auth_failure() {
        return RpcError::unauthenticated(None);
    }
    if matches!(
        err,
        SpaceClientError::Transport { .. } | SpaceClientError::UnexpectedResponse { .. }
    ) || err.is_upstream_failure()
    {
        return RpcError::unavailable(None, Some(5), err.to_string());
    }
    RpcError::invalid_stored_data(ErrorReason::InvalidData, resource, None, err.to_string())
}

fn map_space_write_error(err: &SpaceClientError) -> RpcError {
    if err.is_space_not_found() || err.is_space_deleted() {
        return RpcError::not_found(ResourceKind::Store);
    }
    if err.is_not_authorized() || err.is_account_not_authorized() {
        return RpcError::permission_denied(ResourceKind::Store);
    }
    if err.is_space_already_exists() || is_record_already_exists(err) {
        return RpcError::already_exists(ResourceKind::Store);
    }
    if err.is_auth_failure() {
        return RpcError::unauthenticated(None);
    }
    RpcError::unavailable(None, Some(5), err.to_string())
}

fn map_auth_write_error(err: AuthError) -> RpcError {
    match err {
        AuthError::NotAuthenticated(_) => RpcError::unauthenticated(None),
        AuthError::PolicyRejected(_) => RpcError::permission_denied(ResourceKind::Store),
        AuthError::Transport(m) => RpcError::unavailable(None, Some(5), m),
        other => RpcError::unavailable(None, Some(5), other.to_string()),
    }
}
