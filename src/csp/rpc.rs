use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use ring::hmac;
use serde_json::{Map, Value, json};

use crate::csp::CSP_SPEC_VERSION;
use crate::csp::adapter::{
    SpaceStoreAdapter, StoreCatalogView, StoreSearchCandidate, sha256_hex,
};
use crate::csp::canonical::to_canonical_json_bytes;
use crate::csp::errors::{
    ErrorReason, JSONRPC_METHOD_NOT_FOUND, ResourceKind, RpcError,
};
use crate::csp::search::{
    CraftSearchRequest, SearchFilters, SearchMatchMode, SearchQuery, SearchTarget,
    execute_craft_search, match_store_candidate, stores_search_matches_query,
    validate_store_search_query,
};
use crate::csp::uri::{
    CraftUri, StoreUri, check_craft_id, check_file_path, check_name, check_tag, check_user_uri,
};

const EMBEDDED_OPENRPC_JSON: &str = include_str!("../../tests/fixtures/csp/spec/openrpc.json");

pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 8 * crate::csp::MAX_REVISION_BYTES; // 268_435_456 (256 MiB >= 48 MiB)
pub const DEFAULT_MAX_BATCH_ITEMS: usize = 64;
pub const DEFAULT_MAX_URI_LIST_ITEMS: usize = 1000;
pub const DEFAULT_CURSOR_LIFETIME_SECS: u64 = 300;
pub const DEFAULT_STORE_SEARCH_CACHE_SECS: u64 = 60;
pub const DEFAULT_LIST_LIMIT: usize = 100;
pub const MAX_LIST_LIMIT: usize = 1000;
pub const MAX_CURSOR_CHARS: usize = 512;

#[derive(Debug, Clone)]
pub struct RpcConfig {
    pub max_message_bytes: usize,
    pub max_batch_items: usize,
    pub max_uri_list_items: usize,
    pub cursor_lifetime_secs: u64,
    pub store_search_cache_secs: u64,
    pub expose_writes: bool,
}

impl Default for RpcConfig {
    fn default() -> Self {
        Self {
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            max_batch_items: DEFAULT_MAX_BATCH_ITEMS,
            max_uri_list_items: DEFAULT_MAX_URI_LIST_ITEMS,
            cursor_lifetime_secs: DEFAULT_CURSOR_LIFETIME_SECS,
            store_search_cache_secs: DEFAULT_STORE_SEARCH_CACHE_SECS,
            expose_writes: false,
        }
    }
}

#[derive(Debug, Clone)]
struct CachedCatalogEntry {
    view: StoreCatalogView,
    inserted_at: Instant,
}

#[derive(Debug, Clone)]
struct CachedStoreSearchEntry {
    candidates: Vec<StoreSearchCandidate>,
    inserted_at: Instant,
}

#[async_trait::async_trait]
pub trait WriteMethodHandler: Send + Sync {
    async fn handle_write(
        &self,
        method: &str,
        params: &Map<String, Value>,
    ) -> Result<Option<Value>, RpcError>;
}

pub struct RpcDispatcher {
    adapter: Arc<dyn SpaceStoreAdapter>,
    config: RpcConfig,
    hmac_key: hmac::Key,
    openrpc_template: Value,
    catalog_cache: Mutex<HashMap<String, CachedCatalogEntry>>,
    store_search_cache: Mutex<HashMap<String, CachedStoreSearchEntry>>,
    write_handler: Option<Arc<dyn WriteMethodHandler>>,
}

impl RpcDispatcher {
    pub fn new(adapter: Arc<dyn SpaceStoreAdapter>, config: RpcConfig) -> Self {
        let openrpc_template: Value = serde_json::from_str(EMBEDDED_OPENRPC_JSON)
            .expect("embedded tests/fixtures/csp/spec/openrpc.json must parse");
        let mut key_bytes = [0u8; 32];
        rand::fill(&mut key_bytes);
        let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &key_bytes);

        Self {
            adapter,
            config,
            hmac_key,
            openrpc_template,
            catalog_cache: Mutex::new(HashMap::new()),
            store_search_cache: Mutex::new(HashMap::new()),
            write_handler: None,
        }
    }

    pub fn with_write_handler(mut self, handler: Arc<dyn WriteMethodHandler>) -> Self {
        self.config.expose_writes = self.adapter.is_writable();
        self.write_handler = Some(handler);
        self
    }

    pub fn config(&self) -> &RpcConfig {
        &self.config
    }

    pub fn adapter(&self) -> &Arc<dyn SpaceStoreAdapter> {
        &self.adapter
    }

    pub fn exposed_methods(&self) -> BTreeSet<&'static str> {
        let mut set: BTreeSet<&'static str> = [
            "rpc.discover",
            "auth/whoami",
            "stores/resolve",
            "stores/search",
            "crafts/search",
            "crafts/list",
            "crafts/fetch",
            "crafts/assets/fetch",
        ]
        .into_iter()
        .collect();
        if self.config.expose_writes {
            for m in [
                "stores/create",
                "stores/update",
                "crafts/publish",
                "crafts/update",
                "crafts/deprecate",
                "crafts/undeprecate",
                "crafts/revisions/revoke",
                "crafts/revisions/unrevoke",
                "crafts/delete",
                "crafts/revisions/delete",
            ] {
                set.insert(m);
            }
        }
        set
    }

    pub async fn call(&self, method: &str, params: &Value) -> Result<Value, RpcError> {
        let Some(obj) = params.as_object() else {
            return Err(RpcError::invalid_params(
                ErrorReason::NamedParametersRequired,
                None,
            ));
        };
        if let Some(null_ptr) = find_first_null_pointer(params) {
            return Err(RpcError::invalid_params(
                ErrorReason::NullNotAllowed,
                Some(&null_ptr),
            ));
        }

        let exposed = self.exposed_methods();
        if !exposed.contains(method) {
            return Err(RpcError::JsonRpc {
                code: JSONRPC_METHOD_NOT_FOUND,
                message: "Method not found".to_string(),
                details: Default::default(),
            });
        }

        let res = match method {
            "rpc.discover" => self.handle_discover(obj),
            "auth/whoami" => self.handle_whoami(obj).await,
            "stores/resolve" => self.handle_stores_resolve(obj).await,
            "stores/search" => self.handle_stores_search(obj).await,
            "crafts/list" => self.handle_crafts_list(obj).await,
            "crafts/search" => self.handle_crafts_search(obj).await,
            "crafts/fetch" => self.handle_crafts_fetch(obj).await,
            "crafts/assets/fetch" => self.handle_crafts_assets_fetch(obj).await,
            other => {
                if let Some(handler) = &self.write_handler {
                    match handler.handle_write(other, obj).await {
                        Ok(Some(v)) => {
                            if matches!(other, "stores/create" | "stores/update") {
                                self.store_search_cache.lock().unwrap().clear();
                            }
                            Ok(v)
                        }
                        Ok(None) => Err(RpcError::JsonRpc {
                            code: JSONRPC_METHOD_NOT_FOUND,
                            message: "Method not found".to_string(),
                            details: Default::default(),
                        }),
                        Err(e) => Err(e),
                    }
                } else {
                    Err(RpcError::JsonRpc {
                        code: JSONRPC_METHOD_NOT_FOUND,
                        message: "Method not found".to_string(),
                        details: Default::default(),
                    })
                }
            }
        };

        res.map_err(|e| e.sanitize_for_method(method))
    }

    fn handle_discover(&self, params: &Map<String, Value>) -> Result<Value, RpcError> {
        reject_unknown_keys(params, &[], "")?;
        let exposed = self.exposed_methods();
        let mut doc = self.openrpc_template.clone();
        if let Some(obj) = doc.as_object_mut() {
            obj.insert(
                "servers".to_string(),
                json!([{
                    "name": "stdio",
                    "summary": "A locally spawned backend adapter process",
                    "url": "stdio://"
                }]),
            );
            obj.insert(
                "x-csp-limits".to_string(),
                json!({
                    "max_message_bytes": self.config.max_message_bytes,
                    "max_batch_items": self.config.max_batch_items,
                }),
            );
            if let Some(Value::Array(methods)) = obj.get_mut("methods") {
                methods.retain(|m| {
                    m.get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|n| exposed.contains(n))
                });
                for m in methods.iter_mut() {
                    if m.get("name").and_then(Value::as_str) == Some("crafts/search")
                        && let Some(Value::Array(p_list)) = m.get_mut("params")
                    {
                        for p in p_list.iter_mut() {
                            if p.get("name").and_then(Value::as_str) == Some("store_uris")
                                && let Some(schema) =
                                    p.get_mut("schema").and_then(Value::as_object_mut)
                            {
                                schema.insert(
                                    "maxItems".to_string(),
                                    Value::Number(self.config.max_uri_list_items.into()),
                                );
                            }
                        }
                    }
                }
            }
        }
        Ok(doc)
    }

    async fn handle_whoami(&self, params: &Map<String, Value>) -> Result<Value, RpcError> {
        reject_unknown_keys(params, &["store_uri_prefix"], "")?;
        let raw_prefix = req_string(params, "store_uri_prefix", "/store_uri_prefix")?;
        let canon = self
            .adapter
            .canonicalize_prefix(raw_prefix, "/store_uri_prefix")?;
        let user_uri = self.adapter.whoami(&canon).await?;
        if let Some(ref u) = user_uri {
            check_user_uri(u).map_err(|e| {
                RpcError::internal_with_log(format!("adapter returned invalid user_uri: {e}"))
            })?;
        }
        Ok(json!({ "user_uri": user_uri }))
    }

    async fn handle_stores_resolve(&self, params: &Map<String, Value>) -> Result<Value, RpcError> {
        reject_unknown_keys(params, &["store_uri"], "")?;
        let raw_uri = req_string(params, "store_uri", "/store_uri")?;
        let store_uri = self.adapter.canonicalize_store_uri(raw_uri)?;
        let resolved = self.adapter.resolve_store(&store_uri).await?;
        if resolved.store_uri != resolved.metadata.uri {
            return Err(RpcError::invalid_stored_data(
                ErrorReason::InvalidData,
                ResourceKind::Store,
                None,
                "resolved store_uri differs from metadata.uri",
            ));
        }
        let mut metadata_obj = resolved.raw_metadata.as_object().cloned().ok_or_else(|| {
            RpcError::invalid_stored_data(
                ErrorReason::InvalidData,
                ResourceKind::Store,
                None,
                "store metadata must be an object",
            )
        })?;
        if let Some(spec) = metadata_obj.get("csp_spec").and_then(Value::as_str)
            && spec != CSP_SPEC_VERSION
        {
            return Err(RpcError::unsupported_spec(ResourceKind::Store));
        }
        // Per OpenRPC StoreMetadata schema: RPC result omits `csp_spec`!
        metadata_obj.remove("csp_spec");
        let metadata_val = Value::Object(metadata_obj);
        let canon_bytes = to_canonical_json_bytes(&metadata_val).map_err(|e| {
            RpcError::invalid_stored_data(
                ErrorReason::InvalidData,
                ResourceKind::Store,
                None,
                e,
            )
        })?;
        let metadata_digest = format!("sha256:{}", sha256_hex(&canon_bytes));

        let mut store_out = Map::new();
        store_out.insert("metadata".to_string(), metadata_val);
        store_out.insert("metadata_digest".to_string(), Value::String(metadata_digest));
        if let Some(aud) = resolved.audience {
            store_out.insert(
                "audience".to_string(),
                serde_json::to_value(aud).map_err(|e| {
                    RpcError::internal_with_log(format!("audience serialization: {e}"))
                })?,
            );
        }
        if let Some(url) = resolved.browser_url {
            store_out.insert("browser_url".to_string(), Value::String(url));
        }
        Ok(json!({ "store": Value::Object(store_out) }))
    }

    async fn handle_stores_search(&self, params: &Map<String, Value>) -> Result<Value, RpcError> {
        reject_unknown_keys(params, &["query", "limit", "store_uri_prefix"], "")?;
        let limit = opt_int_range(params, "limit", "/limit", 1, 1000)?.unwrap_or(100) as usize;
        let query_text = if let Some(q_val) = params.get("query") {
            let q_obj = q_val.as_object().ok_or_else(|| {
                RpcError::invalid_params(ErrorReason::ExpectedObject, Some("/query"))
            })?;
            reject_unknown_keys(q_obj, &["text"], "/query")?;
            let text = req_string(q_obj, "text", "/query/text")?;
            if !validate_store_search_query(text) {
                return Err(RpcError::invalid_params(
                    ErrorReason::InvalidValue,
                    Some("/query/text"),
                ));
            }
            Some(text.to_string())
        } else {
            None
        };

        let prefix = if let Some(p) = opt_string(params, "store_uri_prefix", "/store_uri_prefix")? {
            Some(self.adapter.canonicalize_prefix(p, "/store_uri_prefix")?)
        } else {
            None
        };

        // Scoped candidate cache (max 60s, NEVER extended on hit or failed refresh, isolated by caller + prefix + query)
        let actor = self.adapter.whoami(self.adapter.scope_prefixes().first().map(String::as_str).unwrap_or("csp+at-space://")).await?;
        let cache_key = format!(
            "{}\0{}\0{}",
            actor.as_deref().unwrap_or(""),
            prefix.as_deref().unwrap_or(""),
            query_text.as_deref().unwrap_or("")
        );
        let ttl = Duration::from_secs(self.config.store_search_cache_secs);
        let cached = if ttl.as_secs() > 0 {
            let mut guard = self.store_search_cache.lock().unwrap();
            let hit = guard.get(&cache_key).and_then(|e| {
                if e.inserted_at.elapsed() < ttl {
                    Some(e.candidates.clone())
                } else {
                    None
                }
            });
            if hit.is_none() {
                guard.remove(&cache_key);
            }
            hit
        } else {
            None
        };

        let candidates = match cached {
            Some(c) => c,
            None => {
                let fresh = self.adapter.search_stores(prefix.as_deref()).await?;
                if ttl.as_secs() > 0 {
                    let mut guard = self.store_search_cache.lock().unwrap();
                    if guard.len() >= 128 {
                        guard.retain(|_, v| v.inserted_at.elapsed() < ttl);
                        if guard.len() >= 128 {
                            guard.clear();
                        }
                    }
                    guard.insert(
                        cache_key,
                        CachedStoreSearchEntry {
                            candidates: fresh.clone(),
                            inserted_at: Instant::now(),
                        },
                    );
                }
                fresh
            }
        };

        let mut seen = BTreeSet::new();
        let mut hits = Vec::new();
        for cand in candidates {
            if !seen.insert(cand.store_uri.as_str().to_string()) {
                continue;
            }
            if let Some(ref q) = query_text {
                if !stores_search_matches_query(&cand.metadata_text, q) {
                    continue;
                }
                let evidence = match_store_candidate(&cand, q);
                let mut store_obj = Map::new();
                store_obj.insert("uri".to_string(), Value::String(cand.store_uri.as_str().to_string()));
                if let Some(url) = cand.browser_url {
                    store_obj.insert("browser_url".to_string(), Value::String(url));
                }
                let mut hit = Map::new();
                hit.insert("store".to_string(), Value::Object(store_obj));
                if let Some(ev) = evidence {
                    hit.insert("match".to_string(), ev);
                }
                hits.push(Value::Object(hit));
            } else {
                let mut store_obj = Map::new();
                store_obj.insert("uri".to_string(), Value::String(cand.store_uri.as_str().to_string()));
                if let Some(url) = cand.browser_url {
                    store_obj.insert("browser_url".to_string(), Value::String(url));
                }
                hits.push(json!({ "store": Value::Object(store_obj) }));
            }
            if hits.len() >= limit {
                break;
            }
        }
        Ok(json!({ "hits": hits }))
    }

    async fn handle_crafts_list(&self, params: &Map<String, Value>) -> Result<Value, RpcError> {
        reject_unknown_keys(params, &["store_uri", "cursor", "limit"], "")?;
        let raw_store = req_string(params, "store_uri", "/store_uri")?;
        let store_uri = self.adapter.canonicalize_store_uri(raw_store)?;
        let limit = opt_int_range(params, "limit", "/limit", 1, MAX_LIST_LIMIT as i64)?
            .unwrap_or(DEFAULT_LIST_LIMIT as i64) as usize;
        let raw_cursor = opt_string(params, "cursor", "/cursor")?;

        let caller = self
            .adapter
            .whoami(self.adapter.scope_prefixes().first().map(String::as_str).unwrap_or("csp+at-space://"))
            .await?;
        let binding = self.cursor_binding(&store_uri, caller.as_deref());
        let now_secs = unix_secs_now();

        let decoded_pos = if let Some(c) = raw_cursor {
            Some(self.decode_list_cursor(c, &binding)?)
        } else {
            None
        };

        // Try pinned snapshot ONLY if cursor is valid and within cursor lifetime
        let pinned_view = if let Some(ref pos) = decoded_pos {
            if now_secs >= pos.started_secs
                && now_secs - pos.started_secs <= self.config.cursor_lifetime_secs
            {
                let key = format!("{}\0{}", store_uri.as_str(), pos.catalog_version);
                let guard = self.catalog_cache.lock().unwrap();
                guard.get(&key).and_then(|entry| {
                    if entry.inserted_at.elapsed().as_secs() <= self.config.cursor_lifetime_secs {
                        Some(entry.view.clone())
                    } else {
                        None
                    }
                })
            } else {
                None
            }
        } else {
            None
        };

        // Always verify current access (if we reused a pinned view for an existing cursor, check resolve/whoami?
        // Actually `list_store_catalog` checks current access; if pinned_view was found, still verify access via resolve_store!)
        let (view, started_secs) = match (pinned_view, &decoded_pos) {
            (Some(v), Some(pos)) => {
                // Re-verify store read access is still held!
                let _ = self.adapter.resolve_store(&store_uri).await?;
                (v, pos.started_secs)
            }
            _ => {
                let fresh = self.adapter.list_store_catalog(&store_uri).await?;
                let key = format!("{}\0{}", store_uri.as_str(), fresh.catalog_version);
                let mut guard = self.catalog_cache.lock().unwrap();
                if guard.len() >= 64 {
                    let ttl = Duration::from_secs(self.config.cursor_lifetime_secs);
                    guard.retain(|_, e| e.inserted_at.elapsed() < ttl);
                    if guard.len() >= 64 {
                        guard.clear();
                    }
                }
                guard.insert(
                    key,
                    CachedCatalogEntry {
                        view: fresh.clone(),
                        inserted_at: Instant::now(),
                    },
                );
                let started = decoded_pos
                    .as_ref()
                    .map(|p| p.started_secs)
                    .unwrap_or(now_secs);
                (fresh, started)
            }
        };

        let start_idx = if let Some(ref pos) = decoded_pos {
            let expired_by_age = if self.config.cursor_lifetime_secs == 0 {
                true
            } else {
                now_secs < pos.started_secs
                    || now_secs - pos.started_secs > self.config.cursor_lifetime_secs
            };
            if expired_by_age || view.catalog_version != pos.catalog_version {
                return Err(RpcError::invalid_params(
                    ErrorReason::CursorExpired,
                    Some("/cursor"),
                ));
            }
            let Some(prev_idx) = view
                .entries
                .iter()
                .position(|(s, _)| s.id == pos.last_id)
            else {
                return Err(RpcError::invalid_params(
                    ErrorReason::InvalidCursor,
                    Some("/cursor"),
                ));
            };
            if prev_idx + 1 >= view.entries.len() {
                return Err(RpcError::invalid_params(
                    ErrorReason::InvalidCursor,
                    Some("/cursor"),
                ));
            }
            prev_idx + 1
        } else {
            0
        };

        let end_idx = (start_idx + limit).min(view.entries.len());
        let page_entries = &view.entries[start_idx..end_idx];
        let crafts: Vec<Value> = page_entries
            .iter()
            .map(|(s, browser_url)| {
                let mut obj = Map::new();
                obj.insert("uri".to_string(), Value::String(s.uri.clone()));
                if let Some(url) = browser_url {
                    obj.insert("browser_url".to_string(), Value::String(url.clone()));
                }
                obj.insert(
                    "revision".to_string(),
                    json!({
                        "digest": s.summary.default_revision_digest,
                        "metadata": {
                            "name": s.summary.default_revision_name,
                            "kinds": s.summary.kinds,
                        }
                    }),
                );
                obj.insert(
                    "updated_at".to_string(),
                    Value::String(s.summary.updated_at.clone()),
                );
                obj.insert(
                    "deprecated".to_string(),
                    Value::Bool(s.summary.deprecated.is_some()),
                );
                obj.insert(
                    "default_revision_revoked".to_string(),
                    Value::Bool(s.summary.default_revision_revoked),
                );
                Value::Object(obj)
            })
            .collect();

        let mut res = Map::new();
        res.insert("crafts".to_string(), Value::Array(crafts));
        if end_idx < view.entries.len()
            && let Some((last_summary, _)) = page_entries.last()
        {
            let next = self.encode_list_cursor(
                &binding,
                &ListCursorPayload {
                    catalog_version: view.catalog_version,
                    started_secs,
                    last_id: last_summary.id.clone(),
                },
            );
            res.insert("next_cursor".to_string(), Value::String(next));
        }
        Ok(Value::Object(res))
    }

    async fn handle_crafts_search(&self, params: &Map<String, Value>) -> Result<Value, RpcError> {
        reject_unknown_keys(
            params,
            &["store_uris", "query", "target", "filters", "limit"],
            "",
        )?;

        let store_uris: Option<Vec<StoreUri>> = if let Some(val) = params.get("store_uris") {
            let arr = val.as_array().ok_or_else(|| {
                RpcError::invalid_params(ErrorReason::ExpectedArray, Some("/store_uris"))
            })?;
            if arr.is_empty() || arr.len() > self.config.max_uri_list_items {
                return Err(RpcError::invalid_params(
                    ErrorReason::OutOfRange,
                    Some("/store_uris"),
                ));
            }
            let mut parsed = Vec::with_capacity(arr.len());
            let mut seen = BTreeSet::new();
            for (idx, item) in arr.iter().enumerate() {
                let s = item.as_str().ok_or_else(|| {
                    RpcError::invalid_params(
                        ErrorReason::ExpectedString,
                        Some(&format!("/store_uris/{idx}")),
                    )
                })?;
                let uri = match self.adapter.canonicalize_store_uri(s) {
                    Ok(u) => u,
                    Err(e) => return Err(e.with_parameter(format!("/store_uris/{idx}"))),
                };
                if !seen.insert(uri.as_str().to_string()) {
                    return Err(RpcError::invalid_params(
                        ErrorReason::DuplicateStoreUris,
                        Some("/store_uris"),
                    ));
                }
                parsed.push(uri);
            }
            Some(parsed)
        } else {
            None
        };

        let query = if let Some(q_val) = params.get("query") {
            let q_obj = q_val.as_object().ok_or_else(|| {
                RpcError::invalid_params(ErrorReason::ExpectedObject, Some("/query"))
            })?;
            reject_unknown_keys(q_obj, &["text", "match", "case_sensitive"], "/query")?;
            let text = req_string_raw(q_obj, "text", "/query/text")?;
            let match_mode = match q_obj.get("match") {
                None => SearchMatchMode::Keywords,
                Some(v) => match v.as_str() {
                    Some("keywords") => SearchMatchMode::Keywords,
                    Some("phrase") => SearchMatchMode::Phrase,
                    Some(_) => {
                        return Err(RpcError::invalid_params(
                            ErrorReason::InvalidChoice,
                            Some("/query/match"),
                        ));
                    }
                    None => {
                        return Err(RpcError::invalid_params(
                            ErrorReason::ExpectedString,
                            Some("/query/match"),
                        ));
                    }
                },
            };
            let case_sensitive = match q_obj.get("case_sensitive") {
                None => false,
                Some(v) => v.as_bool().ok_or_else(|| {
                    RpcError::invalid_params(
                        ErrorReason::ExpectedBoolean,
                        Some("/query/case_sensitive"),
                    )
                })?,
            };
            Some(
                SearchQuery::parse(text.to_string(), match_mode, case_sensitive)
                    .map_err(|(reason, ptr)| RpcError::invalid_params(reason, Some(ptr)))?,
            )
        } else {
            None
        };

        let target = match params.get("target") {
            None => SearchTarget::Metadata,
            Some(v) => match v.as_str() {
                Some("all") => SearchTarget::All,
                Some("metadata") => SearchTarget::Metadata,
                Some("content") => SearchTarget::Content,
                Some(_) => {
                    return Err(RpcError::invalid_params(
                        ErrorReason::InvalidChoice,
                        Some("/target"),
                    ));
                }
                None => {
                    return Err(RpcError::invalid_params(
                        ErrorReason::ExpectedString,
                        Some("/target"),
                    ));
                }
            },
        };

        let mut filters = SearchFilters::default();
        if let Some(f_val) = params.get("filters") {
            let f_obj = f_val.as_object().ok_or_else(|| {
                RpcError::invalid_params(ErrorReason::ExpectedObject, Some("/filters"))
            })?;
            reject_unknown_keys(f_obj, &["id", "author", "kind", "tag"], "/filters")?;
            if let Some(id) = opt_string(f_obj, "id", "/filters/id")? {
                check_craft_id(id).map_err(|_| {
                    RpcError::invalid_params(ErrorReason::InvalidValue, Some("/filters/id"))
                })?;
                filters.id = Some(id.to_string());
            }
            if let Some(author) = opt_string(f_obj, "author", "/filters/author")? {
                check_user_uri(author).map_err(|_| {
                    RpcError::invalid_params(ErrorReason::InvalidUserUri, Some("/filters/author"))
                })?;
                filters.author = Some(author.to_string());
            }
            if let Some(kind) = opt_string(f_obj, "kind", "/filters/kind")? {
                check_name(kind).map_err(|_| {
                    RpcError::invalid_params(ErrorReason::InvalidValue, Some("/filters/kind"))
                })?;
                filters.kind = Some(kind.to_string());
            }
            if let Some(tag) = opt_string(f_obj, "tag", "/filters/tag")? {
                check_tag(tag).map_err(|_| {
                    RpcError::invalid_params(ErrorReason::InvalidValue, Some("/filters/tag"))
                })?;
                filters.tag = Some(tag.to_string());
            }
        }

        let limit = opt_int_range(params, "limit", "/limit", 1, 1000)?.unwrap_or(100) as usize;
        let caller_supplied = store_uris.is_some();

        let buckets = self
            .adapter
            .load_search_buckets(store_uris.as_deref())
            .await?;

        let req = CraftSearchRequest {
            store_uris,
            query,
            target,
            filters,
            limit,
        };
        let out = execute_craft_search(&req, buckets, caller_supplied)?;
        Ok(out.to_json())
    }

    async fn handle_crafts_fetch(&self, params: &Map<String, Value>) -> Result<Value, RpcError> {
        reject_unknown_keys(params, &["craft_uri"], "")?;
        let raw_craft = req_string(params, "craft_uri", "/craft_uri")?;
        let parsed = CraftUri::parse(raw_craft).map_err(|_| {
            RpcError::invalid_params(ErrorReason::InvalidCraftUri, Some("/craft_uri"))
        })?;
        let store_uri = match self.adapter.canonicalize_store_uri(parsed.store.as_str()) {
            Ok(s) => s,
            Err(e) => return Err(e.with_parameter("/craft_uri")),
        };

        let fetched = self
            .adapter
            .fetch_craft(&store_uri, &parsed.id, parsed.digest.as_deref())
            .await?;

        let index_val = fetched.index.raw_value.clone();
        let index_canon = to_canonical_json_bytes(&index_val).map_err(|e| {
            RpcError::invalid_stored_data(ErrorReason::InvalidData, ResourceKind::CraftIndex, None, e)
        })?;
        let index_digest = format!("sha256:{}", sha256_hex(&index_canon));

        let manifest_val = fetched.revision.manifest.raw_value.clone();
        let metadata_val = Value::Object(fetched.revision.metadata.document.clone());

        let mut craft_out = Map::new();
        craft_out.insert(
            "revision".to_string(),
            json!({
                "digest": fetched.craft_uri.selected_digest,
                "manifest": manifest_val,
                "metadata": metadata_val,
                "content": {
                    "text": fetched.revision.markdown_body,
                },
            }),
        );
        craft_out.insert("index".to_string(), index_val);
        craft_out.insert("index_digest".to_string(), Value::String(index_digest));
        if let Some(url) = fetched.browser_url {
            craft_out.insert("browser_url".to_string(), Value::String(url));
        }
        Ok(json!({ "craft": Value::Object(craft_out) }))
    }

    async fn handle_crafts_assets_fetch(
        &self,
        params: &Map<String, Value>,
    ) -> Result<Value, RpcError> {
        reject_unknown_keys(params, &["craft_uri", "path", "accept"], "")?;
        let raw_craft = req_string(params, "craft_uri", "/craft_uri")?;
        let parsed = CraftUri::parse(raw_craft).map_err(|_| {
            RpcError::invalid_params(ErrorReason::InvalidCraftUri, Some("/craft_uri"))
        })?;
        let store_uri = match self.adapter.canonicalize_store_uri(parsed.store.as_str()) {
            Ok(s) => s,
            Err(e) => return Err(e.with_parameter("/craft_uri")),
        };
        let Some(ref rev_digest) = parsed.digest else {
            return Err(RpcError::invalid_params_with_resource(
                ErrorReason::CraftUriRevisionRequired,
                ResourceKind::Revision,
                Some("/craft_uri"),
            ));
        };

        let path = req_string(params, "path", "/path")?;
        check_file_path(path).map_err(|_| {
            RpcError::invalid_params(ErrorReason::InvalidPath, Some("/path"))
        })?;
        if path == "CRAFT.md" || path == "craft_manifest.json" {
            return Err(RpcError::invalid_params(
                ErrorReason::InvalidValue,
                Some("/path"),
            ));
        }

        let accept = parse_accept_forms(params)?;
        let fetched = self
            .adapter
            .fetch_asset(&store_uri, &parsed.id, rev_digest, path)
            .await?;

        let size = fetched.expected_size;
        let bytes = &fetched.file.content;

        if accept.contains(&AssetAccept::Text)
            && let Some(text) = eligible_inline_text(path, bytes)
        {
            return Ok(json!({
                "asset": {
                    "size": size,
                    "text": text,
                }
            }));
        }

        if accept.contains(&AssetAccept::Base64) {
            return Ok(json!({
                "asset": {
                    "size": size,
                    "base64": BASE64_STANDARD.encode(bytes),
                }
            }));
        }

        Err(RpcError::invalid_params(
            ErrorReason::ResponseFormUnavailable,
            Some("/accept"),
        ))
    }

    fn cursor_binding(&self, store_uri: &StoreUri, caller: Option<&str>) -> String {
        let scope = format!(
            "crafts/list\0{}\0{}",
            store_uri.as_str(),
            caller.unwrap_or("")
        );
        sha256_hex(scope.as_bytes())[..16].to_string()
    }

    fn encode_list_cursor(&self, binding: &str, pos: &ListCursorPayload) -> String {
        let payload = format!(
            "{}.{}.{}.{}",
            binding, pos.catalog_version, pos.started_secs, pos.last_id
        );
        let sig = hmac::sign(&self.hmac_key, payload.as_bytes());
        let combined = format!("{payload}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()));
        URL_SAFE_NO_PAD.encode(combined.as_bytes())
    }

    fn decode_list_cursor(
        &self,
        cursor: &str,
        expected_binding: &str,
    ) -> Result<ListCursorPayload, RpcError> {
        if cursor.is_empty()
            || cursor.len() > MAX_CURSOR_CHARS
            || !cursor
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(RpcError::invalid_params(
                ErrorReason::InvalidCursor,
                Some("/cursor"),
            ));
        }
        let Ok(decoded_bytes) = URL_SAFE_NO_PAD.decode(cursor.as_bytes()) else {
            return Err(RpcError::invalid_params(
                ErrorReason::InvalidCursor,
                Some("/cursor"),
            ));
        };
        let Ok(decoded) = String::from_utf8(decoded_bytes) else {
            return Err(RpcError::invalid_params(
                ErrorReason::InvalidCursor,
                Some("/cursor"),
            ));
        };
        let parts: Vec<&str> = decoded.split('.').collect();
        if parts.len() != 5 {
            return Err(RpcError::invalid_params(
                ErrorReason::InvalidCursor,
                Some("/cursor"),
            ));
        }
        let payload = format!("{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3]);
        let Ok(sig_bytes) = URL_SAFE_NO_PAD.decode(parts[4].as_bytes()) else {
            return Err(RpcError::invalid_params(
                ErrorReason::InvalidCursor,
                Some("/cursor"),
            ));
        };
        if hmac::verify(&self.hmac_key, payload.as_bytes(), &sig_bytes).is_err() {
            return Err(RpcError::invalid_params(
                ErrorReason::InvalidCursor,
                Some("/cursor"),
            ));
        }
        if parts[0] != expected_binding || parts[1].is_empty() {
            return Err(RpcError::invalid_params(
                ErrorReason::InvalidCursor,
                Some("/cursor"),
            ));
        }
        let Ok(started_secs) = parts[2].parse::<u64>() else {
            return Err(RpcError::invalid_params(
                ErrorReason::InvalidCursor,
                Some("/cursor"),
            ));
        };
        if check_craft_id(parts[3]).is_err() {
            return Err(RpcError::invalid_params(
                ErrorReason::InvalidCursor,
                Some("/cursor"),
            ));
        }
        Ok(ListCursorPayload {
            catalog_version: parts[1].to_string(),
            started_secs,
            last_id: parts[3].to_string(),
        })
    }
}

#[derive(Debug, Clone)]
struct ListCursorPayload {
    catalog_version: String,
    started_secs: u64,
    last_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssetAccept {
    Text,
    Base64,
    Url,
}

fn parse_accept_forms(params: &Map<String, Value>) -> Result<Vec<AssetAccept>, RpcError> {
    let Some(val) = params.get("accept") else {
        return Ok(vec![AssetAccept::Text, AssetAccept::Base64]);
    };
    let arr = val.as_array().ok_or_else(|| {
        RpcError::invalid_params(ErrorReason::ExpectedArray, Some("/accept"))
    })?;
    if arr.is_empty() {
        return Err(RpcError::invalid_params(
            ErrorReason::OutOfRange,
            Some("/accept"),
        ));
    }
    let mut forms = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let Some(s) = item.as_str() else {
            return Err(RpcError::invalid_params(
                ErrorReason::ExpectedString,
                Some(&format!("/accept/{idx}")),
            ));
        };
        let form = match s {
            "text" => AssetAccept::Text,
            "base64" => AssetAccept::Base64,
            "url" => AssetAccept::Url,
            _ => {
                return Err(RpcError::invalid_params(
                    ErrorReason::InvalidChoice,
                    Some(&format!("/accept/{idx}")),
                ));
            }
        };
        if forms.contains(&form) {
            return Err(RpcError::invalid_params(
                ErrorReason::InvalidValue,
                Some("/accept"),
            ));
        }
        forms.push(form);
    }
    Ok(forms)
}

/// Match Python CSP SDK `wire.py::is_binary_format` + `inline_text` rules.
pub fn is_binary_format(path: &str) -> bool {
    let ext = path
        .rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()))
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "ico"
            | "bmp"
            | "tiff"
            | "tif"
            | "avif"
            | "mp3"
            | "wav"
            | "ogg"
            | "flac"
            | "aac"
            | "m4a"
            | "mp4"
            | "webm"
            | "mov"
            | "avi"
            | "mkv"
            | "woff"
            | "woff2"
            | "ttf"
            | "otf"
            | "eot"
            | "pdf"
            | "zip"
            | "gz"
            | "gzip"
            | "bin"
            | "exe"
            | "dll"
            | "so"
            | "dylib"
            | "o"
            | "a"
            | "wasm"
    )
}

pub fn eligible_inline_text(path: &str, content: &[u8]) -> Option<String> {
    if is_binary_format(path) {
        return None;
    }
    let text = std::str::from_utf8(content).ok()?;
    if text
        .chars()
        .all(|c| c >= ' ' || matches!(c, '\t' | '\n' | '\r' | '\u{0008}' | '\u{000c}' | '\u{001b}'))
    {
        Some(text.to_string())
    } else {
        None
    }
}

pub fn reject_unknown_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    prefix: &str,
) -> Result<(), RpcError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            let ptr = if prefix.is_empty() {
                format!("/{key}")
            } else {
                format!("{prefix}/{key}")
            };
            return Err(RpcError::invalid_params(
                ErrorReason::UnknownParameter,
                Some(&ptr),
            ));
        }
    }
    Ok(())
}

pub fn req_string<'a>(
    obj: &'a Map<String, Value>,
    field: &str,
    pointer: &str,
) -> Result<&'a str, RpcError> {
    let Some(val) = obj.get(field) else {
        return Err(RpcError::invalid_params(
            ErrorReason::Required,
            Some(pointer),
        ));
    };
    let Some(s) = val.as_str() else {
        return Err(RpcError::invalid_params(
            ErrorReason::ExpectedString,
            Some(pointer),
        ));
    };
    if s.is_empty() {
        return Err(RpcError::invalid_params(
            ErrorReason::OutOfRange,
            Some(pointer),
        ));
    }
    Ok(s)
}

pub fn req_string_raw<'a>(
    obj: &'a Map<String, Value>,
    field: &str,
    pointer: &str,
) -> Result<&'a str, RpcError> {
    let Some(val) = obj.get(field) else {
        return Err(RpcError::invalid_params(
            ErrorReason::Required,
            Some(pointer),
        ));
    };
    let Some(s) = val.as_str() else {
        return Err(RpcError::invalid_params(
            ErrorReason::ExpectedString,
            Some(pointer),
        ));
    };
    Ok(s)
}

pub fn opt_string<'a>(
    obj: &'a Map<String, Value>,
    field: &str,
    pointer: &str,
) -> Result<Option<&'a str>, RpcError> {
    let Some(val) = obj.get(field) else {
        return Ok(None);
    };
    let Some(s) = val.as_str() else {
        return Err(RpcError::invalid_params(
            ErrorReason::ExpectedString,
            Some(pointer),
        ));
    };
    if s.is_empty() {
        return Err(RpcError::invalid_params(
            ErrorReason::OutOfRange,
            Some(pointer),
        ));
    }
    Ok(Some(s))
}

pub fn opt_int_range(
    obj: &Map<String, Value>,
    field: &str,
    pointer: &str,
    min: i64,
    max: i64,
) -> Result<Option<i64>, RpcError> {
    let Some(val) = obj.get(field) else {
        return Ok(None);
    };
    if let Some(num) = val.as_i64() {
        if num < min || num > max {
            return Err(RpcError::invalid_params(
                ErrorReason::OutOfRange,
                Some(pointer),
            ));
        }
        return Ok(Some(num));
    }
    if val.is_u64() {
        return Err(RpcError::invalid_params(
            ErrorReason::OutOfRange,
            Some(pointer),
        ));
    }
    Err(RpcError::invalid_params(
        ErrorReason::ExpectedInteger,
        Some(pointer),
    ))
}

pub fn find_first_null_pointer(val: &Value) -> Option<String> {
    fn walk(v: &Value, depth: usize, path: &mut Vec<String>) -> Option<String> {
        if depth > 7 {
            return None;
        }
        match v {
            Value::Null => Some(format!("/{}", path.join("/"))),
            Value::Object(map) => {
                for (k, child) in map {
                    if child.is_null() {
                        path.push(k.clone());
                        let res = format!("/{}", path.join("/"));
                        path.pop();
                        return Some(res);
                    }
                    path.push(k.clone());
                    if let Some(found) = walk(child, depth + 1, path) {
                        return Some(found);
                    }
                    path.pop();
                }
                None
            }
            Value::Array(arr) => {
                for (i, child) in arr.iter().enumerate() {
                    if child.is_null() {
                        path.push(i.to_string());
                        let res = format!("/{}", path.join("/"));
                        path.pop();
                        return Some(res);
                    }
                    path.push(i.to_string());
                    if let Some(found) = walk(child, depth + 1, path) {
                        return Some(found);
                    }
                    path.pop();
                }
                None
            }
            _ => None,
        }
    }
    let mut p = Vec::new();
    walk(val, 0, &mut p)
}

fn unix_secs_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
