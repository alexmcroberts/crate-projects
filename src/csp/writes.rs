use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde_json::{Map, Value, json};

use crate::csp::CSP_SPEC_VERSION;
use crate::csp::adapter::{
    CreateStoreInput, DeleteCraftInput, DeleteRevisionInput, DeprecateInput, PublishCraftInput,
    RevokeInput, SpaceStoreAdapter, StoredRevision, SubmittedAsset, UpdateCraftInput,
    UpdateStoreInput, build_revision_from_submission,
};
use crate::csp::canonical::{RevisionInput, parse_strict_yaml_object, split_craft_document};
use crate::csp::errors::{ErrorReason, ResourceKind, RpcError};
use crate::csp::model::{Audience, AudienceScope};
use crate::csp::rpc::{
    WriteMethodHandler, opt_string, reject_unknown_keys, req_string, req_string_raw,
};
use crate::csp::uri::{
    CraftUri, StoreUri, check_craft_id, check_digest, check_file_path, check_media_type,
    check_paths,
};
use crate::csp::verify::{
    check_canonical_craft_document_bytes, parse_and_validate_store_metadata, parse_craft_document,
    validate_metadata_object,
};
use crate::csp::{CRAFT_DOCUMENT_FILENAME, CRAFT_MANIFEST_FILENAME, MAX_METADATA_BYTES};

pub struct CspWriteHandler {
    adapter: Arc<dyn SpaceStoreAdapter>,
}

impl CspWriteHandler {
    pub fn new(adapter: Arc<dyn SpaceStoreAdapter>) -> Self {
        Self { adapter }
    }
}

#[async_trait]
impl WriteMethodHandler for CspWriteHandler {
    async fn handle_write(
        &self,
        method: &str,
        params: &Map<String, Value>,
    ) -> Result<Option<Value>, RpcError> {
        let out = match method {
            "stores/create" => self.handle_stores_create(params).await?,
            "stores/update" => self.handle_stores_update(params).await?,
            "crafts/publish" => self.handle_crafts_publish(params).await?,
            "crafts/update" => self.handle_crafts_update(params).await?,
            "crafts/deprecate" => self.handle_crafts_deprecate(params).await?,
            "crafts/undeprecate" => self.handle_crafts_undeprecate(params).await?,
            "crafts/revisions/revoke" => self.handle_crafts_revoke(params).await?,
            "crafts/revisions/unrevoke" => self.handle_crafts_unrevoke(params).await?,
            "crafts/delete" => self.handle_crafts_delete(params).await?,
            "crafts/revisions/delete" => self.handle_crafts_revisions_delete(params).await?,
            _ => return Ok(None),
        };
        Ok(Some(out))
    }
}

impl CspWriteHandler {
    async fn handle_stores_create(&self, params: &Map<String, Value>) -> Result<Value, RpcError> {
        reject_unknown_keys(params, &["store_uri", "metadata", "audience"], "")?;
        let raw_store = req_string(params, "store_uri", "/store_uri")?;
        let store_uri = self.adapter.canonicalize_store_uri(raw_store)?;

        let meta_fields = parse_store_metadata_input(params, &store_uri)?;
        let audience = parse_store_audience_input(params)?;

        let created = self
            .adapter
            .create_store(CreateStoreInput {
                store_uri,
                metadata_fields: meta_fields,
                audience,
            })
            .await?;

        let mut store_out = Map::new();
        store_out.insert("uri".into(), Value::String(created.store_uri.as_str().to_string()));
        store_out.insert("metadata_digest".into(), Value::String(created.metadata_digest));
        store_out.insert(
            "audience".into(),
            serde_json::to_value(&created.audience)
                .map_err(|e| RpcError::internal_with_log(e.to_string()))?,
        );
        if let Some(url) = created.browser_url {
            store_out.insert("browser_url".into(), Value::String(url));
        }
        Ok(json!({ "store": Value::Object(store_out) }))
    }

    async fn handle_stores_update(&self, params: &Map<String, Value>) -> Result<Value, RpcError> {
        reject_unknown_keys(
            params,
            &["store_uri", "metadata", "expected_metadata_digest"],
            "",
        )?;
        let raw_store = req_string(params, "store_uri", "/store_uri")?;
        let store_uri = self.adapter.canonicalize_store_uri(raw_store)?;

        let meta_fields = parse_store_metadata_input(params, &store_uri)?;
        let expected_digest =
            req_string(params, "expected_metadata_digest", "/expected_metadata_digest")?;
        check_digest(expected_digest).map_err(|_| {
            RpcError::invalid_params(
                ErrorReason::InvalidDigest,
                Some("/expected_metadata_digest"),
            )
        })?;

        let new_digest = self
            .adapter
            .update_store(UpdateStoreInput {
                store_uri,
                metadata_fields: meta_fields,
                expected_metadata_digest: expected_digest.to_string(),
            })
            .await?;

        Ok(json!({
            "store": {
                "metadata_digest": new_digest
            }
        }))
    }

    async fn handle_crafts_publish(&self, params: &Map<String, Value>) -> Result<Value, RpcError> {
        reject_unknown_keys(
            params,
            &[
                "craft_uri",
                "revision",
                "expected_revision_digest",
                "source_craft_uri",
            ],
            "",
        )?;
        let (store_uri, craft_id) = self.parse_unpinned_craft_uri(params)?;
        let (document, assets) = parse_revision_input(params)?;
        let expected_revision_digest = parse_opt_digest(
            params,
            "expected_revision_digest",
            "/expected_revision_digest",
        )?;
        let source_craft_uri = parse_opt_source_craft_uri(params, &store_uri, &craft_id)?;

        let published = self
            .adapter
            .publish_craft(PublishCraftInput {
                store_uri,
                craft_id,
                document,
                assets,
                expected_revision_digest,
                source_craft_uri,
            })
            .await?;

        craft_publication_response(published.index, published.browser_url)
    }

    async fn handle_crafts_update(&self, params: &Map<String, Value>) -> Result<Value, RpcError> {
        reject_unknown_keys(
            params,
            &[
                "craft_uri",
                "revision",
                "expected_index_digest",
                "expected_revision_digest",
                "source_craft_uri",
            ],
            "",
        )?;
        let (store_uri, craft_id) = self.parse_unpinned_craft_uri(params)?;
        let (document, assets) = parse_revision_input(params)?;
        let expected_index_digest =
            req_digest(params, "expected_index_digest", "/expected_index_digest")?;
        let expected_revision_digest = parse_opt_digest(
            params,
            "expected_revision_digest",
            "/expected_revision_digest",
        )?;
        let source_craft_uri = parse_opt_source_craft_uri(params, &store_uri, &craft_id)?;

        let updated = self
            .adapter
            .update_craft(UpdateCraftInput {
                store_uri,
                craft_id,
                document,
                assets,
                expected_revision_digest,
                source_craft_uri,
                expected_index_digest,
            })
            .await?;

        craft_publication_response(updated.index, updated.browser_url)
    }

    async fn handle_crafts_deprecate(&self, params: &Map<String, Value>) -> Result<Value, RpcError> {
        reject_unknown_keys(
            params,
            &["craft_uri", "expected_index_digest", "reason", "replaced_by"],
            "",
        )?;
        let (store_uri, craft_id) = self.parse_unpinned_craft_uri(params)?;
        let expected_index_digest =
            req_digest(params, "expected_index_digest", "/expected_index_digest")?;
        let reason = req_reason(params, "reason", "/reason")?;
        let replaced_by = parse_replaced_by(params, &store_uri, &craft_id, None)?;

        let mutated = self
            .adapter
            .deprecate_craft(DeprecateInput {
                store_uri,
                craft_id,
                deprecate: true,
                reason,
                replaced_by,
                expected_index_digest,
            })
            .await?;

        craft_mutation_response(mutated.index)
    }

    async fn handle_crafts_undeprecate(
        &self,
        params: &Map<String, Value>,
    ) -> Result<Value, RpcError> {
        reject_unknown_keys(params, &["craft_uri", "expected_index_digest", "reason"], "")?;
        let (store_uri, craft_id) = self.parse_unpinned_craft_uri(params)?;
        let expected_index_digest =
            req_digest(params, "expected_index_digest", "/expected_index_digest")?;
        let reason = req_reason(params, "reason", "/reason")?;

        let mutated = self
            .adapter
            .deprecate_craft(DeprecateInput {
                store_uri,
                craft_id,
                deprecate: false,
                reason,
                replaced_by: Vec::new(),
                expected_index_digest,
            })
            .await?;

        craft_mutation_response(mutated.index)
    }

    async fn handle_crafts_revoke(&self, params: &Map<String, Value>) -> Result<Value, RpcError> {
        reject_unknown_keys(
            params,
            &["craft_uri", "expected_index_digest", "reason", "replaced_by"],
            "",
        )?;
        let (store_uri, craft_id, revision_digest) = self.parse_pinned_craft_uri(params)?;
        let expected_index_digest =
            req_digest(params, "expected_index_digest", "/expected_index_digest")?;
        let reason = req_reason(params, "reason", "/reason")?;
        let replaced_by =
            parse_replaced_by(params, &store_uri, &craft_id, Some(&revision_digest))?;

        let mutated = self
            .adapter
            .revoke_revision(RevokeInput {
                store_uri,
                craft_id,
                revision_digest,
                revoke: true,
                reason,
                replaced_by,
                expected_index_digest,
            })
            .await?;

        craft_mutation_response(mutated.index)
    }

    async fn handle_crafts_unrevoke(&self, params: &Map<String, Value>) -> Result<Value, RpcError> {
        reject_unknown_keys(params, &["craft_uri", "expected_index_digest", "reason"], "")?;
        let (store_uri, craft_id, revision_digest) = self.parse_pinned_craft_uri(params)?;
        let expected_index_digest =
            req_digest(params, "expected_index_digest", "/expected_index_digest")?;
        let reason = req_reason(params, "reason", "/reason")?;

        let mutated = self
            .adapter
            .revoke_revision(RevokeInput {
                store_uri,
                craft_id,
                revision_digest,
                revoke: false,
                reason,
                replaced_by: Vec::new(),
                expected_index_digest,
            })
            .await?;

        craft_mutation_response(mutated.index)
    }

    async fn handle_crafts_delete(&self, params: &Map<String, Value>) -> Result<Value, RpcError> {
        reject_unknown_keys(params, &["craft_uri", "expected_index_digest", "reason"], "")?;
        let (store_uri, craft_id) = self.parse_unpinned_craft_uri(params)?;
        let expected_index_digest =
            req_digest(params, "expected_index_digest", "/expected_index_digest")?;
        let reason = opt_reason(params, "reason", "/reason")?;

        let tombstone = self
            .adapter
            .delete_craft(DeleteCraftInput {
                store_uri,
                craft_id,
                reason,
                expected_index_digest,
            })
            .await?;

        Ok(json!({
            "craft": {
                "tombstone": tombstone.raw_value
            }
        }))
    }

    async fn handle_crafts_revisions_delete(
        &self,
        params: &Map<String, Value>,
    ) -> Result<Value, RpcError> {
        reject_unknown_keys(params, &["craft_uri", "expected_index_digest", "reason"], "")?;
        let (store_uri, craft_id, revision_digest) = self.parse_pinned_craft_uri(params)?;
        let expected_index_digest =
            req_digest(params, "expected_index_digest", "/expected_index_digest")?;
        let reason = opt_reason(params, "reason", "/reason")?;

        let mutated = self
            .adapter
            .delete_revision(DeleteRevisionInput {
                store_uri,
                craft_id,
                revision_digest,
                reason,
                expected_index_digest,
            })
            .await?;

        craft_mutation_response(mutated.index)
    }

    fn parse_unpinned_craft_uri(
        &self,
        params: &Map<String, Value>,
    ) -> Result<(StoreUri, String), RpcError> {
        let raw_craft = req_string(params, "craft_uri", "/craft_uri")?;
        let parsed = CraftUri::parse(raw_craft).map_err(|_| {
            RpcError::invalid_params(ErrorReason::InvalidCraftUri, Some("/craft_uri"))
        })?;
        let store_uri = match self.adapter.canonicalize_store_uri(parsed.store.as_str()) {
            Ok(s) => s,
            Err(e) => return Err(e.with_parameter("/craft_uri")),
        };
        if parsed.digest.is_some() {
            return Err(RpcError::invalid_params(
                ErrorReason::RevisionNotAllowed,
                Some("/craft_uri"),
            ));
        }
        Ok((store_uri, parsed.id))
    }

    fn parse_pinned_craft_uri(
        &self,
        params: &Map<String, Value>,
    ) -> Result<(StoreUri, String, String), RpcError> {
        let raw_craft = req_string(params, "craft_uri", "/craft_uri")?;
        let parsed = CraftUri::parse(raw_craft).map_err(|_| {
            RpcError::invalid_params(ErrorReason::InvalidCraftUri, Some("/craft_uri"))
        })?;
        let store_uri = match self.adapter.canonicalize_store_uri(parsed.store.as_str()) {
            Ok(s) => s,
            Err(e) => return Err(e.with_parameter("/craft_uri")),
        };
        let Some(digest) = parsed.digest else {
            return Err(RpcError::invalid_params_with_resource(
                ErrorReason::CraftUriRevisionRequired,
                ResourceKind::Revision,
                Some("/craft_uri"),
            ));
        };
        Ok((store_uri, parsed.id, digest))
    }
}

fn parse_store_metadata_input(
    params: &Map<String, Value>,
    store_uri: &StoreUri,
) -> Result<Map<String, Value>, RpcError> {
    let Some(meta_val) = params.get("metadata") else {
        return Err(RpcError::invalid_params(
            ErrorReason::Required,
            Some("/metadata"),
        ));
    };
    let meta_obj = meta_val.as_object().ok_or_else(|| {
        RpcError::invalid_params(ErrorReason::ExpectedObject, Some("/metadata"))
    })?;
    reject_unknown_keys(
        meta_obj,
        &["name", "description", "guidelines", "tags", "curator"],
        "/metadata",
    )?;
    for req in ["name", "description", "guidelines", "tags", "curator"] {
        if !meta_obj.contains_key(req) {
            return Err(RpcError::invalid_params(
                ErrorReason::Required,
                Some(&format!("/metadata/{req}")),
            ));
        }
    }
    if !meta_obj["name"].is_string() {
        return Err(RpcError::invalid_params(
            ErrorReason::ExpectedString,
            Some("/metadata/name"),
        ));
    }
    if !meta_obj["description"].is_string() {
        return Err(RpcError::invalid_params(
            ErrorReason::ExpectedString,
            Some("/metadata/description"),
        ));
    }
    if !meta_obj["guidelines"].is_string() {
        return Err(RpcError::invalid_params(
            ErrorReason::ExpectedString,
            Some("/metadata/guidelines"),
        ));
    }
    let tags_arr = meta_obj["tags"].as_array().ok_or_else(|| {
        RpcError::invalid_params(ErrorReason::ExpectedArray, Some("/metadata/tags"))
    })?;
    for (idx, t) in tags_arr.iter().enumerate() {
        if !t.is_string() {
            return Err(RpcError::invalid_params(
                ErrorReason::ExpectedString,
                Some(&format!("/metadata/tags/{idx}")),
            ));
        }
    }
    let curator_obj = meta_obj["curator"].as_object().ok_or_else(|| {
        RpcError::invalid_params(ErrorReason::ExpectedObject, Some("/metadata/curator"))
    })?;
    reject_unknown_keys(
        curator_obj,
        &["uri", "name", "email", "url"],
        "/metadata/curator",
    )?;
    let _ = req_string(curator_obj, "uri", "/metadata/curator/uri")?;
    for opt in ["name", "email", "url"] {
        if let Some(v) = curator_obj.get(opt)
            && !v.is_string()
        {
            return Err(RpcError::invalid_params(
                ErrorReason::ExpectedString,
                Some(&format!("/metadata/curator/{opt}")),
            ));
        }
    }

    let mut full = meta_obj.clone();
    full.insert("csp_spec".into(), Value::String(CSP_SPEC_VERSION.to_string()));
    full.insert("uri".into(), Value::String(store_uri.as_str().to_string()));
    let full_bytes = serde_json::to_vec(&Value::Object(full.clone()))
        .map_err(|e| RpcError::internal_with_log(e.to_string()))?;
    parse_and_validate_store_metadata(&full_bytes, Some(store_uri)).map_err(|e| {
        RpcError::invalid_submission(ErrorReason::InvalidData, ResourceKind::Store, None, e)
    })?;
    Ok(meta_obj.clone())
}

fn parse_store_audience_input(params: &Map<String, Value>) -> Result<Audience, RpcError> {
    let Some(aud_val) = params.get("audience") else {
        return Err(RpcError::invalid_params(
            ErrorReason::Required,
            Some("/audience"),
        ));
    };
    let aud_obj = aud_val.as_object().ok_or_else(|| {
        RpcError::invalid_params(ErrorReason::ExpectedObject, Some("/audience"))
    })?;
    reject_unknown_keys(aud_obj, &["scope"], "/audience")?;
    let scope_str = req_string(aud_obj, "scope", "/audience/scope")?;
    let scope = match scope_str {
        "personal" => AudienceScope::Personal,
        "shared" => AudienceScope::Shared,
        "organization" => AudienceScope::Organization,
        "public" => AudienceScope::Public,
        _ => {
            return Err(RpcError::invalid_params(
                ErrorReason::InvalidChoice,
                Some("/audience/scope"),
            ));
        }
    };
    Ok(Audience { scope })
}

fn parse_revision_input(
    params: &Map<String, Value>,
) -> Result<(String, Vec<SubmittedAsset>), RpcError> {
    let Some(rev_val) = params.get("revision") else {
        return Err(RpcError::invalid_params(
            ErrorReason::Required,
            Some("/revision"),
        ));
    };
    let rev_obj = rev_val.as_object().ok_or_else(|| {
        RpcError::invalid_params(ErrorReason::ExpectedObject, Some("/revision"))
    })?;
    reject_unknown_keys(rev_obj, &["document", "assets"], "/revision")?;

    let document = req_string_raw(rev_obj, "document", "/revision/document")?;
    if document.is_empty() {
        return Err(RpcError::invalid_params(
            ErrorReason::OutOfRange,
            Some("/revision/document"),
        ));
    }

    let mut assets = Vec::new();
    if let Some(assets_val) = rev_obj.get("assets") {
        let assets_obj = assets_val.as_object().ok_or_else(|| {
            RpcError::invalid_params(ErrorReason::ExpectedObject, Some("/revision/assets"))
        })?;
        if assets_obj.is_empty() {
            return Err(RpcError::invalid_params(
                ErrorReason::OutOfRange,
                Some("/revision/assets"),
            ));
        }
        let mut raw_paths: Vec<&str> = Vec::with_capacity(assets_obj.len() + 1);
        raw_paths.push(CRAFT_DOCUMENT_FILENAME);
        for path in assets_obj.keys() {
            if path == CRAFT_DOCUMENT_FILENAME || path == CRAFT_MANIFEST_FILENAME {
                return Err(RpcError::invalid_params(
                    ErrorReason::InvalidFilePaths,
                    Some("/revision/assets"),
                ));
            }
            if check_file_path(path).is_err() {
                return Err(RpcError::invalid_params(
                    ErrorReason::InvalidFilePaths,
                    Some("/revision/assets"),
                ));
            }
            raw_paths.push(path.as_str());
        }
        if check_paths(raw_paths).is_err() {
            return Err(RpcError::invalid_params(
                ErrorReason::InvalidFilePaths,
                Some("/revision/assets"),
            ));
        }

        for (path, entry_val) in assets_obj {
            let entry_obj = entry_val.as_object().ok_or_else(|| {
                RpcError::invalid_params(ErrorReason::ExpectedObject, Some("/revision/assets"))
            })?;
            for k in entry_obj.keys() {
                if !matches!(k.as_str(), "text" | "base64" | "media_type" | "executable") {
                    return Err(RpcError::invalid_params(
                        ErrorReason::UnknownParameter,
                        Some("/revision/assets"),
                    ));
                }
            }
            let has_text = entry_obj.contains_key("text");
            let has_b64 = entry_obj.contains_key("base64");
            if has_text == has_b64 {
                return Err(RpcError::invalid_params(
                    if has_text {
                        ErrorReason::InvalidValue
                    } else {
                        ErrorReason::ContentEncodingRequired
                    },
                    Some("/revision/assets"),
                ));
            }
            let content = if has_text {
                let s = entry_obj["text"].as_str().ok_or_else(|| {
                    RpcError::invalid_params(ErrorReason::ExpectedString, Some("/revision/assets"))
                })?;
                s.as_bytes().to_vec()
            } else {
                let s = entry_obj["base64"].as_str().ok_or_else(|| {
                    RpcError::invalid_params(ErrorReason::ExpectedString, Some("/revision/assets"))
                })?;
                BASE64_STANDARD.decode(s.as_bytes()).map_err(|_| {
                    RpcError::invalid_params(ErrorReason::InvalidBase64, Some("/revision/assets"))
                })?
            };
            let media_type = match entry_obj.get("media_type") {
                None => "application/octet-stream".to_string(),
                Some(v) => {
                    let mt = v.as_str().ok_or_else(|| {
                        RpcError::invalid_params(
                            ErrorReason::ExpectedString,
                            Some("/revision/assets"),
                        )
                    })?;
                    check_media_type(mt).map_err(|_| {
                        RpcError::invalid_params(
                            ErrorReason::InvalidValue,
                            Some("/revision/assets"),
                        )
                    })?;
                    mt.to_string()
                }
            };
            let executable = match entry_obj.get("executable") {
                None => false,
                Some(v) => v.as_bool().ok_or_else(|| {
                    RpcError::invalid_params(ErrorReason::ExpectedBoolean, Some("/revision/assets"))
                })?,
            };
            assets.push(SubmittedAsset {
                path: path.clone(),
                content,
                media_type,
                executable,
            });
        }
    }
    Ok((document.to_string(), assets))
}

fn req_digest(
    params: &Map<String, Value>,
    field: &str,
    pointer: &str,
) -> Result<String, RpcError> {
    let raw = req_string(params, field, pointer)?;
    check_digest(raw)
        .map_err(|_| RpcError::invalid_params(ErrorReason::InvalidDigest, Some(pointer)))?;
    Ok(raw.to_string())
}

fn parse_opt_digest(
    params: &Map<String, Value>,
    field: &str,
    pointer: &str,
) -> Result<Option<String>, RpcError> {
    let Some(raw) = opt_string(params, field, pointer)? else {
        return Ok(None);
    };
    check_digest(raw)
        .map_err(|_| RpcError::invalid_params(ErrorReason::InvalidDigest, Some(pointer)))?;
    Ok(Some(raw.to_string()))
}

fn parse_opt_source_craft_uri(
    params: &Map<String, Value>,
    dest_store: &StoreUri,
    craft_id: &str,
) -> Result<Option<String>, RpcError> {
    let Some(raw) = opt_string(params, "source_craft_uri", "/source_craft_uri")? else {
        return Ok(None);
    };
    let parsed = CraftUri::parse(raw).map_err(|_| {
        RpcError::invalid_params(ErrorReason::InvalidCraftUri, Some("/source_craft_uri"))
    })?;
    if parsed.digest.is_none() {
        return Err(RpcError::invalid_params(
            ErrorReason::SourceRevisionRequired,
            Some("/source_craft_uri"),
        ));
    }
    if parsed.id != craft_id {
        return Err(RpcError::invalid_params(
            ErrorReason::SourceIdentityMismatch,
            Some("/source_craft_uri"),
        ));
    }
    if parsed.store.exact_identity() == dest_store.exact_identity() {
        return Err(RpcError::invalid_params(
            ErrorReason::SourceStoreMismatch,
            Some("/source_craft_uri"),
        ));
    }
    Ok(Some(parsed.to_string()))
}

fn req_reason(
    params: &Map<String, Value>,
    field: &str,
    pointer: &str,
) -> Result<String, RpcError> {
    let raw = req_string(params, field, pointer)?;
    let len = raw.chars().count();
    if !(1..=2048).contains(&len) {
        return Err(RpcError::invalid_params(
            ErrorReason::OutOfRange,
            Some(pointer),
        ));
    }
    Ok(raw.to_string())
}

fn opt_reason(
    params: &Map<String, Value>,
    field: &str,
    pointer: &str,
) -> Result<Option<String>, RpcError> {
    let Some(raw) = opt_string(params, field, pointer)? else {
        return Ok(None);
    };
    let len = raw.chars().count();
    if !(1..=2048).contains(&len) {
        return Err(RpcError::invalid_params(
            ErrorReason::OutOfRange,
            Some(pointer),
        ));
    }
    Ok(Some(raw.to_string()))
}

fn parse_replaced_by(
    params: &Map<String, Value>,
    store_uri: &StoreUri,
    craft_id: &str,
    rev_digest: Option<&str>,
) -> Result<Vec<String>, RpcError> {
    let Some(val) = params.get("replaced_by") else {
        return Ok(Vec::new());
    };
    let arr = val.as_array().ok_or_else(|| {
        RpcError::invalid_params(ErrorReason::ExpectedArray, Some("/replaced_by"))
    })?;
    if arr.is_empty() {
        return Err(RpcError::invalid_params(
            ErrorReason::OutOfRange,
            Some("/replaced_by"),
        ));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(arr.len());
    let store_id = store_uri.exact_identity();
    for (idx, item) in arr.iter().enumerate() {
        let ptr = format!("/replaced_by/{idx}");
        let s = item.as_str().ok_or_else(|| {
            RpcError::invalid_params(ErrorReason::ExpectedString, Some(&ptr))
        })?;
        let parsed = CraftUri::parse(s)
            .map_err(|_| RpcError::invalid_params(ErrorReason::InvalidCraftUri, Some(&ptr)))?;
        if parsed.id == craft_id
            && parsed.store.exact_identity() == store_id
            && (rev_digest.is_none() || parsed.digest.as_deref() == rev_digest)
        {
            return Err(RpcError::invalid_params(
                ErrorReason::InvalidValue,
                Some(&ptr),
            ));
        }
        if !seen.insert(s.to_string()) {
            return Err(RpcError::invalid_params(
                ErrorReason::InvalidValue,
                Some("/replaced_by"),
            ));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn craft_publication_response(
    index: crate::csp::model::CraftIndex,
    browser_url: Option<String>,
) -> Result<Value, RpcError> {
    let digest = index.index_digest().map_err(|e| {
        RpcError::invalid_stored_data(ErrorReason::InvalidData, ResourceKind::CraftIndex, None, e)
    })?;
    let mut craft = Map::new();
    craft.insert("index".into(), index.raw_value);
    craft.insert("index_digest".into(), Value::String(digest));
    if let Some(url) = browser_url {
        craft.insert("browser_url".into(), Value::String(url));
    }
    Ok(json!({ "craft": Value::Object(craft) }))
}

fn craft_mutation_response(index: crate::csp::model::CraftIndex) -> Result<Value, RpcError> {
    let digest = index.index_digest().map_err(|e| {
        RpcError::invalid_stored_data(ErrorReason::InvalidData, ResourceKind::CraftIndex, None, e)
    })?;
    Ok(json!({
        "craft": {
            "index": index.raw_value,
            "index_digest": digest
        }
    }))
}

/// Shared publication verifier used by both `MemorySpaceAdapter` and `AtProtoSpaceAdapter`:
/// verifies canonical CRAFT.md encoding, metadata identity, publication boundary sanitization
/// against destination `audience`, `craft_metadata_published` schema, deterministic manifest digest,
/// and `expected_revision_digest`.
pub fn prepare_published_revision(
    craft_id: &str,
    document: &str,
    assets: &[SubmittedAsset],
    expected_revision_digest: Option<&str>,
    audience: Option<&Audience>,
) -> Result<StoredRevision, RpcError> {
    check_craft_id(craft_id).map_err(|_| {
        RpcError::invalid_params(ErrorReason::InvalidCraftUri, Some("/craft_uri"))
    })?;

    let doc_bytes = document.as_bytes();
    let (header, _, _) = split_craft_document(doc_bytes).map_err(|e| {
        RpcError::invalid_submission(
            ErrorReason::InvalidDocument,
            ResourceKind::CraftMetadata,
            Some(CRAFT_DOCUMENT_FILENAME.to_string()),
            e,
        )
    })?;

    let yaml_obj = parse_strict_yaml_object(header, MAX_METADATA_BYTES).map_err(|e| {
        RpcError::invalid_submission(
            ErrorReason::InvalidData,
            ResourceKind::CraftMetadata,
            Some(CRAFT_DOCUMENT_FILENAME.to_string()),
            e,
        )
    })?;
    if let Some(spec) = yaml_obj.get("csp_spec").and_then(Value::as_str)
        && spec != CSP_SPEC_VERSION
    {
        return Err(RpcError::unsupported_spec(ResourceKind::CraftMetadata));
    }

    check_canonical_craft_document_bytes(doc_bytes).map_err(|e| {
        RpcError::invalid_submission(
            ErrorReason::InvalidData,
            ResourceKind::CraftMetadata,
            Some(CRAFT_DOCUMENT_FILENAME.to_string()),
            e,
        )
    })?;

    let (meta, _) = parse_craft_document(doc_bytes, false).map_err(|e| {
        RpcError::invalid_submission(
            ErrorReason::InvalidData,
            ResourceKind::CraftMetadata,
            Some(CRAFT_DOCUMENT_FILENAME.to_string()),
            e,
        )
    })?;
    if meta.id != craft_id {
        return Err(RpcError::invalid_submission(
            ErrorReason::MembershipMismatch,
            ResourceKind::CraftMetadata,
            Some(CRAFT_DOCUMENT_FILENAME.to_string()),
            format!("CRAFT.md id {} != CraftUri id {craft_id}", meta.id),
        ));
    }

    // Check explicit publication boundary sanitization before schema check so `local_data` and
    // `audience_mismatch` surface with exact CSP reason codes.
    let mut rev_inputs = Vec::with_capacity(assets.len() + 1);
    rev_inputs.push(RevisionInput {
        path: CRAFT_DOCUMENT_FILENAME.to_string(),
        content: doc_bytes.to_vec(),
        executable: false,
    });
    for a in assets {
        let filename = a.path.rsplit('/').next().unwrap_or(&a.path);
        if filename == "preferences.yml" {
            return Err(RpcError::invalid_submission(
                ErrorReason::LocalData,
                ResourceKind::File,
                Some(a.path.clone()),
                "resolved preferences file must not be published",
            ));
        }
        rev_inputs.push(RevisionInput {
            path: a.path.clone(),
            content: a.content.clone(),
            executable: a.executable,
        });
    }
    if meta
        .document
        .get("effort")
        .and_then(|v| v.as_object())
        .is_some_and(|e| e.contains_key("sources"))
    {
        return Err(RpcError::invalid_submission(
            ErrorReason::LocalData,
            ResourceKind::CraftMetadata,
            Some(CRAFT_DOCUMENT_FILENAME.to_string()),
            "local measurement effort.sources must not be published",
        ));
    }

    let reaches = |entry: &Map<String, Value>| -> bool {
        let Some(allowed_scope) = entry
            .get("allowed_audience")
            .and_then(|v| v.as_object())
            .and_then(|a| a.get("scope"))
            .and_then(|s| s.as_str())
        else {
            return false;
        };
        if allowed_scope == "public" {
            return true;
        }
        match audience.map(|a| a.scope) {
            Some(AudienceScope::Personal) => true,
            Some(AudienceScope::Shared) => allowed_scope == "shared",
            Some(AudienceScope::Organization) => allowed_scope == "organization",
            Some(AudienceScope::Public) | None => false,
        }
    };

    if let Some(ev_arr) = meta.document.get("evidence").and_then(|v| v.as_array()) {
        for (i, item) in ev_arr.iter().enumerate() {
            let Some(obj) = item.as_object() else {
                return Err(RpcError::invalid_submission(
                    ErrorReason::InvalidData,
                    ResourceKind::CraftMetadata,
                    Some(CRAFT_DOCUMENT_FILENAME.to_string()),
                    format!("evidence[{i}] must be object"),
                ));
            };
            if !reaches(obj) {
                return Err(RpcError::invalid_submission(
                    ErrorReason::AudienceMismatch,
                    ResourceKind::CraftMetadata,
                    Some(CRAFT_DOCUMENT_FILENAME.to_string()),
                    format!("evidence[{i}].allowed_audience blocks destination audience"),
                ));
            }
        }
    }
    if let Some(exts) = meta.document.get("extensions").and_then(|v| v.as_object()) {
        for (k, item) in exts {
            let Some(obj) = item.as_object() else {
                return Err(RpcError::invalid_submission(
                    ErrorReason::InvalidData,
                    ResourceKind::CraftMetadata,
                    Some(CRAFT_DOCUMENT_FILENAME.to_string()),
                    format!("extensions.{k} must be object"),
                ));
            };
            if !reaches(obj) {
                return Err(RpcError::invalid_submission(
                    ErrorReason::AudienceMismatch,
                    ResourceKind::CraftMetadata,
                    Some(CRAFT_DOCUMENT_FILENAME.to_string()),
                    format!("extensions.{k}.allowed_audience blocks destination audience"),
                ));
            }
        }
    }

    validate_metadata_object(&meta.document, true).map_err(|e| {
        RpcError::invalid_submission(
            ErrorReason::InvalidData,
            ResourceKind::CraftMetadata,
            Some(CRAFT_DOCUMENT_FILENAME.to_string()),
            e,
        )
    })?;

    let revision = build_revision_from_submission(document, assets).map_err(|e| {
        RpcError::invalid_submission(
            ErrorReason::InvalidData,
            ResourceKind::Revision,
            None,
            e,
        )
    })?;

    if let Some(expected) = expected_revision_digest
        && revision.digest != expected
    {
        return Err(RpcError::invalid_submission(
            ErrorReason::ManifestDigestMismatch,
            ResourceKind::CraftManifest,
            Some(CRAFT_MANIFEST_FILENAME.to_string()),
            format!(
                "expected revision digest {expected}, computed {}",
                revision.digest
            ),
        ));
    }

    Ok(revision)
}
