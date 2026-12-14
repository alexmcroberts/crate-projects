//! CSP 0.19.0 integrity, semantic, history, and publication boundary verification.

use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{Map, Value};
use sha2::{Digest as Sha2Digest, Sha256};

use super::canonical::{
    RevisionInput, check_preference_acquire_plain_text, check_preference_tokens,
    encode_canonical_craft_document, parse_strict_json_object, parse_strict_yaml_object,
    split_craft_document, to_canonical_json_bytes,
};
use super::model::{
    Audience, AudienceScope, CatalogSummary, CraftIndex, CraftManifest, CraftMetadata,
    CraftTombstone, DeletionRecord, FileRecord, LifecycleEvent, RevisionPublication, StoreCurator,
    StoreMetadata, StoredIndex,
};
use super::schemas::validate_schema;
use super::uri::{
    CraftUri, StoreUri, check_craft_id, check_datetime, check_description, check_digest,
    check_extension, check_file_path, check_manifest_profile_paths, check_media_type, check_name,
    check_paths, check_tag, check_user_uri,
};
use super::{
    CRAFT_DOCUMENT_FILENAME, CRAFT_MANIFEST_FILENAME, CSP_SPEC_VERSION, MAX_DOCUMENT_BYTES,
    MAX_EXTENSION_VALUE_BYTES, MAX_EXTENSIONS_BYTES, MAX_FILE_BYTES, MAX_MANIFEST_BYTES,
    MAX_METADATA_BYTES, MAX_REVISION_BYTES,
};

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

const KNOWN_STANDARD_ENV_STRINGS: &[&str] = &[
    "csp.client.name",
    "csp.client.version",
    "csp.agent_host.name",
    "csp.agent_host.version",
    "gen_ai.agent.name",
    "gen_ai.agent.version",
    "gen_ai.provider.name",
    "gen_ai.response.model",
    "gen_ai.request.reasoning.level",
    "os.type",
    "os.version",
    "host.arch",
    "process.runtime.name",
    "process.runtime.version",
];

fn validate_no_declared_nulls(obj: &Map<String, Value>, declared: &[&str], context: &str) -> Result<(), String> {
    for &key in declared {
        if matches!(obj.get(key), Some(Value::Null)) {
            return Err(format!("{context}: optional field '{key}' must be omitted rather than null"));
        }
    }
    Ok(())
}

fn validate_environment(env: &Map<String, Value>, require_provenance_client: bool) -> Result<(), String> {
    if env.is_empty() {
        return Err("environment must be a non-empty object".to_string());
    }
    let all_empty = env.values().all(|v| match v {
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        _ => false,
    });
    if all_empty {
        return Err("environment must have at least one non-empty attribute".to_string());
    }
    static ENV_KEY_RE: OnceLock<Regex> = OnceLock::new();
    let key_re = ENV_KEY_RE.get_or_init(|| Regex::new(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$").unwrap());

    for (key, val) in env {
        if !key_re.is_match(key) {
            return Err(format!("invalid environment key: {key}"));
        }
        if key.starts_with("csp.") && !KNOWN_STANDARD_ENV_STRINGS.contains(&key.as_str()) {
            return Err(format!("unknown CSP environment attribute: {key}"));
        }
        if KNOWN_STANDARD_ENV_STRINGS.contains(&key.as_str()) && !val.is_string() {
            return Err(format!("standard environment attribute {key} must be a string"));
        }
        match val {
            Value::String(_) | Value::Bool(_) => {}
            Value::Number(n) => {
                if n.as_f64().is_none_or(|f| !f.is_finite()) {
                    return Err("environment numbers must be finite".to_string());
                }
            }
            Value::Array(items) => {
                let mut kind_tag: Option<u8> = None;
                for item in items {
                    let tag = match item {
                        Value::String(_) => 1,
                        Value::Bool(_) => 2,
                        Value::Number(n) => {
                            if n.as_f64().is_none_or(|f| !f.is_finite()) {
                                return Err("environment array numbers must be finite".to_string());
                            }
                            3
                        }
                        _ => return Err("environment arrays may only contain scalars".to_string()),
                    };
                    if let Some(prev) = kind_tag
                        && prev != tag
                    {
                        return Err("environment arrays must be homogeneous".to_string());
                    }
                    kind_tag = Some(tag);
                }
            }
            _ => return Err("environment attribute values must be scalars or homogeneous scalar arrays".to_string()),
        }
    }
    if require_provenance_client {
        match env.get("csp.client.name").and_then(|v| v.as_str()) {
            Some(s) if !s.is_empty() => {}
            _ => return Err("provenance environment requires non-empty csp.client.name".to_string()),
        }
        if !env.get("csp.client.version").is_some_and(|v| v.is_string()) {
            return Err("provenance environment requires string csp.client.version".to_string());
        }
    }
    Ok(())
}

fn validate_source_url(raw: &str) -> Result<(), String> {
    if let Some((scheme, rest)) = raw.split_once(':') {
        let lower = scheme.to_ascii_lowercase();
        if (lower == "http" || lower == "https") && !rest.starts_with("//") {
            return Err("HTTP source URLs must have an authority".to_string());
        }
        if lower == "http" || lower == "https" {
            let after_slashes = rest.strip_prefix("//").unwrap_or("");
            let authority = after_slashes.split(['/', '?', '#']).next().unwrap_or("");
            if authority.is_empty() {
                return Err("HTTP source URLs must have a non-empty authority".to_string());
            }
        }
        if (lower == "file" || lower == "csp+file") && let Some(after) = rest.strip_prefix("//") {
            if !after.contains('/') {
                return Err("local file URLs must use an absolute path".to_string());
            }
        } else if (lower == "file" || lower == "csp+file") && !rest.starts_with('/') {
            return Err("local file URLs must use an absolute path".to_string());
        }
    }
    Ok(())
}

fn validate_funding_url(raw: &str) -> Result<(), String> {
    if !raw.starts_with("https://") || raw.len() > 2048 {
        return Err("funding URL must use https:// and <= 2048 chars".to_string());
    }
    let after = &raw["https://".len()..];
    let authority = after.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || raw.chars().any(|c| c.is_whitespace()) {
        return Err("funding URL must not contain credentials or whitespace".to_string());
    }
    Ok(())
}

pub fn validate_metadata_object(
    obj: &Map<String, Value>,
    published: bool,
) -> Result<CraftMetadata, String> {
    let val = Value::Object(obj.clone());
    if obj.get("csp_spec").and_then(|v| v.as_str()) != Some(CSP_SPEC_VERSION) {
        return Err(format!("csp_spec must be '{CSP_SPEC_VERSION}'"));
    }

    let schema_name = if published {
        "craft_metadata_published.schema.json"
    } else {
        "craft_metadata.schema.json"
    };
    validate_schema(schema_name, &val)?;

    validate_no_declared_nulls(
        obj,
        &[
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
        ],
        "metadata",
    )?;

    let id = obj["id"]
        .as_str()
        .ok_or_else(|| "id must be string".to_string())?;
    check_craft_id(id)?;

    let name = obj["name"]
        .as_str()
        .ok_or_else(|| "name must be string".to_string())?;
    check_name(name)?;

    let description = obj["description"]
        .as_str()
        .ok_or_else(|| "description must be string".to_string())?;
    check_description(description)?;

    // kinds
    let kinds_arr = obj["kinds"]
        .as_array()
        .ok_or_else(|| "kinds must be array".to_string())?;
    if kinds_arr.is_empty() {
        return Err("kinds must not be empty".to_string());
    }
    let mut kinds = Vec::with_capacity(kinds_arr.len());
    let mut kinds_seen = HashSet::new();
    for item in kinds_arr {
        let k = item
            .as_str()
            .ok_or_else(|| "kind must be string".to_string())?;
        if !matches!(
            k,
            "insight" | "failure" | "procedure" | "intention" | "note"
        ) {
            check_extension(k)?;
        }
        if !kinds_seen.insert(k) {
            return Err(format!("duplicate kind: {k}"));
        }
        kinds.push(k.to_string());
    }
    if kinds_seen.contains("intention") && kinds.len() != 1 {
        return Err("intention must be the only kind".to_string());
    }

    // applicability_contexts & exclusion_contexts
    let applicability_contexts = if let Some(arr) = obj.get("applicability_contexts") {
        let items = arr
            .as_array()
            .ok_or_else(|| "applicability_contexts must be array".to_string())?;
        if items.is_empty() || items.len() > 32 {
            return Err("applicability_contexts must have 1..=32 items".to_string());
        }
        let mut out = Vec::with_capacity(items.len());
        let mut seen = HashSet::new();
        for item in items {
            let s = item
                .as_str()
                .ok_or_else(|| "context must be string".to_string())?;
            if !seen.insert(s) {
                return Err("duplicate applicability_contexts entry".to_string());
            }
            out.push(s.to_string());
        }
        Some(out)
    } else {
        None
    };

    let exclusion_contexts = if let Some(arr) = obj.get("exclusion_contexts") {
        let items = arr
            .as_array()
            .ok_or_else(|| "exclusion_contexts must be array".to_string())?;
        if items.len() > 32 {
            return Err("exclusion_contexts exceeds 32 items".to_string());
        }
        let mut out = Vec::with_capacity(items.len());
        let mut seen = HashSet::new();
        for item in items {
            let s = item
                .as_str()
                .ok_or_else(|| "context must be string".to_string())?;
            if !seen.insert(s) {
                return Err("duplicate exclusion_contexts entry".to_string());
            }
            out.push(s.to_string());
        }
        Some(out)
    } else {
        None
    };

    // tags
    let tags = if let Some(arr) = obj.get("tags") {
        let items = arr
            .as_array()
            .ok_or_else(|| "tags must be array".to_string())?;
        let mut out = Vec::with_capacity(items.len());
        let mut seen = HashSet::new();
        for item in items {
            let s = item
                .as_str()
                .ok_or_else(|| "tag must be string".to_string())?;
            check_tag(s)?;
            if !seen.insert(s) {
                return Err(format!("duplicate tag: {s}"));
            }
            out.push(s.to_string());
        }
        Some(out)
    } else {
        None
    };

    // provenance
    let prov_arr = obj["provenance"]
        .as_array()
        .ok_or_else(|| "provenance must be array".to_string())?;
    if prov_arr.is_empty() {
        return Err("provenance must not be empty".to_string());
    }
    let mut authors = Vec::new();
    let mut authors_seen = HashSet::new();
    let mut prev_time: Option<&str> = None;
    for (idx, entry_val) in prov_arr.iter().enumerate() {
        let entry = entry_val
            .as_object()
            .ok_or_else(|| "provenance entry must be object".to_string())?;
        validate_no_declared_nulls(entry, &["action", "at", "by", "environment", "parent"], "provenance")?;
        let action = entry["action"]
            .as_str()
            .ok_or_else(|| "provenance.action must be string".to_string())?;
        if idx == 0 && action != "created" {
            return Err("first provenance event must have action 'created'".to_string());
        }
        if idx > 0 && action != "revised" {
            return Err("subsequent provenance events must have action 'revised'".to_string());
        }
        let has_parent = entry.contains_key("parent");
        if (action == "revised") != has_parent {
            return Err("parent digest is required iff action == 'revised'".to_string());
        }
        if let Some(p) = entry.get("parent").and_then(|v| v.as_str()) {
            check_digest(p)?;
        }
        let at = entry["at"]
            .as_str()
            .ok_or_else(|| "provenance.at must be string".to_string())?;
        check_datetime(at)?;
        if let Some(prev) = prev_time
            && at < prev
        {
            return Err("provenance timestamps must be chronological".to_string());
        }
        prev_time = Some(at);

        let by = entry["by"]
            .as_str()
            .ok_or_else(|| "provenance.by must be string".to_string())?;
        check_user_uri(by)?;
        if authors_seen.insert(by.to_string()) {
            authors.push(by.to_string());
        }

        let env = entry["environment"]
            .as_object()
            .ok_or_else(|| "provenance.environment must be object".to_string())?;
        validate_environment(env, true)?;
    }

    // preferences
    let mut preference_keys = Vec::new();
    if let Some(prefs_val) = obj.get("preferences") {
        let prefs = prefs_val
            .as_array()
            .ok_or_else(|| "preferences must be array".to_string())?;
        let mut seen = HashSet::new();
        for p_val in prefs {
            let p = p_val
                .as_object()
                .ok_or_else(|| "preference must be object".to_string())?;
            validate_no_declared_nulls(p, &["key", "acquire"], "preference")?;
            let key = p["key"]
                .as_str()
                .ok_or_else(|| "preference.key must be string".to_string())?;
            let acquire = p["acquire"]
                .as_str()
                .ok_or_else(|| "preference.acquire must be string".to_string())?;
            if !seen.insert(key) {
                return Err(format!("duplicate preference key: {key}"));
            }
            check_preference_acquire_plain_text(acquire)?;
            preference_keys.push(key.to_string());
        }
    }

    // effort
    if let Some(eff_val) = obj.get("effort") {
        let eff = eff_val
            .as_object()
            .ok_or_else(|| "effort must be object".to_string())?;
        validate_no_declared_nulls(
            eff,
            &[
                "model_cost_usd",
                "agent_duration_minutes",
                "human_turn_count",
                "model",
                "model_usage",
                "sources",
            ],
            "effort",
        )?;
        if let Some(sources_val) = eff.get("sources") {
            let sources = sources_val
                .as_array()
                .ok_or_else(|| "effort.sources must be array".to_string())?;
            for s_val in sources {
                let src = s_val
                    .as_object()
                    .ok_or_else(|| "effort.source must be object".to_string())?;
                validate_no_declared_nulls(src, &["reference", "window_start", "window_end"], "effort.source")?;
                let ref_url = src["reference"]
                    .as_str()
                    .ok_or_else(|| "effort.source.reference must be string".to_string())?;
                validate_source_url(ref_url)?;
                let ws = src.get("window_start").and_then(|v| v.as_str());
                let we = src.get("window_end").and_then(|v| v.as_str());
                if let Some(s) = ws {
                    check_datetime(s)?;
                }
                if let Some(e) = we {
                    check_datetime(e)?;
                }
                if let (Some(s), Some(e)) = (ws, we)
                    && e < s
                {
                    return Err("effort source window_end must not precede window_start".to_string());
                }
            }
        }
    }

    // evidence
    if let Some(ev_val) = obj.get("evidence") {
        let evs = ev_val
            .as_array()
            .ok_or_else(|| "evidence must be array".to_string())?;
        for e_val in evs {
            let ev = e_val
                .as_object()
                .ok_or_else(|| "evidence item must be object".to_string())?;
            validate_no_declared_nulls(
                ev,
                &[
                    "summary",
                    "kind",
                    "at",
                    "by",
                    "references",
                    "environment",
                    "result",
                    "allowed_audience",
                ],
                "evidence",
            )?;
            if let Some(at) = ev.get("at").and_then(|v| v.as_str()) {
                check_datetime(at)?;
            }
            if let Some(by) = ev.get("by").and_then(|v| v.as_str()) {
                check_user_uri(by)?;
            }
            if let Some(env) = ev.get("environment").and_then(|v| v.as_object()) {
                validate_environment(env, false)?;
            }
            let kind = ev.get("kind").and_then(|v| v.as_str());
            if let Some(refs) = ev.get("references").and_then(|v| v.as_array()) {
                for r_val in refs {
                    let r = r_val
                        .as_object()
                        .ok_or_else(|| "evidence reference must be object".to_string())?;
                    validate_no_declared_nulls(r, &["type", "value"], "evidence.reference")?;
                    let r_type = r["type"]
                        .as_str()
                        .ok_or_else(|| "evidence.reference.type must be string".to_string())?;
                    let r_val_str = r["value"]
                        .as_str()
                        .ok_or_else(|| "evidence.reference.value must be string".to_string())?;
                    if kind == Some("agent_session") && r_type != "url" {
                        return Err("agent_session evidence references must use URLs".to_string());
                    }
                    if r_type == "url" {
                        validate_source_url(r_val_str)?;
                        let scheme = r_val_str
                            .split_once(':')
                            .map(|(s, _)| s.to_ascii_lowercase())
                            .unwrap_or_default();
                        if (scheme == "file" || scheme == "csp+file")
                            && ev.contains_key("allowed_audience")
                        {
                            return Err("file URL evidence must remain local (no allowed_audience)".to_string());
                        }
                    } else if r_type == "file" {
                        check_file_path(r_val_str)?;
                        if !r_val_str.contains('/') {
                            return Err("Craft evidence file reference must name an asset in a folder".to_string());
                        }
                    }
                }
            }
        }
    }

    // funding
    if let Some(funding_val) = obj.get("funding") {
        let links = funding_val
            .as_array()
            .ok_or_else(|| "funding must be array".to_string())?;
        for l_val in links {
            let link = l_val
                .as_object()
                .ok_or_else(|| "funding entry must be object".to_string())?;
            let url = link["url"]
                .as_str()
                .ok_or_else(|| "funding url must be string".to_string())?;
            validate_funding_url(url)?;
        }
    }

    // related_crafts
    if let Some(rel_val) = obj.get("related_crafts") {
        let rels = rel_val
            .as_array()
            .ok_or_else(|| "related_crafts must be array".to_string())?;
        for r_val in rels {
            let r = r_val
                .as_object()
                .ok_or_else(|| "related_crafts entry must be object".to_string())?;
            let uri_str = r["uri"]
                .as_str()
                .ok_or_else(|| "related_crafts.uri must be string".to_string())?;
            CraftUri::parse(uri_str)?;
        }
    }

    // extensions
    if let Some(ext_val) = obj.get("extensions") {
        let exts = ext_val
            .as_object()
            .ok_or_else(|| "extensions must be object".to_string())?;
        let mut total_bytes = 0usize;
        for (k, v_val) in exts {
            check_extension(k)?;
            let ext_obj = v_val
                .as_object()
                .ok_or_else(|| "extension entry must be object".to_string())?;
            validate_no_declared_nulls(ext_obj, &["allowed_audience", "value"], "extension")?;
            let val_str = ext_obj["value"]
                .as_str()
                .ok_or_else(|| "extension.value must be string".to_string())?;
            if val_str.is_empty() || val_str.len() > MAX_EXTENSION_VALUE_BYTES {
                return Err(format!(
                    "extension value must be 1..={MAX_EXTENSION_VALUE_BYTES} UTF-8 bytes"
                ));
            }
            total_bytes += k.len() + val_str.len();
        }
        if total_bytes > MAX_EXTENSIONS_BYTES {
            return Err(format!(
                "extensions total bytes exceed {MAX_EXTENSIONS_BYTES}"
            ));
        }
    }

    let unknown_fields: Vec<String> = obj
        .keys()
        .filter(|k| !CraftMetadata::KNOWN_TOP_LEVEL_KEYS.contains(&k.as_str()))
        .cloned()
        .collect();

    Ok(CraftMetadata {
        id: id.to_string(),
        name: name.to_string(),
        description: description.to_string(),
        kinds,
        authors,
        tags,
        applicability_contexts,
        exclusion_contexts,
        preference_keys,
        unknown_fields,
        document: obj.clone(),
    })
}

pub fn parse_metadata_yaml(raw: &[u8], published: bool) -> Result<CraftMetadata, String> {
    let obj = parse_strict_yaml_object(raw, MAX_METADATA_BYTES)?;
    validate_metadata_object(&obj, published)
}

pub fn parse_craft_document(raw: &[u8], published: bool) -> Result<(CraftMetadata, String), String> {
    let (header, body, _) = split_craft_document(raw)?;
    let meta = parse_metadata_yaml(header, published)?;
    check_preference_tokens(body, &meta.preference_keys)?;
    Ok((meta, body.to_string()))
}

pub fn verify_metadata_history(
    parent_obj: &Map<String, Value>,
    child_obj: &Map<String, Value>,
    parent_digest: &str,
) -> Result<(), String> {
    check_digest(parent_digest)?;
    let parent = validate_metadata_object(parent_obj, false)?;
    let child = validate_metadata_object(child_obj, false)?;

    if parent.id != child.id {
        return Err("metadata history must preserve Craft ID".to_string());
    }
    if parent.is_intention() != child.is_intention() {
        return Err("an intention and its answer require different Craft IDs".to_string());
    }
    let p_prov = parent_obj["provenance"]
        .as_array()
        .ok_or_else(|| "missing parent provenance".to_string())?;
    let c_prov = child_obj["provenance"]
        .as_array()
        .ok_or_else(|| "missing child provenance".to_string())?;
    if c_prov.len() <= p_prov.len() {
        return Err("child metadata must append provenance entries".to_string());
    }
    if c_prov[..p_prov.len()] != p_prov[..] {
        return Err("child metadata must preserve parent provenance history unchanged".to_string());
    }
    let appended_parent = c_prov[p_prov.len()]
        .as_object()
        .and_then(|o| o.get("parent"))
        .and_then(|v| v.as_str());
    if appended_parent != Some(parent_digest) {
        return Err("appended provenance revision must reference exact parent_digest".to_string());
    }
    Ok(())
}

pub fn parse_manifest(raw: &[u8], expected_digest: Option<&str>) -> Result<CraftManifest, String> {
    let obj = parse_strict_json_object(raw, MAX_MANIFEST_BYTES)?;
    if obj.get("csp_spec").and_then(|v| v.as_str()) != Some(CSP_SPEC_VERSION) {
        return Err(format!("manifest csp_spec must be '{CSP_SPEC_VERSION}'"));
    }
    let val = Value::Object(obj.clone());
    validate_schema("craft_manifest.schema.json", &val)?;
    validate_no_declared_nulls(&obj, &["csp_spec", "craft_document", "assets"], "craft_manifest")?;

    let doc_obj = obj["craft_document"]
        .as_object()
        .ok_or_else(|| "craft_document must be object".to_string())?;
    let doc_sha = doc_obj["sha256"]
        .as_str()
        .ok_or_else(|| "craft_document.sha256 missing".to_string())?;
    let doc_size = doc_obj["size"]
        .as_u64()
        .ok_or_else(|| "craft_document.size missing".to_string())?;
    if doc_size > MAX_FILE_BYTES as u64 {
        return Err("CRAFT.md exceeds MAX_FILE_BYTES".to_string());
    }

    let mut files = BTreeMap::new();
    files.insert(
        CRAFT_DOCUMENT_FILENAME.to_string(),
        FileRecord {
            sha256: doc_sha.to_string(),
            size: doc_size,
            media_type: "text/markdown".to_string(),
            executable: false,
        },
    );

    let mut total_bytes: u64 = doc_size;
    if let Some(assets_val) = obj.get("assets") {
        let assets = assets_val
            .as_object()
            .ok_or_else(|| "assets must be object".to_string())?;
        if assets.is_empty() {
            return Err("assets must not be an empty object when present".to_string());
        }
        for (path, rec_val) in assets {
            let rec = rec_val
                .as_object()
                .ok_or_else(|| "asset record must be object".to_string())?;
            let sha = rec["sha256"]
                .as_str()
                .ok_or_else(|| "asset sha256 missing".to_string())?;
            let size = rec["size"]
                .as_u64()
                .ok_or_else(|| "asset size missing".to_string())?;
            let media_type = rec["media_type"]
                .as_str()
                .ok_or_else(|| "asset media_type missing".to_string())?;
            let executable = rec["executable"]
                .as_bool()
                .ok_or_else(|| "asset executable missing".to_string())?;
            if size > MAX_FILE_BYTES as u64 {
                return Err(format!("asset {path} exceeds MAX_FILE_BYTES"));
            }
            check_media_type(media_type)?;
            total_bytes = total_bytes.saturating_add(size);
            files.insert(
                path.clone(),
                FileRecord {
                    sha256: sha.to_string(),
                    size,
                    media_type: media_type.to_string(),
                    executable,
                },
            );
        }
    }

    if total_bytes > MAX_REVISION_BYTES as u64 {
        return Err(format!("revision total size exceeds {MAX_REVISION_BYTES} bytes"));
    }

    let path_refs: Vec<&str> = files.keys().map(|s| s.as_str()).collect();
    check_manifest_profile_paths(path_refs)?;

    let actual_digest = sha256_prefixed(raw);
    if let Some(expected) = expected_digest {
        check_digest(expected)?;
        if actual_digest != expected {
            return Err(format!(
                "manifest digest mismatch: expected {expected}, got {actual_digest}"
            ));
        }
    }

    Ok(CraftManifest {
        digest: actual_digest,
        files,
        raw_value: val,
    })
}

fn verify_file_against_manifest(file: &RevisionInput, manifest: &CraftManifest) -> Result<(), String> {
    let rec = manifest
        .files
        .get(&file.path)
        .ok_or_else(|| format!("unlisted file in revision: {}", file.path))?;
    if file.content.len() as u64 != rec.size {
        return Err(format!("file size mismatch for {}", file.path));
    }
    if file.executable != rec.executable {
        return Err(format!("executable state mismatch for {}", file.path));
    }
    if sha256_hex(&file.content) != rec.sha256 {
        return Err(format!("SHA-256 mismatch for {}", file.path));
    }
    Ok(())
}

fn verify_frontmatter_references(meta: &CraftMetadata, manifest: &CraftManifest) -> Result<(), String> {
    if let Some(ev_arr) = meta.document.get("evidence").and_then(|v| v.as_array()) {
        for ev in ev_arr {
            if let Some(refs) = ev.get("references").and_then(|v| v.as_array()) {
                for r in refs {
                    if r.get("type").and_then(|v| v.as_str()) == Some("file") {
                        let target = r
                            .get("value")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| "missing evidence reference value".to_string())?;
                        if !manifest.files.contains_key(target) || target == CRAFT_DOCUMENT_FILENAME {
                            return Err(format!(
                                "evidence file reference '{target}' must name a listed asset in manifest"
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn verify_revision(
    files: &[RevisionInput],
    expected_digest: &str,
) -> Result<(CraftManifest, CraftMetadata, String), String> {
    let path_refs: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
    check_paths(path_refs)?;

    let manifest_file = files
        .iter()
        .find(|f| f.path == CRAFT_MANIFEST_FILENAME)
        .ok_or_else(|| "missing required craft_manifest.json".to_string())?;
    if manifest_file.executable {
        return Err("craft_manifest.json must not be executable".to_string());
    }
    let manifest = parse_manifest(&manifest_file.content, Some(expected_digest))?;

    let mut seen: HashSet<&str> = HashSet::new();
    let mut craft_doc: Option<&RevisionInput> = None;
    for f in files {
        if f.path == CRAFT_MANIFEST_FILENAME {
            continue;
        }
        if !seen.insert(&f.path) {
            return Err(format!("duplicate file in revision: {}", f.path));
        }
        verify_file_against_manifest(f, &manifest)?;
        if f.path == CRAFT_DOCUMENT_FILENAME {
            craft_doc = Some(f);
        }
    }
    let expected_keys: HashSet<&str> = manifest.files.keys().map(|s| s.as_str()).collect();
    if seen != expected_keys {
        return Err("revision path set does not match manifest exactly".to_string());
    }
    let doc_file = craft_doc.ok_or_else(|| "missing CRAFT.md".to_string())?;
    let (meta, body) = parse_craft_document(&doc_file.content, false)?;
    verify_frontmatter_references(&meta, &manifest)?;
    Ok((manifest, meta, body))
}

pub fn verify_content(
    files: &[RevisionInput],
    expected_digest: &str,
) -> Result<(CraftManifest, CraftMetadata, String), String> {
    let path_refs: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
    check_paths(path_refs)?;

    let manifest_file = files
        .iter()
        .find(|f| f.path == CRAFT_MANIFEST_FILENAME)
        .ok_or_else(|| "missing required craft_manifest.json".to_string())?;
    if manifest_file.executable {
        return Err("craft_manifest.json must not be executable".to_string());
    }
    let manifest = parse_manifest(&manifest_file.content, Some(expected_digest))?;

    let mut seen: HashSet<&str> = HashSet::new();
    let mut craft_doc: Option<&RevisionInput> = None;
    for f in files {
        if f.path == CRAFT_MANIFEST_FILENAME {
            continue;
        }
        if !seen.insert(&f.path) {
            return Err(format!("duplicate file in content: {}", f.path));
        }
        verify_file_against_manifest(f, &manifest)?;
        if f.path == CRAFT_DOCUMENT_FILENAME {
            craft_doc = Some(f);
        }
    }
    let doc_file = craft_doc.ok_or_else(|| "missing required CRAFT.md entrypoint".to_string())?;
    let (meta, body) = parse_craft_document(&doc_file.content, false)?;
    verify_frontmatter_references(&meta, &manifest)?;
    Ok((manifest, meta, body))
}

pub fn check_canonical_craft_document_bytes(raw: &[u8]) -> Result<(), String> {
    let (header, body, _) = split_craft_document(raw)?;
    let fields = parse_strict_yaml_object(header, MAX_METADATA_BYTES)?;
    let canonical = encode_canonical_craft_document(&fields, body)?;
    if raw != canonical.as_slice() {
        return Err("newly published Craft frontmatter must use canonical YAML (§7.3)".to_string());
    }
    Ok(())
}

pub fn check_canonical_manifest_bytes(raw: &[u8]) -> Result<(), String> {
    let obj = parse_strict_json_object(raw, MAX_MANIFEST_BYTES)?;
    let canonical = to_canonical_json_bytes(&Value::Object(obj))?;
    if raw != canonical.as_slice() {
        return Err("newly published manifest must use RFC 8785 canonical JSON".to_string());
    }
    Ok(())
}

fn reject_self_replacement(
    replaced_by: &[String],
    store: &StoreUri,
    craft_id: &str,
    rev_digest: Option<&str>,
) -> Result<(), String> {
    let store_id = store.exact_identity();
    for raw in replaced_by {
        let uri = CraftUri::parse(raw)?;
        if uri.id != craft_id {
            continue;
        }
        if let Some(dig) = rev_digest
            && uri.digest.as_deref() != Some(dig)
        {
            continue;
        }
        if uri.store.exact_identity() == store_id {
            return Err("replacement URI must not name itself".to_string());
        }
    }
    Ok(())
}

fn parse_lifecycle_event(
    val: &Value,
    store: &StoreUri,
    craft_id: &str,
    rev_digest: Option<&str>,
) -> Result<LifecycleEvent, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "lifecycle event must be object".to_string())?;
    validate_no_declared_nulls(obj, &["at", "by", "reason", "replaced_by"], "lifecycle")?;
    let at = obj["at"]
        .as_str()
        .ok_or_else(|| "lifecycle.at missing".to_string())?;
    check_datetime(at)?;
    let by = obj["by"]
        .as_str()
        .ok_or_else(|| "lifecycle.by missing".to_string())?;
    check_user_uri(by)?;
    let reason = obj["reason"]
        .as_str()
        .ok_or_else(|| "lifecycle.reason missing".to_string())?;
    let replaced_by = if let Some(arr) = obj.get("replaced_by") {
        let items = arr
            .as_array()
            .ok_or_else(|| "replaced_by must be array".to_string())?;
        let mut out = Vec::with_capacity(items.len());
        let mut seen = HashSet::new();
        for item in items {
            let s = item
                .as_str()
                .ok_or_else(|| "replaced_by item must be string".to_string())?;
            CraftUri::parse(s)?;
            if !seen.insert(s) {
                return Err("duplicate replaced_by entry".to_string());
            }
            out.push(s.to_string());
        }
        reject_self_replacement(&out, store, craft_id, rev_digest)?;
        Some(out)
    } else {
        None
    };
    Ok(LifecycleEvent {
        at: at.to_string(),
        by: by.to_string(),
        reason: reason.to_string(),
        replaced_by,
    })
}

fn parse_deletion_record(val: &Value) -> Result<DeletionRecord, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "deletion record must be object".to_string())?;
    validate_no_declared_nulls(obj, &["at", "by", "reason"], "deletion")?;
    let at = obj["at"]
        .as_str()
        .ok_or_else(|| "deletion.at missing".to_string())?;
    check_datetime(at)?;
    let by = obj["by"]
        .as_str()
        .ok_or_else(|| "deletion.by missing".to_string())?;
    check_user_uri(by)?;
    let reason = obj
        .get("reason")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    Ok(DeletionRecord {
        at: at.to_string(),
        by: by.to_string(),
        reason,
    })
}

pub fn validate_index_value(
    val: &Value,
    store: &StoreUri,
    expected_id: &str,
) -> Result<StoredIndex, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "index/tombstone must be object".to_string())?;
    if obj.get("csp_spec").and_then(|v| v.as_str()) != Some(CSP_SPEC_VERSION) {
        return Err(format!("index csp_spec must be '{CSP_SPEC_VERSION}'"));
    }

    if obj.contains_key("deleted") {
        validate_schema("craft_tombstone.schema.json", val)?;
        validate_no_declared_nulls(obj, &["csp_spec", "id", "updated_at", "deleted"], "tombstone")?;
        let id = obj["id"]
            .as_str()
            .ok_or_else(|| "tombstone.id missing".to_string())?;
        check_craft_id(id)?;
        if id != expected_id {
            return Err(format!("tombstone ID {id} does not match expected {expected_id}"));
        }
        let updated_at = obj["updated_at"]
            .as_str()
            .ok_or_else(|| "tombstone.updated_at missing".to_string())?;
        check_datetime(updated_at)?;
        let deleted = parse_deletion_record(&obj["deleted"])?;
        if deleted.at != updated_at {
            return Err("tombstone deleted.at must equal updated_at".to_string());
        }
        return Ok(StoredIndex::Tombstone(CraftTombstone {
            csp_spec: CSP_SPEC_VERSION.to_string(),
            id: id.to_string(),
            updated_at: updated_at.to_string(),
            deleted,
            raw_value: val.clone(),
        }));
    }

    validate_schema("craft_index.schema.json", val)?;
    validate_no_declared_nulls(
        obj,
        &[
            "csp_spec",
            "id",
            "default_revision_digest",
            "updated_at",
            "deprecated",
            "revisions",
        ],
        "craft_index",
    )?;
    let id = obj["id"]
        .as_str()
        .ok_or_else(|| "index.id missing".to_string())?;
    check_craft_id(id)?;
    if id != expected_id {
        return Err(format!("index ID {id} does not match expected {expected_id}"));
    }
    let default_digest = obj["default_revision_digest"]
        .as_str()
        .ok_or_else(|| "index.default_revision_digest missing".to_string())?;
    check_digest(default_digest)?;
    let updated_at = obj["updated_at"]
        .as_str()
        .ok_or_else(|| "index.updated_at missing".to_string())?;
    check_datetime(updated_at)?;

    let deprecated = if let Some(dep_val) = obj.get("deprecated") {
        Some(parse_lifecycle_event(dep_val, store, expected_id, None)?)
    } else {
        None
    };

    let revs_obj = obj["revisions"]
        .as_object()
        .ok_or_else(|| "index.revisions missing".to_string())?;
    let mut revisions = BTreeMap::new();
    let store_id = store.exact_identity();
    for (digest, pub_val) in revs_obj {
        check_digest(digest)?;
        let pub_obj = pub_val
            .as_object()
            .ok_or_else(|| "revision publication must be object".to_string())?;
        validate_no_declared_nulls(
            pub_obj,
            &["published_at", "by", "source", "revoked", "deleted"],
            "revision_publication",
        )?;
        let published_at = pub_obj["published_at"]
            .as_str()
            .ok_or_else(|| "published_at missing".to_string())?;
        check_datetime(published_at)?;
        let by = pub_obj["by"]
            .as_str()
            .ok_or_else(|| "publication.by missing".to_string())?;
        check_user_uri(by)?;
        let source = if let Some(src_val) = pub_obj.get("source") {
            let src_str = src_val
                .as_str()
                .ok_or_else(|| "source must be string".to_string())?;
            let parsed = CraftUri::parse(src_str)?;
            if parsed.digest.is_none() || parsed.id != expected_id || parsed.store.exact_identity() == store_id {
                return Err("source must be a pinned CraftUri for the same Craft ID in another store".to_string());
            }
            Some(src_str.to_string())
        } else {
            None
        };
        let revoked = if let Some(rev_val) = pub_obj.get("revoked") {
            Some(parse_lifecycle_event(rev_val, store, expected_id, Some(digest))?)
        } else {
            None
        };
        let deleted = if let Some(del_val) = pub_obj.get("deleted") {
            Some(parse_deletion_record(del_val)?)
        } else {
            None
        };
        if revoked.is_some() && deleted.is_some() {
            return Err("a deleted revision cannot also be revoked".to_string());
        }
        revisions.insert(
            digest.clone(),
            RevisionPublication {
                published_at: published_at.to_string(),
                by: by.to_string(),
                source,
                revoked,
                deleted,
            },
        );
    }

    let default_pub = revisions
        .get(default_digest)
        .ok_or_else(|| "default_revision_digest missing from revisions".to_string())?;
    if default_pub.deleted.is_some() {
        return Err("default revision cannot be deleted".to_string());
    }

    Ok(StoredIndex::Index(CraftIndex {
        csp_spec: CSP_SPEC_VERSION.to_string(),
        id: id.to_string(),
        default_revision_digest: default_digest.to_string(),
        updated_at: updated_at.to_string(),
        deprecated,
        revisions,
        raw_value: val.clone(),
    }))
}

pub fn check_stored_index_successor(prev: &StoredIndex, next: &StoredIndex) -> Result<(), String> {
    match (prev, next) {
        (StoredIndex::Tombstone(p), StoredIndex::Tombstone(n)) => {
            if p.canonical_bytes()? != n.canonical_bytes()? {
                return Err("store rewrote a terminal tombstone".to_string());
            }
            Ok(())
        }
        (StoredIndex::Tombstone(_), StoredIndex::Index(_)) => {
            Err("a deleted Craft tombstone cannot revert to an index".to_string())
        }
        (StoredIndex::Index(p), StoredIndex::Tombstone(n)) => {
            if n.updated_at <= p.updated_at {
                return Err("tombstone updated_at must strictly follow accepted index".to_string());
            }
            Ok(())
        }
        (StoredIndex::Index(p), StoredIndex::Index(n)) => {
            if n.updated_at < p.updated_at {
                return Err("store rolled back accepted index updated_at".to_string());
            }
            if n.updated_at == p.updated_at && p.canonical_bytes()? != n.canonical_bytes()? {
                return Err("different Craft indices share the same updated_at timestamp".to_string());
            }
            for (dig, old_pub) in &p.revisions {
                let new_pub = n
                    .revisions
                    .get(dig)
                    .ok_or_else(|| format!("store removed publication record {dig}"))?;
                if (old_pub.by.as_str(), old_pub.published_at.as_str(), old_pub.source.as_deref())
                    != (new_pub.by.as_str(), new_pub.published_at.as_str(), new_pub.source.as_deref())
                {
                    return Err(format!("store rewrote immutable publication facts for {dig}"));
                }
                if old_pub.deleted.is_some() && new_pub.deleted != old_pub.deleted {
                    return Err(format!("store restored or rewrote deleted revision {dig}"));
                }
            }
            Ok(())
        }
    }
}

pub fn verify_index_history(
    store: &StoreUri,
    expected_id: &str,
    entries: &[Value],
) -> Result<(), String> {
    if entries.is_empty() {
        return Err("index_history entries must not be empty".to_string());
    }
    let mut prev: Option<StoredIndex> = None;
    for entry in entries {
        let current = validate_index_value(entry, store, expected_id)?;
        if let Some(ref p) = prev {
            check_stored_index_successor(p, &current)?;
        }
        prev = Some(current);
    }
    Ok(())
}

pub fn parse_and_validate_store_metadata(
    raw: &[u8],
    expected_store: Option<&StoreUri>,
) -> Result<StoreMetadata, String> {
    let obj = parse_strict_json_object(raw, MAX_DOCUMENT_BYTES)?;
    if obj.get("csp_spec").and_then(|v| v.as_str()) != Some(CSP_SPEC_VERSION) {
        return Err(format!("store csp_spec must be '{CSP_SPEC_VERSION}'"));
    }
    let val = Value::Object(obj.clone());
    validate_schema("store_metadata.schema.json", &val)?;
    validate_no_declared_nulls(
        &obj,
        &["csp_spec", "uri", "name", "description", "guidelines", "tags", "curator"],
        "store_metadata",
    )?;
    let uri_raw = obj["uri"]
        .as_str()
        .ok_or_else(|| "store.uri missing".to_string())?;
    let parsed_uri = StoreUri::parse(uri_raw)?;
    if parsed_uri.exact_identity().as_str() != uri_raw {
        return Err("store metadata must use canonical StoreUri".to_string());
    }
    if let Some(exp) = expected_store
        && parsed_uri.exact_identity() != exp.exact_identity()
    {
        return Err("store metadata URI does not match requested store".to_string());
    }
    let name = obj["name"].as_str().ok_or("store.name missing")?;
    check_name(name)?;
    let curator_obj = obj["curator"].as_object().ok_or("store.curator missing")?;
    validate_no_declared_nulls(curator_obj, &["uri", "name", "email", "url"], "store.curator")?;
    let curator_uri = curator_obj["uri"].as_str().ok_or("curator.uri missing")?;
    check_user_uri(curator_uri)?;
    let tags_arr = obj["tags"].as_array().ok_or("store.tags missing")?;
    let mut tags = Vec::with_capacity(tags_arr.len());
    let mut seen = HashSet::new();
    for t in tags_arr {
        let s = t.as_str().ok_or("store tag must be string")?;
        check_tag(s)?;
        if !seen.insert(s) {
            return Err(format!("duplicate store tag: {s}"));
        }
        tags.push(s.to_string());
    }
    Ok(StoreMetadata {
        csp_spec: CSP_SPEC_VERSION.to_string(),
        uri: parsed_uri,
        name: name.to_string(),
        description: obj["description"].as_str().ok_or("description missing")?.to_string(),
        guidelines: obj["guidelines"].as_str().ok_or("guidelines missing")?.to_string(),
        tags,
        curator: StoreCurator {
            uri: curator_uri.to_string(),
            name: curator_obj.get("name").and_then(|v| v.as_str()).map(String::from),
            email: curator_obj.get("email").and_then(|v| v.as_str()).map(String::from),
            url: curator_obj.get("url").and_then(|v| v.as_str()).map(String::from),
        },
    })
}

/// Check publication sanitization boundaries (CSP §8 / `publication.py` / `revision.py::check_publication`).
pub fn check_publication_sanitization(
    files: &[RevisionInput],
    metadata: &CraftMetadata,
    audience: Option<&Audience>,
) -> Result<(), String> {
    for f in files {
        let filename = f.path.rsplit('/').next().unwrap_or(&f.path);
        if filename == "preferences.yml" {
            return Err(format!(
                "resolved preferences file '{}' must not be published",
                f.path
            ));
        }
    }
    if metadata
        .document
        .get("effort")
        .and_then(|v| v.as_object())
        .is_some_and(|e| e.contains_key("sources"))
    {
        return Err("local measurement effort.sources must not be published".to_string());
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

    if let Some(ev_arr) = metadata.document.get("evidence").and_then(|v| v.as_array()) {
        for (i, item) in ev_arr.iter().enumerate() {
            let Some(obj) = item.as_object() else {
                return Err(format!("evidence[{i}] must be object"));
            };
            if !reaches(obj) {
                return Err(format!(
                    "evidence[{i}].allowed_audience does not allow publication to destination audience"
                ));
            }
        }
    }
    if let Some(exts) = metadata.document.get("extensions").and_then(|v| v.as_object()) {
        for (key, item) in exts {
            let Some(obj) = item.as_object() else {
                return Err(format!("extensions.{key} must be object"));
            };
            if !reaches(obj) {
                return Err(format!(
                    "extensions.{key}.allowed_audience does not allow publication to destination audience"
                ));
            }
        }
    }
    Ok(())
}

/// Build a `CatalogSummary` from a verified `CraftIndex` and its default revision's `CraftMetadata`.
pub fn build_catalog_summary(
    index: &CraftIndex,
    metadata: &CraftMetadata,
) -> Result<CatalogSummary, String> {
    if index.id != metadata.id {
        return Err("catalog summary index ID and metadata ID disagree".to_string());
    }
    Ok(CatalogSummary {
        default_revision_digest: index.default_revision_digest.clone(),
        default_revision_name: metadata.name.clone(),
        default_revision_revoked: index.is_default_revoked(),
        updated_at: index.updated_at.clone(),
        description: metadata.description.clone(),
        authors: metadata.authors.clone(),
        kinds: metadata.kinds.clone(),
        tags: metadata.tags.clone(),
        applicability_contexts: metadata.applicability_contexts.clone(),
        exclusion_contexts: metadata.exclusion_contexts.clone(),
        deprecated: index.deprecated.clone(),
    })
}
