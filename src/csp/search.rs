use std::collections::BTreeSet;

use icu_casemap::{CaseMapper, CaseMapperBorrowed};
use serde_json::{Map, Value, json};

use crate::csp::MAX_DOCUMENT_BYTES;
use crate::csp::adapter::{SearchableCraftEntry, StoreSearchBucket, StoreSearchCandidate};
use crate::csp::canonical::split_craft_document;
use crate::csp::errors::{CspErrorCode, ErrorReason, RpcError};
use crate::csp::model::AddressedCraftSummary;
use crate::csp::uri::StoreUri;

pub const MAX_QUERY_CHARS: usize = 1024;
pub const MAX_STORE_QUERY_CHARS: usize = 256;
pub const MAX_MATCHES: usize = 3;
pub const MAX_EXCERPT_CHARS: usize = 2048;
pub const MAX_STORE_MATCH_FIELD_CHARS: usize = 256;
pub const MAX_SEARCH_LIMIT: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchMatchMode {
    Keywords,
    Phrase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchTarget {
    All,
    Metadata,
    Content,
}

#[derive(Debug, Clone)]
pub struct SearchQuery {
    pub text: String,
    pub match_mode: SearchMatchMode,
    pub case_sensitive: bool,
    pub terms: Vec<String>,
}

impl SearchQuery {
    pub fn parse(
        text: String,
        match_mode: SearchMatchMode,
        case_sensitive: bool,
    ) -> Result<Self, (ErrorReason, &'static str)> {
        if text.is_empty()
            || text.chars().count() > MAX_QUERY_CHARS
            || text.chars().any(|c| matches!(c, '\n' | '\r' | '\0'))
        {
            return Err((ErrorReason::InvalidQuery, "/query/text"));
        }
        if match_mode == SearchMatchMode::Keywords && text.split_whitespace().next().is_none() {
            return Err((ErrorReason::InvalidQuery, "/query/text"));
        }
        let cm = CaseMapper::new();
        let folded = cm.fold_string(&text);
        if !case_sensitive && folded.chars().count() > MAX_QUERY_CHARS {
            return Err((ErrorReason::QueryCasefoldTooLong, "/query/text"));
        }
        let terms = match match_mode {
            SearchMatchMode::Phrase => {
                vec![if case_sensitive {
                    text.clone()
                } else {
                    folded.into_owned()
                }]
            }
            SearchMatchMode::Keywords => {
                let norm = if case_sensitive {
                    text.clone()
                } else {
                    folded.into_owned()
                };
                let mut seen = BTreeSet::new();
                let mut list = Vec::new();
                for word in norm.split_whitespace() {
                    if seen.insert(word.to_string()) {
                        list.push(word.to_string());
                    }
                }
                list
            }
        };
        Ok(Self {
            text,
            match_mode,
            case_sensitive,
            terms,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct SearchFilters {
    pub id: Option<String>,
    pub author: Option<String>,
    pub kind: Option<String>,
    pub tag: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CraftSearchRequest {
    pub store_uris: Option<Vec<StoreUri>>,
    pub query: Option<SearchQuery>,
    pub target: SearchTarget,
    pub filters: SearchFilters,
    pub limit: usize,
}

#[derive(Debug, Clone)]
pub enum MatchEvidence {
    Metadata {
        field: String,
        text: String,
    },
    Content {
        path: String,
        start_line: usize,
        end_line: usize,
        text: String,
    },
}

impl MatchEvidence {
    pub fn to_json(&self) -> Value {
        match self {
            Self::Metadata { field, text } => json!({
                "field": field,
                "text": text,
            }),
            Self::Content {
                path,
                start_line,
                end_line,
                text,
            } => json!({
                "path": path,
                "lines": format!("{start_line}:{end_line}"),
                "text": text,
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentSkipReason {
    UnsupportedMediaType,
    InvalidUtf8,
    FileTooLarge,
}

impl ContentSkipReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedMediaType => "unsupported_media_type",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::FileTooLarge => "file_too_large",
        }
    }
}

#[derive(Debug, Clone)]
pub enum SkippedItem {
    ResultLimit,
    File {
        pinned_craft_uri: String,
        path: String,
        reason: ContentSkipReason,
    },
}

impl SkippedItem {
    pub fn to_json(&self) -> Value {
        match self {
            Self::ResultLimit => json!({ "reason": "result_limit" }),
            Self::File {
                pinned_craft_uri,
                path,
                reason,
            } => json!({
                "craft_uri": pinned_craft_uri,
                "path": path,
                "reason": reason.as_str(),
            }),
        }
    }
}

#[derive(Debug, Clone)]
pub struct StoreSearchErrorEntry {
    pub store_uri: Option<StoreUri>,
    pub error: RpcError,
}

#[derive(Debug, Clone)]
pub struct SearchHitItem {
    pub addressed: AddressedCraftSummary,
    pub browser_url: Option<String>,
    pub matches: Vec<MatchEvidence>,
    pub matches_truncated: bool,
    pub coverage: usize,
    pub exact_name: bool,
    pub preferred: usize,
}

#[derive(Debug, Clone)]
pub struct CraftSearchOutput {
    pub hits: Vec<SearchHitItem>,
    pub skipped: Vec<SkippedItem>,
    pub errors: Vec<StoreSearchErrorEntry>,
}

impl CraftSearchOutput {
    pub fn to_json(&self) -> Value {
        let hits: Vec<Value> = self
            .hits
            .iter()
            .map(|h| {
                let s = &h.addressed.summary;
                let mut meta = Map::new();
                meta.insert("name".into(), Value::String(s.default_revision_name.clone()));
                meta.insert("description".into(), Value::String(s.description.clone()));
                meta.insert(
                    "kinds".into(),
                    Value::Array(s.kinds.iter().cloned().map(Value::String).collect()),
                );
                if let Some(tags) = &s.tags {
                    meta.insert(
                        "tags".into(),
                        Value::Array(tags.iter().cloned().map(Value::String).collect()),
                    );
                }
                if let Some(app) = &s.applicability_contexts {
                    meta.insert(
                        "applicability_contexts".into(),
                        Value::Array(app.iter().cloned().map(Value::String).collect()),
                    );
                }
                if let Some(excl) = &s.exclusion_contexts {
                    meta.insert(
                        "exclusion_contexts".into(),
                        Value::Array(excl.iter().cloned().map(Value::String).collect()),
                    );
                }
                let mut craft = Map::new();
                craft.insert("uri".into(), Value::String(h.addressed.uri.clone()));
                if let Some(url) = &h.browser_url {
                    craft.insert("browser_url".into(), Value::String(url.clone()));
                }
                craft.insert(
                    "revision".into(),
                    json!({
                        "digest": s.default_revision_digest,
                        "metadata": Value::Object(meta),
                        "authors": s.authors,
                    }),
                );
                craft.insert("updated_at".into(), Value::String(s.updated_at.clone()));
                craft.insert("deprecated".into(), Value::Bool(s.deprecated.is_some()));

                json!({
                    "craft": Value::Object(craft),
                    "matches": h.matches.iter().map(MatchEvidence::to_json).collect::<Vec<_>>(),
                    "matches_truncated": h.matches_truncated,
                })
            })
            .collect();

        let skipped: Vec<Value> = self.skipped.iter().map(SkippedItem::to_json).collect();
        let errors: Vec<Value> = self
            .errors
            .iter()
            .map(|e| {
                let mut obj = Map::new();
                obj.insert("error".into(), e.error.to_error_object());
                if let Some(store) = &e.store_uri {
                    obj.insert("store".into(), Value::String(store.as_str().to_string()));
                }
                Value::Object(obj)
            })
            .collect();

        json!({
            "hits": hits,
            "skipped": skipped,
            "errors": errors,
        })
    }
}

pub fn execute_craft_search(
    req: &CraftSearchRequest,
    buckets: Vec<StoreSearchBucket>,
    caller_supplied_stores: bool,
) -> Result<CraftSearchOutput, RpcError> {
    let cm = CaseMapper::new();
    let mut hits: Vec<SearchHitItem> = Vec::new();
    let mut skipped_files: Vec<SkippedItem> = Vec::new();
    let mut errors: Vec<StoreSearchErrorEntry> = Vec::new();
    let mut seen_uris: BTreeSet<String> = BTreeSet::new();

    for bucket in buckets {
        match bucket.result {
            Err(err) => {
                if matches!(
                    err,
                    RpcError::Csp {
                        code: CspErrorCode::Unauthenticated,
                        ..
                    }
                ) {
                    return Err(err);
                }
                let mapped = classify_search_failure(err, caller_supplied_stores);
                errors.push(StoreSearchErrorEntry {
                    store_uri: Some(bucket.store_uri),
                    error: mapped,
                });
            }
            Ok(entries) => {
                for entry in entries {
                    if !is_eligible(&entry.summary, &req.filters) {
                        continue;
                    }
                    if !seen_uris.insert(entry.summary.uri.clone()) {
                        continue;
                    }
                    match &req.query {
                        None => {
                            hits.push(SearchHitItem {
                                addressed: entry.summary,
                                browser_url: entry.browser_url,
                                matches: Vec::new(),
                                matches_truncated: false,
                                coverage: 0,
                                exact_name: false,
                                preferred: 0,
                            });
                        }
                        Some(query) => {
                            let (mut evidence, mut file_skips) =
                                scan_entry(req, query, &entry, cm);
                            skipped_files.append(&mut file_skips);
                            if evidence.is_empty() {
                                continue;
                            }
                            let truncated = evidence.len() > MAX_MATCHES;
                            evidence.truncate(MAX_MATCHES);
                            let (coverage, exact_name, preferred) =
                                rank_scores(&entry.summary, query, cm);
                            hits.push(SearchHitItem {
                                addressed: entry.summary,
                                browser_url: entry.browser_url,
                                matches: evidence,
                                matches_truncated: truncated,
                                coverage,
                                exact_name,
                                preferred,
                            });
                        }
                    }
                }
            }
        }
    }

    // Exact 5-key sort:
    // 1. Active before deprecated
    // 2. More distinct query tokens across searchable metadata (desc)
    // 3. Exact full-name match first (desc)
    // 4. More distinct query tokens in name or tags (desc)
    // 5. Canonical CraftUri ascending
    hits.sort_by(|a, b| {
        a.addressed
            .summary
            .deprecated
            .is_some()
            .cmp(&b.addressed.summary.deprecated.is_some())
            .then_with(|| b.coverage.cmp(&a.coverage))
            .then_with(|| b.exact_name.cmp(&a.exact_name))
            .then_with(|| b.preferred.cmp(&a.preferred))
            .then_with(|| a.addressed.uri.cmp(&b.addressed.uri))
    });

    let mut skipped = Vec::new();
    let omitted_by_limit = hits.len() > req.limit;
    if omitted_by_limit {
        hits.truncate(req.limit);
        skipped.push(SkippedItem::ResultLimit);
    }

    skipped.extend(skipped_files);

    Ok(CraftSearchOutput {
        hits,
        skipped,
        errors,
    })
}

fn classify_search_failure(err: RpcError, caller_supplied: bool) -> RpcError {
    match &err {
        RpcError::Csp { code, details, .. } => match code {
            CspErrorCode::NotFound => {
                if caller_supplied
                    && details
                        .resource
                        .as_ref()
                        .is_some_and(|r| r.kind == crate::csp::errors::ResourceKind::Store)
                {
                    err
                } else {
                    RpcError::unavailable(None, None, "search store failure mapped to unavailable")
                }
            }
            CspErrorCode::PermissionDenied
            | CspErrorCode::InvalidStoredData
            | CspErrorCode::Unavailable => err,
            _ => RpcError::unavailable(None, None, "search operational failure"),
        },
        RpcError::JsonRpc { .. } => RpcError::unavailable(None, None, "internal search error"),
    }
}

fn is_eligible(addressed: &AddressedCraftSummary, filters: &SearchFilters) -> bool {
    let summary = &addressed.summary;
    if summary.default_revision_revoked {
        return false;
    }
    if let Some(id) = &filters.id
        && &addressed.id != id
    {
        return false;
    }
    if let Some(author) = &filters.author
        && !summary.authors.iter().any(|a| a == author)
    {
        return false;
    }
    if let Some(kind) = &filters.kind
        && !summary.kinds.iter().any(|k| k == kind)
    {
        return false;
    }
    if let Some(tag) = &filters.tag
        && !summary
            .tags
            .as_ref()
            .is_some_and(|tags| tags.iter().any(|t| t == tag))
    {
        return false;
    }
    true
}

fn normalize_text(text: &str, case_sensitive: bool, cm: CaseMapperBorrowed<'_>) -> String {
    if case_sensitive {
        text.to_string()
    } else {
        cm.fold_string(text).into_owned()
    }
}

fn rank_tokens(text: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let mut current = String::new();
    for c in text.chars() {
        if c.is_alphanumeric() {
            current.push(c);
        } else if !current.is_empty() {
            set.insert(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        set.insert(current);
    }
    set
}

fn rank_scores(
    addressed: &AddressedCraftSummary,
    query: &SearchQuery,
    cm: CaseMapperBorrowed<'_>,
) -> (usize, bool, usize) {
    let summary = &addressed.summary;
    let norm_query = normalize_text(&query.text, query.case_sensitive, cm);
    let q_tokens = rank_tokens(&norm_query);
    let mut metadata_tokens = BTreeSet::new();
    let mut curated_tokens = BTreeSet::new();

    for t in rank_tokens(&normalize_text(&summary.default_revision_name, query.case_sensitive, cm)) {
        curated_tokens.insert(t.clone());
        metadata_tokens.insert(t);
    }
    for t in rank_tokens(&normalize_text(&summary.description, query.case_sensitive, cm)) {
        metadata_tokens.insert(t);
    }
    if let Some(apps) = &summary.applicability_contexts {
        for app in apps {
            for t in rank_tokens(&normalize_text(app, query.case_sensitive, cm)) {
                metadata_tokens.insert(t);
            }
        }
    }
    if let Some(tags) = &summary.tags {
        for tag in tags {
            for t in rank_tokens(&normalize_text(tag, query.case_sensitive, cm)) {
                curated_tokens.insert(t.clone());
                metadata_tokens.insert(t);
            }
        }
    }

    let coverage = q_tokens.intersection(&metadata_tokens).count();
    let preferred = q_tokens.intersection(&curated_tokens).count();
    let exact_name =
        norm_query == normalize_text(&summary.default_revision_name, query.case_sensitive, cm);
    (coverage, exact_name, preferred)
}

fn scan_entry(
    req: &CraftSearchRequest,
    query: &SearchQuery,
    entry: &SearchableCraftEntry,
    cm: CaseMapperBorrowed<'_>,
) -> (Vec<MatchEvidence>, Vec<SkippedItem>) {
    let summary = &entry.summary.summary;
    let mut evidence = Vec::new();
    let mut skipped = Vec::new();

    if req.target != SearchTarget::Content {
        let fields: Vec<(&str, Vec<&str>)> = vec![
            ("name", vec![summary.default_revision_name.as_str()]),
            ("description", vec![summary.description.as_str()]),
            (
                "applicability_contexts",
                summary
                    .applicability_contexts
                    .as_ref()
                    .map(|v| v.iter().map(String::as_str).collect())
                    .unwrap_or_default(),
            ),
            (
                "tags",
                summary
                    .tags
                    .as_ref()
                    .map(|v| v.iter().map(String::as_str).collect())
                    .unwrap_or_default(),
            ),
        ];
        'meta: for (field, values) in fields {
            for val in values {
                let norm = normalize_text(val, query.case_sensitive, cm);
                if let Some(pos) = find_first_term(&norm, &query.terms) {
                    let orig_pos = map_folded_pos_to_orig(val, pos, query.case_sensitive, cm);
                    let preview = clip_excerpt(val, orig_pos, MAX_EXCERPT_CHARS);
                    evidence.push(MatchEvidence::Metadata {
                        field: field.to_string(),
                        text: preview,
                    });
                    if evidence.len() > MAX_MATCHES {
                        break 'meta;
                    }
                }
            }
        }
    }

    if req.target != SearchTarget::Metadata
        && let Some(rev) = &entry.default_revision
    {
        let pinned_uri = format!("{}@{}", entry.summary.uri, summary.default_revision_digest);
        for (path, file) in &rev.files {
            if path == "craft_manifest.json" {
                continue;
            }
            if !is_searchable_media_type(&file.media_type) {
                skipped.push(SkippedItem::File {
                    pinned_craft_uri: pinned_uri.clone(),
                    path: path.clone(),
                    reason: ContentSkipReason::UnsupportedMediaType,
                });
                continue;
            }
            if file.content.len() > MAX_DOCUMENT_BYTES {
                skipped.push(SkippedItem::File {
                    pinned_craft_uri: pinned_uri.clone(),
                    path: path.clone(),
                    reason: ContentSkipReason::FileTooLarge,
                });
                continue;
            }
            let Ok(full_text) = std::str::from_utf8(&file.content) else {
                skipped.push(SkippedItem::File {
                    pinned_craft_uri: pinned_uri.clone(),
                    path: path.clone(),
                    reason: ContentSkipReason::InvalidUtf8,
                });
                continue;
            };
            let (body_owned, start_line) = if path == "CRAFT.md" {
                match split_craft_document(&file.content) {
                    Ok((_, body, s)) => (Some(body.to_string()), s),
                    Err(_) => continue,
                }
            } else {
                (None, 1)
            };
            let text_to_scan = body_owned.as_deref().unwrap_or(full_text);
            for (idx, line) in text_to_scan.split('\n').enumerate() {
                let norm = normalize_text(line, query.case_sensitive, cm);
                if let Some(pos) = find_first_term(&norm, &query.terms) {
                    if evidence.len() <= MAX_MATCHES {
                        let orig_pos = map_folded_pos_to_orig(line, pos, query.case_sensitive, cm);
                        let preview = clip_excerpt(line, orig_pos, MAX_EXCERPT_CHARS);
                        let line_num = idx + start_line;
                        evidence.push(MatchEvidence::Content {
                            path: path.clone(),
                            start_line: line_num,
                            end_line: line_num,
                            text: preview,
                        });
                    }
                }
            }
        }
        // Account for manifest assets intentionally omitted from preloaded files (e.g. non-searchable or >1 MiB Space blobs).
        for (path, file_entry) in &rev.manifest.files {
            if rev.files.contains_key(path) {
                continue;
            }
            if !is_searchable_media_type(&file_entry.media_type) {
                skipped.push(SkippedItem::File {
                    pinned_craft_uri: pinned_uri.clone(),
                    path: path.clone(),
                    reason: ContentSkipReason::UnsupportedMediaType,
                });
            } else if file_entry.size > MAX_DOCUMENT_BYTES as u64 {
                skipped.push(SkippedItem::File {
                    pinned_craft_uri: pinned_uri.clone(),
                    path: path.clone(),
                    reason: ContentSkipReason::FileTooLarge,
                });
            }
        }
    }

    (evidence, skipped)
}

pub fn is_searchable_media_type(media_type: &str) -> bool {
    let base = media_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    base.starts_with("text/")
        || matches!(
            base.as_str(),
            "application/json" | "application/xml" | "application/yaml" | "application/javascript"
        )
}

fn find_first_term(haystack: &str, terms: &[String]) -> Option<usize> {
    terms.iter().filter_map(|t| haystack.find(t.as_str())).min()
}

fn map_folded_pos_to_orig(
    orig: &str,
    folded_byte_pos: usize,
    case_sensitive: bool,
    cm: CaseMapperBorrowed<'_>,
) -> usize {
    if case_sensitive {
        return orig[..folded_byte_pos.min(orig.len())].chars().count();
    }
    let mut folded_bytes = 0usize;
    let mut buf = [0u8; 4];
    for (char_idx, c) in orig.chars().enumerate() {
        let s = c.encode_utf8(&mut buf);
        let f = cm.fold_string(s);
        folded_bytes += f.len();
        if folded_bytes > folded_byte_pos {
            return char_idx;
        }
    }
    0
}

fn clip_excerpt(text: &str, match_char_idx: usize, max_chars: usize) -> String {
    let total_chars = text.chars().count();
    if total_chars <= max_chars {
        return text.to_string();
    }
    let start_char = match_char_idx.saturating_sub(max_chars / 4);
    text.chars().skip(start_char).take(max_chars).collect()
}

/// Extract bounded store match evidence from canonical store metadata JSON (`stores/search`).
pub fn match_store_candidate(
    candidate: &StoreSearchCandidate,
    query_text: &str,
) -> Option<Value> {
    let cm = CaseMapper::new();
    let folded_terms: Vec<String> = query_text
        .split_whitespace()
        .map(|t| cm.fold_string(t).into_owned())
        .collect();
    if folded_terms.is_empty() {
        return None;
    }

    let parsed: Option<Value> = serde_json::from_str(&candidate.metadata_text).ok();
    if let Some(Value::Object(map)) = parsed {
        let mut pairs: Vec<(String, String)> = Vec::new();
        for (k, v) in map {
            match v {
                Value::String(s) => pairs.push((k, s)),
                Value::Array(arr) => {
                    for item in arr {
                        if let Value::String(s) = item {
                            pairs.push((k.clone(), s));
                        }
                    }
                }
                Value::Object(sub) => {
                    for (sk, sv) in sub {
                        if let Value::String(s) = sv {
                            pairs.push((format!("{k}.{sk}"), s));
                        }
                    }
                }
                _ => {}
            }
        }
        for (field, val) in pairs {
            if field.is_empty()
                || field.chars().count() > MAX_STORE_MATCH_FIELD_CHARS
                || field.trim().is_empty()
            {
                continue;
            }
            let folded = cm.fold_string(&val);
            if let Some(pos) = find_first_term(&folded, &folded_terms) {
                let char_pos = map_folded_pos_to_orig(&val, pos, false, cm);
                let excerpt = store_sentence_excerpt(&val, char_pos);
                if !excerpt.trim().is_empty() {
                    return Some(json!({
                        "field": field,
                        "text": excerpt,
                    }));
                }
            }
        }
    }

    let folded_full = cm.fold_string(&candidate.metadata_text);
    if let Some(pos) = find_first_term(&folded_full, &folded_terms) {
        let char_pos = map_folded_pos_to_orig(&candidate.metadata_text, pos, false, cm);
        let excerpt = store_sentence_excerpt(&candidate.metadata_text, char_pos);
        if !excerpt.trim().is_empty() {
            return Some(json!({
                "field": "metadata",
                "text": excerpt,
            }));
        }
    }
    None
}

fn store_sentence_excerpt(text: &str, match_char_idx: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    let pos = match_char_idx.min(chars.len());
    let mut left = 0;
    let mut right = chars.len();
    for (idx, &c) in chars.iter().enumerate() {
        if matches!(c, '.' | '!' | '?')
            && (idx + 1 == chars.len() || chars[idx + 1].is_whitespace())
        {
            if idx + 1 <= pos {
                left = idx + 1;
            } else {
                right = idx + 1;
                break;
            }
        }
    }
    if right - left > MAX_EXCERPT_CHARS {
        left = pos.saturating_sub(MAX_EXCERPT_CHARS / 4);
        right = (left + MAX_EXCERPT_CHARS).min(chars.len());
    }
    chars[left..right].iter().collect::<String>().trim().to_string()
}

pub fn stores_search_matches_query(metadata_text: &str, query_text: &str) -> bool {
    let cm = CaseMapper::new();
    let folded_meta = cm.fold_string(metadata_text);
    let terms: Vec<String> = query_text
        .split_whitespace()
        .map(|t| cm.fold_string(t).into_owned())
        .collect();
    !terms.is_empty() && terms.iter().any(|t| folded_meta.contains(t.as_str()))
}

pub fn validate_store_search_query(text: &str) -> bool {
    !text.trim().is_empty()
        && text.chars().count() <= MAX_STORE_QUERY_CHARS
        && !text.chars().any(|c| matches!(c, '\n' | '\r' | '\0'))
}
