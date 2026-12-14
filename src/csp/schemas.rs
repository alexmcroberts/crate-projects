//! Embedded CSP 0.19.0 JSON Schemas and offline JSON Schema 2020-12 validation.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use jsonschema::{Retrieve, Uri, Validator};
use serde_json::{Value, json};

const SCHEMA_BASE_URI: &str = "https://csp.local/schemas/";

const EMBEDDED_SCHEMAS: &[(&str, &str)] = &[
    (
        "audience.schema.json",
        include_str!("../../tests/fixtures/csp/spec/schemas/audience.schema.json"),
    ),
    (
        "backend_registration.schema.json",
        include_str!("../../tests/fixtures/csp/spec/schemas/backend_registration.schema.json"),
    ),
    (
        "common.schema.json",
        include_str!("../../tests/fixtures/csp/spec/schemas/common.schema.json"),
    ),
    (
        "craft_index.schema.json",
        include_str!("../../tests/fixtures/csp/spec/schemas/craft_index.schema.json"),
    ),
    (
        "craft_manifest.schema.json",
        include_str!("../../tests/fixtures/csp/spec/schemas/craft_manifest.schema.json"),
    ),
    (
        "craft_metadata.schema.json",
        include_str!("../../tests/fixtures/csp/spec/schemas/craft_metadata.schema.json"),
    ),
    (
        "craft_metadata_published.schema.json",
        include_str!("../../tests/fixtures/csp/spec/schemas/craft_metadata_published.schema.json"),
    ),
    (
        "craft_tombstone.schema.json",
        include_str!("../../tests/fixtures/csp/spec/schemas/craft_tombstone.schema.json"),
    ),
    (
        "crafts_catalog.schema.json",
        include_str!("../../tests/fixtures/csp/spec/schemas/crafts_catalog.schema.json"),
    ),
    (
        "evidence.schema.json",
        include_str!("../../tests/fixtures/csp/spec/schemas/evidence.schema.json"),
    ),
    (
        "integrity_manifest.schema.json",
        include_str!("../../tests/fixtures/csp/spec/schemas/integrity_manifest.schema.json"),
    ),
    (
        "store_metadata.schema.json",
        include_str!("../../tests/fixtures/csp/spec/schemas/store_metadata.schema.json"),
    ),
    (
        "tags.schema.json",
        include_str!("../../tests/fixtures/csp/spec/schemas/tags.schema.json"),
    ),
];

#[derive(Debug)]
struct EmbeddedRetriever {
    docs: HashMap<String, Value>,
}

impl EmbeddedRetriever {
    fn new() -> Self {
        let mut docs = HashMap::with_capacity(EMBEDDED_SCHEMAS.len());
        for (name, raw) in EMBEDDED_SCHEMAS {
            // Rust's regex engines require Unicode Scalar Values and forbid UTF-16 surrogate
            // ranges inside regex character classes (`\ud800-\udfff`); UTF-8 strings cannot
            // contain surrogates, so removing the surrogate exclusion is semantically identical.
            let sanitized = raw.replace(r"\\ud800-\\udfff", "");
            let parsed: Value = serde_json::from_str(&sanitized)
                .unwrap_or_else(|err| panic!("invalid embedded CSP schema {name}: {err}"));
            docs.insert(format!("{SCHEMA_BASE_URI}{name}"), parsed);
        }
        Self { docs }
    }
}

impl Retrieve for EmbeddedRetriever {
    fn retrieve(
        &self,
        uri: &Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        let key = uri.as_str().split('#').next().unwrap_or(uri.as_str());
        self.docs
            .get(key)
            .cloned()
            .ok_or_else(|| format!("unknown embedded CSP schema URI: {uri}").into())
    }
}

struct SchemaStore {
    docs: HashMap<String, Value>,
    validators: std::sync::RwLock<HashMap<String, Arc<Validator>>>,
    retriever: Arc<EmbeddedRetriever>,
}

impl SchemaStore {
    fn new() -> Self {
        let retriever = Arc::new(EmbeddedRetriever::new());
        let docs = retriever.docs.clone();
        Self {
            docs,
            validators: std::sync::RwLock::new(HashMap::new()),
            retriever,
        }
    }

    fn validator_for(&self, schema_ref: &str) -> Result<Arc<Validator>, String> {
        if let Some(existing) = self
            .validators
            .read()
            .expect("schema lock poisoned")
            .get(schema_ref)
            .cloned()
        {
            return Ok(existing);
        }

        let (file_part, fragment_part) = match schema_ref.split_once('#') {
            Some((f, frag)) => (f, Some(frag)),
            None => (schema_ref, None),
        };
        let file_name = file_part.strip_prefix("schemas/").unwrap_or(file_part);
        let base_uri = format!("{SCHEMA_BASE_URI}{file_name}");
        if !self.docs.contains_key(&base_uri) {
            return Err(format!("unknown CSP schema target: {schema_ref}"));
        }

        let compiled = if let Some(frag) = fragment_part {
            if !frag.is_empty() {
                let target_uri = format!("{base_uri}#{frag}");
                let wrapper = json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "$ref": target_uri
                });
                jsonschema::draft202012::options()
                    .with_base_uri(SCHEMA_BASE_URI)
                    .with_retriever(SharedRetriever(Arc::clone(&self.retriever)))
                    .should_validate_formats(true)
                    .build(&wrapper)
                    .map_err(|err| format!("failed to compile schema {schema_ref}: {err}"))?
            } else {
                let schema = self
                    .docs
                    .get(&base_uri)
                    .ok_or_else(|| format!("unknown schema {schema_ref}"))?;
                jsonschema::draft202012::options()
                    .with_base_uri(&base_uri)
                    .with_retriever(SharedRetriever(Arc::clone(&self.retriever)))
                    .should_validate_formats(true)
                    .build(schema)
                    .map_err(|err| format!("failed to compile schema {schema_ref}: {err}"))?
            }
        } else {
            let schema = self
                .docs
                .get(&base_uri)
                .ok_or_else(|| format!("unknown schema {schema_ref}"))?;
            jsonschema::draft202012::options()
                .with_base_uri(&base_uri)
                .with_retriever(SharedRetriever(Arc::clone(&self.retriever)))
                .should_validate_formats(true)
                .build(schema)
                .map_err(|err| format!("failed to compile schema {schema_ref}: {err}"))?
        };

        let arc = Arc::new(compiled);
        self.validators
            .write()
            .expect("schema lock poisoned")
            .insert(schema_ref.to_string(), Arc::clone(&arc));
        Ok(arc)
    }
}

struct SharedRetriever(Arc<EmbeddedRetriever>);

impl Retrieve for SharedRetriever {
    fn retrieve(
        &self,
        uri: &Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        self.0.retrieve(uri)
    }
}

fn store() -> &'static SchemaStore {
    static STORE: OnceLock<SchemaStore> = OnceLock::new();
    STORE.get_or_init(SchemaStore::new)
}

/// Validate a JSON value against an embedded CSP 0.19.0 JSON Schema target
/// (e.g. `"craft_metadata.schema.json"` or `"common.schema.json#/$defs/CraftId"`).
pub fn validate_schema(schema_ref: &str, value: &Value) -> Result<(), String> {
    let validator = store().validator_for(schema_ref)?;
    if let Err(err) = validator.validate(value) {
        return Err(format!("schema validation failed for {schema_ref}: {err}"));
    }
    Ok(())
}

pub fn raw_schema(name: &str) -> Option<&'static str> {
    let clean = name.strip_prefix("schemas/").unwrap_or(name);
    EMBEDDED_SCHEMAS
        .iter()
        .find(|(k, _)| *k == clean)
        .map(|(_, v)| *v)
}
