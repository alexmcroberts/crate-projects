use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use crate_projects::csp::{
    canonical::{
        RawJsonValue, RevisionInput, encode_canonical_craft_document, parse_raw_json_str,
        parse_strict_json_object, parse_strict_yaml_object, raw_to_canonical_json_bytes,
    },
    schemas::validate_schema,
    uri::StoreUri,
    verify::{
        parse_craft_document, parse_manifest, parse_metadata_yaml, validate_index_value,
        verify_content, verify_index_history, verify_metadata_history, verify_revision,
    },
};
use serde_json::Value;

const REQUIRED_OFFLINE_OPERATIONS: &[&str] = &[
    "schema",
    "parse_object",
    "metadata",
    "metadata_history",
    "revision",
    "content",
    "manifest_diff",
    "index_digest",
    "canonical_json",
    "canonical_craft_document",
    "index_history",
];

const PROTOCOL_WRITE_OPERATIONS: &[&str] = &[
    "deprecate_with_stale_digest",
    "fetch_unpinned_asset",
    "publish_pinned_asset",
    "retry_update",
];

fn csp_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/csp")
}

fn collect_suite_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_suite_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("json") {
            out.push(path);
        }
    }
}

fn parse_suite_json(path: &Path) -> Value {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    match serde_json::from_str::<Value>(&text) {
        Ok(value) => value,
        Err(_) => {
            assert!(
                path.ends_with("protocol/canonical_json.json"),
                "unexpected JSON parse failure in {}",
                path.display()
            );
            let sanitized = text.replace("\\ud800", "__CSP_LONE_SURROGATE_D800__");
            serde_json::from_str(&sanitized)
                .unwrap_or_else(|e| panic!("sanitized parse failed for {}: {e}", path.display()))
        }
    }
}

fn resolve_bytes_spec(conformance_dir: &Path, spec: &Value) -> Vec<u8> {
    let obj = spec.as_object().expect("Bytes object");
    if let Some(source) = obj.get("source").and_then(Value::as_str) {
        assert_eq!(obj.len(), 1, "Bytes source object must have 1 key");
        let target = conformance_dir.join(source);
        let canonical_fixtures = conformance_dir.join("fixtures").canonicalize().unwrap();
        let canonical_target = target
            .canonicalize()
            .unwrap_or_else(|e| panic!("missing fixture {}: {e}", target.display()));
        assert!(
            canonical_target.starts_with(&canonical_fixtures),
            "fixture escaped fixtures dir: {}",
            target.display()
        );
        fs::read(&canonical_target).unwrap()
    } else if let Some(hex_str) = obj.get("hex").and_then(Value::as_str) {
        assert_eq!(obj.len(), 1, "Bytes hex object must have 1 key");
        let compact: String = hex_str.split(' ').collect();
        let bytes = hex::decode(&compact).expect("valid hex bytes");
        assert!(bytes.len() <= 32, "hex byte fixture exceeds 32 bytes");
        bytes
    } else {
        panic!("unexpected Bytes spec: {spec}");
    }
}

fn raw_field<'a>(entries: &'a [(Result<String, String>, RawJsonValue)], key: &str) -> Option<&'a RawJsonValue> {
    entries
        .iter()
        .find_map(|(k, v)| match k {
            Ok(s) if s == key => Some(v),
            _ => None,
        })
}

fn raw_str(val: &RawJsonValue) -> &str {
    match val {
        RawJsonValue::String(Ok(s)) => s.as_str(),
        _ => panic!("expected ok string in RawJsonValue"),
    }
}

fn raw_bool(val: &RawJsonValue) -> bool {
    match val {
        RawJsonValue::Bool(b) => *b,
        _ => panic!("expected bool in RawJsonValue"),
    }
}

#[test]
fn corpus_loads_and_validates_all_suites() {
    let root = csp_root();
    let conformance_dir = root.join("conformance");
    let cases_dir = conformance_dir.join("cases");
    let schemas_dir = root.join("spec/schemas");

    let mut suite_paths = Vec::new();
    collect_suite_files(&cases_dir, &mut suite_paths);
    assert!(!suite_paths.is_empty(), "no CSP conformance suites found");

    let suite_schema_val: Value =
        serde_json::from_str(&fs::read_to_string(conformance_dir.join("suite.schema.json")).unwrap())
            .expect("suite.schema.json");
    let suite_validator = jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&suite_schema_val)
        .expect("build suite.schema.json validator");

    let schema_count = fs::read_dir(&schemas_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
        .count();
    assert!(schema_count >= 13, "expected all 13 CSP schema files, got {schema_count}");

    let mut counts_by_op: BTreeMap<String, usize> = BTreeMap::new();
    for path in &suite_paths {
        let suite = parse_suite_json(path);
        suite_validator.validate(&suite).unwrap_or_else(|err| {
            panic!("suite {} failed suite.schema.json: {err}", path.display())
        });

        let format_version = suite["format_version"].as_u64().unwrap();
        let spec_version = suite["spec_version"].as_str().unwrap();
        let operation = suite["operation"].as_str().unwrap().to_owned();
        assert_eq!(format_version, 1, "unsupported case format_version");
        assert_eq!(spec_version, "0.19.0", "unexpected spec_version");

        let tests = suite["tests"].as_array().unwrap();
        assert!(!tests.is_empty());
        let mut ids = BTreeSet::new();
        for case in tests {
            let id = case["id"].as_str().unwrap();
            assert!(ids.insert(id.to_owned()), "duplicate test id {id} in {}", path.display());
            let input = &case["input"];
            if let Some(bytes_spec) = input.get("bytes") {
                let _ = resolve_bytes_spec(&conformance_dir, bytes_spec);
            }
            if let Some(asset_spec) = input.get("asset") {
                let _ = resolve_bytes_spec(&conformance_dir, asset_spec);
            }
            if operation == "index_digest" {
                let _ = resolve_bytes_spec(&conformance_dir, &input["expected_serialization"]);
            }
            if operation == "canonical_json"
                && let Some(ser) = input.get("expected_serialization")
            {
                let _ = resolve_bytes_spec(&conformance_dir, ser);
            }
            if operation == "canonical_craft_document" {
                let _ = resolve_bytes_spec(&conformance_dir, &input["expected_serialization"]);
            }
            if operation == "revision" || operation == "content" {
                for entry in input["files"].as_array().unwrap() {
                    let _ = resolve_bytes_spec(&conformance_dir, &entry["bytes"]);
                }
            }
        }
        *counts_by_op.entry(operation).or_default() += tests.len();
    }

    for op in REQUIRED_OFFLINE_OPERATIONS {
        assert!(
            counts_by_op.contains_key(*op),
            "missing required offline conformance operation: {op}"
        );
    }
    for op in PROTOCOL_WRITE_OPERATIONS {
        assert!(
            counts_by_op.contains_key(*op),
            "missing protocol write suite: {op}"
        );
    }
    eprintln!("CSP 0.19.0 conformance corpus counts: {counts_by_op:?}");
}

#[test]
fn conformance_all_11_operations() {
    let root = csp_root();
    let conformance_dir = root.join("conformance");
    let cases_dir = conformance_dir.join("cases");
    let mut suite_paths = Vec::new();
    collect_suite_files(&cases_dir, &mut suite_paths);

    let mut executed_ops = BTreeSet::new();
    let mut total_cases = 0usize;
    let mut failures = Vec::new();

    for path in &suite_paths {
        let suite = parse_suite_json(path);
        let op = suite["operation"].as_str().unwrap();
        if PROTOCOL_WRITE_OPERATIONS.contains(&op) {
            continue;
        }
        executed_ops.insert(op.to_string());

        if op == "canonical_json" {
            let raw_text = fs::read_to_string(path).unwrap();
            let raw_root = parse_raw_json_str(&raw_text).expect("raw canonical_json.json");
            let RawJsonValue::Object(root_entries) = raw_root else {
                panic!("expected object");
            };
            let RawJsonValue::Array(cases) = raw_field(&root_entries, "tests").unwrap() else {
                panic!("expected tests array");
            };
            for case in cases {
                total_cases += 1;
                let RawJsonValue::Object(c_entries) = case else {
                    panic!("expected case object");
                };
                let id = raw_str(raw_field(c_entries, "id").unwrap());
                let expected_valid = raw_bool(raw_field(c_entries, "valid").unwrap());
                let RawJsonValue::Object(in_entries) = raw_field(c_entries, "input").unwrap() else {
                    panic!("expected input object");
                };
                let val = raw_field(in_entries, "value").unwrap();
                let res = raw_to_canonical_json_bytes(val).and_then(|bytes| {
                    if let Some(RawJsonValue::Object(ser_entries)) =
                        raw_field(in_entries, "expected_serialization")
                    {
                        let source = raw_str(raw_field(ser_entries, "source").unwrap());
                        let expected_bytes = fs::read(conformance_dir.join(source)).unwrap();
                        if bytes != expected_bytes {
                            return Err(format!(
                                "canonical bytes mismatch: got {:?}, expected {:?}",
                                String::from_utf8_lossy(&bytes),
                                String::from_utf8_lossy(&expected_bytes)
                            ));
                        }
                    }
                    Ok(())
                });
                if res.is_ok() != expected_valid {
                    failures.push(format!(
                        "{}::{id} expected valid={expected_valid}, got {res:?}",
                        path.display()
                    ));
                }
            }
            continue;
        }

        for case in suite["tests"].as_array().unwrap() {
            total_cases += 1;
            let id = case["id"].as_str().unwrap();
            let expected_valid = case["valid"].as_bool().unwrap();
            let input = &case["input"];

            let res: Result<(), String> = match op {
                "schema" => {
                    let schema = input["schema"].as_str().unwrap();
                    validate_schema(schema, &input["data"])
                }
                "parse_object" => {
                    let encoding = input["encoding"].as_str().unwrap();
                    let limit = input["limit"].as_u64().unwrap() as usize;
                    let bytes = resolve_bytes_spec(&conformance_dir, &input["bytes"]);
                    match encoding {
                        "json" => parse_strict_json_object(&bytes, limit).map(|_| ()),
                        "yaml" => parse_strict_yaml_object(&bytes, limit).map(|_| ()),
                        other => Err(format!("unknown encoding {other}")),
                    }
                }
                "metadata" => {
                    let bytes = resolve_bytes_spec(&conformance_dir, &input["bytes"]);
                    parse_metadata_yaml(&bytes, false).map(|_| ())
                }
                "metadata_history" => {
                    let parent = input["parent"].as_object().unwrap();
                    let child = input["child"].as_object().unwrap();
                    let parent_digest = input["parent_digest"].as_str().unwrap();
                    verify_metadata_history(parent, child, parent_digest)
                }
                "revision" => {
                    let expected_digest = input["expected_digest"].as_str().unwrap();
                    let files: Vec<RevisionInput> = input["files"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|f| RevisionInput {
                            path: f["path"].as_str().unwrap().to_string(),
                            content: resolve_bytes_spec(&conformance_dir, &f["bytes"]),
                            executable: f["executable"].as_bool().unwrap(),
                        })
                        .collect();
                    verify_revision(&files, expected_digest).map(|_| ())
                }
                "content" => {
                    let expected_digest = input["expected_digest"].as_str().unwrap();
                    let files: Vec<RevisionInput> = input["files"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|f| RevisionInput {
                            path: f["path"].as_str().unwrap().to_string(),
                            content: resolve_bytes_spec(&conformance_dir, &f["bytes"]),
                            executable: f["executable"].as_bool().unwrap(),
                        })
                        .collect();
                    verify_content(&files, expected_digest).map(|_| ())
                }
                "manifest_diff" => {
                    let prev_bytes = serde_json::to_vec(&input["previous"]).unwrap();
                    let curr_bytes = serde_json::to_vec(&input["current"]).unwrap();
                    let prev = parse_manifest(&prev_bytes, None);
                    let curr = parse_manifest(&curr_bytes, None);
                    match (prev, curr) {
                        (Ok(p), Ok(c)) => {
                            let actual = c.changed_paths(&p);
                            let expected: Vec<String> = input["expected_paths"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(|v| v.as_str().unwrap().to_string())
                                .collect();
                            if actual == expected {
                                Ok(())
                            } else {
                                Err(format!("diff mismatch: got {actual:?}, expected {expected:?}"))
                            }
                        }
                        (Err(e), _) | (_, Err(e)) => Err(e),
                    }
                }
                "index_digest" => {
                    let store_str = input["store"].as_str().unwrap();
                    let craft_id = input["id"].as_str().unwrap();
                    let expected_bytes =
                        resolve_bytes_spec(&conformance_dir, &input["expected_serialization"]);
                    let expected_digest = input["expected_digest"].as_str().unwrap();
                    StoreUri::parse(store_str).and_then(|store| {
                        let stored = validate_index_value(&input["index"], &store, craft_id)?;
                        let actual_bytes = match &stored {
                            crate_projects::csp::model::StoredIndex::Index(idx) => {
                                idx.canonical_bytes()?
                            }
                            crate_projects::csp::model::StoredIndex::Tombstone(t) => {
                                t.canonical_bytes()?
                            }
                        };
                        let actual_digest = stored.index_digest()?;
                        if actual_bytes != expected_bytes {
                            return Err(format!(
                                "index serialization mismatch: got {}, expected {}",
                                String::from_utf8_lossy(&actual_bytes),
                                String::from_utf8_lossy(&expected_bytes)
                            ));
                        }
                        if actual_digest != expected_digest {
                            return Err(format!(
                                "index digest mismatch: got {actual_digest}, expected {expected_digest}"
                            ));
                        }
                        Ok(())
                    })
                }
                "canonical_craft_document" => {
                    let meta = input["metadata"].as_object().unwrap();
                    let body = input["body"].as_str().unwrap();
                    let expected_bytes =
                        resolve_bytes_spec(&conformance_dir, &input["expected_serialization"]);
                    encode_canonical_craft_document(meta, body).and_then(|bytes| {
                        if bytes != expected_bytes {
                            return Err(format!(
                                "CRAFT.md canonical mismatch:\nGOT:\n{}\nEXPECTED:\n{}",
                                String::from_utf8_lossy(&bytes),
                                String::from_utf8_lossy(&expected_bytes)
                            ));
                        }
                        parse_craft_document(&bytes, false).map(|_| ())
                    })
                }
                "index_history" => {
                    let store_str = input["store"].as_str().unwrap();
                    let craft_id = input["id"].as_str().unwrap();
                    let entries = input["entries"].as_array().unwrap();
                    StoreUri::parse(store_str)
                        .and_then(|store| verify_index_history(&store, craft_id, entries))
                }
                other => Err(format!("unimplemented operation {other}")),
            };

            if res.is_ok() != expected_valid {
                failures.push(format!(
                    "{} ({op})::{id} expected valid={expected_valid}, got {res:?}",
                    path.display()
                ));
            }
        }
    }

    for req in REQUIRED_OFFLINE_OPERATIONS {
        assert!(
            executed_ops.contains(*req),
            "required conformance operation was not executed: {req}"
        );
    }

    assert!(
        failures.is_empty(),
        "{} conformance failures out of {total_cases} cases:\n{}",
        failures.len(),
        failures.join("\n")
    );
    eprintln!(
        "Passed 100% of {total_cases} CSP 0.19.0 conformance cases across all {} operations",
        executed_ops.len()
    );
}
