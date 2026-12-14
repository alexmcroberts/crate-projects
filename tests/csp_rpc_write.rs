use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Value, json};

use crate_projects::csp::adapter::{AccessTier, MemorySpaceAdapter};
use crate_projects::csp::canonical::encode_canonical_craft_document;
use crate_projects::csp::model::{Audience, AudienceScope, StoredIndex};
use crate_projects::csp::replay::{CraftEvent, replay_craft_events};
use crate_projects::csp::rpc::{RpcConfig, RpcDispatcher};
use crate_projects::csp::uri::{StoreUri, new_craft_id};
use crate_projects::csp::verify::parse_and_validate_store_metadata;
use crate_projects::csp::writes::CspWriteHandler;

const ACTOR_ALICE: &str = "atproto/did:plc:alicewriter12345";
const ACTOR_BOB: &str = "atproto/did:plc:bobcollaborator6";
const STORE_URI: &str = "csp+at-space://did:plc:alicewriter12345/team-crafts";
const OTHER_STORE: &str = "csp+at-space://did:plc:bobcollaborator6/source-store";

fn writable_dispatcher() -> (Arc<MemorySpaceAdapter>, Arc<RpcDispatcher>) {
    let adapter = Arc::new(MemorySpaceAdapter::with_default_atproto_scope(true));
    adapter.set_actor(Some(ACTOR_ALICE.to_string()));
    let handler = Arc::new(CspWriteHandler::new(adapter.clone()));
    let dispatcher = Arc::new(RpcDispatcher::new(adapter.clone(), RpcConfig::default()).with_write_handler(handler));
    (adapter, dispatcher)
}

fn canonical_craft_doc(
    id: &str,
    name: &str,
    desc: &str,
    kinds: &[&str],
    provenance: Value,
    extra: &[(&str, Value)],
    body: &str,
) -> String {
    let mut obj = serde_json::Map::new();
    obj.insert("csp_spec".into(), Value::String("0.19.0".to_string()));
    obj.insert("id".into(), Value::String(id.to_string()));
    obj.insert("name".into(), Value::String(name.to_string()));
    obj.insert("description".into(), Value::String(desc.to_string()));
    obj.insert(
        "kinds".into(),
        Value::Array(kinds.iter().map(|k| Value::String((*k).to_string())).collect()),
    );
    obj.insert(
        "authors".into(),
        Value::Array(vec![json!({ "uri": ACTOR_ALICE, "name": "Alice" })]),
    );
    obj.insert(
        "tags".into(),
        Value::Array(vec![Value::String("rust".into())]),
    );
    obj.insert("provenance".into(), provenance);
    for (k, v) in extra {
        obj.insert((*k).to_string(), v.clone());
    }
    let bytes = encode_canonical_craft_document(&obj, body).expect("encode canonical CRAFT.md");
    String::from_utf8(bytes).unwrap()
}

fn first_provenance() -> Value {
    json!([{
        "action": "created",
        "at": "2026-12-01T10:00:00.000Z",
        "by": ACTOR_ALICE,
        "environment": {
            "csp.client.name": "test-harness",
            "csp.client.version": "0.1.0"
        }
    }])
}

fn next_provenance(parent_digest: &str, base: &Value) -> Value {
    let mut arr = base.as_array().cloned().unwrap();
    arr.push(json!({
        "action": "revised",
        "at": "2026-12-02T10:00:00.000Z",
        "by": ACTOR_ALICE,
        "parent": parent_digest,
        "environment": {
            "csp.client.name": "test-harness",
            "csp.client.version": "0.1.0"
        }
    }));
    Value::Array(arr)
}

#[tokio::test]
async fn stores_create_update_discover_and_access_control() {
    let (adapter, rpc) = writable_dispatcher();

    // Writable discovery exposes all 18 methods (8 read + 10 write)
    let disc = rpc.call("rpc.discover", &json!({})).await.unwrap();
    let methods = disc["methods"].as_array().unwrap();
    assert_eq!(methods.len(), 18);

    // Organization audience refused on stores/create
    let org_err = rpc
        .call(
            "stores/create",
            &json!({
                "store_uri": STORE_URI,
                "metadata": {
                    "name": "team-crafts",
                    "description": "Team crafts",
                    "guidelines": "Strict review",
                    "tags": ["rust"],
                    "curator": { "uri": ACTOR_ALICE }
                },
                "audience": { "scope": "organization" }
            }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(org_err["code"], 1003); // PermissionDenied

    // Create shared store
    let meta = json!({
        "name": "team-crafts",
        "description": "Team crafts",
        "guidelines": "Strict review",
        "tags": ["rust", "atproto"],
        "curator": { "uri": ACTOR_ALICE, "name": "Alice" }
    });
    let created = rpc
        .call(
            "stores/create",
            &json!({
                "store_uri": STORE_URI,
                "metadata": meta,
                "audience": { "scope": "shared" }
            }),
        )
        .await
        .unwrap();
    assert_eq!(created["store"]["uri"], STORE_URI);
    assert_eq!(created["store"]["audience"]["scope"], "shared");
    let d1 = created["store"]["metadata_digest"].as_str().unwrap().to_string();

    // Idempotent retry succeeds identically
    let retried = rpc
        .call(
            "stores/create",
            &json!({
                "store_uri": STORE_URI,
                "metadata": meta,
                "audience": { "scope": "shared" }
            }),
        )
        .await
        .unwrap();
    assert_eq!(retried["store"]["metadata_digest"], d1);

    // Different metadata at same location -> AlreadyExists (1002)
    let dup_err = rpc
        .call(
            "stores/create",
            &json!({
                "store_uri": STORE_URI,
                "metadata": {
                    "name": "other-name",
                    "description": "Team crafts",
                    "guidelines": "Strict review",
                    "tags": ["rust"],
                    "curator": { "uri": ACTOR_ALICE }
                },
                "audience": { "scope": "shared" }
            }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(dup_err["code"], 1002);

    // Populate stores/search cache then update metadata -> must invalidate search cache
    let search_before = rpc
        .call("stores/search", &json!({ "query": { "text": "Strict" } }))
        .await
        .unwrap();
    assert_eq!(search_before["hits"].as_array().unwrap().len(), 1);

    // Stale metadata digest -> PreconditionFailed (1007) with /expected_metadata_digest
    let new_meta = json!({
        "name": "team-crafts",
        "description": "Updated description",
        "guidelines": "Updated guidelines",
        "tags": ["rust", "csp"],
        "curator": { "uri": ACTOR_ALICE, "name": "Alice" }
    });
    let stale_err = rpc
        .call(
            "stores/update",
            &json!({
                "store_uri": STORE_URI,
                "metadata": new_meta,
                "expected_metadata_digest": format!("sha256:{}", "0".repeat(64))
            }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(stale_err["code"], 1007);
    assert_eq!(stale_err["data"]["parameter"], "/expected_metadata_digest");

    // Valid update
    let updated = rpc
        .call(
            "stores/update",
            &json!({
                "store_uri": STORE_URI,
                "metadata": new_meta,
                "expected_metadata_digest": d1
            }),
        )
        .await
        .unwrap();
    let d2 = updated["store"]["metadata_digest"].as_str().unwrap().to_string();
    assert_ne!(d1, d2);

    // Idempotent retry with stale digest succeeds when metadata already equals new_meta
    let retry_upd = rpc
        .call(
            "stores/update",
            &json!({
                "store_uri": STORE_URI,
                "metadata": new_meta,
                "expected_metadata_digest": d1
            }),
        )
        .await
        .unwrap();
    assert_eq!(retry_upd["store"]["metadata_digest"], d2);

    // stores/search sees updated metadata (cache was cleared)
    let search_after = rpc
        .call("stores/search", &json!({ "query": { "text": "Updated" } }))
        .await
        .unwrap();
    assert_eq!(search_after["hits"].as_array().unwrap().len(), 1);

    // Write tier cannot update store metadata (Admin only)
    adapter.set_store_access(STORE_URI, AccessTier::Write);
    let perm_err = rpc
        .call(
            "stores/update",
            &json!({
                "store_uri": STORE_URI,
                "metadata": meta,
                "expected_metadata_digest": d2
            }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(perm_err["code"], 1003);

    // AccessTier::None fails with NotFound(store) without existence disclosure
    adapter.set_store_access(STORE_URI, AccessTier::None);
    let hidden_err = rpc
        .call(
            "stores/update",
            &json!({
                "store_uri": STORE_URI,
                "metadata": meta,
                "expected_metadata_digest": d2
            }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(hidden_err["code"], 1001);
    assert_eq!(hidden_err["data"]["resource"]["kind"], "store");
}

#[tokio::test]
async fn craft_publish_update_sanitization_history_and_reselection() {
    let (adapter, rpc) = writable_dispatcher();
    adapter
        .init_disposable_store(
            STORE_URI,
            "team-crafts",
            ACTOR_ALICE,
            "Alice",
            Audience {
                scope: AudienceScope::Shared,
            },
        )
        .unwrap();

    let id = new_craft_id();
    let craft_uri = format!("{STORE_URI}#{id}");
    let prov1 = first_provenance();
    let doc1 = canonical_craft_doc(
        &id,
        "alpha-craft",
        "First revision",
        &["procedure"],
        prov1.clone(),
        &[],
        "# Alpha\n\nBody one.\n",
    );

    // 1. Noncanonical CRLF frontmatter -> InvalidSubmission(invalid_data)
    let crlf_doc = doc1.replacen("---\n", "---\r\n", 1);
    let bad_crlf = rpc
        .call(
            "crafts/publish",
            &json!({
                "craft_uri": craft_uri,
                "revision": { "document": crlf_doc }
            }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(bad_crlf["code"], 1006);
    assert_eq!(bad_crlf["data"]["reason"], "invalid_data");

    // 2. preferences.yml in assets -> InvalidSubmission(local_data)
    let bad_pref = rpc
        .call(
            "crafts/publish",
            &json!({
                "craft_uri": craft_uri,
                "revision": {
                    "document": doc1,
                    "assets": {
                        "local/preferences.yml": { "text": "k: v\n", "media_type": "application/yaml" }
                    }
                }
            }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(bad_pref["code"], 1006);
    assert_eq!(bad_pref["data"]["reason"], "local_data");

    // 3. effort.sources -> InvalidSubmission(local_data)
    let doc_sources = canonical_craft_doc(
        &id,
        "alpha-craft",
        "First revision",
        &["procedure"],
        prov1.clone(),
        &[(
            "effort",
            json!({ "sources": [{ "reference": "claude-code://session/1" }] }),
        )],
        "# Alpha\n",
    );
    let bad_sources = rpc
        .call(
            "crafts/publish",
            &json!({
                "craft_uri": craft_uri,
                "revision": { "document": doc_sources }
            }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(bad_sources["code"], 1006);
    assert_eq!(bad_sources["data"]["reason"], "local_data");

    // 4. evidence without allowed_audience or personal allowed_audience in shared store -> audience_mismatch
    let doc_aud = canonical_craft_doc(
        &id,
        "alpha-craft",
        "First revision",
        &["procedure"],
        prov1.clone(),
        &[(
            "evidence",
            json!([{ "summary": "Personal trace", "allowed_audience": { "scope": "personal" } }]),
        )],
        "# Alpha\n",
    );
    let bad_aud = rpc
        .call(
            "crafts/publish",
            &json!({
                "craft_uri": craft_uri,
                "revision": { "document": doc_aud }
            }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(bad_aud["code"], 1006);
    assert_eq!(bad_aud["data"]["reason"], "audience_mismatch");

    // 5. craft_manifest.json inside assets -> INVALID_PARAMS (-32602) invalid_file_paths
    let bad_manifest = rpc
        .call(
            "crafts/publish",
            &json!({
                "craft_uri": craft_uri,
                "revision": {
                    "document": doc1,
                    "assets": { "craft_manifest.json": { "text": "{}" } }
                }
            }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(bad_manifest["code"], -32602);
    assert_eq!(bad_manifest["data"]["reason"], "invalid_file_paths");

    // 6. Valid publish with asset + source_craft_uri
    let source_uri = format!("{OTHER_STORE}#{id}@sha256:{}", "a".repeat(64));
    let pub1 = rpc
        .call(
            "crafts/publish",
            &json!({
                "craft_uri": craft_uri,
                "revision": {
                    "document": doc1,
                    "assets": {
                        "scripts/run.sh": { "text": "#!/bin/sh\necho ok\n", "media_type": "text/x-shellscript", "executable": true }
                    }
                },
                "source_craft_uri": source_uri
            }),
        )
        .await
        .unwrap();
    let rev1_digest = pub1["craft"]["index"]["default_revision_digest"]
        .as_str()
        .unwrap()
        .to_string();
    let idx1_digest = pub1["craft"]["index_digest"].as_str().unwrap().to_string();

    // Retry publish with wrong expected_revision_digest -> MUST fail manifest_digest_mismatch!
    let wrong_exp = rpc
        .call(
            "crafts/publish",
            &json!({
                "craft_uri": craft_uri,
                "revision": {
                    "document": doc1,
                    "assets": {
                        "scripts/run.sh": { "text": "#!/bin/sh\necho ok\n", "media_type": "text/x-shellscript", "executable": true }
                    }
                },
                "expected_revision_digest": format!("sha256:{}", "b".repeat(64)),
                "source_craft_uri": source_uri
            }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(wrong_exp["code"], 1006);
    assert_eq!(wrong_exp["data"]["reason"], "manifest_digest_mismatch");

    // Valid idempotent retry publish -> succeeds!
    let pub1_retry = rpc
        .call(
            "crafts/publish",
            &json!({
                "craft_uri": craft_uri,
                "revision": {
                    "document": doc1,
                    "assets": {
                        "scripts/run.sh": { "text": "#!/bin/sh\necho ok\n", "media_type": "text/x-shellscript", "executable": true }
                    }
                },
                "expected_revision_digest": rev1_digest,
                "source_craft_uri": source_uri
            }),
        )
        .await
        .unwrap();
    assert_eq!(pub1_retry["craft"]["index_digest"], idx1_digest);

    // 7. Update without extending provenance -> InvalidSubmission(invalid_data)
    let bad_hist_doc = canonical_craft_doc(
        &id,
        "beta-craft",
        "Bad history",
        &["procedure"],
        first_provenance(),
        &[],
        "# Beta\n",
    );
    let bad_hist = rpc
        .call(
            "crafts/update",
            &json!({
                "craft_uri": craft_uri,
                "revision": { "document": bad_hist_doc },
                "expected_index_digest": idx1_digest
            }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(bad_hist["code"], 1006);
    assert_eq!(bad_hist["data"]["reason"], "invalid_data");

    // 8. Update switching to intention kind -> InvalidSubmission(invalid_data)
    let prov2 = next_provenance(&rev1_digest, &prov1);
    let intention_doc = canonical_craft_doc(
        &id,
        "beta-craft",
        "Intention switch",
        &["intention"],
        prov2.clone(),
        &[],
        "# Intention\n",
    );
    let bad_kind = rpc
        .call(
            "crafts/update",
            &json!({
                "craft_uri": craft_uri,
                "revision": { "document": intention_doc },
                "expected_index_digest": idx1_digest
            }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(bad_kind["code"], 1006);

    // 9. Valid update to rev2
    let doc2 = canonical_craft_doc(
        &id,
        "beta-craft",
        "Second revision",
        &["procedure"],
        prov2,
        &[],
        "# Beta\n\nBody two.\n",
    );
    let upd2 = rpc
        .call(
            "crafts/update",
            &json!({
                "craft_uri": craft_uri,
                "revision": { "document": doc2 },
                "expected_index_digest": idx1_digest
            }),
        )
        .await
        .unwrap();
    let rev2_digest = upd2["craft"]["index"]["default_revision_digest"]
        .as_str()
        .unwrap()
        .to_string();
    let idx2_digest = upd2["craft"]["index_digest"].as_str().unwrap().to_string();
    assert_ne!(rev2_digest, rev1_digest);

    // Retry update with stale idx1_digest succeeds
    let upd2_retry = rpc
        .call(
            "crafts/update",
            &json!({
                "craft_uri": craft_uri,
                "revision": { "document": doc2 },
                "expected_index_digest": idx1_digest
            }),
        )
        .await
        .unwrap();
    assert_eq!(upd2_retry["craft"]["index_digest"], idx2_digest);

    // Reselecting older rev1 with stale idx1_digest fails PreconditionFailed
    let stale_reselect = rpc
        .call(
            "crafts/update",
            &json!({
                "craft_uri": craft_uri,
                "revision": {
                    "document": doc1,
                    "assets": {
                        "scripts/run.sh": { "text": "#!/bin/sh\necho ok\n", "media_type": "text/x-shellscript", "executable": true }
                    }
                },
                "expected_index_digest": idx1_digest
            }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(stale_reselect["code"], 1007);
    assert_eq!(stale_reselect["data"]["parameter"], "/expected_index_digest");

    // Reselecting rev1 with current idx2_digest restores alpha-craft while keeping rev2 + rev1's original source!
    let upd3 = rpc
        .call(
            "crafts/update",
            &json!({
                "craft_uri": craft_uri,
                "revision": {
                    "document": doc1,
                    "assets": {
                        "scripts/run.sh": { "text": "#!/bin/sh\necho ok\n", "media_type": "text/x-shellscript", "executable": true }
                    }
                },
                "expected_index_digest": idx2_digest
            }),
        )
        .await
        .unwrap();
    assert_eq!(upd3["craft"]["index"]["default_revision_digest"], rev1_digest);
    assert_eq!(
        upd3["craft"]["index"]["revisions"][&rev1_digest]["source"],
        source_uri
    );
    assert!(upd3["craft"]["index"]["revisions"][&rev2_digest].is_object());
}

#[tokio::test]
async fn lifecycle_deletion_corruption_and_replay_consistency() {
    let (adapter, rpc) = writable_dispatcher();
    adapter
        .init_disposable_store(
            STORE_URI,
            "team-crafts",
            ACTOR_ALICE,
            "Alice",
            Audience {
                scope: AudienceScope::Personal,
            },
        )
        .unwrap();

    let id = new_craft_id();
    let craft_uri = format!("{STORE_URI}#{id}");
    let prov1 = first_provenance();
    let doc1 = canonical_craft_doc(
        &id,
        "lifecycle-craft",
        "Revision 1",
        &["note"],
        prov1.clone(),
        &[],
        "# Note 1\n",
    );
    let pub1 = rpc
        .call(
            "crafts/publish",
            &json!({ "craft_uri": craft_uri, "revision": { "document": doc1 } }),
        )
        .await
        .unwrap();
    let rev1 = pub1["craft"]["index"]["default_revision_digest"]
        .as_str()
        .unwrap()
        .to_string();
    let idx1 = pub1["craft"]["index_digest"].as_str().unwrap().to_string();

    let doc2 = canonical_craft_doc(
        &id,
        "lifecycle-craft",
        "Revision 2",
        &["note"],
        next_provenance(&rev1, &prov1),
        &[],
        "# Note 2\n",
    );
    let upd2 = rpc
        .call(
            "crafts/update",
            &json!({
                "craft_uri": craft_uri,
                "revision": { "document": doc2 },
                "expected_index_digest": idx1
            }),
        )
        .await
        .unwrap();
    let rev2 = upd2["craft"]["index"]["default_revision_digest"]
        .as_str()
        .unwrap()
        .to_string();
    let idx2 = upd2["craft"]["index_digest"].as_str().unwrap().to_string();

    // Revoke default revision (rev2) -> unpinned fetch fails Revoked (1012) with default_revision_digest
    let rev2_uri = format!("{craft_uri}@{rev2}");
    let revoked = rpc
        .call(
            "crafts/revisions/revoke",
            &json!({
                "craft_uri": rev2_uri,
                "expected_index_digest": idx2,
                "reason": "Security fix pending"
            }),
        )
        .await
        .unwrap();
    let idx3 = revoked["craft"]["index_digest"].as_str().unwrap().to_string();

    let unpinned_fetch_err = rpc
        .call("crafts/fetch", &json!({ "craft_uri": craft_uri }))
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(unpinned_fetch_err["code"], 1012);
    assert_eq!(
        unpinned_fetch_err["data"]["default_revision_digest"],
        rev2
    );

    // Pinned fetch still succeeds on revoked revision
    let pinned_fetch = rpc
        .call("crafts/fetch", &json!({ "craft_uri": rev2_uri }))
        .await
        .unwrap();
    assert_eq!(pinned_fetch["craft"]["revision"]["digest"], rev2);

    // Retry revoke with stale idx2 succeeds!
    let revoke_retry = rpc
        .call(
            "crafts/revisions/revoke",
            &json!({
                "craft_uri": rev2_uri,
                "expected_index_digest": idx2,
                "reason": "Security fix pending"
            }),
        )
        .await
        .unwrap();
    assert_eq!(revoke_retry["craft"]["index_digest"], idx3);

    // Unrevoke rev2
    let unrevoked = rpc
        .call(
            "crafts/revisions/unrevoke",
            &json!({
                "craft_uri": rev2_uri,
                "expected_index_digest": idx3,
                "reason": "Verified safe"
            }),
        )
        .await
        .unwrap();
    let idx4 = unrevoked["craft"]["index_digest"].as_str().unwrap().to_string();

    // Deprecate & Undeprecate
    let deprecated = rpc
        .call(
            "crafts/deprecate",
            &json!({
                "craft_uri": craft_uri,
                "expected_index_digest": idx4,
                "reason": "Superseded"
            }),
        )
        .await
        .unwrap();
    let idx5 = deprecated["craft"]["index_digest"].as_str().unwrap().to_string();
    assert_eq!(
        deprecated["craft"]["index"]["deprecated"]["at"],
        deprecated["craft"]["index"]["updated_at"]
    );
    let undeprecated = rpc
        .call(
            "crafts/undeprecate",
            &json!({
                "craft_uri": craft_uri,
                "expected_index_digest": idx5,
                "reason": "Restored"
            }),
        )
        .await
        .unwrap();
    let idx6 = undeprecated["craft"]["index_digest"].as_str().unwrap().to_string();

    // Delete default revision (rev2) -> INVALID_PARAMS default_revision_deletion
    let del_default_err = rpc
        .call(
            "crafts/revisions/delete",
            &json!({
                "craft_uri": rev2_uri,
                "expected_index_digest": idx6,
                "reason": "Try deleting default"
            }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(del_default_err["code"], -32602);
    assert_eq!(del_default_err["data"]["reason"], "default_revision_deletion");

    // Delete non-default revision (rev1)
    let rev1_uri = format!("{craft_uri}@{rev1}");
    let del_rev1 = rpc
        .call(
            "crafts/revisions/delete",
            &json!({
                "craft_uri": rev1_uri,
                "expected_index_digest": idx6,
                "reason": "Outdated"
            }),
        )
        .await
        .unwrap();
    let idx7 = del_rev1["craft"]["index_digest"].as_str().unwrap().to_string();

    // Deleted revision cannot be fetched, updated-to, or revoked; retry succeeds with stale idx6
    let fetch_del_rev = rpc
        .call("crafts/fetch", &json!({ "craft_uri": rev1_uri }))
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(fetch_del_rev["code"], 1011);
    assert_eq!(fetch_del_rev["data"]["resource"]["kind"], "revision");

    let retry_del_rev = rpc
        .call(
            "crafts/revisions/delete",
            &json!({
                "craft_uri": rev1_uri,
                "expected_index_digest": idx6,
                "reason": "Outdated"
            }),
        )
        .await
        .unwrap();
    assert_eq!(retry_del_rev["craft"]["index_digest"], idx7);

    // Corrupted craft_errors on write returns InvalidStoredData (1008)
    adapter.seed_craft_error(
        STORE_URI,
        &id,
        crate_projects::csp::errors::RpcError::invalid_stored_data(
            crate_projects::csp::errors::ErrorReason::InvalidData,
            crate_projects::csp::errors::ResourceKind::CraftIndex,
            None,
            "simulated index corruption",
        ),
    );
    let corrupt_err = rpc
        .call(
            "crafts/deprecate",
            &json!({
                "craft_uri": craft_uri,
                "expected_index_digest": idx7,
                "reason": "Check corruption"
            }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(corrupt_err["code"], 1008);
    {
        let mut g = adapter.state().write().unwrap();
        g.stores.get_mut(STORE_URI).unwrap().craft_errors.clear();
    }

    // Delete whole Craft
    let deleted = rpc
        .call(
            "crafts/delete",
            &json!({
                "craft_uri": craft_uri,
                "expected_index_digest": idx7,
                "reason": "Retired"
            }),
        )
        .await
        .unwrap();
    assert_eq!(deleted["craft"]["tombstone"]["id"], id);

    // Retry delete even with all-zero digest succeeds with same tombstone!
    let retry_del = rpc
        .call(
            "crafts/delete",
            &json!({
                "craft_uri": craft_uri,
                "expected_index_digest": format!("sha256:{}", "0".repeat(64)),
                "reason": "Retired"
            }),
        )
        .await
        .unwrap();
    assert_eq!(retry_del["craft"]["tombstone"], deleted["craft"]["tombstone"]);

    // Subsequent fetch/publish/update return Deleted(craft)
    for (m, p) in [
        ("crafts/fetch", json!({ "craft_uri": craft_uri })),
        ("crafts/publish", json!({ "craft_uri": craft_uri, "revision": { "document": doc1 } })),
    ] {
        let e = rpc.call(m, &p).await.unwrap_err().to_error_object();
        assert_eq!(e["code"], 1011);
        assert_eq!(e["data"]["resource"]["kind"], "craft");
    }

    // Verify full event-replay reconstruction reproduces the exact final tombstone!
    let events: Vec<CraftEvent> = {
        let g = adapter.state().read().unwrap();
        g.stores[STORE_URI].events[&id].clone()
    };
    let parsed_store = StoreUri::parse(STORE_URI).unwrap();
    let replayed = replay_craft_events(&events, &parsed_store).unwrap();
    let StoredIndex::Tombstone(replayed_tomb) = replayed else {
        panic!("expected tombstone after replay");
    };
    let final_tombstone = deleted["craft"]["tombstone"].clone();
    assert_eq!(
        replayed_tomb.canonical_bytes().unwrap(),
        crate_projects::csp::canonical::to_canonical_json_bytes(&final_tombstone).unwrap()
    );

    // Unauthenticated call returns Unauthenticated (1010)
    adapter.set_actor(None);
    let unauth = rpc
        .call(
            "crafts/publish",
            &json!({
                "craft_uri": format!("{STORE_URI}#{}", new_craft_id()),
                "revision": { "document": doc1 }
            }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(unauth["code"], 1010);
}

#[tokio::test]
async fn concurrent_writes_in_same_store_serialize_cleanly() {
    let (adapter, rpc) = writable_dispatcher();
    adapter
        .init_disposable_store(
            STORE_URI,
            "team-crafts",
            ACTOR_ALICE,
            "Alice",
            Audience {
                scope: AudienceScope::Personal,
            },
        )
        .unwrap();

    let mut handles = Vec::new();
    for idx in 0..10 {
        let rpc_clone = rpc.clone();
        handles.push(tokio::spawn(async move {
            let cid = new_craft_id();
            let uri = format!("{STORE_URI}#{cid}");
            let doc = canonical_craft_doc(
                &cid,
                &format!("concurrent-{idx}"),
                "Concurrent publish",
                &["insight"],
                first_provenance(),
                &[],
                &format!("# Concurrent {idx}\n"),
            );
            rpc_clone
                .call(
                    "crafts/publish",
                    &json!({
                        "craft_uri": uri,
                        "revision": { "document": doc }
                    }),
                )
                .await
                .unwrap()
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    let list = rpc
        .call("crafts/list", &json!({ "store_uri": STORE_URI }))
        .await
        .unwrap();
    assert_eq!(list["crafts"].as_array().unwrap().len(), 10);

    // Suppress unused warning on helper imports
    let _ = parse_and_validate_store_metadata;
    let _ = BTreeMap::<String, String>::new();
    let _ = ACTOR_BOB;
}
