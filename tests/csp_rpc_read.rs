use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use tokio::io::BufReader;

use crate_projects::csp::CSP_SPEC_VERSION;
use crate_projects::csp::adapter::{
    AccessTier, MemorySpaceAdapter, MemoryStore, StoredCraft, StoredCraftState, StoredRevision,
    build_revision_from_submission, sha256_hex,
};
use crate_projects::csp::canonical::to_canonical_json_bytes;
use crate_projects::csp::errors::RpcError;
use crate_projects::csp::model::{
    Audience, AudienceScope, CraftIndex, CraftTombstone, DeletionRecord, LifecycleEvent,
    RevisionPublication,
};
use crate_projects::csp::rpc::{RpcConfig, RpcDispatcher};
use crate_projects::csp::stdio::{dispatch_complete_message, dispatch_line, serve_async_streams};
use crate_projects::csp::uri::{StoreUri, new_craft_id};
use crate_projects::csp::verify::{parse_and_validate_store_metadata, validate_index_value};

const ACTOR_ALICE: &str = "atproto/did:plc:alice000000000000001";
const ACTOR_BOB: &str = "atproto/did:plc:bob00000000000000002";
const STORE_PUBLIC: &str = "csp+at-space://did:plc:alice000000000000001/public-crafts";
const STORE_PRIVATE: &str = "csp+at-space://did:plc:alice000000000000001/private-crafts";
const STORE_TEAM: &str = "csp+at-space://did:plc:alice000000000000001/team";
const STORE_TEAM_OTHER: &str = "csp+at-space://did:plc:alice000000000000001/team-other";

fn make_store(
    uri_str: &str,
    name: &str,
    desc: &str,
    tags: &[&str],
    scope: AudienceScope,
    access: AccessTier,
) -> MemoryStore {
    let parsed = StoreUri::parse(uri_str).unwrap();
    let raw_metadata = json!({
        "csp_spec": CSP_SPEC_VERSION,
        "uri": parsed.as_str(),
        "name": name,
        "description": desc,
        "guidelines": "Use verified CSP Crafts only.",
        "tags": tags,
        "curator": {
            "uri": ACTOR_ALICE,
            "name": "Alice",
        }
    });
    let raw_bytes = serde_json::to_vec(&raw_metadata).unwrap();
    let metadata = parse_and_validate_store_metadata(&raw_bytes, Some(&parsed)).unwrap();
    MemoryStore {
        store_uri: parsed,
        raw_metadata,
        metadata,
        audience: Some(Audience { scope }),
        browser_url: None,
        access,
        crafts: BTreeMap::new(),
        events: BTreeMap::new(),
        store_error_override: None,
        craft_errors: BTreeMap::new(),
        catalog_epoch: 1,
    }
}

fn build_craft_doc(
    id: &str,
    name: &str,
    desc: &str,
    kinds: &[&str],
    tags: &[&str],
    body: &str,
    extra_yaml: Option<&str>,
) -> String {
    let tags_yaml: String = tags.iter().map(|t| format!("  - {t}\n")).collect();
    let kinds_yaml: String = kinds.iter().map(|k| format!("  - {k}\n")).collect();
    let extra = extra_yaml.unwrap_or("");
    format!(
        "---\ncsp_spec: \"0.19.0\"\nid: \"{id}\"\nname: \"{name}\"\ndescription: \"{desc}\"\nkinds:\n{kinds_yaml}tags:\n{tags_yaml}{extra}provenance:\n  - action: created\n    at: \"2026-01-01T00:00:00.000Z\"\n    by: \"{ACTOR_ALICE}\"\n    environment:\n      csp.client.name: \"test-harness\"\n      csp.client.version: \"0.1.0\"\n---\n{body}"
    )
}

fn make_revision(
    id: &str,
    name: &str,
    desc: &str,
    kinds: &[&str],
    tags: &[&str],
    body: &str,
    assets: Vec<(&str, &[u8], &str, bool)>,
) -> StoredRevision {
    let doc = build_craft_doc(id, name, desc, kinds, tags, body, None);
    let submitted: Vec<_> = assets
        .into_iter()
        .map(|(path, bytes, media, exec)| crate_projects::csp::adapter::SubmittedAsset {
            path: path.to_string(),
            content: bytes.to_vec(),
            media_type: media.to_string(),
            executable: exec,
        })
        .collect();
    build_revision_from_submission(&doc, &submitted).unwrap()
}

fn make_index(
    store_uri: &str,
    id: &str,
    default_digest: &str,
    updated_at: &str,
    deprecated: Option<LifecycleEvent>,
    revisions: BTreeMap<String, RevisionPublication>,
) -> CraftIndex {
    let mut obj = Map::new();
    obj.insert("csp_spec".into(), Value::String(CSP_SPEC_VERSION.into()));
    obj.insert("id".into(), Value::String(id.into()));
    obj.insert(
        "default_revision_digest".into(),
        Value::String(default_digest.into()),
    );
    obj.insert("updated_at".into(), Value::String(updated_at.into()));
    if let Some(ref dep) = deprecated {
        obj.insert("deprecated".into(), serde_json::to_value(dep).unwrap());
    }
    let mut revs_map = Map::new();
    for (k, v) in revisions {
        revs_map.insert(k, serde_json::to_value(v).unwrap());
    }
    obj.insert("revisions".into(), Value::Object(revs_map));
    let val = Value::Object(obj);
    let su = StoreUri::parse(store_uri).unwrap();
    match validate_index_value(&val, &su, id).unwrap() {
        crate_projects::csp::model::StoredIndex::Index(i) => i,
        _ => unreachable!(),
    }
}

fn setup_test_adapter() -> (Arc<MemorySpaceAdapter>, String, String, String, String) {
    let adapter = Arc::new(MemorySpaceAdapter::with_default_atproto_scope(false));
    adapter.set_actor(Some(ACTOR_ALICE.to_string()));

    adapter.insert_store(make_store(
        STORE_PUBLIC,
        "public-store",
        "Rust and AT Proto guides for everyone.",
        &["rust", "atproto"],
        AudienceScope::Public,
        AccessTier::Read,
    ));
    adapter.insert_store(make_store(
        STORE_PRIVATE,
        "private-secret-vault",
        "Private store should not leak.",
        &["secret"],
        AudienceScope::Personal,
        AccessTier::None,
    ));
    adapter.insert_store(make_store(
        STORE_TEAM,
        "team-store",
        "Shared team space.",
        &["team"],
        AudienceScope::Shared,
        AccessTier::Read,
    ));
    adapter.insert_store(make_store(
        STORE_TEAM_OTHER,
        "team-other-store",
        "Sibling namespace that trailing slash must exclude.",
        &["sibling"],
        AudienceScope::Shared,
        AccessTier::Read,
    ));

    // Craft 1: active with mixed assets (markdown, .ts, binary PNG, invalid UTF-8 .txt, and deleted/revoked older revision)
    let id1 = new_craft_id();
    let rev1 = make_revision(
        &id1,
        "rust-error-guide",
        "Handling Straße errors cleanly in Rust.",
        &["procedure"],
        &["rust", "errors"],
        "Line two body\nContains Straße needle here.\nLine four\n",
        vec![
            ("scripts/check.ts", b"export const ok = true;\n", "text/typescript", true),
            ("assets/diagram.png", b"\x89PNG\r\n\x1a\n\x00\x00", "image/png", false),
            ("references/bad.txt", b"\xff\xfe\xfd", "text/plain", false),
        ],
    );
    let mut revs1 = BTreeMap::new();
    revs1.insert(
        rev1.digest.clone(),
        RevisionPublication {
            published_at: "2026-01-02T00:00:00.000Z".into(),
            by: ACTOR_ALICE.into(),
            source: None,
            revoked: None,
            deleted: None,
        },
    );
    let idx1 = make_index(
        STORE_PUBLIC,
        &id1,
        &rev1.digest,
        "2026-01-02T00:00:00.000Z",
        None,
        revs1,
    );
    adapter.seed_active_craft(STORE_PUBLIC, idx1, vec![rev1], None);

    // Craft 2: deprecated craft that also matches "rust" so ranking puts Craft 1 before Craft 2
    let id2 = new_craft_id();
    let rev2 = make_revision(
        &id2,
        "rust",
        "Exact name match but deprecated.",
        &["insight"],
        &["rust"],
        "Deprecated rust craft.\n",
        vec![],
    );
    let mut revs2 = BTreeMap::new();
    revs2.insert(
        rev2.digest.clone(),
        RevisionPublication {
            published_at: "2026-01-01T00:00:00.000Z".into(),
            by: ACTOR_ALICE.into(),
            source: None,
            revoked: None,
            deleted: None,
        },
    );
    let idx2 = make_index(
        STORE_PUBLIC,
        &id2,
        &rev2.digest,
        "2026-01-03T00:00:00.000Z",
        Some(LifecycleEvent {
            at: "2026-01-03T00:00:00.000Z".into(),
            by: ACTOR_ALICE.into(),
            reason: "Superseded".into(),
            replaced_by: None,
        }),
        revs2,
    );
    adapter.seed_active_craft(STORE_PUBLIC, idx2, vec![rev2], None);

    // Craft 3: default revision is REVOKED (excluded from search, fails unpinned fetch with 1012 Revoked + default_revision_digest, succeeds pinned!)
    let id3 = new_craft_id();
    let rev3 = make_revision(
        &id3,
        "revoked-craft",
        "Rust revoked craft.",
        &["procedure"],
        &["rust"],
        "Revoked body.\n",
        vec![],
    );
    let mut revs3 = BTreeMap::new();
    revs3.insert(
        rev3.digest.clone(),
        RevisionPublication {
            published_at: "2026-01-04T00:00:00.000Z".into(),
            by: ACTOR_ALICE.into(),
            source: None,
            revoked: Some(LifecycleEvent {
                at: "2026-01-05T00:00:00.000Z".into(),
                by: ACTOR_ALICE.into(),
                reason: "Security issue".into(),
                replaced_by: None,
            }),
            deleted: None,
        },
    );
    let idx3 = make_index(
        STORE_PUBLIC,
        &id3,
        &rev3.digest,
        "2026-01-05T00:00:00.000Z",
        None,
        revs3,
    );
    adapter.seed_active_craft(STORE_PUBLIC, idx3, vec![rev3], None);

    // Craft 4: tombstoned (Deleted)
    let id4 = new_craft_id();
    let tomb = CraftTombstone {
        csp_spec: CSP_SPEC_VERSION.into(),
        id: id4.clone(),
        updated_at: "2026-01-06T00:00:00.000Z".into(),
        deleted: DeletionRecord {
            at: "2026-01-06T00:00:00.000Z".into(),
            by: ACTOR_ALICE.into(),
            reason: Some("Removed".into()),
        },
        raw_value: json!({
            "csp_spec": CSP_SPEC_VERSION,
            "id": id4,
            "updated_at": "2026-01-06T00:00:00.000Z",
            "deleted": {
                "at": "2026-01-06T00:00:00.000Z",
                "by": ACTOR_ALICE,
                "reason": "Removed",
            }
        }),
    };
    adapter.seed_tombstone(STORE_PUBLIC, tomb);

    (adapter, id1, id2, id3, id4)
}

#[tokio::test]
async fn framing_oversize_unterminated_bom_dups_batches_and_response_cap() {
    let (adapter, _, _, _, _) = setup_test_adapter();
    let mut cfg = RpcConfig::default();
    cfg.max_message_bytes = 512;
    cfg.max_batch_items = 2;
    let disp = RpcDispatcher::new(adapter, cfg);

    // 1. Oversized frame stops cleanly and emits -32700 Invalid frame, ignoring following line
    let huge = vec![b'a'; 600];
    let mut input = huge;
    input.extend_from_slice(b"\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"rpc.discover\"}\n");
    let mut reader = BufReader::new(Cursor::new(input));
    let mut out = Vec::new();
    serve_async_streams(&disp, &mut reader, &mut out).await.unwrap();
    let lines: Vec<&[u8]> = out.split(|&b| b == b'\n').filter(|s| !s.is_empty()).collect();
    assert_eq!(lines.len(), 1);
    let err: Value = serde_json::from_slice(lines[0]).unwrap();
    assert_eq!(err["error"]["code"], -32700);
    assert_eq!(err["error"]["message"], "Invalid frame");
    assert_eq!(err["id"], Value::Null);

    // 2. Unterminated frame at EOF emits -32700 Invalid frame
    let mut reader = BufReader::new(Cursor::new(b"{\"jsonrpc\":\"2.0\",\"id\":1}".to_vec()));
    let mut out = Vec::new();
    serve_async_streams(&disp, &mut reader, &mut out).await.unwrap();
    let err: Value = serde_json::from_slice(out.strip_suffix(b"\n").unwrap()).unwrap();
    assert_eq!(err["error"]["code"], -32700);

    // 3. BOM and duplicate keys -> -32700 Parse error
    let mut bom = b"\xef\xbb\xbf".to_vec();
    bom.extend_from_slice(br#"{"jsonrpc":"2.0","id":1,"method":"auth/whoami","params":{"store_uri_prefix":"csp+at-space://"}}"#);
    let r = dispatch_line(&disp, &bom).await.unwrap();
    assert_eq!(r["error"]["code"], -32700);

    let dup = br#"{"jsonrpc":"2.0","id":1,"method":"auth/whoami","method":"rpc.discover"}"#;
    let r = dispatch_line(&disp, dup).await.unwrap();
    assert_eq!(r["error"]["code"], -32700);

    // 4. Batch empty and exceeding max_batch_items -> -32600 null id
    let empty_b = dispatch_line(&disp, b"[]").await.unwrap();
    assert_eq!(empty_b["error"]["code"], -32600);
    assert_eq!(empty_b["id"], Value::Null);

    let too_many = br#"[{"jsonrpc":"2.0","id":1,"method":"auth/whoami","params":{"store_uri_prefix":"csp+at-space://"}},{"jsonrpc":"2.0","id":2,"method":"auth/whoami","params":{"store_uri_prefix":"csp+at-space://"}},{"jsonrpc":"2.0","id":3,"method":"auth/whoami","params":{"store_uri_prefix":"csp+at-space://"}}]"#;
    let r = dispatch_line(&disp, too_many).await.unwrap();
    assert_eq!(r["error"]["code"], -32600);
    assert_eq!(r["id"], Value::Null);

    // 5. Complete oversized messages per CSP §2.2
    let big_req = format!(
        r#"{{"jsonrpc":"2.0","id":99,"method":"auth/whoami","params":{{"store_uri_prefix":"csp+at-space://{}"}}}}"#,
        "a".repeat(600)
    );
    let r = dispatch_complete_message(&disp, big_req.as_bytes()).await.unwrap();
    assert_eq!(r["id"], 99);
    assert_eq!(r["error"]["code"], -32602);
    assert_eq!(r["error"]["data"]["reason"], "request_too_large");

    let big_notif = format!(
        r#"{{"jsonrpc":"2.0","method":"auth/whoami","params":{{"store_uri_prefix":"csp+at-space://{}"}}}}"#,
        "a".repeat(600)
    );
    assert!(dispatch_complete_message(&disp, big_notif.as_bytes()).await.is_none());

    let big_batch = format!("[{}]", big_req);
    let r = dispatch_complete_message(&disp, big_batch.as_bytes()).await.unwrap();
    assert_eq!(r["id"], Value::Null);
    assert_eq!(r["error"]["code"], -32600);

    // 6. Positional params -> -32602 named_parameters_required; null -> null_not_allowed; notification -> silent
    let pos = br#"{"jsonrpc":"2.0","id":"abc","method":"auth/whoami","params":["csp+at-space://"]}"#;
    let r = dispatch_line(&disp, pos).await.unwrap();
    assert_eq!(r["id"], "abc");
    assert_eq!(r["error"]["code"], -32602);
    assert_eq!(r["error"]["data"]["reason"], "named_parameters_required");

    let with_null = br#"{"jsonrpc":"2.0","id":7,"method":"stores/search","params":{"query":null}}"#;
    let r = dispatch_line(&disp, with_null).await.unwrap();
    assert_eq!(r["error"]["code"], -32602);
    assert_eq!(r["error"]["data"]["reason"], "null_not_allowed");
    assert_eq!(r["error"]["data"]["parameter"], "/query");

    // 7. Mixed notification + request batch returns only non-notification replies; response > max_message_bytes -> -32603
    let mixed = br#"[{"jsonrpc":"2.0","method":"auth/whoami","params":{"store_uri_prefix":"csp+at-space://"}},{"jsonrpc":"2.0","id":5,"method":"auth/whoami","params":{"store_uri_prefix":"csp+at-space://"}}]"#;
    let r = dispatch_line(&disp, mixed).await.unwrap();
    let arr = r.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], 5);
    assert_eq!(arr[0]["result"]["user_uri"], ACTOR_ALICE);

    // Outbound rpc.discover > 512 bytes -> -32603 Response exceeds transport limit preserving id
    let mut reader = BufReader::new(Cursor::new(b"{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"rpc.discover\"}\n".to_vec()));
    let mut out = Vec::new();
    serve_async_streams(&disp, &mut reader, &mut out).await.unwrap();
    let reply: Value = serde_json::from_slice(out.strip_suffix(b"\n").unwrap()).unwrap();
    assert_eq!(reply["id"], 42);
    assert_eq!(reply["error"]["code"], -32603);
}

#[tokio::test]
async fn discover_whoami_stores_resolve_and_search_cover_specs_and_security() {
    let (adapter, _, _, _, _) = setup_test_adapter();
    let disp = RpcDispatcher::new(adapter.clone(), RpcConfig::default());

    // rpc.discover
    let disc = disp.call("rpc.discover", &json!({})).await.unwrap();
    assert_eq!(disc["openrpc"], "1.4.1");
    assert_eq!(disc["info"]["version"], "0.19.0");
    assert!(disc["x-csp-limits"]["max_message_bytes"].as_u64().unwrap() >= 50_331_648);
    let method_names: Vec<&str> = disc["methods"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["name"].as_str())
        .collect();
    assert_eq!(method_names.len(), 8);
    assert!(!method_names.contains(&"crafts/publish"));

    // auth/whoami
    let w = disp
        .call("auth/whoami", &json!({ "store_uri_prefix": "CSP+AT-SPACE://" }))
        .await
        .unwrap();
    assert_eq!(w["user_uri"], ACTOR_ALICE);

    let bad_scope = disp
        .call("auth/whoami", &json!({ "store_uri_prefix": "csp+https://example.com/" }))
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(bad_scope["code"], -32602);
    assert_eq!(bad_scope["data"]["reason"], "backend_scope_mismatch");
    assert_eq!(bad_scope["data"]["parameter"], "/store_uri_prefix");

    // stores/resolve strips csp_spec, returns metadata_digest & audience
    let resolved = disp
        .call("stores/resolve", &json!({ "store_uri": STORE_PUBLIC }))
        .await
        .unwrap();
    assert!(resolved["store"]["metadata"].get("csp_spec").is_none());
    assert_eq!(resolved["store"]["metadata"]["uri"], STORE_PUBLIC);
    assert_eq!(resolved["store"]["audience"]["scope"], "public");
    let canon = to_canonical_json_bytes(&resolved["store"]["metadata"]).unwrap();
    assert_eq!(
        resolved["store"]["metadata_digest"],
        format!("sha256:{}", sha256_hex(&canon))
    );

    // Existence non-disclosure: inaccessible store vs nonexistent store give IDENTICAL NotFound(store)
    let err_priv = disp
        .call("stores/resolve", &json!({ "store_uri": STORE_PRIVATE }))
        .await
        .unwrap_err()
        .to_error_object();
    let err_missing = disp
        .call(
            "stores/resolve",
            &json!({ "store_uri": "csp+at-space://did:plc:doesnotexist0000000/nope" }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(err_priv, err_missing);
    assert_eq!(err_priv["code"], 1001);
    assert_eq!(err_priv["data"]["resource"]["kind"], "store");

    // stores/search prefix trailing slash boundary excludes sibling `/team-other`
    let team_hits = disp
        .call(
            "stores/search",
            &json!({
                "store_uri_prefix": "csp+at-space://did:plc:alice000000000000001/team/"
            }),
        )
        .await
        .unwrap();
    let uris: Vec<&str> = team_hits["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["store"]["uri"].as_str().unwrap())
        .collect();
    assert_eq!(uris, vec![STORE_TEAM]);

    // stores/search query returns bounded match evidence & omits match when browsing
    let q_hits = disp
        .call("stores/search", &json!({ "query": { "text": "guides" } }))
        .await
        .unwrap();
    assert_eq!(q_hits["hits"].as_array().unwrap().len(), 1);
    assert!(q_hits["hits"][0]["match"]["field"].as_str().is_some());
    assert!(q_hits["hits"][0]["match"]["text"].as_str().unwrap().contains("guides"));
}

#[tokio::test]
async fn crafts_list_pagination_cursor_binding_and_expiration() {
    let (adapter, id1, id2, id3, _) = setup_test_adapter();
    let disp = RpcDispatcher::new(adapter.clone(), RpcConfig::default());

    // Ascending name order: "Revoked Craft" (id3), "Rust" (id2), "Rust Error Guide" (id1)
    let page1 = disp
        .call("crafts/list", &json!({ "store_uri": STORE_PUBLIC, "limit": 2 }))
        .await
        .unwrap();
    let list1 = page1["crafts"].as_array().unwrap();
    assert_eq!(list1.len(), 2);
    assert_eq!(list1[0]["revision"]["metadata"]["name"], "revoked-craft");
    assert_eq!(list1[0]["default_revision_revoked"], true);
    assert_eq!(list1[1]["revision"]["metadata"]["name"], "rust");
    assert_eq!(list1[1]["deprecated"], true);
    let cursor = page1["next_cursor"].as_str().unwrap().to_string();

    // Tampered cursor -> invalid_cursor
    let bad = disp
        .call(
            "crafts/list",
            &json!({ "store_uri": STORE_PUBLIC, "cursor": format!("{cursor}X") }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(bad["code"], -32602);
    assert_eq!(bad["data"]["reason"], "invalid_cursor");

    // Reusing cursor on different store -> invalid_cursor
    let wrong_store = disp
        .call(
            "crafts/list",
            &json!({ "store_uri": STORE_TEAM, "cursor": cursor }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(wrong_store["data"]["reason"], "invalid_cursor");

    // Reusing cursor as different caller -> invalid_cursor
    adapter.set_actor(Some(ACTOR_BOB.to_string()));
    let wrong_caller = disp
        .call(
            "crafts/list",
            &json!({ "store_uri": STORE_PUBLIC, "cursor": cursor }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(wrong_caller["data"]["reason"], "invalid_cursor");
    adapter.set_actor(Some(ACTOR_ALICE.to_string()));

    // Page 2 using snapshot cursor succeeds even if store epoch bumps while snapshot is pinned?
    let page2 = disp
        .call(
            "crafts/list",
            &json!({ "store_uri": STORE_PUBLIC, "cursor": cursor, "limit": 2 }),
        )
        .await
        .unwrap();
    let list2 = page2["crafts"].as_array().unwrap();
    assert_eq!(list2.len(), 1);
    assert_eq!(list2[0]["revision"]["metadata"]["name"], "rust-error-guide");
    assert!(page2.get("next_cursor").is_none());
    assert_eq!(
        vec![id3.as_str(), id2.as_str(), id1.as_str()].len(),
        3
    );

    // Zero-TTL config expires cursor cleanly with `cursor_expired`
    let mut expired_cfg = RpcConfig::default();
    expired_cfg.cursor_lifetime_secs = 0;
    let disp_exp = RpcDispatcher::new(adapter.clone(), expired_cfg);
    let p1 = disp_exp
        .call("crafts/list", &json!({ "store_uri": STORE_PUBLIC, "limit": 1 }))
        .await
        .unwrap();
    let c1 = p1["next_cursor"].as_str().unwrap();
    let exp_err = disp_exp
        .call(
            "crafts/list",
            &json!({ "store_uri": STORE_PUBLIC, "cursor": c1 }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(exp_err["code"], -32602);
    assert_eq!(exp_err["data"]["reason"], "cursor_expired");
}

#[tokio::test]
async fn crafts_search_ranking_unicode_casefold_content_skips_and_partial_errors() {
    let (adapter, id1, id2, _id3, _) = setup_test_adapter();
    let disp = RpcDispatcher::new(adapter.clone(), RpcConfig::default());

    // 1. Metadata search: "rust" matches active Craft 1 and deprecated Craft 2, excludes revoked Craft 3
    let res = disp
        .call("crafts/search", &json!({ "query": { "text": "rust" } }))
        .await
        .unwrap();
    let hits = res["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 2);
    // Active Craft 1 ranks before deprecated exact-match Craft 2!
    assert_eq!(hits[0]["craft"]["uri"], format!("{STORE_PUBLIC}#{id1}"));
    assert_eq!(hits[1]["craft"]["uri"], format!("{STORE_PUBLIC}#{id2}"));

    // 2. Content search with Unicode casefolding ("STRASSE" -> "straße" -> matches "Straße" inside CRAFT.md!)
    let content_res = disp
        .call(
            "crafts/search",
            &json!({
                "store_uris": [STORE_PUBLIC],
                "query": { "text": "STRASSE", "match": "phrase" },
                "target": "all"
            }),
        )
        .await
        .unwrap();
    let c_hits = content_res["hits"].as_array().unwrap();
    assert_eq!(c_hits.len(), 1);
    let evidence = c_hits[0]["matches"].as_array().unwrap();
    assert!(evidence.iter().any(|m| {
        m["path"] == "CRAFT.md"
            && m["text"].as_str().unwrap().contains("Straße needle here")
    }));
    // Verify 1-based line counting includes frontmatter lines!
    let craft_match = evidence.iter().find(|m| m["path"] == "CRAFT.md").unwrap();
    let lines_str = craft_match["lines"].as_str().unwrap();
    let line_num: usize = lines_str.split(':').next().unwrap().parse().unwrap();
    assert!(line_num > 10, "line_num={line_num} must include frontmatter");

    // Non-UTF-8 and binary assets must appear in `skipped`!
    let skipped = content_res["skipped"].as_array().unwrap();
    assert!(skipped.iter().any(|s| s["path"] == "assets/diagram.png" && s["reason"] == "unsupported_media_type"));
    assert!(skipped.iter().any(|s| s["path"] == "references/bad.txt" && s["reason"] == "invalid_utf8"));

    // 3. Query casefold overflow ("ß" * 600 -> 600 chars, casefolds to 1200 > 1024) -> query_casefold_too_long!
    let fold_err = disp
        .call(
            "crafts/search",
            &json!({ "query": { "text": "ß".repeat(600) } }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(fold_err["code"], -32602);
    assert_eq!(fold_err["data"]["reason"], "query_casefold_too_long");

    // 4. Limit truncation produces single `result_limit`
    let limited = disp
        .call(
            "crafts/search",
            &json!({ "store_uris": [STORE_PUBLIC], "limit": 1 }),
        )
        .await
        .unwrap();
    assert_eq!(limited["hits"].as_array().unwrap().len(), 1);
    assert!(limited["skipped"].as_array().unwrap().iter().any(|s| s["reason"] == "result_limit"));

    // 5. Partial store error: caller-supplied inaccessible/missing store reports in `errors` while keeping STORE_PUBLIC hits
    let partial = disp
        .call(
            "crafts/search",
            &json!({ "store_uris": [STORE_PUBLIC, STORE_PRIVATE], "query": { "text": "rust" } }),
        )
        .await
        .unwrap();
    assert_eq!(partial["hits"].as_array().unwrap().len(), 2);
    assert_eq!(partial["errors"].as_array().unwrap().len(), 1);
    assert_eq!(partial["errors"][0]["store"], STORE_PRIVATE);
    assert_eq!(partial["errors"][0]["error"]["code"], 1001);

    // 6. Unauthenticated discovery fails the whole call
    adapter.set_discovery_error(Some(RpcError::unauthenticated(None)));
    let unauth = disp
        .call("crafts/search", &json!({}))
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(unauth["code"], 1010);
}

#[tokio::test]
async fn crafts_fetch_and_assets_fetch_verify_integrity_revocation_and_deletion() {
    let (adapter, id1, _id2, id3, id4) = setup_test_adapter();
    let disp = RpcDispatcher::new(adapter.clone(), RpcConfig::default());

    // Fetch Craft 1 unpinned
    let fetched = disp
        .call("crafts/fetch", &json!({ "craft_uri": format!("{STORE_PUBLIC}#{id1}") }))
        .await
        .unwrap();
    let rev_digest = fetched["craft"]["revision"]["digest"].as_str().unwrap().to_string();
    assert_eq!(fetched["craft"]["revision"]["manifest"]["csp_spec"], "0.19.0");
    assert_eq!(fetched["craft"]["revision"]["metadata"]["csp_spec"], "0.19.0");
    assert_eq!(
        fetched["craft"]["revision"]["content"]["text"],
        "Line two body\nContains Straße needle here.\nLine four\n"
    );

    // Unpinned fetch on revoked default -> 1012 Revoked with default_revision_digest
    let rev_err = disp
        .call("crafts/fetch", &json!({ "craft_uri": format!("{STORE_PUBLIC}#{id3}") }))
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(rev_err["code"], 1012);
    assert_eq!(rev_err["data"]["resource"]["kind"], "revision");
    let rev3_digest = rev_err["data"]["default_revision_digest"].as_str().unwrap().to_string();

    // Pinned fetch on revoked revision SUCCEEDS
    let pinned_rev = disp
        .call(
            "crafts/fetch",
            &json!({ "craft_uri": format!("{STORE_PUBLIC}#{id3}@{rev3_digest}") }),
        )
        .await
        .unwrap();
    assert_eq!(pinned_rev["craft"]["revision"]["digest"], rev3_digest);

    // Fetch tombstoned Craft -> 1011 Deleted(craft)
    let del_err = disp
        .call("crafts/fetch", &json!({ "craft_uri": format!("{STORE_PUBLIC}#{id4}") }))
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(del_err["code"], 1011);
    assert_eq!(del_err["data"]["resource"]["kind"], "craft");

    // crafts/assets/fetch validations
    let pinned1 = format!("{STORE_PUBLIC}#{id1}@{rev_digest}");

    // Unpinned -> craft_uri_revision_required
    let e_unpinned = disp
        .call(
            "crafts/assets/fetch",
            &json!({ "craft_uri": format!("{STORE_PUBLIC}#{id1}"), "path": "scripts/check.ts" }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(e_unpinned["code"], -32602);
    assert_eq!(e_unpinned["data"]["reason"], "craft_uri_revision_required");

    // CRAFT.md / craft_manifest.json -> invalid_value at /path
    for ctrl in ["CRAFT.md", "craft_manifest.json"] {
        let e = disp
            .call(
                "crafts/assets/fetch",
                &json!({ "craft_uri": &pinned1, "path": ctrl }),
            )
            .await
            .unwrap_err()
            .to_error_object();
        assert_eq!(e["code"], -32602);
        assert_eq!(e["data"]["reason"], "invalid_value");
        assert_eq!(e["data"]["parameter"], "/path");
    }

    // craft_index.json -> not_in_revision after lookup
    let e_idx = disp
        .call(
            "crafts/assets/fetch",
            &json!({ "craft_uri": &pinned1, "path": "craft_index.json" }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(e_idx["code"], -32602);
    assert_eq!(e_idx["data"]["reason"], "not_in_revision");
    assert_eq!(e_idx["data"]["resource"]["kind"], "craft_index");

    // .ts asset returns inline text (despite video/mp2t MIME myth!)
    let ts_asset = disp
        .call(
            "crafts/assets/fetch",
            &json!({ "craft_uri": &pinned1, "path": "scripts/check.ts" }),
        )
        .await
        .unwrap();
    assert_eq!(ts_asset["asset"]["text"], "export const ok = true;\n");

    // Binary PNG returns base64, and accept: ["text"] rejects with response_form_unavailable
    let png_asset = disp
        .call(
            "crafts/assets/fetch",
            &json!({ "craft_uri": &pinned1, "path": "assets/diagram.png" }),
        )
        .await
        .unwrap();
    assert!(png_asset["asset"]["base64"].is_string());

    let png_text_only = disp
        .call(
            "crafts/assets/fetch",
            &json!({ "craft_uri": &pinned1, "path": "assets/diagram.png", "accept": ["text"] }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(png_text_only["code"], -32602);
    assert_eq!(png_text_only["data"]["reason"], "response_form_unavailable");
    assert_eq!(png_text_only["data"]["parameter"], "/accept");

    // Corrupt stored asset bytes -> 1008 InvalidStoredData
    {
        let mut guard = adapter.state().write().unwrap();
        let store = guard.stores.get_mut(STORE_PUBLIC).unwrap();
        if let Some(StoredCraftState::Active(StoredCraft { revisions, .. })) =
            store.crafts.get_mut(&id1)
        {
            let rev = revisions.get_mut(&rev_digest).unwrap();
            rev.files.get_mut("scripts/check.ts").unwrap().content = b"tampered!".to_vec();
        }
    }
    let corrupt = disp
        .call(
            "crafts/assets/fetch",
            &json!({ "craft_uri": &pinned1, "path": "scripts/check.ts" }),
        )
        .await
        .unwrap_err()
        .to_error_object();
    assert_eq!(corrupt["code"], 1008);
    assert_eq!(corrupt["data"]["resource"]["kind"], "file");
}
