//! Synthetic AT Protocol Spaces PDS + Signed SharedSync + EncryptedSessionStore integration suite.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

use atproto_identity::key::{KeyData, KeyType, generate_key, to_public};
use atproto_space::{
    CommitContext, LtHash, MacProfile, SerializedRecord, SetHash, SpaceUri, commit_mac_headers,
    create_commit, create_space_credential, decapsulate, parse_mac_request, serialize_repo,
    set_hash::record_element_bytes,
};
use atrium_oauth::{TokenSet, store::session::Session as OAuthSession};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine as _;
use jose_jwk::Key as JoseKey;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::{
    net::TcpListener,
    sync::{Barrier, Notify},
    time::timeout,
};
use url::Url;

use crate_projects_csp_helpers::*;

mod crate_projects_csp_helpers {
    pub use crate_projects::csp::{
        atproto_adapter::AtProtoSpaceAdapter,
        auth::{
            AuthError, AuthMode, AuthProfile, CSP_EVENT_COLLECTION, CSP_META_COLLECTION,
            CSP_REVISION_COLLECTION, CspAuthConfig, CspAuthManager, default_csp_scopes,
        },
        canonical::encode_canonical_craft_document,
        errors::CspErrorCode,
        rpc::{RpcConfig, RpcDispatcher},
        uri::new_craft_id,
        writes::CspWriteHandler,
    };
}

const ALICE_DID: &str = "did:plc:alicecspmember2222222222";
const BOB_DID: &str = "did:plc:bobcspmember333333333333";
const CHARLIE_DID: &str = "did:plc:charliecspreader44444444";
const EVE_DID: &str = "did:plc:evecspoutsider5555555555";
const RACE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn make_tid(n: u64) -> String {
    const B32S: &[u8] = b"234567abcdefghijklmnopqrstuvwxyz";
    let mut s = *b"3jzfcijpj2222";
    let mut v = n;
    for slot in s[9..13].iter_mut().rev() {
        *slot = B32S[(v % 32) as usize];
        v /= 32;
    }
    String::from_utf8(s.to_vec()).unwrap()
}

#[derive(Clone, Debug)]
struct StoredSpaceRecord {
    cid: String,
    value: Value,
}

#[derive(Clone, Debug)]
struct SpaceMemberState {
    read: bool,
    write: bool,
}

#[derive(Clone, Debug)]
struct SyntheticSpace {
    uri: String,
    authority: String,
    policy: Value,
    members: BTreeMap<String, SpaceMemberState>,
    /// `(repo_did, collection, rkey) -> StoredSpaceRecord`
    records: BTreeMap<(String, String, String), StoredSpaceRecord>,
    rev_counter: u64,
}

#[derive(Default)]
struct PdsState {
    spaces: BTreeMap<String, SyntheticSpace>,
    /// `(did, cid) -> bytes`
    blobs: BTreeMap<(String, String), Vec<u8>>,
    /// `access_token -> did`
    tokens: BTreeMap<String, String>,
    /// `refresh_token -> (did, next_access_token, next_refresh_token)`
    refresh_tokens: BTreeMap<String, (String, String, String)>,
    repo_reads: usize,
    blob_reads: usize,
    event_barrier: Option<Arc<Barrier>>,
    meta_barrier: Option<Arc<Barrier>>,
    fail_next_meta_init: bool,
    refresh_gate: Option<(Arc<Notify>, Arc<Notify>)>,
}

struct SyntheticPds {
    origin: Url,
    signing_key: KeyData,
    kem_keys: BTreeMap<String, KeyData>,
    state: Arc<Mutex<PdsState>>,
}

impl SyntheticPds {
    async fn start() -> Arc<Self> {
        let mut kem_keys = BTreeMap::new();
        for did in [ALICE_DID, BOB_DID, CHARLIE_DID, EVE_DID] {
            kem_keys.insert(did.to_string(), generate_key(KeyType::P256Private).unwrap());
        }
        let mut init_state = PdsState::default();
        init_state
            .tokens
            .insert("tok-alice".to_string(), ALICE_DID.to_string());
        init_state
            .tokens
            .insert("tok-bob".to_string(), BOB_DID.to_string());
        init_state
            .tokens
            .insert("tok-charlie".to_string(), CHARLIE_DID.to_string());
        init_state
            .tokens
            .insert("tok-eve".to_string(), EVE_DID.to_string());

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let origin = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let pds = Arc::new(Self {
            origin,
            signing_key: generate_key(KeyType::P256Private).unwrap(),
            kem_keys,
            state: Arc::new(Mutex::new(init_state)),
        });

        let router = Router::new()
            .route("/plc/{did}", get(handle_plc_doc))
            .route(
                "/.well-known/oauth-protected-resource",
                get(handle_oauth_rs_meta),
            )
            .route(
                "/.well-known/oauth-authorization-server",
                get(handle_oauth_meta),
            )
            .route("/oauth/token", post(handle_oauth_token))
            .route("/xrpc/com.atproto.space.createSpace", post(handle_create_space))
            .route("/xrpc/com.atproto.space.getSpace", get(handle_get_space))
            .route("/xrpc/com.atproto.memberspace.putMembers", post(handle_put_members))
            .route(
                "/xrpc/com.atproto.memberspace.removeMembers",
                post(handle_remove_members),
            )
            .route("/xrpc/com.atproto.memberspace.listMembers", get(handle_list_members))
            .route("/xrpc/com.atproto.space.listSpaces", get(handle_list_spaces))
            .route(
                "/xrpc/com.atproto.space.getDelegationToken",
                get(handle_get_delegation),
            )
            .route(
                "/xrpc/com.atproto.space.authorizeSpaceSync",
                post(handle_authorize_sync),
            )
            .route("/xrpc/com.atproto.space.listWriters", get(handle_list_writers))
            .route("/xrpc/com.atproto.space.getRepo", get(handle_get_repo))
            .route("/xrpc/com.atproto.space.getRecord", get(handle_get_record))
            .route("/xrpc/com.atproto.space.putRecord", post(handle_put_record))
            .route(
                "/xrpc/com.atproto.space.createRecord",
                post(handle_create_record),
            )
            .route(
                "/xrpc/com.atproto.space.deleteRecord",
                post(handle_delete_record),
            )
            .route("/xrpc/com.atproto.space.getBlob", get(handle_get_blob))
            .route("/xrpc/com.atproto.repo.uploadBlob", post(handle_upload_blob))
            .with_state(pds.clone());

        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        pds
    }

    fn base(&self) -> String {
        self.origin.as_str().trim_end_matches('/').to_string()
    }

    fn plc_url(&self) -> Url {
        self.origin.join("./plc/").unwrap()
    }
}

fn make_raw_cid(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut raw = Vec::with_capacity(36);
    raw.extend_from_slice(&[0x01, 0x55, 0x12, 0x20]);
    raw.extend_from_slice(&digest);
    format!("b{}", base32_lower(&raw))
}

fn base32_lower(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits: u8 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

fn caller_did(pds: &SyntheticPds, headers: &HeaderMap) -> Result<String, Response> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let tok = auth
        .strip_prefix("DPoP ")
        .or_else(|| auth.strip_prefix("Bearer "))
        .unwrap_or("");
    pds.state
        .lock()
        .unwrap()
        .tokens
        .get(tok)
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "InvalidToken", "message": "unauthenticated"})),
            )
                .into_response()
        })
}

fn err_resp(status: StatusCode, code: &str, msg: &str) -> Response {
    (status, Json(json!({"error": code, "message": msg}))).into_response()
}

fn can_read(sp: &SyntheticSpace, caller: &str) -> bool {
    sp.authority == caller
        || sp.policy["publicRead"].as_bool() == Some(true)
        || sp.members.get(caller).is_some_and(|m| m.read)
}

fn can_write(sp: &SyntheticSpace, caller: &str) -> bool {
    sp.authority == caller || sp.members.get(caller).is_some_and(|m| m.write)
}

async fn handle_plc_doc(State(pds): State<Arc<SyntheticPds>>, Path(did): Path<String>) -> Response {
    let Some(kem) = pds.kem_keys.get(&did) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let pub_kem = to_public(kem).unwrap().to_string();
    Json(json!({
        "id": did,
        "service": [{
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": pds.base()
        }],
        "verificationMethod": [{
            "id": format!("{did}#atproto_kem"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": pub_kem.strip_prefix("did:key:").unwrap()
        }]
    }))
    .into_response()
}

async fn handle_oauth_rs_meta(State(pds): State<Arc<SyntheticPds>>) -> Json<Value> {
    let base = pds.base();
    Json(json!({
        "resource": base,
        "authorization_servers": [base],
    }))
}

async fn handle_oauth_meta(State(pds): State<Arc<SyntheticPds>>) -> Json<Value> {
    let base = pds.base();
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "pushed_authorization_request_endpoint": format!("{base}/oauth/par"),
        "scopes_supported": ["atproto", "blob:*/*", "space:social.crate.csp.storeSpace"],
        "dpop_signing_alg_values_supported": ["ES256"]
    }))
}

async fn handle_oauth_token(State(pds): State<Arc<SyntheticPds>>, body: Bytes) -> Response {
    let params: BTreeMap<String, String> = url::form_urlencoded::parse(&body).into_owned().collect();
    if params.get("grant_type").map(String::as_str) != Some("refresh_token") {
        return err_resp(StatusCode::BAD_REQUEST, "invalid_grant", "unsupported grant");
    }
    let Some(rt) = params.get("refresh_token") else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid_grant", "missing refresh_token");
    };
    let gate = pds.state.lock().unwrap().refresh_gate.clone();
    if let Some((started, release)) = gate {
        started.notify_one();
        release.notified().await;
    }
    let mut st = pds.state.lock().unwrap();
    let Some((did, next_access, next_refresh)) = st.refresh_tokens.remove(rt) else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid_grant", "unknown refresh_token");
    };
    st.tokens.insert(next_access.clone(), did.clone());
    Json(json!({
        "access_token": next_access,
        "refresh_token": next_refresh,
        "token_type": "DPoP",
        "expires_in": 3600,
        "sub": did,
        "scope": default_csp_scopes().join(" ")
    }))
    .into_response()
}

async fn handle_create_space(
    State(pds): State<Arc<SyntheticPds>>,
    headers: HeaderMap,
    Json(inp): Json<Value>,
) -> Response {
    let did = match caller_did(&pds, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let space_type = inp["spaceType"].as_str().unwrap_or("");
    let skey = inp["skey"].as_str().unwrap_or("default");
    let uri = format!("at:space/{did}/{space_type}/{skey}");
    let mut st = pds.state.lock().unwrap();
    if st.spaces.contains_key(&uri) {
        return err_resp(StatusCode::BAD_REQUEST, "SpaceAlreadyExists", "already exists");
    }
    let mut records = BTreeMap::new();
    if inp["policy"]["publishPolicy"].as_bool() == Some(true) {
        let mut pol = inp["policy"].clone();
        if let Some(obj) = pol.as_object_mut() {
            obj.entry("$type".to_string()).or_insert_with(|| {
                Value::String(atproto_space::policy::MEMBERSPACE_POLICY.to_string())
            });
        }
        let rec_val = json!({
            "$type": atproto_space::policy::POLICY_RECORD_COLLECTION,
            "policy": pol
        });
        let cid = make_raw_cid(&serde_json::to_vec(&rec_val).unwrap());
        records.insert(
            (
                did.clone(),
                atproto_space::policy::POLICY_RECORD_COLLECTION.to_string(),
                atproto_space::policy::POLICY_RECORD_KEY.to_string(),
            ),
            StoredSpaceRecord { cid, value: rec_val },
        );
    }
    st.spaces.insert(
        uri.clone(),
        SyntheticSpace {
            uri: uri.clone(),
            authority: did,
            policy: inp["policy"].clone(),
            members: BTreeMap::new(),
            records,
            rev_counter: 1,
        },
    );
    Json(json!({"space": uri})).into_response()
}

async fn handle_get_space(
    State(pds): State<Arc<SyntheticPds>>,
    headers: HeaderMap,
    Query(q): Query<BTreeMap<String, String>>,
) -> Response {
    let did = match caller_did(&pds, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let space = q.get("space").map(String::as_str).unwrap_or("");
    let st = pds.state.lock().unwrap();
    let Some(sp) = st.spaces.get(space) else {
        return err_resp(StatusCode::BAD_REQUEST, "SpaceNotFound", "not found");
    };
    if sp.authority != did {
        return err_resp(StatusCode::BAD_REQUEST, "NotAuthorized", "not authority");
    }
    Json(json!({"space": sp.uri, "policy": sp.policy})).into_response()
}

async fn handle_put_members(
    State(pds): State<Arc<SyntheticPds>>,
    headers: HeaderMap,
    Json(inp): Json<Value>,
) -> Response {
    let did = match caller_did(&pds, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let space = inp["space"].as_str().unwrap_or("");
    let mut st = pds.state.lock().unwrap();
    let Some(sp) = st.spaces.get_mut(space) else {
        return err_resp(StatusCode::BAD_REQUEST, "SpaceNotFound", "not found");
    };
    if sp.authority != did {
        return err_resp(StatusCode::BAD_REQUEST, "NotAuthorized", "not authority");
    }
    for m in inp["members"].as_array().into_iter().flatten() {
        let mdid = m["did"].as_str().unwrap().to_string();
        sp.members.insert(
            mdid,
            SpaceMemberState {
                read: m["read"].as_bool().unwrap_or(false),
                write: m["write"].as_bool().unwrap_or(false),
            },
        );
    }
    Json(Value::Null).into_response()
}

async fn handle_remove_members(
    State(pds): State<Arc<SyntheticPds>>,
    headers: HeaderMap,
    Json(inp): Json<Value>,
) -> Response {
    let did = match caller_did(&pds, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let space = inp["space"].as_str().unwrap_or("");
    let mut st = pds.state.lock().unwrap();
    let Some(sp) = st.spaces.get_mut(space) else {
        return err_resp(StatusCode::BAD_REQUEST, "SpaceNotFound", "not found");
    };
    if sp.authority != did {
        return err_resp(StatusCode::BAD_REQUEST, "NotAuthorized", "not authority");
    }
    for m in inp["dids"].as_array().into_iter().flatten() {
        if let Some(mdid) = m.as_str() {
            sp.members.remove(mdid);
        }
    }
    Json(Value::Null).into_response()
}

async fn handle_list_members(
    State(pds): State<Arc<SyntheticPds>>,
    headers: HeaderMap,
    Query(q): Query<BTreeMap<String, String>>,
) -> Response {
    let did = match caller_did(&pds, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let space = q.get("space").map(String::as_str).unwrap_or("");
    let st = pds.state.lock().unwrap();
    let Some(sp) = st.spaces.get(space) else {
        return err_resp(StatusCode::BAD_REQUEST, "SpaceNotFound", "not found");
    };
    if sp.authority != did && sp.policy["publishMembers"].as_bool() != Some(true) {
        return err_resp(StatusCode::BAD_REQUEST, "NotAuthorized", "not allowed");
    }
    let members: Vec<Value> = sp
        .members
        .iter()
        .map(|(d, m)| json!({"did": d, "read": m.read, "write": m.write}))
        .collect();
    Json(json!({"members": members})).into_response()
}

async fn handle_list_spaces(
    State(pds): State<Arc<SyntheticPds>>,
    headers: HeaderMap,
    Query(q): Query<BTreeMap<String, String>>,
) -> Response {
    let did = match caller_did(&pds, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let authority_filter = q.get("authority").map(String::as_str);
    let st = pds.state.lock().unwrap();
    let spaces: Vec<Value> = st
        .spaces
        .values()
        .filter(|sp| authority_filter.is_none_or(|a| sp.authority == a))
        .filter(|sp| can_read(sp, &did))
        .map(|sp| json!({"space": sp.uri, "authority": sp.authority}))
        .collect();
    Json(json!({"spaces": spaces})).into_response()
}

async fn handle_get_delegation(
    State(pds): State<Arc<SyntheticPds>>,
    headers: HeaderMap,
    Query(q): Query<BTreeMap<String, String>>,
) -> Response {
    let did = match caller_did(&pds, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let space = q.get("space").map(String::as_str).unwrap_or("");
    Json(json!({"token": format!("{did}@{space}")})).into_response()
}

async fn handle_authorize_sync(
    State(pds): State<Arc<SyntheticPds>>,
    Json(body): Json<Value>,
) -> Response {
    let space = body["space"].as_str().unwrap_or("");
    let tok = body["delegationToken"].as_str().unwrap_or("");
    let st = pds.state.lock().unwrap();
    let Some(sp) = st.spaces.get(space) else {
        return err_resp(StatusCode::BAD_REQUEST, "SpaceNotFound", "space not found");
    };
    let caller = tok.split('@').next().unwrap_or("");
    if tok != format!("{caller}@{space}") || !can_read(sp, caller) {
        return err_resp(StatusCode::BAD_REQUEST, "SpaceNotFound", "not authorized");
    }
    let minted = create_space_credential(
        &sp.authority,
        &SpaceUri::parse(space).unwrap(),
        body["credentialKey"].as_str().unwrap(),
        None,
        &pds.signing_key,
        120,
    )
    .unwrap();
    Json(json!({"credential": minted.token})).into_response()
}

async fn handle_list_writers(
    State(pds): State<Arc<SyntheticPds>>,
    Query(q): Query<BTreeMap<String, String>>,
) -> Response {
    let space = q.get("space").map(String::as_str).unwrap_or("");
    let st = pds.state.lock().unwrap();
    let Some(sp) = st.spaces.get(space) else {
        return err_resp(StatusCode::BAD_REQUEST, "SpaceNotFound", "not found");
    };
    let mut writer_dids = BTreeSet::new();
    for (repo_did, _, _) in sp.records.keys() {
        writer_dids.insert(repo_did.clone());
    }
    let repos: Vec<Value> = writer_dids
        .into_iter()
        .map(|repo| {
            let rev = make_tid(sp.rev_counter);
            let active = repo == sp.authority
                || sp.members.get(&repo).is_some_and(|m| m.write);
            if active {
                json!({
                    "$type": "com.atproto.space.defs#repoWrite",
                    "repo": repo,
                    "repoRev": rev,
                    "spaceRev": rev,
                    "data": {"$bytes": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
                })
            } else {
                json!({
                    "$type": "com.atproto.space.defs#repoRemoved",
                    "repo": repo,
                    "spaceRev": rev
                })
            }
        })
        .collect();
    Json(json!({"repos": repos})).into_response()
}

async fn handle_get_repo(
    State(pds): State<Arc<SyntheticPds>>,
    headers: HeaderMap,
    Query(q): Query<BTreeMap<String, String>>,
) -> Response {
    let space = q.get("space").map(String::as_str).unwrap_or("");
    let repo_did = q.get("repo").map(String::as_str).unwrap_or("");
    let mut st = pds.state.lock().unwrap();
    st.repo_reads += 1;
    let Some(sp) = st.spaces.get(space) else {
        return err_resp(StatusCode::BAD_REQUEST, "SpaceNotFound", "not found");
    };
    let mut rows = Vec::new();
    let mut hash = LtHash::empty();
    for ((r_did, col, rkey), rec) in &sp.records {
        if r_did == repo_did {
            let row = SerializedRecord::encode(col, rkey, &rec.value).unwrap();
            hash.add(&record_element_bytes(col, rkey, &row.cid.to_string()));
            rows.push(row);
        }
    }
    let rev = make_tid(sp.rev_counter);
    let commit = create_commit(
        &hash,
        &CommitContext {
            space: space.to_string(),
            repo: repo_did.to_string(),
            rev,
        },
    );
    let want = parse_mac_request(
        Some(headers["accept-signature"].to_str().unwrap()),
        MacProfile::Commit,
    )
    .unwrap()
    .unwrap();
    let kem = pds.kem_keys.get(repo_did).unwrap();
    let secret = decapsulate(kem, &want.key_share).unwrap();
    let mac = commit_mac_headers(&commit, &want, &secret).unwrap();
    let archive = serialize_repo(&commit, rows).unwrap();
    Response::builder()
        .header("content-type", "application/vnd.dasl.star")
        .header(mac.covered_name, mac.covered)
        .header("signature-input", mac.signature_input)
        .header("signature", mac.signature)
        .body(axum::body::Body::from(archive))
        .unwrap()
}

async fn handle_get_record(
    State(pds): State<Arc<SyntheticPds>>,
    headers: HeaderMap,
    Query(q): Query<BTreeMap<String, String>>,
) -> Response {
    let did = match caller_did(&pds, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let space = q.get("space").map(String::as_str).unwrap_or("");
    let repo = q.get("repo").map(String::as_str).unwrap_or("");
    let col = q.get("collection").map(String::as_str).unwrap_or("");
    let rkey = q.get("rkey").map(String::as_str).unwrap_or("");
    let st = pds.state.lock().unwrap();
    let Some(sp) = st.spaces.get(space) else {
        return err_resp(StatusCode::BAD_REQUEST, "SpaceNotFound", "not found");
    };
    if !can_read(sp, &did) {
        return err_resp(StatusCode::BAD_REQUEST, "SpaceNotFound", "not found");
    }
    let Some(rec) = sp
        .records
        .get(&(repo.to_string(), col.to_string(), rkey.to_string()))
    else {
        return err_resp(StatusCode::BAD_REQUEST, "RecordNotFound", "not found");
    };
    Json(json!({
        "uri": format!("{space}/{repo}/{col}/{rkey}"),
        "cid": rec.cid,
        "value": rec.value
    }))
    .into_response()
}

async fn before_meta_write(pds: &SyntheticPds, rkey: &str) -> Result<(), Response> {
    let barrier = {
        let mut st = pds.state.lock().unwrap();
        if rkey == "self" && std::mem::take(&mut st.fail_next_meta_init) {
            return Err(err_resp(
                StatusCode::SERVICE_UNAVAILABLE,
                "Unavailable",
                "injected metadata write failure",
            ));
        }
        st.meta_barrier.clone()
    };
    if let Some(b) = barrier {
        b.wait().await;
    }
    Ok(())
}

async fn handle_put_record(
    State(pds): State<Arc<SyntheticPds>>,
    headers: HeaderMap,
    Json(inp): Json<Value>,
) -> Response {
    let did = match caller_did(&pds, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let space = inp["space"].as_str().unwrap_or("");
    let repo = inp["repo"].as_str().unwrap_or("");
    let col = inp["collection"].as_str().unwrap_or("");
    let rkey = inp["rkey"].as_str().unwrap_or("");
    if col == CSP_META_COLLECTION
        && let Err(resp) = before_meta_write(&pds, rkey).await
    {
        return resp;
    }
    let mut st = pds.state.lock().unwrap();
    let Some(sp) = st.spaces.get_mut(space) else {
        return err_resp(StatusCode::BAD_REQUEST, "SpaceNotFound", "not found");
    };
    if !can_read(sp, &did) {
        return err_resp(StatusCode::BAD_REQUEST, "SpaceNotFound", "not found");
    }
    if repo != did || !can_write(sp, &did) {
        return err_resp(StatusCode::FORBIDDEN, "NotAuthorized", "write forbidden");
    }
    let key = (repo.to_string(), col.to_string(), rkey.to_string());
    let raw = serde_json::to_vec(&inp["record"]).unwrap();
    let cid = make_raw_cid(&raw);
    sp.records.insert(
        key,
        StoredSpaceRecord {
            cid: cid.clone(),
            value: inp["record"].clone(),
        },
    );
    sp.rev_counter += 1;
    Json(json!({
        "uri": format!("{space}/{repo}/{col}/{rkey}"),
        "cid": cid
    }))
    .into_response()
}

async fn handle_create_record(
    State(pds): State<Arc<SyntheticPds>>,
    headers: HeaderMap,
    Json(inp): Json<Value>,
) -> Response {
    let did = match caller_did(&pds, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let space = inp["space"].as_str().unwrap_or("");
    let repo = inp["repo"].as_str().unwrap_or("");
    let col = inp["collection"].as_str().unwrap_or("");
    let rkey = inp["rkey"].as_str().unwrap_or("generated");
    if col == CSP_META_COLLECTION
        && let Err(resp) = before_meta_write(&pds, rkey).await
    {
        return resp;
    }
    let barrier = if col == CSP_EVENT_COLLECTION {
        pds.state.lock().unwrap().event_barrier.clone()
    } else {
        None
    };
    if let Some(b) = barrier {
        b.wait().await;
    }
    let mut st = pds.state.lock().unwrap();
    let Some(sp) = st.spaces.get_mut(space) else {
        return err_resp(StatusCode::BAD_REQUEST, "SpaceNotFound", "not found");
    };
    if !can_read(sp, &did) {
        return err_resp(StatusCode::BAD_REQUEST, "SpaceNotFound", "not found");
    }
    if repo != did || !can_write(sp, &did) {
        return err_resp(StatusCode::FORBIDDEN, "NotAuthorized", "write forbidden");
    }
    let key = (repo.to_string(), col.to_string(), rkey.to_string());
    if sp.records.contains_key(&key) {
        return err_resp(StatusCode::BAD_REQUEST, "RecordAlreadyExists", "exists");
    }
    let raw = serde_json::to_vec(&inp["record"]).unwrap();
    let cid = make_raw_cid(&raw);
    sp.records.insert(
        key,
        StoredSpaceRecord {
            cid: cid.clone(),
            value: inp["record"].clone(),
        },
    );
    sp.rev_counter += 1;
    Json(json!({
        "uri": format!("{space}/{repo}/{col}/{rkey}"),
        "cid": cid
    }))
    .into_response()
}

async fn handle_delete_record(
    State(pds): State<Arc<SyntheticPds>>,
    headers: HeaderMap,
    Json(inp): Json<Value>,
) -> Response {
    let did = match caller_did(&pds, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let space = inp["space"].as_str().unwrap_or("");
    let repo = inp["repo"].as_str().unwrap_or("");
    let col = inp["collection"].as_str().unwrap_or("");
    let rkey = inp["rkey"].as_str().unwrap_or("");
    let mut st = pds.state.lock().unwrap();
    let Some(sp) = st.spaces.get_mut(space) else {
        return err_resp(StatusCode::BAD_REQUEST, "SpaceNotFound", "not found");
    };
    if repo != did || !can_write(sp, &did) {
        return err_resp(StatusCode::FORBIDDEN, "NotAuthorized", "delete forbidden");
    }
    sp.records
        .remove(&(repo.to_string(), col.to_string(), rkey.to_string()));
    sp.rev_counter += 1;
    Json(json!({})).into_response()
}

async fn handle_upload_blob(
    State(pds): State<Arc<SyntheticPds>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let did = match caller_did(&pds, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let mime = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let cid = make_raw_cid(&body);
    let size = body.len();
    pds.state
        .lock()
        .unwrap()
        .blobs
        .insert((did, cid.clone()), body.to_vec());
    Json(json!({
        "blob": {
            "$type": "blob",
            "ref": { "$link": cid },
            "mimeType": mime,
            "size": size
        }
    }))
    .into_response()
}

fn value_references_cid(v: &Value, cid: &str) -> bool {
    match v {
        Value::Object(map) => {
            if map.get("$link").and_then(|x| x.as_str()) == Some(cid) {
                return true;
            }
            map.values().any(|sub| value_references_cid(sub, cid))
        }
        Value::Array(arr) => arr.iter().any(|sub| value_references_cid(sub, cid)),
        _ => false,
    }
}

async fn handle_get_blob(
    State(pds): State<Arc<SyntheticPds>>,
    Query(q): Query<BTreeMap<String, String>>,
) -> Response {
    let space = q.get("space").map(String::as_str).unwrap_or("");
    let repo = q.get("repo").map(String::as_str).unwrap_or("");
    let cid = q.get("cid").map(String::as_str).unwrap_or("");
    let mut st = pds.state.lock().unwrap();
    st.blob_reads += 1;
    let Some(sp) = st.spaces.get(space) else {
        return err_resp(StatusCode::BAD_REQUEST, "BlobNotFound", "space not found");
    };
    let referenced = sp
        .records
        .iter()
        .any(|((r_did, _, _), rec)| r_did == repo && value_references_cid(&rec.value, cid));
    if !referenced {
        return err_resp(StatusCode::BAD_REQUEST, "BlobNotFound", "unreferenced blob");
    }
    let Some(bytes) = st.blobs.get(&(repo.to_string(), cid.to_string())) else {
        return err_resp(StatusCode::BAD_REQUEST, "BlobNotFound", "blob missing");
    };
    Response::builder()
        .header("content-type", "application/octet-stream")
        .body(axum::body::Body::from(bytes.clone()))
        .unwrap()
}

fn make_p256_jose_key() -> JoseKey {
    let raw = generate_key(KeyType::P256Private).unwrap();
    let id_jwk: atproto_identity::jwk::Jwk = (&raw).try_into().unwrap();
    serde_json::from_value(serde_json::to_value(&id_jwk).unwrap()).unwrap()
}

fn make_oauth_session(
    base: &str,
    did: &str,
    access_token: &str,
    refresh_token: Option<&str>,
    expires_at: &str,
) -> OAuthSession {
    let token_set: TokenSet = serde_json::from_value(json!({
        "iss": base,
        "sub": did,
        "aud": base,
        "scope": default_csp_scopes().join(" "),
        "refresh_token": refresh_token,
        "access_token": access_token,
        "token_type": "DPoP",
        "expires_at": expires_at,
    }))
    .unwrap();
    OAuthSession {
        dpop_key: make_p256_jose_key(),
        token_set,
    }
}

async fn setup_actor_backend(
    pds: &SyntheticPds,
    did: &str,
    access_token: &str,
    refresh_token: Option<&str>,
) -> (
    tempfile::TempDir,
    Arc<CspAuthManager>,
    Arc<AtProtoSpaceAdapter>,
    RpcDispatcher,
) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = CspAuthConfig::new(dir.path().join("state"));
    cfg.allow_test_loopback = true;
    cfg.plc_directory_url = pds.plc_url();
    let mgr = Arc::new(CspAuthManager::new(cfg).unwrap());

    mgr.save_test_oauth_session(
        AuthProfile {
            version: 1,
            did: did.to_string(),
            pds_url: format!("{}/", pds.base()),
            plc_url: pds.plc_url().to_string(),
            allow_test_loopback: true,
            client_id: "http://localhost?redirect_uri=http://127.0.0.1:1234/callback".into(),
            redirect_uri: Some("http://127.0.0.1:1234/callback".into()),
            scopes: default_csp_scopes(),
            mode: AuthMode::OAuth,
        },
        make_oauth_session(&pds.base(), did, access_token, refresh_token, "2099-01-01T00:00:00Z"),
    )
    .await
    .unwrap();

    let adapter = Arc::new(AtProtoSpaceAdapter::new(
        mgr.clone(),
        vec!["csp+at-space://".to_string()],
        true,
        Vec::new(),
    ));
    let handler = Arc::new(CspWriteHandler::new(adapter.clone()));
    let dispatcher =
        RpcDispatcher::new(adapter.clone(), RpcConfig::default()).with_write_handler(handler);
    (dir, mgr, adapter, dispatcher)
}

async fn rpc(disp: &RpcDispatcher, method: &str, params: Value) -> Result<Value, (i64, Value)> {
    match disp.call(method, &params).await {
        Ok(v) => Ok(v),
        Err(e) => {
            let err = e.to_error_object();
            let code = err["code"].as_i64().unwrap();
            Err((code, err))
        }
    }
}

fn craft_doc(id: &str, name: &str, actor: &str, parent: Option<&str>, body: &str) -> Vec<u8> {
    let prov = match parent {
        None => json!([{
            "action": "created",
            "by": actor,
            "at": "2026-12-09T00:00:00.000Z",
            "environment": { "csp.client.name": "synthetic-test", "csp.client.version": "0.1.0" }
        }]),
        Some(p) => json!([
            {
                "action": "created",
                "by": actor,
                "at": "2026-12-09T00:00:00.000Z",
                "environment": { "csp.client.name": "synthetic-test", "csp.client.version": "0.1.0" }
            },
            {
                "action": "revised",
                "by": actor,
                "at": "2026-12-09T00:01:00.000Z",
                "parent": p,
                "environment": { "csp.client.name": "synthetic-test", "csp.client.version": "0.1.0" }
            }
        ]),
    };
    let mut obj = serde_json::Map::new();
    obj.insert("csp_spec".into(), Value::String("0.19.0".to_string()));
    obj.insert("id".into(), Value::String(id.to_string()));
    obj.insert("name".into(), Value::String(name.to_string()));
    obj.insert(
        "description".into(),
        Value::String(format!("Description for {name}")),
    );
    obj.insert("kinds".into(), json!(["procedure"]));
    obj.insert("authors".into(), json!([{"uri": actor, "name": "Test"}]));
    obj.insert("tags".into(), json!(["atproto"]));
    obj.insert("provenance".into(), prov);
    encode_canonical_craft_document(&obj, body).unwrap()
}

fn store_params(name: &str, audience: &str) -> Value {
    json!({
        "store_uri": format!("csp+at-space://{ALICE_DID}/{name}"),
        "metadata": {
            "name": name,
            "description": "Synthetic store",
            "guidelines": "Use explicit provenance",
            "tags": ["atproto"],
            "curator": { "uri": format!("atproto/{ALICE_DID}"), "name": "Alice" }
        },
        "audience": { "scope": audience }
    })
}

fn insert_test_event(space: &mut SyntheticSpace, writer: &str, mut event: Value) {
    event["$type"] = json!(CSP_EVENT_COLLECTION);
    event["by"] = json!(format!("atproto/{writer}"));
    let craft_suffix = event["craft_id"]
        .as_str()
        .unwrap()
        .strip_prefix("craft_")
        .unwrap();
    let seq = event["seq"].as_u64().unwrap();
    let rkey = format!("{craft_suffix}-{seq:08}");
    let cid = make_raw_cid(&serde_json::to_vec(&event).unwrap());
    assert!(
        space
            .records
            .insert(
                (writer.to_string(), CSP_EVENT_COLLECTION.to_string(), rkey),
                StoredSpaceRecord { cid, value: event },
            )
            .is_none()
    );
    space.rev_counter += 1;
}

#[tokio::test]
async fn synthetic_store_create_resumes_after_metadata_failure() {
    let pds = SyntheticPds::start().await;
    let (_dir, _, _, alice) = setup_actor_backend(&pds, ALICE_DID, "tok-alice", None).await;
    let params = store_params("recover-store", "personal");
    let resolve_params = json!({ "store_uri": params["store_uri"] });

    pds.state.lock().unwrap().fail_next_meta_init = true;
    let (code, err) = rpc(&alice, "stores/create", params.clone())
        .await
        .unwrap_err();
    assert_eq!(code, CspErrorCode::Unavailable.code_i64(), "{err}");
    let (code, _) = rpc(&alice, "stores/resolve", resolve_params.clone())
        .await
        .unwrap_err();
    assert_eq!(code, CspErrorCode::NotFound.code_i64());

    let (_retry_dir, _, _, retrying_backend) =
        setup_actor_backend(&pds, ALICE_DID, "tok-alice", None).await;
    let (code, _) = rpc(
        &retrying_backend,
        "stores/create",
        store_params("recover-store", "public"),
    )
    .await
    .unwrap_err();
    assert_eq!(code, CspErrorCode::AlreadyExists.code_i64());

    let created = rpc(&retrying_backend, "stores/create", params.clone())
        .await
        .unwrap();
    assert_eq!(
        rpc(&alice, "stores/create", params.clone()).await.unwrap(),
        created
    );
    let resolved = rpc(&alice, "stores/resolve", resolve_params).await.unwrap();
    assert_eq!(resolved["store"]["audience"]["scope"], "personal");
    let mut different = params;
    different["metadata"]["description"] = json!("Do not overwrite a complete store");
    let (code, _) = rpc(&retrying_backend, "stores/create", different)
        .await
        .unwrap_err();
    assert_eq!(code, CspErrorCode::AlreadyExists.code_i64());
}

#[tokio::test]
async fn synthetic_store_metadata_concurrent_updates_claim_one_version() {
    let pds = SyntheticPds::start().await;
    let (_dir1, _, _, alice1) = setup_actor_backend(&pds, ALICE_DID, "tok-alice", None).await;
    let (_dir2, _, _, alice2) = setup_actor_backend(&pds, ALICE_DID, "tok-alice", None).await;
    let initial = store_params("meta-race", "personal");
    let created = rpc(&alice1, "stores/create", initial.clone())
        .await
        .unwrap();
    let update = |description: &str, expected: &Value| {
        let mut metadata = initial["metadata"].clone();
        metadata["description"] = json!(description);
        json!({
            "store_uri": initial["store_uri"],
            "metadata": metadata,
            "expected_metadata_digest": expected
        })
    };
    let base = &created["store"]["metadata_digest"];
    let left = update("Left update", base);
    let right = update("Right update", base);

    pds.state.lock().unwrap().meta_barrier = Some(Arc::new(Barrier::new(2)));
    let (a, b) = timeout(RACE_TIMEOUT, async {
        tokio::join!(
            rpc(&alice1, "stores/update", left.clone()),
            rpc(&alice2, "stores/update", right.clone()),
        )
    })
    .await
    .expect("both writers should reach the PDS with the same base version");
    pds.state.lock().unwrap().meta_barrier = None;
    let (winning_params, (code, err)) = match (a, b) {
        (Ok(_), Err(loser)) => (left, loser),
        (Err(loser), Ok(_)) => (right, loser),
        other => panic!("expected exactly one winner, got {other:?}"),
    };
    assert_eq!(code, CspErrorCode::PreconditionFailed.code_i64(), "{err}");
    assert_eq!(err["data"]["parameter"], "/expected_metadata_digest");

    let resolve_params = json!({ "store_uri": initial["store_uri"] });
    let resolved = rpc(&alice2, "stores/resolve", resolve_params.clone())
        .await
        .unwrap();
    assert_eq!(
        resolved["store"]["metadata"]["description"],
        winning_params["metadata"]["description"]
    );
    let no_op = rpc(&alice2, "stores/update", winning_params).await.unwrap();
    let next = update("Second version", &no_op["store"]["metadata_digest"]);
    rpc(&alice1, "stores/update", next).await.unwrap();
    let resolved = rpc(&alice2, "stores/resolve", resolve_params).await.unwrap();
    assert_eq!(
        resolved["store"]["metadata"]["description"],
        "Second version"
    );
}

#[tokio::test]
async fn synthetic_multiwriter_blobs_membership_revocation_and_restart() {
    let pds = SyntheticPds::start().await;
    let (_alice_dir, _alice_mgr, _alice_adapter, alice) =
        setup_actor_backend(&pds, ALICE_DID, "tok-alice", None).await;
    let (_bob_dir, _bob_mgr, _bob_adapter, bob) =
        setup_actor_backend(&pds, BOB_DID, "tok-bob", None).await;
    let (_charlie_dir, _charlie_mgr, _charlie_adapter, charlie) =
        setup_actor_backend(&pds, CHARLIE_DID, "tok-charlie", None).await;
    let (_eve_dir, _eve_mgr, _eve_adapter, eve) =
        setup_actor_backend(&pds, EVE_DID, "tok-eve", None).await;

    let store_uri = format!("csp+at-space://{ALICE_DID}/team-crafts");
    let created = rpc(
        &alice,
        "stores/create",
        json!({
            "store_uri": store_uri,
            "metadata": {
                "name": "team-crafts",
                "description": "Shared CSP store",
                "guidelines": "Publish clean crafts with explicit provenance.",
                "tags": ["atproto", "shared"],
                "curator": { "uri": format!("atproto/{ALICE_DID}"), "name": "Alice" }
            },
            "audience": { "scope": "personal" }
        }),
    )
    .await
    .unwrap();
    assert_eq!(created["store"]["audience"]["scope"], "personal");
    let meta_digest = created["store"]["metadata_digest"].as_str().unwrap().to_string();

    // Eve (non-member) gets NotFound(Store) everywhere — no existence disclosure!
    let eve_craft_id = new_craft_id();
    for (m, p) in [
        ("stores/resolve", json!({"store_uri": store_uri})),
        ("crafts/list", json!({"store_uri": store_uri})),
        (
            "crafts/publish",
            json!({
                "craft_uri": format!("{store_uri}#{eve_craft_id}"),
                "revision": {
                    "document": String::from_utf8(craft_doc(&eve_craft_id, "eve", &format!("atproto/{EVE_DID}"), None, "hi")).unwrap()
                }
            }),
        ),
    ] {
        let (code, err) = rpc(&eve, m, p).await.unwrap_err();
        assert_eq!(code, CspErrorCode::NotFound.code_i64(), "{m}: {err}");
        assert_eq!(err["data"]["resource"]["kind"], "store", "{m}: {err}");
    }

    // Alice invites Bob (read+write) and Charlie (read-only).
    {
        let mut st = pds.state.lock().unwrap();
        let space_key = format!("at:space/{ALICE_DID}/social.crate.csp.storeSpace/team-crafts");
        let sp = st.spaces.get_mut(&space_key).unwrap();
        sp.members.insert(
            BOB_DID.to_string(),
            SpaceMemberState {
                read: true,
                write: true,
            },
        );
        sp.members.insert(
            CHARLIE_DID.to_string(),
            SpaceMemberState {
                read: true,
                write: false,
            },
        );
    }

    // Now Alice, Bob, and Charlie see `shared` audience.
    let res_alice = rpc(&alice, "stores/resolve", json!({"store_uri": store_uri}))
        .await
        .unwrap();
    assert_eq!(res_alice["store"]["audience"]["scope"], "shared");
    let res_bob = rpc(&bob, "stores/resolve", json!({"store_uri": store_uri}))
        .await
        .unwrap();
    assert_eq!(res_bob["store"]["audience"]["scope"], "shared", "res_bob={res_bob}");

    // Charlie (read-only) gets PermissionDenied on stores/update & crafts/publish!
    let (code, err) = rpc(
        &charlie,
        "stores/update",
        json!({
            "store_uri": store_uri,
            "metadata": {
                "name": "team-crafts",
                "description": "Hijacked",
                "guidelines": "Hijacked guidelines",
                "tags": ["hijacked"],
                "curator": { "uri": format!("atproto/{ALICE_DID}"), "name": "Alice" }
            },
            "expected_metadata_digest": meta_digest
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(code, CspErrorCode::PermissionDenied.code_i64(), "{err}");

    // Bob publishes a Craft with BOTH inline small file AND >64 KiB binary Space blob!
    let craft_id = new_craft_id();
    let bob_actor = format!("atproto/{BOB_DID}");
    let doc_v1 = String::from_utf8(craft_doc(
        &craft_id,
        "bob-blob-skill",
        &bob_actor,
        None,
        "Initial body with searchable keyword zephyr.",
    ))
    .unwrap();
    let large_bin: Vec<u8> = (0..90_000).map(|i| ((i * 31) % 251) as u8).collect();
    let large_b64 = base64::engine::general_purpose::STANDARD.encode(&large_bin);
    let pub_bob = rpc(
        &bob,
        "crafts/publish",
        json!({
            "craft_uri": format!("{store_uri}#{craft_id}"),
            "revision": {
                "document": doc_v1,
                "assets": {
                    "scripts/run.sh": {
                        "text": "#!/bin/sh\necho ok\n",
                        "executable": true,
                        "media_type": "text/x-shellscript"
                    },
                    "assets/model.bin": {
                        "base64": large_b64,
                        "media_type": "application/octet-stream"
                    }
                }
            }
        }),
    )
    .await
    .unwrap();
    let rev1 = pub_bob["craft"]["index"]["default_revision_digest"]
        .as_str()
        .unwrap()
        .to_string();
    let idx1 = pub_bob["craft"]["index_digest"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(pub_bob["craft"]["index"]["revisions"][&rev1]["by"], bob_actor);

    // Charlie (read-only) gets PermissionDenied on crafts/publish.
    let charlie_craft_id = new_craft_id();
    let (code, _) = rpc(
        &charlie,
        "crafts/publish",
        json!({
            "craft_uri": format!("{store_uri}#{charlie_craft_id}"),
            "revision": {
                "document": String::from_utf8(craft_doc(&charlie_craft_id, "charlie", &format!("atproto/{CHARLIE_DID}"), None, "nope")).unwrap()
            }
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(code, CspErrorCode::PermissionDenied.code_i64());

    // Alice searches, verifies non-searchable Space blob is skipped WITHOUT downloading the blob,
    // fetches Craft, and fetches the >64 KiB Space blob asset!
    let search = rpc(
        &alice,
        "crafts/search",
        json!({"query": {"text": "zephyr"}, "target": "all"}),
    )
    .await
    .unwrap();
    assert_eq!(search["hits"].as_array().unwrap().len(), 1);
    assert_eq!(
        search["skipped"][0]["path"], "assets/model.bin",
        "search={search}"
    );
    assert_eq!(
        search["skipped"][0]["reason"], "unsupported_media_type",
        "search={search}"
    );
    assert_eq!(pds.state.lock().unwrap().blob_reads, 0);
    let fetched = rpc(
        &alice,
        "crafts/fetch",
        json!({"craft_uri": format!("{store_uri}#{craft_id}")}),
    )
    .await
    .unwrap();
    assert_eq!(fetched["craft"]["revision"]["digest"], rev1);
    let asset = rpc(
        &alice,
        "crafts/assets/fetch",
        json!({
            "craft_uri": format!("{store_uri}#{craft_id}@{rev1}"),
            "path": "assets/model.bin",
            "accept": ["base64"]
        }),
    )
    .await
    .unwrap();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(asset["asset"]["base64"].as_str().unwrap())
        .unwrap();
    assert_eq!(decoded, large_bin);
    assert_eq!(pds.state.lock().unwrap().blob_reads, 1);

    // Bob updates the Craft, creating rev2 (also verifies Alice sees updated default).
    let doc_v2 = String::from_utf8(craft_doc(
        &craft_id,
        "bob-blob-skill",
        &bob_actor,
        Some(&rev1),
        "Updated body v2.",
    ))
    .unwrap();
    let upd_bob = rpc(
        &bob,
        "crafts/update",
        json!({
            "craft_uri": format!("{store_uri}#{craft_id}"),
            "expected_index_digest": idx1,
            "revision": { "document": doc_v2 }
        }),
    )
    .await
    .unwrap();
    let rev2 = upd_bob["craft"]["index"]["default_revision_digest"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(rev1, rev2);

    // Non-authority Bob cannot delete revisions -> PermissionDenied!
    let (code, _) = rpc(
        &bob,
        "crafts/revisions/delete",
        json!({
            "craft_uri": format!("{store_uri}#{craft_id}@{rev1}"),
            "reason": "removed",
            "expected_index_digest": upd_bob["craft"]["index_digest"]
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(code, CspErrorCode::PermissionDenied.code_i64());

    // Lifecycle replay enforces the same permission even for records already in a member's repo.
    for (seq, kind, query) in [
        (3, "delete_revision", format!("{store_uri}#{craft_id}@{rev1}")),
        (4, "delete_craft", format!("{store_uri}#{craft_id}")),
    ] {
        let mut event = json!({
            "craft_id": craft_id,
            "seq": seq,
            "kind": kind,
            "at": "2098-01-01T00:00:00.000Z",
            "prev_index_digest": upd_bob["craft"]["index_digest"]
        });
        if kind == "delete_revision" {
            event["revision_digest"] = json!(rev1);
        }
        insert_test_event(
            pds.state
                .lock()
                .unwrap()
                .spaces
                .get_mut(&format!("at:space/{ALICE_DID}/social.crate.csp.storeSpace/team-crafts"))
                .unwrap(),
            BOB_DID,
            event,
        );
        let fetched = rpc(&alice, "crafts/fetch", json!({ "craft_uri": query }))
            .await
            .unwrap();
        assert_eq!(
            fetched["craft"]["index_digest"],
            upd_bob["craft"]["index_digest"]
        );
    }

    // Alice removes Bob from Space -> Bob immediately gets NotFound(Store) while Alice STILL fetches Bob's Craft!
    pds.state
        .lock()
        .unwrap()
        .spaces
        .get_mut(&format!("at:space/{ALICE_DID}/social.crate.csp.storeSpace/team-crafts"))
        .unwrap()
        .members
        .remove(BOB_DID);

    let (code, _) = rpc(
        &bob,
        "crafts/fetch",
        json!({"craft_uri": format!("{store_uri}#{craft_id}")}),
    )
    .await
    .unwrap_err();
    assert_eq!(code, CspErrorCode::NotFound.code_i64());

    let alice_after = rpc(
        &alice,
        "crafts/fetch",
        json!({"craft_uri": format!("{store_uri}#{craft_id}")}),
    )
    .await
    .unwrap();
    assert_eq!(alice_after["craft"]["index"]["revisions"][&rev2]["by"], bob_actor);

    // Alice deletes rev1 -> fetching rev1 returns Deleted(Revision)!
    let del_rev = rpc(
        &alice,
        "crafts/revisions/delete",
        json!({
            "craft_uri": format!("{store_uri}#{craft_id}@{rev1}"),
            "reason": "superseded",
            "expected_index_digest": alice_after["craft"]["index_digest"]
        }),
    )
    .await
    .unwrap();
    let (code, err) = rpc(
        &alice,
        "crafts/fetch",
        json!({"craft_uri": format!("{store_uri}#{craft_id}@{rev1}")}),
    )
    .await
    .unwrap_err();
    assert_eq!(code, CspErrorCode::Deleted.code_i64(), "{err}");

    // Alice deletes the whole Craft -> Deleted(Craft)!
    rpc(
        &alice,
        "crafts/delete",
        json!({
            "craft_uri": format!("{store_uri}#{craft_id}"),
            "reason": "retired",
            "expected_index_digest": del_rev["craft"]["index_digest"]
        }),
    )
    .await
    .unwrap();
    let (code, err) = rpc(
        &alice,
        "crafts/fetch",
        json!({"craft_uri": format!("{store_uri}#{craft_id}")}),
    )
    .await
    .unwrap_err();
    assert_eq!(code, CspErrorCode::Deleted.code_i64(), "{err}");
}

#[tokio::test]
async fn synthetic_late_deletion_fork_does_not_destroy_live_revision_content() {
    let pds = SyntheticPds::start().await;
    let (_dir, _, _, alice) = setup_actor_backend(&pds, ALICE_DID, "tok-alice", None).await;
    let actor = format!("atproto/{ALICE_DID}");
    for (name, delete_revision) in [("delete-craft-fork", false), ("delete-revision-fork", true)] {
        let params = store_params(name, "shared");
        let store_uri = params["store_uri"].as_str().unwrap().to_string();
        rpc(&alice, "stores/create", params).await.unwrap();
        let space_key = format!("at:space/{ALICE_DID}/social.crate.csp.storeSpace/{name}");
        pds.state
            .lock()
            .unwrap()
            .spaces
            .get_mut(&space_key)
            .unwrap()
            .members
            .insert(BOB_DID.to_string(), SpaceMemberState { read: true, write: true });
        let craft_id = new_craft_id();
        let craft_uri = format!("{store_uri}#{craft_id}");
        let original =
            String::from_utf8(craft_doc(&craft_id, name, &actor, None, "Original content")).unwrap();
        let published = rpc(
            &alice,
            "crafts/publish",
            json!({ "craft_uri": craft_uri, "revision": { "document": original } }),
        )
        .await
        .unwrap();
        let revision = published["craft"]["index"]["default_revision_digest"]
            .as_str()
            .unwrap();
        let (method, target, base, seq) = if delete_revision {
            let next = String::from_utf8(craft_doc(
                &craft_id, name, &actor, Some(revision), "New default",
            )).unwrap();
            let updated = rpc(
                &alice,
                "crafts/update",
                json!({
                    "craft_uri": craft_uri,
                    "expected_index_digest": published["craft"]["index_digest"],
                    "revision": { "document": next }
                }),
            )
            .await
            .unwrap();
            ("crafts/revisions/delete", format!("{craft_uri}@{revision}"), updated, 3)
        } else {
            ("crafts/delete", craft_uri, published.clone(), 2)
        };
        let before = &base["craft"]["index_digest"];
        rpc(&alice, method, json!({ "craft_uri": target, "expected_index_digest": before }))
            .await
            .unwrap();
        let (code, _) = rpc(&alice, "crafts/fetch", json!({ "craft_uri": target }))
            .await
            .unwrap_err();
        assert_eq!(code, CspErrorCode::Deleted.code_i64());

        // The contender wasn't visible in the post-write snapshot. Its clock
        // put it at the prior event's timestamp, which replay normalizes.
        insert_test_event(
            pds.state.lock().unwrap().spaces.get_mut(&space_key).unwrap(),
            BOB_DID,
            json!({
                "craft_id": craft_id,
                "seq": seq,
                "kind": "deprecate",
                "at": base["craft"]["index"]["updated_at"],
                "reason": "Concurrent deprecation",
                "prev_index_digest": before
            }),
        );
        let fetched = rpc(&alice, "crafts/fetch", json!({ "craft_uri": target }))
            .await
            .unwrap();
        assert_eq!(
            fetched["craft"]["index"]["deprecated"]["reason"],
            "Concurrent deprecation"
        );
        let rev_key = (
            ALICE_DID.to_string(),
            CSP_REVISION_COLLECTION.to_string(),
            revision.strip_prefix("sha256:").unwrap().to_string(),
        );
        assert!(pds.state.lock().unwrap().spaces[&space_key].records.contains_key(&rev_key));
    }
}

#[tokio::test]
async fn synthetic_in_flight_refresh_cannot_restore_logged_out_or_replaced_session() {
    for replace in [false, true] {
        let pds = SyntheticPds::start().await;
        let (_dir, mgr, _, _) =
            setup_actor_backend(&pds, ALICE_DID, "tok-alice", Some("rt-original")).await;
        let other_manager = CspAuthManager::new(mgr.config().clone()).unwrap();
        let profile = mgr.active_session(None).await.unwrap().profile;
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        {
            let mut state = pds.state.lock().unwrap();
            state.refresh_gate = Some((started.clone(), release.clone()));
            state.refresh_tokens.insert(
                "rt-original".to_string(),
                (ALICE_DID.to_string(), "tok-stale-refresh".to_string(), "rt-rotated".to_string()),
            );
        }
        let refreshing = tokio::spawn(async move { mgr.active_session(Some("tok-alice")).await });
        timeout(RACE_TIMEOUT, started.notified()).await.unwrap();
        other_manager.logout().await.unwrap();
        if replace {
            other_manager
                .save_test_oauth_session(
                    profile,
                    make_oauth_session(
                        &pds.base(), ALICE_DID, "tok-new-login", None, "2099-01-01T00:00:00Z",
                    ),
                )
                .await
                .unwrap();
        }
        release.notify_one();
        assert!(matches!(
            timeout(RACE_TIMEOUT, refreshing).await.unwrap().unwrap(),
            Err(AuthError::NotAuthenticated(_))
        ));
        let current = other_manager.active_session(None).await;
        if replace {
            assert_eq!(current.unwrap().access_token_str(), "tok-new-login");
        } else {
            assert!(matches!(current, Err(AuthError::NotAuthenticated(_))));
        }
    }
}

#[tokio::test]
async fn synthetic_encrypted_session_restart_and_refresh_recovery() {
    let pds = SyntheticPds::start().await;
    pds.state.lock().unwrap().refresh_tokens.insert(
        "rt-alice-1".to_string(),
        (
            ALICE_DID.to_string(),
            "tok-alice-2".to_string(),
            "rt-alice-2".to_string(),
        ),
    );

    let state_dir = tempfile::tempdir().unwrap();
    let state_path = state_dir.path().join("state");
    let store_uri = format!("csp+at-space://{ALICE_DID}/persisted-store");
    {
        let mut cfg = CspAuthConfig::new(state_path.clone());
        cfg.allow_test_loopback = true;
        cfg.plc_directory_url = pds.plc_url();
        let mgr = Arc::new(CspAuthManager::new(cfg).unwrap());
        mgr.save_test_oauth_session(
            AuthProfile {
                version: 1,
                did: ALICE_DID.to_string(),
                pds_url: format!("{}/", pds.base()),
                plc_url: pds.plc_url().to_string(),
                allow_test_loopback: true,
                client_id: "http://localhost?redirect_uri=http://127.0.0.1:1234/callback".into(),
                redirect_uri: Some("http://127.0.0.1:1234/callback".into()),
                scopes: default_csp_scopes(),
                mode: AuthMode::OAuth,
            },
            make_oauth_session(&pds.base(), ALICE_DID, "tok-alice", Some("rt-alice-1"), "2099-01-01T00:00:00Z"),
        )
        .await
        .unwrap();
        let adapter = Arc::new(AtProtoSpaceAdapter::new(
            mgr,
            vec!["csp+at-space://".to_string()],
            true,
            Vec::new(),
        ));
        let disp = RpcDispatcher::new(adapter.clone(), RpcConfig::default())
            .with_write_handler(Arc::new(CspWriteHandler::new(adapter)));
        rpc(
            &disp,
            "stores/create",
            json!({
                "store_uri": store_uri,
                "metadata": {
                    "name": "persisted-store",
                    "description": "Persisted store description",
                    "guidelines": "Persisted store guidelines",
                    "tags": ["persisted"],
                    "curator": {"uri": format!("atproto/{ALICE_DID}"), "name": "Alice"}
                },
                "audience": {"scope": "personal"}
            }),
        )
        .await
        .unwrap();
    }

    // Reconstruct a brand-new CspAuthManager + AtProtoSpaceAdapter from the encrypted state_dir!
    let mut cfg2 = CspAuthConfig::new(state_path);
    cfg2.allow_test_loopback = true;
    cfg2.plc_directory_url = pds.plc_url();
    let mgr2 = Arc::new(CspAuthManager::new(cfg2).unwrap());
    let adapter2 = Arc::new(AtProtoSpaceAdapter::new(
        mgr2.clone(),
        vec!["csp+at-space://".to_string()],
        true,
        Vec::new(),
    ));
    let disp2 = RpcDispatcher::new(adapter2.clone(), RpcConfig::default())
        .with_write_handler(Arc::new(CspWriteHandler::new(adapter2)));

    let who = rpc(&disp2, "auth/whoami", json!({"store_uri_prefix": "csp+at-space://"}))
        .await
        .unwrap();
    assert_eq!(who["user_uri"], format!("atproto/{ALICE_DID}"));
    let resolved = rpc(&disp2, "stores/resolve", json!({"store_uri": store_uri}))
        .await
        .unwrap();
    assert_eq!(resolved["store"]["metadata"]["uri"], store_uri);

    // Trigger refresh across restart and verify rotated access token works!
    let refreshed = mgr2.active_session(Some("tok-alice")).await.unwrap();
    assert_eq!(refreshed.access_token_str(), "tok-alice-2");
}

#[tokio::test]
async fn synthetic_concurrent_multiwriter_fork_reconciles_cleanly() {
    let pds = SyntheticPds::start().await;
    let (_alice_dir, _alice_mgr, _alice_adapter, alice) =
        setup_actor_backend(&pds, ALICE_DID, "tok-alice", None).await;
    let (_bob_dir, _bob_mgr, _bob_adapter, bob) =
        setup_actor_backend(&pds, BOB_DID, "tok-bob", None).await;

    let store_uri = format!("csp+at-space://{ALICE_DID}/concurrent-crafts");
    rpc(
        &alice,
        "stores/create",
        json!({
            "store_uri": store_uri,
            "metadata": {
                "name": "concurrent-crafts",
                "description": "Concurrent fork test",
                "guidelines": "Clean provenance",
                "tags": ["concurrent"],
                "curator": { "uri": format!("atproto/{ALICE_DID}"), "name": "Alice" }
            },
            "audience": { "scope": "shared" }
        }),
    )
    .await
    .unwrap();

    pds.state
        .lock()
        .unwrap()
        .spaces
        .get_mut(&format!("at:space/{ALICE_DID}/social.crate.csp.storeSpace/concurrent-crafts"))
        .unwrap()
        .members
        .insert(
            BOB_DID.to_string(),
            SpaceMemberState {
                read: true,
                write: true,
            },
        );

    let craft_id = new_craft_id();
    let alice_actor = format!("atproto/{ALICE_DID}");
    let bob_actor = format!("atproto/{BOB_DID}");
    let doc_v1 = String::from_utf8(craft_doc(
        &craft_id,
        "concurrent-skill",
        &alice_actor,
        None,
        "Initial version",
    ))
    .unwrap();
    let pub1 = rpc(
        &alice,
        "crafts/publish",
        json!({
            "craft_uri": format!("{store_uri}#{craft_id}"),
            "revision": { "document": doc_v1 }
        }),
    )
    .await
    .unwrap();
    let rev1 = pub1["craft"]["index"]["default_revision_digest"]
        .as_str()
        .unwrap()
        .to_string();
    let idx1 = pub1["craft"]["index_digest"]
        .as_str()
        .unwrap()
        .to_string();

    // Force Alice and Bob to arrive at `createRecord(event)` simultaneously at seq = 2.
    pds.state.lock().unwrap().event_barrier = Some(Arc::new(tokio::sync::Barrier::new(2)));

    let doc_alice = String::from_utf8(craft_doc(
        &craft_id,
        "concurrent-skill",
        &alice_actor,
        Some(&rev1),
        "Alice concurrent edit",
    ))
    .unwrap();
    // Bob's update MUST preserve rev1's `created` provenance (`by: alice_actor`) as prefix!
    let doc_bob_prov = json!([
        {
            "action": "created",
            "by": alice_actor,
            "at": "2026-12-09T00:00:00.000Z",
            "environment": { "csp.client.name": "synthetic-test", "csp.client.version": "0.1.0" }
        },
        {
            "action": "revised",
            "by": bob_actor,
            "at": "2026-12-09T00:01:00.000Z",
            "parent": rev1,
            "environment": { "csp.client.name": "synthetic-test", "csp.client.version": "0.1.0" }
        }
    ]);
    let mut doc_bob_obj = serde_json::Map::new();
    doc_bob_obj.insert("csp_spec".into(), Value::String("0.19.0".to_string()));
    doc_bob_obj.insert("id".into(), Value::String(craft_id.clone()));
    doc_bob_obj.insert("name".into(), Value::String("concurrent-skill".to_string()));
    doc_bob_obj.insert(
        "description".into(),
        Value::String("Description for concurrent-skill".to_string()),
    );
    doc_bob_obj.insert("kinds".into(), json!(["procedure"]));
    doc_bob_obj.insert("authors".into(), json!([{"uri": bob_actor, "name": "Bob"}]));
    doc_bob_obj.insert("tags".into(), json!(["atproto"]));
    doc_bob_obj.insert("provenance".into(), doc_bob_prov);
    let doc_bob = String::from_utf8(
        encode_canonical_craft_document(&doc_bob_obj, "Bob concurrent edit").unwrap(),
    )
    .unwrap();

    let (res_a, res_b) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        async {
            tokio::join!(
                rpc(
                    &alice,
                    "crafts/update",
                    json!({
                        "craft_uri": format!("{store_uri}#{craft_id}"),
                        "expected_index_digest": idx1,
                        "revision": { "document": doc_alice }
                    })
                ),
                rpc(
                    &bob,
                    "crafts/update",
                    json!({
                        "craft_uri": format!("{store_uri}#{craft_id}"),
                        "expected_index_digest": idx1,
                        "revision": { "document": doc_bob }
                    })
                ),
            )
        },
    )
    .await
    .expect("concurrent update race timed out");
    pds.state.lock().unwrap().event_barrier = None;

    let (winner, (loser_code, _)) = match (res_a, res_b) {
        (Ok(w), Err(l)) | (Err(l), Ok(w)) => (w, l),
        other => panic!("expected exactly 1 winner and 1 PreconditionFailed, got {other:?}"),
    };
    assert_eq!(loser_code, CspErrorCode::PreconditionFailed.code_i64());

    // Subsequent fetch from both Alice and Bob converges on the exact winning index digest!
    let fa = rpc(&alice, "crafts/fetch", json!({"craft_uri": format!("{store_uri}#{craft_id}")}))
        .await
        .unwrap();
    let fb = rpc(&bob, "crafts/fetch", json!({"craft_uri": format!("{store_uri}#{craft_id}")}))
        .await
        .unwrap();
    assert_eq!(fa["craft"]["index_digest"], winner["craft"]["index_digest"]);
    assert_eq!(fb["craft"]["index_digest"], winner["craft"]["index_digest"]);
}
