//! AT Protocol authentication, DPoP session persistence, and outbound HTTPS/DID resolution for CSP.

use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Write as _},
    net::IpAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use atproto_identity::{
    jwk::Jwk as IdentityJwk,
    key::KeyData,
    model::Document as IdentityDocument,
};
use atrium_api::{
    did_doc::DidDocument,
    types::string::{Datetime, Did, Handle},
};
use atrium_common::{resolver::Resolver, store::Store};
use atrium_oauth::{
    AtprotoLocalhostClientMetadata, AuthorizeOptions, CallbackParams, DpopClient, KnownScope,
    OAuthClient, OAuthClientConfig, OAuthResolverConfig, Scope, TokenSet,
    store::{
        session::{Session, SessionStore},
        state::{InternalStateData, StateStore},
    },
};
use atrium_xrpc::{
    HttpClient,
    http::{Method, Request, Response, StatusCode, header::CONTENT_TYPE},
};
use axum::{Router, extract::Query, response::Html, routing::get};
use jose_jwk::Key as JoseKey;
use rand::Rng as _;
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom as _, SystemRandom},
};
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::sync::{Mutex, oneshot};
use url::Url;

pub const CSP_SPACE_TYPE: &str = "social.crate.csp.storeSpace";
pub const CSP_META_COLLECTION: &str = "social.crate.csp.storeMeta";
pub const CSP_REVISION_COLLECTION: &str = "social.crate.csp.revision";
pub const CSP_EVENT_COLLECTION: &str = "social.crate.csp.event";

const MAX_SESSION_BYTES: usize = 128 * 1024;
const MAX_DID_DOC_BYTES: usize = 256 * 1024;
const REFRESH_LEEWAY_SECS: i64 = 60;
const PROFILE_FILE: &str = "profile.json";
const SESSION_FILE: &str = "session.enc";
const KEY_FILE: &str = "session.key";
const LOCK_FILE: &str = "session.lock";

#[derive(Debug)]
pub enum AuthError {
    NotAuthenticated(String),
    InvalidInput(String),
    PolicyRejected(String),
    Identity(String),
    OAuth(String),
    Storage(String),
    Transport(String),
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAuthenticated(m) => write!(f, "not authenticated: {m}"),
            Self::InvalidInput(m) => write!(f, "invalid auth input: {m}"),
            Self::PolicyRejected(m) => write!(f, "auth policy rejected: {m}"),
            Self::Identity(m) => write!(f, "identity resolution error: {m}"),
            Self::OAuth(m) => write!(f, "OAuth error: {m}"),
            Self::Storage(m) => write!(f, "session storage error: {m}"),
            Self::Transport(m) => write!(f, "HTTP transport error: {m}"),
        }
    }
}

impl std::error::Error for AuthError {}

pub fn default_csp_scopes() -> Vec<String> {
    vec![
        "atproto".to_owned(),
        "blob:*/*".to_owned(),
        format!(
            "space:{CSP_SPACE_TYPE}?authority=*&skey=*&collection={CSP_EVENT_COLLECTION}&collection={CSP_REVISION_COLLECTION}&collection={CSP_META_COLLECTION}&action=read&action=create&action=update&action=delete&manage=create&manage=update&manage=delete"
        ),
    ]
}

fn scope_strings_to_atrium(scopes: &[String]) -> Vec<Scope> {
    scopes
        .iter()
        .map(|s| {
            if s == "atproto" {
                Scope::Known(KnownScope::Atproto)
            } else {
                Scope::Unknown(s.clone())
            }
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum CanonScope {
    Static(String),
    Blob(BTreeSet<String>),
    Space {
        space_type: String,
        authority: String,
        skey: String,
        collections: BTreeSet<String>,
        actions: BTreeSet<String>,
        manage: BTreeSet<String>,
    },
    Raw(String),
}

fn parse_canon_scope(token: &str, self_did: &str) -> CanonScope {
    if let Some(rest) = token.strip_prefix("blob") {
        let mut accept = BTreeSet::new();
        if let Some(pos) = rest.strip_prefix(':') {
            accept.insert(pos.to_owned());
            return CanonScope::Blob(accept);
        }
        if let Some(query) = rest.strip_prefix('?') {
            for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
                if k == "accept" {
                    accept.insert(v.into_owned());
                }
            }
            return CanonScope::Blob(accept);
        }
    }

    if let Some(rest) = token.strip_prefix("space")
        && (rest.starts_with(':') || rest.starts_with('?'))
    {
        let (positional, query) = if let Some(after_colon) = rest.strip_prefix(':') {
            match after_colon.split_once('?') {
                Some((pos, q)) => (Some(pos.to_owned()), q),
                None => (Some(after_colon.to_owned()), ""),
            }
        } else {
            (None, rest.strip_prefix('?').unwrap_or(""))
        };
        let mut space_type = positional;
        let mut authority: Option<String> = None;
        let mut skey: Option<String> = None;
        let mut collections = BTreeSet::new();
        let mut actions = BTreeSet::new();
        let mut manage = BTreeSet::new();
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            match k.as_ref() {
                "type" => space_type = Some(v.into_owned()),
                "authority" => authority = Some(v.into_owned()),
                "skey" => skey = Some(v.into_owned()),
                "collection" => {
                    collections.insert(v.into_owned());
                }
                "action" => {
                    actions.insert(v.into_owned());
                }
                "manage" => {
                    manage.insert(v.into_owned());
                }
                _ => {}
            }
        }
        let authority = match authority.as_deref() {
            None | Some("self") => self_did.to_owned(),
            Some(other) => other.to_owned(),
        };
        let skey = skey.unwrap_or_else(|| "*".to_owned());
        if actions.is_empty() {
            for def in ["read", "create", "update", "delete"] {
                actions.insert(def.to_owned());
            }
        }
        // `read` implies `read_self`; normalize both representations together.
        if actions.contains("read") {
            actions.remove("read_self");
        }
        return CanonScope::Space {
            space_type: space_type.unwrap_or_default(),
            authority,
            skey,
            collections,
            actions,
            manage,
        };
    }

    if token == "atproto" || token.starts_with("transition:") {
        return CanonScope::Static(token.to_owned());
    }
    CanonScope::Raw(token.to_owned())
}

/// Canonical AT Protocol scope equality accounting for default Space params and `blob:*/*` forms.
pub fn csp_same_scopes(expected: &[String], granted: &str, self_did: &str) -> bool {
    let expected_set: BTreeSet<CanonScope> = expected
        .iter()
        .map(|s| parse_canon_scope(s.trim(), self_did))
        .collect();
    let granted_set: BTreeSet<CanonScope> = granted
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .map(|s| parse_canon_scope(s, self_did))
        .collect();
    expected_set == granted_set
}

#[derive(Debug, Clone)]
pub struct CspAuthConfig {
    pub state_dir: PathBuf,
    pub plc_directory_url: Url,
    pub allow_test_loopback: bool,
    pub allow_test_password: bool,
    pub scopes: Vec<String>,
    pub pds_override: Option<Url>,
}

impl CspAuthConfig {
    pub fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            plc_directory_url: Url::parse("https://plc.directory/").expect("valid PLC URL"),
            allow_test_loopback: false,
            allow_test_password: false,
            scopes: default_csp_scopes(),
            pds_override: None,
        }
    }

    pub fn default_state_dir() -> Result<PathBuf, AuthError> {
        if let Some(dir) = std::env::var_os("XDG_STATE_HOME").filter(|s| !s.is_empty()) {
            return Ok(PathBuf::from(dir).join("crate-projects").join("csp-session"));
        }
        let home = std::env::var_os("HOME")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AuthError::Storage("HOME is not set for default state dir".into()))?;
        Ok(PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("crate-projects")
            .join("csp-session"))
    }
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") || trimmed.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

fn is_disallowed_public_ip_or_local_host(host: &str) -> bool {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || v4.is_documentation()
                    || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 0b0100_0000)
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
                    || v6.is_multicast()
            }
        } || trimmed.parse::<IpAddr>().is_ok();
    }
    false
}

pub fn validate_outbound_url(url: &Url, allow_test_loopback: bool) -> Result<(), AuthError> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AuthError::PolicyRejected(
            "outbound URLs must not contain userinfo".into(),
        ));
    }
    let Some(host) = url.host_str() else {
        return Err(AuthError::PolicyRejected(
            "outbound URL is missing a host".into(),
        ));
    };
    if url.scheme() == "https" {
        if !allow_test_loopback && is_disallowed_public_ip_or_local_host(host) {
            return Err(AuthError::PolicyRejected(format!(
                "refusing non-public or IP-literal HTTPS host: {host}"
            )));
        }
        return Ok(());
    }
    if allow_test_loopback && url.scheme() == "http" && is_loopback_host(host) {
        return Ok(());
    }
    Err(AuthError::PolicyRejected(format!(
        "refusing insecure or non-HTTPS URL: {}",
        url.scheme()
    )))
}

pub fn normalize_origin(url: &Url) -> Result<Url, AuthError> {
    let mut out = url.clone();
    out.set_path("/");
    out.set_query(None);
    out.set_fragment(None);
    Ok(out)
}

/// Safe outbound HTTP transport enforcing HTTPS in production and optional loopback in tests.
#[derive(Clone)]
pub struct CspHttpClient {
    pub(crate) reqwest: reqwest::Client,
    pub(crate) space_reqwest: atproto_space_client::reqwest::Client,
    pub(crate) allow_test_loopback: bool,
    pub(crate) plc_directory_url: Url,
    pub(crate) pds_fallback: Arc<std::sync::RwLock<Option<Url>>>,
}

impl CspHttpClient {
    pub fn new(plc_directory_url: Url, allow_test_loopback: bool) -> Result<Self, AuthError> {
        validate_outbound_url(&plc_directory_url, allow_test_loopback)?;
        let reqwest = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| AuthError::Transport(format!("failed building reqwest client: {e}")))?;
        let space_reqwest = atproto_space_client::reqwest::Client::builder()
            .no_proxy()
            .redirect(atproto_space_client::reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| {
                AuthError::Transport(format!("failed building space reqwest client: {e}"))
            })?;
        Ok(Self {
            reqwest,
            space_reqwest,
            allow_test_loopback,
            plc_directory_url,
            pds_fallback: Arc::new(std::sync::RwLock::new(None)),
        })
    }

    pub(crate) fn set_pds_fallback(&self, pds: Option<Url>) {
        if !self.allow_test_loopback {
            return;
        }
        *self
            .pds_fallback
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = pds;
    }

    pub fn space_reqwest(&self) -> &atproto_space_client::reqwest::Client {
        &self.space_reqwest
    }

    pub fn validate_url(&self, url: &Url) -> Result<(), AuthError> {
        validate_outbound_url(url, self.allow_test_loopback)
    }

    async fn resolve_did_via_pds_fallback(&self, did: &str) -> Result<Option<Vec<u8>>, AuthError> {
        if !self.allow_test_loopback {
            return Ok(None);
        }
        let Some(pds) = self
            .pds_fallback
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        else {
            return Ok(None);
        };
        self.validate_url(&pds)?;
        let mut url = normalize_origin(&pds)?
            .join("xrpc/com.atproto.identity.resolveDid")
            .map_err(|e| AuthError::Identity(format!("invalid resolveDid URL: {e}")))?;
        url.query_pairs_mut().append_pair("did", did);
        self.validate_url(&url)?;
        let resp = self
            .reqwest
            .get(url)
            .send()
            .await
            .map_err(|e| AuthError::Identity(format!("PDS resolveDid request failed: {e}")))?;
        if !resp.status().is_success() {
            return Ok(None);
        }
        let bytes = read_bounded_reqwest(resp, MAX_DID_DOC_BYTES).await?;
        let val: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|e| AuthError::Identity(format!("invalid resolveDid JSON: {e}")))?;
        let Some(doc) = val.get("didDoc") else {
            return Ok(None);
        };
        serde_json::to_vec(doc)
            .map(Some)
            .map_err(|e| AuthError::Identity(format!("failed serializing didDoc: {e}")))
    }

    pub async fn resolve_did_raw(&self, did: &str) -> Result<Vec<u8>, AuthError> {
        let url = if did.starts_with("did:plc:") {
            let mut url = self.plc_directory_url.clone();
            url.path_segments_mut()
                .map_err(|()| AuthError::Identity("invalid PLC base URL".into()))?
                .pop_if_empty()
                .push(did);
            url
        } else if let Some(rest) = did.strip_prefix("did:web:") {
            let decoded = rest.replace("%3A", ":").replace("%3a", ":");
            let scheme = if self.allow_test_loopback && is_loopback_host(decoded.split(':').next().unwrap_or("")) {
                "http"
            } else {
                "https"
            };
            Url::parse(&format!("{scheme}://{decoded}/.well-known/did.json"))
                .map_err(|e| AuthError::Identity(format!("invalid did:web URL: {e}")))?
        } else {
            return Err(AuthError::Identity(format!("unsupported DID method: {did}")));
        };
        self.validate_url(&url)?;
        match self.reqwest.get(url).send().await {
            Ok(resp) if resp.status().is_success() => {
                read_bounded_reqwest(resp, MAX_DID_DOC_BYTES).await
            }
            Ok(resp) => {
                if did.starts_with("did:plc:")
                    && let Ok(Some(bytes)) = self.resolve_did_via_pds_fallback(did).await
                {
                    return Ok(bytes);
                }
                Err(AuthError::Identity(format!(
                    "DID lookup returned HTTP {} for {did}",
                    resp.status()
                )))
            }
            Err(e) => {
                if did.starts_with("did:plc:")
                    && let Ok(Some(bytes)) = self.resolve_did_via_pds_fallback(did).await
                {
                    return Ok(bytes);
                }
                Err(AuthError::Identity(format!(
                    "DID document request failed: {e}"
                )))
            }
        }
    }

    pub async fn resolve_did(&self, did: &str) -> Result<IdentityDocument, AuthError> {
        let bytes = self.resolve_did_raw(did).await?;
        let doc: IdentityDocument = serde_json::from_slice(&bytes)
            .map_err(|e| AuthError::Identity(format!("invalid DID document for {did}: {e}")))?;
        if doc.id != did {
            return Err(AuthError::Identity(format!(
                "DID document id {} mismatches requested {did}",
                doc.id
            )));
        }
        Ok(doc)
    }

    pub async fn resolve_handle(
        &self,
        handle: &str,
        pds_hint: Option<&Url>,
    ) -> Result<Did, AuthError> {
        if let Some(pds) = pds_hint {
            self.validate_url(pds)?;
            let mut url = normalize_origin(pds)?
                .join("xrpc/com.atproto.identity.resolveHandle")
                .map_err(|e| AuthError::Identity(format!("invalid resolveHandle URL: {e}")))?;
            url.query_pairs_mut().append_pair("handle", handle);
            if let Ok(resp) = self.reqwest.get(url).send().await
                && resp.status().is_success()
                && let Ok(bytes) = read_bounded_reqwest(resp, 16 * 1024).await
                && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
                && let Some(did_str) = val["did"].as_str()
            {
                return Did::new(did_str.to_owned())
                    .map_err(|e| AuthError::Identity(format!("invalid resolved DID: {e}")));
            }
        }
        let resolver = atrium_identity::handle::WellKnownHandleResolver::new(
            atrium_identity::handle::WellKnownHandleResolverConfig {
                http_client: Arc::new(self.clone()),
            },
        );
        let parsed = Handle::new(handle.to_owned())
            .map_err(|e| AuthError::InvalidInput(format!("invalid handle `{handle}`: {e}")))?;
        match resolver.resolve(&parsed).await {
            Ok(did) => Ok(did),
            Err(well_known_err) => {
                if !self.allow_test_loopback
                    && let Ok(did) = self.resolve_handle_doh_txt(parsed.as_str()).await
                {
                    return Ok(did);
                }
                Err(AuthError::Identity(format!(
                    "handle resolution failed for {handle}: {well_known_err}"
                )))
            }
        }
    }

    async fn resolve_handle_doh_txt(&self, handle: &str) -> Result<Did, AuthError> {
        let query_name = format!("_atproto.{handle}");
        let endpoints = [
            "https://cloudflare-dns.com/dns-query",
            "https://dns.google/resolve",
        ];
        for endpoint in endpoints {
            let mut url = Url::parse(endpoint)
                .map_err(|e| AuthError::Identity(format!("invalid DoH URL: {e}")))?;
            url.query_pairs_mut()
                .append_pair("name", &query_name)
                .append_pair("type", "TXT");
            if self.validate_url(&url).is_err() {
                continue;
            }
            let Ok(resp) = self
                .reqwest
                .get(url)
                .header(reqwest::header::ACCEPT, "application/dns-json")
                .send()
                .await
            else {
                continue;
            };
            if !resp.status().is_success() {
                continue;
            }
            let Ok(bytes) = read_bounded_reqwest(resp, 32 * 1024).await else {
                continue;
            };
            if let Ok(Some(did)) = parse_atproto_txt_answers(&bytes) {
                return Ok(did);
            }
        }
        Err(AuthError::Identity(format!(
            "DNS TXT lookup found no valid _atproto record for {handle}"
        )))
    }

    pub async fn resolve_account(
        &self,
        handle_or_did: &str,
        pds_override: Option<&Url>,
    ) -> Result<(Did, IdentityDocument, Url), AuthError> {
        let did = if handle_or_did.starts_with("did:") {
            Did::new(handle_or_did.to_owned())
                .map_err(|e| AuthError::InvalidInput(format!("invalid DID `{handle_or_did}`: {e}")))?
        } else {
            self.resolve_handle(handle_or_did, pds_override).await?
        };
        let doc = self.resolve_did(did.as_str()).await?;
        let pds_url = if let Some(override_url) = pds_override {
            self.validate_url(override_url)?;
            normalize_origin(override_url)?
        } else {
            let endpoint = doc
                .service_endpoint("atproto_pds")
                .ok_or_else(|| {
                    AuthError::Identity(format!("DID {} has no atproto_pds", did.as_str()))
                })?;
            let parsed = Url::parse(endpoint)
                .map_err(|e| AuthError::Identity(format!("invalid PDS URL `{endpoint}`: {e}")))?;
            self.validate_url(&parsed)?;
            normalize_origin(&parsed)?
        };
        Ok((did, doc, pds_url))
    }
}

async fn read_bounded_reqwest(resp: reqwest::Response, limit: usize) -> Result<Vec<u8>, AuthError> {
    let mut resp = resp;
    let mut bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| AuthError::Transport(format!("failed reading HTTP chunk: {e}")))?
    {
        if bytes.len() + chunk.len() > limit {
            return Err(AuthError::Transport(format!(
                "HTTP response exceeded {limit} byte limit"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

impl HttpClient for CspHttpClient {
    async fn send_http(
        &self,
        request: Request<Vec<u8>>,
    ) -> Result<Response<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        let uri_str = request.uri().to_string();
        let url = Url::parse(&uri_str).map_err(|e| io::Error::other(format!("bad URL: {e}")))?;
        self.validate_url(&url)
            .map_err(|e| io::Error::other(e.to_string()))?;

        let method = reqwest::Method::from_bytes(request.method().as_str().as_bytes())
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut req_builder = self.reqwest.request(method, url);
        for (name, value) in request.headers() {
            req_builder = req_builder.header(name.as_str(), value.as_bytes());
        }
        req_builder = req_builder.body(request.into_body());

        let resp = req_builder.send().await?;
        let status = StatusCode::from_u16(resp.status().as_u16())?;
        let mut out = Response::builder().status(status);
        for (name, value) in resp.headers() {
            out = out.header(name.as_str(), value.as_bytes());
        }
        let body = read_bounded_reqwest(resp, 4 * 1024 * 1024)
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(out.body(body)?)
    }
}

#[derive(Clone)]
struct CspDidResolver {
    http: CspHttpClient,
}

impl Resolver for CspDidResolver {
    type Input = Did;
    type Output = DidDocument;
    type Error = atrium_identity::Error;

    async fn resolve(&self, input: &Self::Input) -> Result<Self::Output, Self::Error> {
        let bytes = self
            .http
            .resolve_did_raw(input.as_str())
            .await
            .map_err(|_| atrium_identity::Error::NotFound)?;
        let doc: DidDocument =
            serde_json::from_slice(&bytes).map_err(|_| atrium_identity::Error::NotFound)?;
        if doc.id != input.as_str() {
            return Err(atrium_identity::Error::NotFound);
        }
        Ok(doc)
    }
}

fn parse_atproto_txt_answers(bytes: &[u8]) -> Result<Option<Did>, AuthError> {
    let val: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|e| AuthError::Identity(format!("invalid DoH JSON: {e}")))?;
    if val.get("Status").and_then(|s| s.as_u64()) != Some(0) {
        return Ok(None);
    }
    let Some(answers) = val.get("Answer").and_then(|a| a.as_array()) else {
        return Ok(None);
    };
    let mut found: Option<Did> = None;
    for ans in answers {
        if ans.get("type").and_then(|t| t.as_u64()) != Some(16) {
            continue;
        }
        let Some(raw) = ans.get("data").and_then(|d| d.as_str()) else {
            continue;
        };
        let unquoted = raw.trim().trim_matches('"').trim();
        let Some(did_str) = unquoted.strip_prefix("did=") else {
            continue;
        };
        if let Ok(did) = Did::new(did_str.trim().to_owned()) {
            if let Some(prev) = &found
                && prev != &did
            {
                return Err(AuthError::Identity(
                    "conflicting _atproto TXT DID records".into(),
                ));
            }
            found = Some(did);
        }
    }
    Ok(found)
}

#[derive(Clone)]
struct CspHandleResolver {
    http: CspHttpClient,
    pds_override: Option<Url>,
}

impl Resolver for CspHandleResolver {
    type Input = Handle;
    type Output = Did;
    type Error = atrium_identity::Error;

    async fn resolve(&self, input: &Self::Input) -> Result<Self::Output, Self::Error> {
        self.http
            .resolve_handle(input.as_str(), self.pds_override.as_ref())
            .await
            .map_err(|_| atrium_identity::Error::NotFound)
    }
}

#[derive(Clone)]
struct RecoveryTransport {
    inner: CspHttpClient,
    expected_did: Did,
}

#[derive(Deserialize)]
struct RefreshSubject {
    #[serde(default, deserialize_with = "present_subject")]
    sub: Option<String>,
}

fn present_subject<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<String>, D::Error> {
    <String as serde::Deserialize>::deserialize(de).map(Some)
}

impl HttpClient for RecoveryTransport {
    async fn send_http(
        &self,
        request: Request<Vec<u8>>,
    ) -> Result<Response<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        let is_refresh = request.method() == Method::POST
            && request
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(';').next())
                == Some("application/x-www-form-urlencoded")
            && url::form_urlencoded::parse(request.body())
                .any(|(k, v)| k == "grant_type" && v == "refresh_token");

        let response = self.inner.send_http(request).await?;
        if is_refresh && response.status().is_success() {
            let subject: RefreshSubject = serde_json::from_slice(response.body())
                .map_err(|_| io::Error::other("invalid refresh token response subject"))?;
            if subject
                .sub
                .as_deref()
                .is_some_and(|sub| sub != self.expected_did.as_str())
            {
                return Err(io::Error::other("refresh token response targets another DID").into());
            }
        }
        Ok(response)
    }
}

#[derive(Clone, Default)]
struct EphemeralStateStore(Arc<Mutex<Option<(String, InternalStateData)>>>);

impl Store<String, InternalStateData> for EphemeralStateStore {
    type Error = Infallible;

    async fn get(&self, key: &String) -> Result<Option<InternalStateData>, Self::Error> {
        Ok(self
            .0
            .lock()
            .await
            .as_ref()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.clone()))
    }

    async fn set(&self, key: String, value: InternalStateData) -> Result<(), Self::Error> {
        *self.0.lock().await = Some((key, value));
        Ok(())
    }

    async fn del(&self, key: &String) -> Result<(), Self::Error> {
        let mut guard = self.0.lock().await;
        if guard.as_ref().is_some_and(|(k, _)| k == key) {
            *guard = None;
        }
        Ok(())
    }

    async fn clear(&self) -> Result<(), Self::Error> {
        *self.0.lock().await = None;
        Ok(())
    }
}

impl StateStore for EphemeralStateStore {}

#[derive(Clone, Default)]
struct MemoryAtriumSessionStore(Arc<Mutex<BTreeMap<String, Session>>>);

impl Store<Did, Session> for MemoryAtriumSessionStore {
    type Error = Infallible;

    async fn get(&self, key: &Did) -> Result<Option<Session>, Self::Error> {
        Ok(self.0.lock().await.get(key.as_str()).cloned())
    }

    async fn set(&self, key: Did, value: Session) -> Result<(), Self::Error> {
        self.0.lock().await.insert(key.as_str().to_owned(), value);
        Ok(())
    }

    async fn del(&self, key: &Did) -> Result<(), Self::Error> {
        self.0.lock().await.remove(key.as_str());
        Ok(())
    }

    async fn clear(&self) -> Result<(), Self::Error> {
        self.0.lock().await.clear();
        Ok(())
    }
}

impl SessionStore for MemoryAtriumSessionStore {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    OAuth,
    TestPassword,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthProfile {
    pub version: u32,
    pub did: String,
    pub pds_url: String,
    pub plc_url: String,
    pub allow_test_loopback: bool,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    pub scopes: Vec<String>,
    pub mode: AuthMode,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TestPasswordTokens {
    pub access_jwt: String,
    pub refresh_jwt: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PersistedSecretPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oauth: Option<Session>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    test_password: Option<TestPasswordTokens>,
}

struct StoredSession {
    profile: AuthProfile,
    secret: PersistedSecretPayload,
    generation: [u8; 32],
}

const NONCE_LEN: usize = 12;

fn private_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(
            rustix::fs::OFlags::NOFOLLOW.bits() as i32 | rustix::fs::OFlags::NONBLOCK.bits() as i32,
        )
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(io::Error::other("expected a private regular file"));
    }
    Ok(file)
}

fn encryption_key(path: &Path) -> io::Result<LessSafeKey> {
    let mut key = [0u8; 32];
    let mut file = private_file(path)?;
    file.read_exact(&mut key)?;
    let mut extra = [0u8; 1];
    if file.read(&mut extra)? != 0 {
        return Err(io::Error::other("expected a 32-byte encryption key"));
    }
    let value = UnboundKey::new(&AES_256_GCM, &key)
        .map_err(|_| io::Error::other("invalid encryption key"))?;
    Ok(LessSafeKey::new(value))
}

fn seal(key: &LessSafeKey, aad: &[u8], mut body: Vec<u8>) -> io::Result<Vec<u8>> {
    let mut iv = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut iv)
        .map_err(|_| io::Error::other("random nonce unavailable"))?;
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(iv), Aad::from(aad), &mut body)
        .map_err(|_| io::Error::other("could not encrypt data"))?;
    let mut output = iv.to_vec();
    output.extend_from_slice(&body);
    Ok(output)
}

fn unseal<'a>(key: &LessSafeKey, aad: &[u8], body: &'a mut [u8]) -> io::Result<&'a [u8]> {
    let (iv, ciphertext) = body
        .split_at_mut_checked(NONCE_LEN)
        .ok_or_else(|| io::Error::other("incomplete encrypted data"))?;
    let nonce = Nonce::try_assume_unique_for_key(iv)
        .map_err(|_| io::Error::other("invalid encrypted data"))?;
    key.open_in_place(nonce, Aad::from(aad), ciphertext)
        .map(|plaintext| &*plaintext)
        .map_err(|_| io::Error::other("encrypted data failed authentication"))
}

fn read_private(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    private_file(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other("private file exceeds its size limit"));
    }
    Ok(bytes)
}

fn atomic_private_write(path: &Path, bytes: &[u8], replace: bool) -> io::Result<()> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(directory)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    if replace {
        temp.persist(path)?;
    } else {
        temp.persist_noclobber(path)?;
    }
    File::open(directory)?.sync_all()
}

fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if !meta.is_dir()
                || meta.uid() != rustix::process::geteuid().as_raw()
                || meta.permissions().mode() & 0o077 != 0
            {
                return Err(io::Error::other(format!(
                    "session directory {} must be owned by current user with mode 0700",
                    dir.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        Err(err) => return Err(err),
    }
    Ok(())
}

fn ensure_or_load_key(key_path: &Path) -> io::Result<LessSafeKey> {
    match fs::symlink_metadata(key_path) {
        Ok(_) => encryption_key(key_path),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut raw = [0u8; 32];
            rand::rng().fill_bytes(&mut raw);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
                .open(key_path)?;
            use io::Write as _;
            file.write_all(&raw)?;
            file.sync_all()?;
            let key = UnboundKey::new(&AES_256_GCM, &raw)
                .map_err(|_| io::Error::other("invalid AES-256-GCM key"))?;
            Ok(LessSafeKey::new(key))
        }
        Err(err) => Err(err),
    }
}

fn open_lock_file(dir: &Path) -> io::Result<File> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(
            rustix::fs::OFlags::NOFOLLOW.bits() as i32 | rustix::fs::OFlags::NONBLOCK.bits() as i32,
        )
        .open(dir.join(LOCK_FILE))?;
    let meta = lock.metadata()?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.permissions().mode() & 0o077 != 0
        || meta.nlink() != 1
    {
        return Err(io::Error::other("session lock file is unsafe"));
    }
    Ok(lock)
}

fn profile_aad(profile: &AuthProfile) -> Result<Vec<u8>, AuthError> {
    serde_json::to_vec(&("csp-atproto-session-v1", profile))
        .map_err(|e| AuthError::Storage(format!("failed serializing session AAD: {e}")))
}

#[derive(Clone)]
pub struct EncryptedSessionStore {
    state_dir: PathBuf,
    in_process_lock: Arc<Mutex<()>>,
}

impl EncryptedSessionStore {
    pub fn open_or_create(state_dir: PathBuf) -> Result<Self, AuthError> {
        ensure_private_dir(&state_dir)
            .map_err(|e| AuthError::Storage(format!("invalid state dir: {e}")))?;
        let _key = ensure_or_load_key(&state_dir.join(KEY_FILE))
            .map_err(|e| AuthError::Storage(format!("session key error: {e}")))?;
        Ok(Self {
            state_dir,
            in_process_lock: Arc::new(Mutex::new(())),
        })
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    async fn with_file_lock<T>(
        &self,
        f: impl FnOnce(&Path, &LessSafeKey) -> Result<T, AuthError> + Send + 'static,
    ) -> Result<T, AuthError>
    where
        T: Send + 'static,
    {
        let _guard = self.in_process_lock.lock().await;
        let dir = self.state_dir.clone();
        tokio::task::spawn_blocking(move || {
            ensure_private_dir(&dir)
                .map_err(|e| AuthError::Storage(format!("invalid state dir: {e}")))?;
            let lock_file = open_lock_file(&dir)
                .map_err(|e| AuthError::Storage(format!("failed opening session lock: {e}")))?;
            flock(&lock_file, FlockOperation::LockExclusive)
                .map_err(|e| AuthError::Storage(format!("failed acquiring session lock: {e}")))?;
            let key = ensure_or_load_key(&dir.join(KEY_FILE))
                .map_err(|e| AuthError::Storage(format!("session key error: {e}")))?;
            let res = f(&dir, &key);
            let _ = flock(&lock_file, FlockOperation::Unlock);
            res
        })
        .await
        .map_err(|e| AuthError::Storage(format!("session lock task panicked: {e}")))?
    }

    fn read_unlocked(
        dir: &Path,
        key: &LessSafeKey,
    ) -> Result<Option<StoredSession>, AuthError> {
        let profile_path = dir.join(PROFILE_FILE);
        let session_path = dir.join(SESSION_FILE);
        let profile_bytes = match read_private(&profile_path, MAX_SESSION_BYTES) {
            Ok(b) => b,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(AuthError::Storage(format!(
                    "failed reading profile metadata: {err}"
                )));
            }
        };
        let profile: AuthProfile = serde_json::from_slice(&profile_bytes)
            .map_err(|e| AuthError::Storage(format!("invalid profile metadata: {e}")))?;
        let mut sealed = read_private(&session_path, MAX_SESSION_BYTES)
            .map_err(|e| AuthError::Storage(format!("failed reading encrypted session: {e}")))?;
        // Every save seals with a fresh nonce, even for an identical login.
        let generation = Sha256::digest(&sealed).into();
        let aad = profile_aad(&profile)?;
        let plaintext = unseal(key, &aad, &mut sealed)
            .map_err(|e| AuthError::Storage(format!("failed decrypting session: {e}")))?;
        let secret: PersistedSecretPayload = serde_json::from_slice(plaintext)
            .map_err(|e| AuthError::Storage(format!("corrupt encrypted session payload: {e}")))?;
        Ok(Some(StoredSession {
            profile,
            secret,
            generation,
        }))
    }

    fn write_unlocked(
        dir: &Path,
        key: &LessSafeKey,
        profile: &AuthProfile,
        secret: &PersistedSecretPayload,
    ) -> Result<(), AuthError> {
        let profile_bytes = serde_json::to_vec_pretty(profile)
            .map_err(|e| AuthError::Storage(format!("failed encoding profile: {e}")))?;
        let secret_bytes = serde_json::to_vec(secret)
            .map_err(|e| AuthError::Storage(format!("failed encoding session: {e}")))?;
        let aad = profile_aad(profile)?;
        let sealed = seal(key, &aad, secret_bytes)
            .map_err(|e| AuthError::Storage(format!("failed sealing session: {e}")))?;
        atomic_private_write(&dir.join(PROFILE_FILE), &profile_bytes, true)
            .map_err(|e| AuthError::Storage(format!("failed writing profile: {e}")))?;
        atomic_private_write(&dir.join(SESSION_FILE), &sealed, true)
            .map_err(|e| AuthError::Storage(format!("failed writing encrypted session: {e}")))?;
        Ok(())
    }

    pub(crate) async fn load(
        &self,
    ) -> Result<Option<(AuthProfile, PersistedSecretPayload)>, AuthError> {
        Ok(self.load_versioned().await?.map(|s| (s.profile, s.secret)))
    }

    async fn load_versioned(&self) -> Result<Option<StoredSession>, AuthError> {
        self.with_file_lock(Self::read_unlocked).await
    }

    pub(crate) async fn save(
        &self,
        profile: AuthProfile,
        secret: PersistedSecretPayload,
    ) -> Result<(), AuthError> {
        self.with_file_lock(move |dir, key| Self::write_unlocked(dir, key, &profile, &secret))
            .await
    }

    async fn save_refreshed(&self, generation: [u8; 32], oauth: Session) -> Result<(), AuthError> {
        self.with_file_lock(move |dir, key| {
            let current = Self::read_unlocked(dir, key)?
                .filter(|s| s.generation == generation)
                .ok_or_else(|| {
                    AuthError::NotAuthenticated("stored session changed during refresh".into())
                })?;
            Self::write_unlocked(
                dir,
                key,
                &current.profile,
                &PersistedSecretPayload {
                    oauth: Some(oauth),
                    test_password: None,
                },
            )
        })
        .await
    }

    pub async fn clear(&self) -> Result<(), AuthError> {
        self.with_file_lock(|dir, _| {
            for name in [SESSION_FILE, PROFILE_FILE] {
                let path = dir.join(name);
                match fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(AuthError::Storage(format!(
                            "failed removing {}: {err}",
                            path.display()
                        )));
                    }
                }
            }
            Ok(())
        })
        .await
    }
}

#[derive(Clone)]
pub enum ActiveCredentials {
    OAuth {
        access_token: String,
        dpop_jwk: JoseKey,
        dpop_key: KeyData,
    },
    TestBearer {
        access_jwt: String,
    },
}

#[derive(Clone)]
pub struct ActiveAtProtoSession {
    pub profile: AuthProfile,
    pub did: Did,
    pub pds_url: Url,
    pub credentials: ActiveCredentials,
}

impl ActiveAtProtoSession {
    pub fn space_session<'a>(
        &'a self,
        http: &'a atproto_space_client::reqwest::Client,
    ) -> Result<atproto_space_client::SpaceSession<'a>, AuthError> {
        match &self.credentials {
            ActiveCredentials::OAuth {
                access_token,
                dpop_key,
                ..
            } => Ok(atproto_space_client::SpaceSession::new(
                http,
                self.pds_url.as_str(),
                dpop_key,
                access_token,
            )
            .with_limits(atproto_space_client::access::SpaceLimits {
                timeout: Duration::from_secs(60),
                max_response_bytes: 64 * 1024 * 1024,
            })),
            ActiveCredentials::TestBearer { .. } => Err(AuthError::PolicyRejected(
                "SpaceSession requires an OAuth DPoP session".into(),
            )),
        }
    }

    pub fn access_token_str(&self) -> &str {
        match &self.credentials {
            ActiveCredentials::OAuth { access_token, .. } => access_token,
            ActiveCredentials::TestBearer { access_jwt } => access_jwt,
        }
    }
}

pub fn jose_jwk_to_key_data(jwk: &JoseKey) -> Result<KeyData, AuthError> {
    let val = serde_json::to_value(jwk)
        .map_err(|e| AuthError::OAuth(format!("failed serializing DPoP JWK: {e}")))?;
    let id_jwk: IdentityJwk = serde_json::from_value(val)
        .map_err(|e| AuthError::OAuth(format!("invalid DPoP JWK structure: {e}")))?;
    KeyData::try_from(&id_jwk)
        .map_err(|e| AuthError::OAuth(format!("unsupported DPoP private JWK: {e}")))
}

#[derive(Clone)]
pub struct CspAuthManager {
    config: CspAuthConfig,
    http: CspHttpClient,
    store: EncryptedSessionStore,
    refresh_mutex: Arc<Mutex<()>>,
}

impl CspAuthManager {
    pub fn new(config: CspAuthConfig) -> Result<Self, AuthError> {
        let http = CspHttpClient::new(config.plc_directory_url.clone(), config.allow_test_loopback)?;
        if let Some(pds) = &config.pds_override {
            validate_outbound_url(pds, config.allow_test_loopback)?;
            http.set_pds_fallback(Some(normalize_origin(pds)?));
        }
        let store = EncryptedSessionStore::open_or_create(config.state_dir.clone())?;
        Ok(Self {
            config,
            http,
            store,
            refresh_mutex: Arc::new(Mutex::new(())),
        })
    }

    pub async fn prime_loopback_pds_fallback(&self) -> Result<(), AuthError> {
        if !self.config.allow_test_loopback {
            return Ok(());
        }
        let already_set = self
            .http
            .pds_fallback
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some();
        if already_set {
            return Ok(());
        }
        if let Some((profile, _)) = self.store.load().await?
            && let Ok(pds_url) = Url::parse(&profile.pds_url)
            && self.http.validate_url(&pds_url).is_ok()
        {
            self.http.set_pds_fallback(Some(normalize_origin(&pds_url)?));
        }
        Ok(())
    }

    pub fn http(&self) -> &CspHttpClient {
        &self.http
    }

    pub fn config(&self) -> &CspAuthConfig {
        &self.config
    }

    pub fn store(&self) -> &EncryptedSessionStore {
        &self.store
    }

    pub async fn status(&self) -> Result<Option<AuthProfile>, AuthError> {
        Ok(self.store.load().await?.map(|(profile, _)| profile))
    }

    pub async fn logout(&self) -> Result<(), AuthError> {
        self.store.clear().await
    }

    /// Interactive browser loopback OAuth login flow.
    pub async fn login_loopback(
        &self,
        handle_or_did: &str,
        open_browser: bool,
        timeout: Duration,
    ) -> Result<AuthProfile, AuthError> {
        let (did, _doc, pds_url) = self
            .http
            .resolve_account(handle_or_did, self.config.pds_override.as_ref())
            .await?;

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| AuthError::Transport(format!("failed binding loopback listener: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| AuthError::Transport(format!("loopback addr error: {e}")))?
            .port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");

        let transport = RecoveryTransport {
            inner: self.http.clone(),
            expected_did: did.clone(),
        };
        let (client, mem_sessions) = self.build_oauth_client(transport, &redirect_uri)?;
        let client_id = format!(
            "http://localhost?{}",
            serde_html_form::to_string([
                ("redirect_uri", redirect_uri.as_str()),
                ("scope", &self.config.scopes.join(" ")),
            ])
            .map_err(|e| AuthError::OAuth(format!("client_id encoding error: {e}")))?
        );

        let auth_url = client
            .authorize(
                did.as_str(),
                AuthorizeOptions {
                    scopes: scope_strings_to_atrium(&self.config.scopes),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| AuthError::OAuth(format!("OAuth PAR/authorize failed: {e}")))?;

        let auth_parsed = Url::parse(&auth_url)
            .map_err(|e| AuthError::OAuth(format!("invalid authorize URL: {e}")))?;
        self.http.validate_url(&auth_parsed)?;

        eprintln!("Open this URL to authorize crate-projects CSP backend:\n  {auth_url}");
        if open_browser {
            spawn_browser_open(&auth_url);
        }

        let callback_params = serve_loopback_callback(listener, timeout).await?;
        self.finish_oauth_callback(
            &client,
            &mem_sessions,
            &did,
            &pds_url,
            client_id,
            redirect_uri,
            callback_params,
        )
        .await
    }

    /// Test-only programmatic OAuth consent login against a disposable PDS (e.g. local vlpds).
    pub async fn login_test_oauth_password(
        &self,
        handle_or_did: &str,
        password: &str,
    ) -> Result<AuthProfile, AuthError> {
        if !self.config.allow_test_password {
            return Err(AuthError::PolicyRejected(
                "test password login is disabled unless explicitly allowed".into(),
            ));
        }
        let (did, _doc, pds_url) = self
            .http
            .resolve_account(handle_or_did, self.config.pds_override.as_ref())
            .await?;
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| AuthError::Transport(format!("failed binding loopback listener: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| AuthError::Transport(format!("loopback addr error: {e}")))?
            .port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");
        let transport = RecoveryTransport {
            inner: self.http.clone(),
            expected_did: did.clone(),
        };
        let (client, mem_sessions) = self.build_oauth_client(transport, &redirect_uri)?;
        let client_id = format!(
            "http://localhost?{}",
            serde_html_form::to_string([
                ("redirect_uri", redirect_uri.as_str()),
                ("scope", &self.config.scopes.join(" ")),
            ])
            .map_err(|e| AuthError::OAuth(format!("client_id encoding error: {e}")))?
        );

        let auth_url = client
            .authorize(
                did.as_str(),
                AuthorizeOptions {
                    scopes: scope_strings_to_atrium(&self.config.scopes),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| AuthError::OAuth(format!("OAuth PAR/authorize failed: {e}")))?;
        let auth_parsed = Url::parse(&auth_url)
            .map_err(|e| AuthError::OAuth(format!("invalid authorize URL: {e}")))?;
        self.http.validate_url(&auth_parsed)?;

        let handle_or_did_owned = handle_or_did.to_owned();
        let did_owned = did.as_str().to_owned();
        let password_owned = password.to_owned();
        let pds_owned = pds_url.clone();
        let http_client = self.http.reqwest.clone();
        let driver = tokio::spawn(async move {
            drive_vlpds_consent_form(
                &http_client,
                &pds_owned,
                &auth_parsed,
                &handle_or_did_owned,
                &did_owned,
                &password_owned,
            )
            .await
        });

        let callback_params = serve_loopback_callback(listener, Duration::from_secs(30)).await?;
        let driver_res = driver
            .await
            .map_err(|e| AuthError::OAuth(format!("test consent driver task error: {e}")))?;
        driver_res?;

        self.finish_oauth_callback(
            &client,
            &mem_sessions,
            &did,
            &pds_url,
            client_id,
            redirect_uri,
            callback_params,
        )
        .await
    }

    /// Test-only direct `com.atproto.server.createSession` login (for mock/reference PDSes).
    pub async fn login_test_create_session(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<AuthProfile, AuthError> {
        if !self.config.allow_test_password {
            return Err(AuthError::PolicyRejected(
                "test password login is disabled unless explicitly allowed".into(),
            ));
        }
        let pds_url = self.config.pds_override.clone().ok_or_else(|| {
            AuthError::InvalidInput("pds_override is required for createSession test auth".into())
        })?;
        self.http.validate_url(&pds_url)?;
        let origin = normalize_origin(&pds_url)?;
        let endpoint = origin
            .join("xrpc/com.atproto.server.createSession")
            .map_err(|e| AuthError::Transport(format!("invalid createSession URL: {e}")))?;
        let payload_bytes = serde_json::to_vec(&serde_json::json!({
            "identifier": identifier,
            "password": password
        }))
        .map_err(|e| AuthError::InvalidInput(format!("createSession encode error: {e}")))?;
        let resp = self
            .http
            .reqwest
            .post(endpoint)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(payload_bytes)
            .send()
            .await
            .map_err(|e| AuthError::Transport(format!("createSession failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(AuthError::OAuth(format!(
                "createSession returned HTTP {}",
                resp.status()
            )));
        }
        let bytes = read_bounded_reqwest(resp, 64 * 1024).await?;
        let body: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|e| AuthError::OAuth(format!("invalid createSession JSON: {e}")))?;
        let did = body["did"]
            .as_str()
            .ok_or_else(|| AuthError::OAuth("createSession response omitted did".into()))?
            .to_owned();
        if identifier.starts_with("did:") && did != identifier {
            return Err(AuthError::OAuth(
                "createSession did mismatch requested DID".into(),
            ));
        }
        let access_jwt = body["accessJwt"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AuthError::OAuth("createSession response omitted accessJwt".into()))?
            .to_owned();
        let refresh_jwt = body["refreshJwt"]
            .as_str()
            .unwrap_or_default()
            .to_owned();

        let profile = AuthProfile {
            version: 1,
            did,
            pds_url: origin.to_string(),
            plc_url: self.config.plc_directory_url.to_string(),
            allow_test_loopback: self.config.allow_test_loopback,
            client_id: "test-password".to_owned(),
            redirect_uri: None,
            scopes: self.config.scopes.clone(),
            mode: AuthMode::TestPassword,
        };
        let secret = PersistedSecretPayload {
            oauth: None,
            test_password: Some(TestPasswordTokens {
                access_jwt,
                refresh_jwt,
            }),
        };
        self.store.save(profile.clone(), secret).await?;
        Ok(profile)
    }

    /// Test-only helper to persist a pre-authorized OAuth session directly into encrypted storage.
    pub async fn save_test_oauth_session(
        &self,
        profile: AuthProfile,
        session: Session,
    ) -> Result<(), AuthError> {
        if !self.config.allow_test_password && !self.config.allow_test_loopback {
            return Err(AuthError::PolicyRejected(
                "saving test OAuth session requires test mode".into(),
            ));
        }
        let secret = PersistedSecretPayload {
            oauth: Some(session),
            test_password: None,
        };
        self.store.save(profile, secret).await
    }

    pub async fn active_session(
        &self,
        failed_access_token: Option<&str>,
    ) -> Result<ActiveAtProtoSession, AuthError> {
        let _guard = self.refresh_mutex.lock().await;
        let http = self.http.clone();
        let config_scopes = self.config.scopes.clone();
        let allow_test_password = self.config.allow_test_password;

        let StoredSession {
            profile,
            secret,
            generation,
        } = self
            .store
            .load_versioned()
            .await?
            .ok_or_else(|| AuthError::NotAuthenticated("no stored AT Proto session".into()))?;

        let did = Did::new(profile.did.clone())
            .map_err(|e| AuthError::Storage(format!("invalid stored DID: {e}")))?;
        let pds_url = Url::parse(&profile.pds_url)
            .map_err(|e| AuthError::Storage(format!("invalid stored PDS URL: {e}")))?;
        http.validate_url(&pds_url)?;
        if self.config.allow_test_loopback {
            http.set_pds_fallback(Some(normalize_origin(&pds_url)?));
        }

        match profile.mode {
            AuthMode::TestPassword => {
                if !allow_test_password && !self.config.allow_test_loopback {
                    return Err(AuthError::PolicyRejected(
                        "stored TestPassword session requires explicit test mode".into(),
                    ));
                }
                let tp = secret.test_password.ok_or_else(|| {
                    AuthError::Storage("missing TestPassword credentials".into())
                })?;
                Ok(ActiveAtProtoSession {
                    profile,
                    did,
                    pds_url,
                    credentials: ActiveCredentials::TestBearer {
                        access_jwt: tp.access_jwt,
                    },
                })
            }
            AuthMode::OAuth => {
                let mut oauth = secret
                    .oauth
                    .ok_or_else(|| AuthError::Storage("missing OAuth credentials".into()))?;
                let needs_refresh = is_token_expiring_soon(&oauth.token_set)
                    || failed_access_token.is_some_and(|failed| failed == oauth.token_set.access_token);

                if needs_refresh {
                    oauth = refresh_oauth_session(&http, &profile, &did, &config_scopes, &oauth).await?;
                    self.store
                        .save_refreshed(generation, oauth.clone())
                        .await?;
                }

                let dpop_key = jose_jwk_to_key_data(&oauth.dpop_key)?;
                Ok(ActiveAtProtoSession {
                    profile,
                    did,
                    pds_url,
                    credentials: ActiveCredentials::OAuth {
                        access_token: oauth.token_set.access_token,
                        dpop_jwk: oauth.dpop_key,
                        dpop_key,
                    },
                })
            }
        }
    }

    fn build_oauth_client(
        &self,
        transport: RecoveryTransport,
        redirect_uri: &str,
    ) -> Result<
        (
            OAuthClient<
                EphemeralStateStore,
                MemoryAtriumSessionStore,
                CspDidResolver,
                CspHandleResolver,
                RecoveryTransport,
            >,
            MemoryAtriumSessionStore,
        ),
        AuthError,
    > {
        let http_arc = Arc::new(self.http.clone());
        let did_resolver = CspDidResolver {
            http: (*http_arc).clone(),
        };
        let handle_resolver = CspHandleResolver {
            http: (*http_arc).clone(),
            pds_override: self.config.pds_override.clone(),
        };
        let session_store = MemoryAtriumSessionStore::default();
        let client_metadata = AtprotoLocalhostClientMetadata {
            redirect_uris: Some(vec![redirect_uri.to_owned()]),
            scopes: Some(scope_strings_to_atrium(&self.config.scopes)),
        };
        let client = OAuthClient::new(OAuthClientConfig {
            client_metadata,
            keys: None,
            resolver: OAuthResolverConfig {
                did_resolver,
                handle_resolver,
                authorization_server_metadata: Default::default(),
                protected_resource_metadata: Default::default(),
            },
            state_store: EphemeralStateStore::default(),
            session_store: session_store.clone(),
            http_client: transport,
        })
        .map_err(|e| AuthError::OAuth(format!("failed constructing OAuth client: {e}")))?;
        Ok((client, session_store))
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_oauth_callback(
        &self,
        client: &OAuthClient<
            EphemeralStateStore,
            MemoryAtriumSessionStore,
            CspDidResolver,
            CspHandleResolver,
            RecoveryTransport,
        >,
        mem_sessions: &MemoryAtriumSessionStore,
        expected_did: &Did,
        pds_url: &Url,
        client_id: String,
        redirect_uri: String,
        params: CallbackQuery,
    ) -> Result<AuthProfile, AuthError> {
        if let Some(err) = params.error {
            let desc = params.error_description.unwrap_or_default();
            return Err(AuthError::OAuth(format!(
                "authorization denied ({err}): {desc}"
            )));
        }
        let code = params
            .code
            .ok_or_else(|| AuthError::OAuth("OAuth callback missing code".into()))?;
        let cb_params = CallbackParams {
            code,
            state: params.state,
            iss: params.iss,
        };
        let (_oauth_session, _) = client
            .callback(cb_params)
            .await
            .map_err(|e| AuthError::OAuth(format!("OAuth token exchange failed: {e}")))?;

        let stored = mem_sessions
            .get(expected_did)
            .await
            .ok()
            .flatten()
            .ok_or_else(|| {
                AuthError::OAuth("OAuth callback completed without storing expected DID".into())
            })?;

        if stored.token_set.sub != *expected_did {
            return Err(AuthError::OAuth(format!(
                "OAuth token subject {} does not match expected DID {}",
                stored.token_set.sub.as_str(),
                expected_did.as_str()
            )));
        }
        if serde_json::to_value(&stored.token_set.token_type).ok()
            != Some(serde_json::json!("DPoP"))
        {
            return Err(AuthError::OAuth(
                "OAuth authorization server did not return DPoP token type".into(),
            ));
        }
        if stored.token_set.access_token.is_empty() {
            return Err(AuthError::OAuth(
                "OAuth authorization server returned empty access_token".into(),
            ));
        }
        let granted_scope = stored.token_set.scope.as_deref().unwrap_or("");
        if !csp_same_scopes(&self.config.scopes, granted_scope, expected_did.as_str()) {
            return Err(AuthError::OAuth(format!(
                "granted OAuth scope `{granted_scope}` does not match requested CSP scopes"
            )));
        }

        // Validate DPoP JWK converts cleanly to KeyData before persisting.
        let _ = jose_jwk_to_key_data(&stored.dpop_key)?;

        let profile = AuthProfile {
            version: 1,
            did: expected_did.as_str().to_owned(),
            pds_url: pds_url.to_string(),
            plc_url: self.config.plc_directory_url.to_string(),
            allow_test_loopback: self.config.allow_test_loopback,
            client_id,
            redirect_uri: Some(redirect_uri),
            scopes: self.config.scopes.clone(),
            mode: AuthMode::OAuth,
        };
        self.store
            .save(
                profile.clone(),
                PersistedSecretPayload {
                    oauth: Some(stored),
                    test_password: None,
                },
            )
            .await?;
        Ok(profile)
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn is_token_expiring_soon(token_set: &TokenSet) -> bool {
    let Some(expires_at) = &token_set.expires_at else {
        return false;
    };
    let dt: &chrono::DateTime<chrono::FixedOffset> = expires_at.as_ref();
    dt.timestamp() <= now_unix_secs() + REFRESH_LEEWAY_SECS
}

#[derive(Deserialize)]
struct ProtectedResourceMeta {
    resource: String,
    #[serde(default)]
    authorization_servers: Vec<String>,
}

#[derive(Deserialize)]
struct AuthServerMeta {
    issuer: String,
    token_endpoint: String,
    #[serde(default)]
    token_endpoint_auth_signing_alg_values_supported: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct TokenEndpointResponse {
    access_token: String,
    token_type: String,
    #[serde(default)]
    expires_in: Option<i64>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    sub: Option<String>,
}

async fn refresh_oauth_session(
    http: &CspHttpClient,
    profile: &AuthProfile,
    expected_did: &Did,
    expected_scopes: &[String],
    current: &Session,
) -> Result<Session, AuthError> {
    let refresh_token = current
        .token_set
        .refresh_token
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AuthError::NotAuthenticated(
                "stored OAuth session expired without a refresh_token; please login again".into(),
            )
        })?;

    let pds_url = Url::parse(&profile.pds_url)
        .map_err(|e| AuthError::Storage(format!("invalid profile PDS URL: {e}")))?;
    http.validate_url(&pds_url)?;

    let rs_url = pds_url
        .join(".well-known/oauth-protected-resource")
        .map_err(|e| AuthError::OAuth(format!("invalid RS metadata URL: {e}")))?;
    let rs_resp = http
        .reqwest
        .get(rs_url)
        .send()
        .await
        .map_err(|e| AuthError::Transport(format!("RS metadata request failed: {e}")))?;
    if !rs_resp.status().is_success() {
        return Err(AuthError::OAuth(format!(
            "RS metadata returned HTTP {}",
            rs_resp.status()
        )));
    }
    let rs_bytes = read_bounded_reqwest(rs_resp, 64 * 1024).await?;
    let rs_meta: ProtectedResourceMeta = serde_json::from_slice(&rs_bytes)
        .map_err(|e| AuthError::OAuth(format!("invalid RS metadata: {e}")))?;
    let issuer = rs_meta
        .authorization_servers
        .first()
        .ok_or_else(|| AuthError::OAuth("PDS RS metadata missing authorization_servers".into()))?;
    let issuer_url = Url::parse(issuer)
        .map_err(|e| AuthError::OAuth(format!("invalid AS issuer URL `{issuer}`: {e}")))?;
    http.validate_url(&issuer_url)?;

    let as_url = issuer_url
        .join(".well-known/oauth-authorization-server")
        .map_err(|e| AuthError::OAuth(format!("invalid AS metadata URL: {e}")))?;
    let as_resp = http
        .reqwest
        .get(as_url)
        .send()
        .await
        .map_err(|e| AuthError::Transport(format!("AS metadata request failed: {e}")))?;
    if !as_resp.status().is_success() {
        return Err(AuthError::OAuth(format!(
            "AS metadata returned HTTP {}",
            as_resp.status()
        )));
    }
    let as_bytes = read_bounded_reqwest(as_resp, 64 * 1024).await?;
    let as_meta: AuthServerMeta = serde_json::from_slice(&as_bytes)
        .map_err(|e| AuthError::OAuth(format!("invalid AS metadata: {e}")))?;
    if as_meta.issuer != *issuer {
        return Err(AuthError::OAuth(format!(
            "AS metadata issuer `{}` mismatches `{issuer}`",
            as_meta.issuer
        )));
    }
    let token_endpoint = Url::parse(&as_meta.token_endpoint)
        .map_err(|e| AuthError::OAuth(format!("invalid token_endpoint: {e}")))?;
    http.validate_url(&token_endpoint)?;

    let recovery = Arc::new(RecoveryTransport {
        inner: http.clone(),
        expected_did: expected_did.clone(),
    });
    let dpop_client = DpopClient::new(
        current.dpop_key.clone(),
        recovery,
        true,
        &as_meta.token_endpoint_auth_signing_alg_values_supported,
    )
    .map_err(|e| AuthError::OAuth(format!("failed constructing DPoP client for refresh: {e}")))?;

    let form_body = serde_html_form::to_string([
        ("grant_type", "refresh_token"),
        ("client_id", profile.client_id.as_str()),
        ("refresh_token", refresh_token),
    ])
    .map_err(|e| AuthError::OAuth(format!("refresh form encoding failed: {e}")))?;

    let req = Request::builder()
        .method(Method::POST)
        .uri(token_endpoint.as_str())
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form_body.into_bytes())
        .map_err(|e| AuthError::OAuth(format!("refresh request build failed: {e}")))?;

    let resp = dpop_client
        .send_http(req)
        .await
        .map_err(|e| AuthError::OAuth(format!("refresh token request failed: {e}")))?;

    if !resp.status().is_success() {
        let err_snippet = String::from_utf8_lossy(resp.body());
        return Err(AuthError::NotAuthenticated(format!(
            "OAuth token refresh returned HTTP {}: {err_snippet}",
            resp.status()
        )));
    }
    let tok: TokenEndpointResponse = serde_json::from_slice(resp.body())
        .map_err(|e| AuthError::OAuth(format!("invalid refresh token JSON response: {e}")))?;
    if !tok.token_type.eq_ignore_ascii_case("DPoP") {
        return Err(AuthError::OAuth(format!(
            "unexpected refreshed token_type `{}`",
            tok.token_type
        )));
    }
    if tok.access_token.is_empty() {
        return Err(AuthError::OAuth(
            "refreshed access_token was empty".into(),
        ));
    }
    if let Some(sub) = &tok.sub
        && sub != expected_did.as_str()
    {
        return Err(AuthError::OAuth(format!(
            "refreshed subject `{sub}` does not match `{}`",
            expected_did.as_str()
        )));
    }
    if let Some(scope) = &tok.scope
        && !csp_same_scopes(expected_scopes, scope, expected_did.as_str())
    {
        return Err(AuthError::OAuth(format!(
            "refreshed scope `{scope}` changed outside requested CSP scopes"
        )));
    }
    let expires_at = tok.expires_in.and_then(|secs| {
        chrono::DateTime::from_timestamp(now_unix_secs().saturating_add(secs), 0)
            .map(|dt| Datetime::new(dt.fixed_offset()))
    });
    let next_refresh = tok
        .refresh_token
        .or_else(|| current.token_set.refresh_token.clone());

    let mut next_token_set = current.token_set.clone();
    next_token_set.iss = as_meta.issuer;
    next_token_set.aud = rs_meta.resource;
    next_token_set.access_token = tok.access_token;
    next_token_set.refresh_token = next_refresh;
    if tok.scope.is_some() {
        next_token_set.scope = tok.scope;
    }
    next_token_set.expires_at = expires_at;

    Ok(Session {
        dpop_key: current.dpop_key.clone(),
        token_set: next_token_set,
    })
}

/// Upload a blob to `com.atproto.repo.uploadBlob` using the active OAuth DPoP (or test bearer) credentials.
pub async fn upload_blob_with_auth(
    http: &CspHttpClient,
    session: &ActiveAtProtoSession,
    media_type: &str,
    bytes: Vec<u8>,
) -> Result<serde_json::Value, AuthError> {
    let url = normalize_origin(&session.pds_url)?
        .join("xrpc/com.atproto.repo.uploadBlob")
        .map_err(|e| AuthError::Transport(format!("invalid uploadBlob URL: {e}")))?;
    http.validate_url(&url)?;

    let resp = match &session.credentials {
        ActiveCredentials::OAuth {
            access_token,
            dpop_jwk,
            ..
        } => {
            let dpop_client = DpopClient::new(dpop_jwk.clone(), Arc::new(http.clone()), false, &None)
                .map_err(|e| AuthError::OAuth(format!("uploadBlob DPoP setup failed: {e}")))?;
            let req = Request::builder()
                .method(Method::POST)
                .uri(url.as_str())
                .header(CONTENT_TYPE, media_type)
                .header("authorization", format!("DPoP {access_token}"))
                .body(bytes)
                .map_err(|e| AuthError::Transport(format!("uploadBlob request build error: {e}")))?;
            let r = dpop_client
                .send_http(req)
                .await
                .map_err(|e| AuthError::Transport(format!("uploadBlob HTTP error: {e}")))?;
            (r.status().as_u16(), r.into_body())
        }
        ActiveCredentials::TestBearer { access_jwt } => {
            let r = http
                .reqwest
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, media_type)
                .bearer_auth(access_jwt)
                .body(bytes)
                .send()
                .await
                .map_err(|e| AuthError::Transport(format!("uploadBlob HTTP error: {e}")))?;
            let status = r.status().as_u16();
            let body = read_bounded_reqwest(r, 256 * 1024).await?;
            (status, body)
        }
    };

    if !(200..300).contains(&resp.0) {
        let snippet = String::from_utf8_lossy(&resp.1);
        return Err(AuthError::Transport(format!(
            "com.atproto.repo.uploadBlob returned HTTP {}: {snippet}",
            resp.0
        )));
    }
    let val: serde_json::Value = serde_json::from_slice(&resp.1)
        .map_err(|e| AuthError::Transport(format!("invalid uploadBlob JSON response: {e}")))?;
    val.get("blob")
        .cloned()
        .ok_or_else(|| AuthError::Transport("uploadBlob response missing `blob` field".into()))
}

#[derive(Debug, Clone, Deserialize)]
struct CallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    iss: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

async fn serve_loopback_callback(
    listener: tokio::net::TcpListener,
    timeout: Duration,
) -> Result<CallbackQuery, AuthError> {
    let (tx, rx) = oneshot::channel::<CallbackQuery>();
    let tx_slot = Arc::new(std::sync::Mutex::new(Some(tx)));

    let app = Router::new().route(
        "/callback",
        get({
            let tx_slot = Arc::clone(&tx_slot);
            move |Query(query): Query<CallbackQuery>| {
                let tx_slot = Arc::clone(&tx_slot);
                async move {
                    let ok = query.error.is_none() && query.code.is_some();
                    if let Ok(mut guard) = tx_slot.lock()
                        && let Some(sender) = guard.take()
                    {
                        let _ = sender.send(query);
                    }
                    if ok {
                        Html("<!doctype html><html><body><h1>Authorization complete</h1><p>You may close this window.</p></body></html>")
                    } else {
                        Html("<!doctype html><html><body><h1>Authorization failed</h1><p>See terminal output for details.</p></body></html>")
                    }
                }
            }
        }),
    );

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let result = tokio::time::timeout(timeout, rx)
        .await
        .map_err(|_| AuthError::OAuth("timed out waiting for OAuth browser callback".into()))?
        .map_err(|_| AuthError::OAuth("OAuth callback listener exited unexpectedly".into()));

    let _ = shutdown_tx.send(());
    let _ = server.await;
    result
}

fn spawn_browser_open(url: &str) {
    #[cfg(target_os = "macos")]
    let cmd = "open";
    #[cfg(not(target_os = "macos"))]
    let cmd = "xdg-open";
    let _ = std::process::Command::new(cmd)
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

fn extract_hidden_field(html: &str, name: &str) -> Option<String> {
    let pat = format!("name=\"{name}\" value=\"");
    let start = html.find(&pat)? + pat.len();
    let rest = &html[start..];
    let end = rest.find('"')?;
    Some(rest[..end].replace("&amp;", "&"))
}

fn absorb_session_cookies(headers: &reqwest::header::HeaderMap, jar: &mut Vec<String>) {
    for sc in headers.get_all(reqwest::header::SET_COOKIE) {
        if let Ok(s) = sc.to_str()
            && let Some(kv) = s.split(';').next()
            && let Some((name, _)) = kv.split_once('=')
        {
            jar.retain(|existing| !existing.starts_with(&format!("{name}=")));
            jar.push(kv.to_owned());
        }
    }
}

async fn post_consent_form(
    client: &reqwest::Client,
    pds_url: &Url,
    path: &str,
    pairs: &[(&str, &str)],
    cookies: &[String],
) -> Result<reqwest::Response, AuthError> {
    let endpoint = normalize_origin(pds_url)?
        .join(path)
        .map_err(|e| AuthError::OAuth(format!("invalid form URL: {e}")))?;
    let body = serde_html_form::to_string(pairs)
        .map_err(|e| AuthError::OAuth(format!("form encode error: {e}")))?;
    let mut req = client
        .post(endpoint)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(body);
    if !cookies.is_empty() {
        req = req.header(reqwest::header::COOKIE, cookies.join("; "));
    }
    req.send()
        .await
        .map_err(|e| AuthError::OAuth(format!("consent POST {path} failed: {e}")))
}

async fn drive_vlpds_consent_form(
    client: &reqwest::Client,
    pds_url: &Url,
    auth_url: &Url,
    identifier: &str,
    did: &str,
    password: &str,
) -> Result<(), AuthError> {
    let mut cookies: Vec<String> = Vec::new();
    let resp = client
        .get(auth_url.clone())
        .send()
        .await
        .map_err(|e| AuthError::OAuth(format!("consent GET failed: {e}")))?;
    absorb_session_cookies(resp.headers(), &mut cookies);
    let mut html = String::from_utf8(read_bounded_reqwest(resp, 512 * 1024).await?)
        .map_err(|_| AuthError::OAuth("authorize page was not UTF-8".into()))?;
    let ru = auth_url
        .query_pairs()
        .find(|(k, _)| k == "request_uri")
        .map(|(_, v)| v.into_owned())
        .ok_or_else(|| AuthError::OAuth("authorize URL missing request_uri".into()))?;

    if html.contains("Choose an account") {
        let csrf = extract_hidden_field(&html, "csrf")
            .ok_or_else(|| AuthError::OAuth("missing csrf on account chooser".into()))?;
        let resp = post_consent_form(
            client,
            pds_url,
            "oauth/authorize/select",
            &[("request_uri", &ru), ("csrf", &csrf), ("did", did)],
            &cookies,
        )
        .await?;
        absorb_session_cookies(resp.headers(), &mut cookies);
        html = String::from_utf8(read_bounded_reqwest(resp, 512 * 1024).await?)
            .map_err(|_| AuthError::OAuth("select page was not UTF-8".into()))?;
    }

    if html.contains("name=\"password\"") {
        let csrf = extract_hidden_field(&html, "csrf")
            .ok_or_else(|| AuthError::OAuth("missing csrf on sign-in page".into()))?;
        let resp = post_consent_form(
            client,
            pds_url,
            "oauth/authorize/sign-in",
            &[
                ("request_uri", &ru),
                ("csrf", &csrf),
                ("identifier", identifier),
                ("password", password),
                ("action", "sign-in"),
            ],
            &cookies,
        )
        .await?;
        absorb_session_cookies(resp.headers(), &mut cookies);
        let status = resp.status();
        html = String::from_utf8(read_bounded_reqwest(resp, 512 * 1024).await?)
            .map_err(|_| AuthError::OAuth("sign-in response was not UTF-8".into()))?;
        if !status.is_success() {
            return Err(AuthError::OAuth(format!(
                "test password sign-in returned HTTP {status}"
            )));
        }
    }

    let csrf = extract_hidden_field(&html, "csrf")
        .ok_or_else(|| AuthError::OAuth("missing csrf on consent page".into()))?;
    let resp = post_consent_form(
        client,
        pds_url,
        "oauth/authorize/consent",
        &[
            ("request_uri", &ru),
            ("csrf", &csrf),
            ("did", did),
            ("action", "allow"),
        ],
        &cookies,
    )
    .await?;

    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .ok_or_else(|| {
            AuthError::OAuth(format!(
                "expected 303 callback redirect from consent, got HTTP {}",
                resp.status()
            ))
        })?;

    let cb_resp = client
        .get(&location)
        .send()
        .await
        .map_err(|e| AuthError::OAuth(format!("delivering loopback callback failed: {e}")))?;
    if !cb_resp.status().is_success() {
        return Err(AuthError::OAuth(format!(
            "loopback callback returned HTTP {}",
            cb_resp.status()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, routing::post};
    use serde_json::json;

    #[test]
    fn scope_comparison_normalizes_space_defaults_and_blob_forms() {
        let did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
        let expected = default_csp_scopes();
        // vlpds omits default `skey=*` and default `action=read&create&update&delete`, and turns `blob:*/*` into `blob?accept=*/*` or keeps it.
        let vlpds_granted = format!(
            "atproto blob?accept=*%2F* space:{CSP_SPACE_TYPE}?authority=*&collection={CSP_META_COLLECTION}&collection={CSP_EVENT_COLLECTION}&collection={CSP_REVISION_COLLECTION}&manage=delete&manage=create&manage=update"
        );
        assert!(csp_same_scopes(&expected, &vlpds_granted, did));

        // Authority=self resolves to caller DID.
        let self_expected = vec![format!("space:{CSP_SPACE_TYPE}?authority=self&collection={CSP_META_COLLECTION}")];
        let self_granted = format!("space:{CSP_SPACE_TYPE}?authority={did}&collection={CSP_META_COLLECTION}");
        assert!(csp_same_scopes(&self_expected, &self_granted, did));

        // Different manage set fails.
        let narrowed = format!(
            "atproto blob:*/* space:{CSP_SPACE_TYPE}?authority=*&collection={CSP_META_COLLECTION}&collection={CSP_EVENT_COLLECTION}&collection={CSP_REVISION_COLLECTION}&manage=create"
        );
        assert!(!csp_same_scopes(&expected, &narrowed, did));
    }

    #[test]
    fn outbound_url_policy_enforces_https_in_prod_and_allows_loopback_in_test() {
        let https_public = Url::parse("https://bsky.social/xrpc/foo").unwrap();
        assert!(validate_outbound_url(&https_public, false).is_ok());

        let http_public = Url::parse("http://bsky.social/xrpc/foo").unwrap();
        assert!(validate_outbound_url(&http_public, false).is_err());
        assert!(validate_outbound_url(&http_public, true).is_err());

        let http_loopback = Url::parse("http://127.0.0.1:2583/xrpc/foo").unwrap();
        assert!(validate_outbound_url(&http_loopback, false).is_err());
        assert!(validate_outbound_url(&http_loopback, true).is_ok());

        let https_private = Url::parse("https://192.168.1.10/xrpc/foo").unwrap();
        assert!(validate_outbound_url(&https_private, false).is_err());

        let userinfo = Url::parse("https://user:pass@bsky.social/").unwrap();
        assert!(validate_outbound_url(&userinfo, true).is_err());
    }

    fn test_p256_jose_key() -> JoseKey {
        let raw = atproto_identity::key::generate_key(atproto_identity::key::KeyType::P256Private).unwrap();
        let id_jwk: IdentityJwk = (&raw).try_into().unwrap();
        serde_json::from_value(serde_json::to_value(&id_jwk).unwrap()).unwrap()
    }

    #[test]
    fn jose_jwk_converts_cleanly_to_p256_key_data() {
        let jwk = test_p256_jose_key();
        let kd = jose_jwk_to_key_data(&jwk).unwrap();
        assert_eq!(*kd.key_type(), atproto_identity::key::KeyType::P256Private);
        assert_eq!(kd.bytes().len(), 32);
    }

    #[tokio::test]
    async fn encrypted_session_store_roundtrip_aad_binding_and_tamper_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let store = EncryptedSessionStore::open_or_create(state_dir.clone()).unwrap();

        let did = Did::new("did:plc:ewvi7nxzyoun6zhxrhs64oiz".into()).unwrap();
        let jwk = test_p256_jose_key();
        let token_set: TokenSet = serde_json::from_value(json!({
            "iss": "https://pds.example",
            "sub": did.as_str(),
            "aud": "https://pds.example",
            "scope": default_csp_scopes().join(" "),
            "refresh_token": "rt-1",
            "access_token": "at-1",
            "token_type": "DPoP",
            "expires_at": "2099-01-01T00:00:00Z"
        }))
        .unwrap();

        let profile = AuthProfile {
            version: 1,
            did: did.as_str().to_owned(),
            pds_url: "https://pds.example/".into(),
            plc_url: "https://plc.directory/".into(),
            allow_test_loopback: false,
            client_id: "http://localhost?redirect_uri=http://127.0.0.1:9999/callback".into(),
            redirect_uri: Some("http://127.0.0.1:9999/callback".into()),
            scopes: default_csp_scopes(),
            mode: AuthMode::OAuth,
        };

        store
            .save(
                profile.clone(),
                PersistedSecretPayload {
                    oauth: Some(Session {
                        dpop_key: jwk,
                        token_set,
                    }),
                    test_password: None,
                },
            )
            .await
            .unwrap();

        // Reloading succeeds with matching profile/AAD.
        let reloaded = EncryptedSessionStore::open_or_create(state_dir.clone())
            .unwrap()
            .load()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reloaded.0, profile);
        assert_eq!(reloaded.1.oauth.unwrap().token_set.access_token, "at-1");

        // Swapping DID in profile.json breaks AES-256-GCM AAD verification.
        let mut tampered_profile = profile.clone();
        tampered_profile.did = "did:plc:z72i7hdynmk6r22z27h6tvur".into();
        fs::write(
            state_dir.join(PROFILE_FILE),
            serde_json::to_vec(&tampered_profile).unwrap(),
        )
        .unwrap();
        assert!(store.load().await.is_err());

        // Restore valid profile, tamper ciphertext -> fails authentication.
        fs::write(
            state_dir.join(PROFILE_FILE),
            serde_json::to_vec(&profile).unwrap(),
        )
        .unwrap();
        let mut enc = fs::read(state_dir.join(SESSION_FILE)).unwrap();
        let last = enc.len() - 1;
        enc[last] ^= 0xff;
        fs::write(state_dir.join(SESSION_FILE), enc).unwrap();
        assert!(store.load().await.is_err());
    }

    #[tokio::test]
    async fn refresh_rejects_mismatched_subject_and_rotates_on_valid_response() {
        let did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
        let scopes = default_csp_scopes();
        let granted = scopes.join(" ");

        let mode = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mode_clone = Arc::clone(&mode);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = format!("http://127.0.0.1:{port}");
        let base_rs = base.clone();
        let base_as = base.clone();
        let granted_tok = granted.clone();

        let app = Router::new()
            .route(
                "/.well-known/oauth-protected-resource",
                get(move || {
                    let b = base_rs.clone();
                    async move { Json(json!({ "resource": b, "authorization_servers": [b] })) }
                }),
            )
            .route(
                "/.well-known/oauth-authorization-server",
                get(move || {
                    let b = base_as.clone();
                    async move {
                        Json(json!({
                            "issuer": b,
                            "token_endpoint": format!("{b}/oauth/token"),
                            "token_endpoint_auth_signing_alg_values_supported": ["ES256"]
                        }))
                    }
                }),
            )
            .route(
                "/oauth/token",
                post(move || {
                    let wrong = mode_clone.load(std::sync::atomic::Ordering::Relaxed);
                    let g = granted_tok.clone();
                    async move {
                        let sub = if wrong {
                            "did:plc:z72i7hdynmk6r22z27h6tvur"
                        } else {
                            did
                        };
                        Json(json!({
                            "access_token": "at-rotated",
                            "token_type": "DPoP",
                            "expires_in": 3600,
                            "refresh_token": "rt-rotated",
                            "scope": g,
                            "sub": sub
                        }))
                    }
                }),
            );

        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let mut cfg = CspAuthConfig::new(dir.path().join("state"));
        cfg.allow_test_loopback = true;
        cfg.allow_test_password = true;
        let mgr = CspAuthManager::new(cfg).unwrap();

        let profile = AuthProfile {
            version: 1,
            did: did.to_owned(),
            pds_url: format!("{base}/"),
            plc_url: "https://plc.directory/".into(),
            allow_test_loopback: true,
            client_id: "http://localhost?redirect_uri=http://127.0.0.1:1234/callback".into(),
            redirect_uri: Some("http://127.0.0.1:1234/callback".into()),
            scopes: scopes.clone(),
            mode: AuthMode::OAuth,
        };
        let expired_ts: TokenSet = serde_json::from_value(json!({
            "iss": base,
            "sub": did,
            "aud": base,
            "scope": granted,
            "refresh_token": "rt-initial",
            "access_token": "at-initial",
            "token_type": "DPoP",
            "expires_at": "2020-01-01T00:00:00Z"
        }))
        .unwrap();
        mgr.save_test_oauth_session(
            profile,
            Session {
                dpop_key: test_p256_jose_key(),
                token_set: expired_ts,
            },
        )
        .await
        .unwrap();

        // Wrong subject is rejected by RecoveryTransport before saving.
        mode.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(mgr.active_session(None).await.is_err());

        // Matching subject succeeds and persists rotated refresh/access tokens.
        mode.store(false, std::sync::atomic::Ordering::Relaxed);
        let active = mgr.active_session(None).await.unwrap();
        assert_eq!(active.access_token_str(), "at-rotated");
        let saved = mgr.store().load().await.unwrap().unwrap().1.oauth.unwrap();
        assert_eq!(saved.token_set.refresh_token.as_deref(), Some("rt-rotated"));

        server.abort();
    }

    #[test]
    fn doh_txt_parser_accepts_quoted_and_unquoted_and_rejects_conflicts() {
        let cf = br#"{"Status":0,"Answer":[{"name":"_atproto.alex.mcroberts.me","type":16,"data":"\"did=did:plc:ml6hwrktvr7r5nhxs7f7eoz4\""}]}"#;
        assert_eq!(
            parse_atproto_txt_answers(cf).unwrap().unwrap().as_str(),
            "did:plc:ml6hwrktvr7r5nhxs7f7eoz4"
        );

        let google = br#"{"Status":0,"Answer":[{"name":"_atproto.alex.mcroberts.me.","type":16,"data":"did=did:plc:ml6hwrktvr7r5nhxs7f7eoz4"}]}"#;
        assert_eq!(
            parse_atproto_txt_answers(google).unwrap().unwrap().as_str(),
            "did:plc:ml6hwrktvr7r5nhxs7f7eoz4"
        );

        let conflict = br#"{"Status":0,"Answer":[{"type":16,"data":"did=did:plc:ml6hwrktvr7r5nhxs7f7eoz4"},{"type":16,"data":"did=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}]}"#;
        assert!(parse_atproto_txt_answers(conflict).is_err());
    }

    #[tokio::test]
    async fn resolve_did_raw_falls_back_to_pds_only_in_loopback_mode() {
        use axum::{Json, Router, extract::Query, http::StatusCode, routing::get};

        #[derive(serde::Deserialize)]
        struct Q {
            did: String,
        }

        let plc_app = Router::new().route(
            "/{did}",
            get(|| async { (StatusCode::NOT_FOUND, "not in plc") }),
        );
        let plc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plc_addr = plc_listener.local_addr().unwrap();
        let plc_srv = tokio::spawn(async move { axum::serve(plc_listener, plc_app).await.unwrap() });

        let pds_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pds_addr = pds_listener.local_addr().unwrap();
        let pds_endpoint = format!("http://{pds_addr}");
        let pds_endpoint_copy = pds_endpoint.clone();
        let pds_app = Router::new().route(
            "/xrpc/com.atproto.identity.resolveDid",
            get(move |Query(q): Query<Q>| {
                let endpoint = pds_endpoint_copy.clone();
                async move {
                    Json(serde_json::json!({
                        "didDoc": {
                            "id": q.did,
                            "service": [{
                                "id": "#atproto_pds",
                                "type": "AtprotoPersonalDataServer",
                                "serviceEndpoint": endpoint,
                            }]
                        }
                    }))
                }
            }),
        );
        let pds_srv = tokio::spawn(async move { axum::serve(pds_listener, pds_app).await.unwrap() });

        let plc_url = Url::parse(&format!("http://{plc_addr}")).unwrap();
        let pds_url = Url::parse(&pds_endpoint).unwrap();

        let http = CspHttpClient::new(plc_url.clone(), true).unwrap();
        http.set_pds_fallback(Some(pds_url.clone()));
        let doc = http
            .resolve_did("did:plc:unregisteredlocaltest11")
            .await
            .expect("loopback PDS resolveDid fallback should succeed");
        assert_eq!(doc.id, "did:plc:unregisteredlocaltest11");
        assert_eq!(
            doc.service_endpoint("atproto_pds"),
            Some(pds_endpoint.as_str())
        );

        let no_fallback_http = CspHttpClient::new(plc_url, true).unwrap();
        assert!(
            no_fallback_http
                .resolve_did("did:plc:unregisteredlocaltest11")
                .await
                .is_err()
        );

        plc_srv.abort();
        pds_srv.abort();
    }
}
