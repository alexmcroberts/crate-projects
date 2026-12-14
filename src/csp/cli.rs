use std::ffi::OsString;
use std::io::Read as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value};
use url::Url;

use crate::csp::adapter::{MemorySpaceAdapter, SpaceStoreAdapter};
use crate::csp::atproto_adapter::AtProtoSpaceAdapter;
use crate::csp::auth::{CspAuthConfig, CspAuthManager};
use crate::csp::model::{Audience, AudienceScope};
use crate::csp::rpc::{RpcConfig, RpcDispatcher};
use crate::csp::stdio::serve_stdio;
use crate::csp::uri::StoreUri;
use crate::csp::writes::CspWriteHandler;

pub async fn run(args: &[OsString]) -> Result<(), String> {
    let mut strs = Vec::with_capacity(args.len());
    for a in args {
        let s = a
            .to_str()
            .ok_or_else(|| "csp-backend arguments must be valid UTF-8".to_string())?;
        strs.push(s.to_string());
    }

    match strs.first().map(String::as_str) {
        Some("serve") => run_serve(&strs[1..]).await,
        Some("login") => run_login(&strs[1..]).await,
        Some("logout") => run_logout(&strs[1..]).await,
        Some("status") => run_status(&strs[1..]).await,
        Some("init-store") => run_init_store(&strs[1..]).await,
        _ => Err(usage_string()),
    }
}

fn usage_string() -> String {
    "usage:\n  \
     crate-projects csp-backend login --handle-or-did <handle_or_did> [--state-dir <dir>] [--plc-url <url>] [--pds <url>] [--no-browser] [--allow-test-loopback] [--test-password-stdin]\n  \
     crate-projects csp-backend logout [--state-dir <dir>]\n  \
     crate-projects csp-backend status [--state-dir <dir>]\n  \
     crate-projects csp-backend init-store --store-uri <csp+at-space://...> --name <name> [--description <text>] [--guidelines <text>] [--tag <tag>]... [--audience personal|shared|public] [--curator-name <name>] [--state-dir <dir>] [--plc-url <url>] [--pds <url>] [--allow-test-loopback] [--allow-test-password]\n  \
     crate-projects csp-backend serve --stdio [--state-dir <dir>] [--plc-url <url>] [--pds <url>] [--allow-test-loopback] [--allow-test-password] [--store <store_uri>]... [--memory-fixture <dir>] [--memory-store <store_uri>]... [--actor <user_uri>] [--read-only] [--prefix <uri_prefix>]... [--max-message-bytes <bytes>]"
        .to_string()
}

fn resolve_state_dir(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    match explicit {
        Some(dir) => Ok(dir),
        None => CspAuthConfig::default_state_dir().map_err(|e| e.to_string()),
    }
}

async fn run_login(args: &[String]) -> Result<(), String> {
    let mut handle_or_did: Option<String> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut plc_url: Option<String> = None;
    let mut pds_url: Option<String> = None;
    let mut open_browser = true;
    let mut allow_test_loopback = false;
    let mut test_password_stdin = false;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--handle-or-did" | "--handle" | "--did" => {
                idx += 1;
                handle_or_did = Some(
                    args.get(idx)
                        .ok_or_else(|| "missing value after --handle-or-did".to_string())?
                        .clone(),
                );
                idx += 1;
            }
            "--state-dir" => {
                idx += 1;
                state_dir = Some(PathBuf::from(
                    args.get(idx)
                        .ok_or_else(|| "missing value after --state-dir".to_string())?,
                ));
                idx += 1;
            }
            "--plc-url" => {
                idx += 1;
                plc_url = Some(
                    args.get(idx)
                        .ok_or_else(|| "missing value after --plc-url".to_string())?
                        .clone(),
                );
                idx += 1;
            }
            "--pds" => {
                idx += 1;
                pds_url = Some(
                    args.get(idx)
                        .ok_or_else(|| "missing value after --pds".to_string())?
                        .clone(),
                );
                idx += 1;
            }
            "--no-browser" => {
                open_browser = false;
                idx += 1;
            }
            "--allow-test-loopback" => {
                allow_test_loopback = true;
                idx += 1;
            }
            "--test-password-stdin" => {
                test_password_stdin = true;
                idx += 1;
            }
            other => return Err(format!("unknown argument for `csp-backend login`: {other}")),
        }
    }

    let handle_or_did =
        handle_or_did.ok_or_else(|| "`csp-backend login` requires --handle-or-did".to_string())?;
    let mut cfg = CspAuthConfig::new(resolve_state_dir(state_dir)?);
    cfg.allow_test_loopback = allow_test_loopback;
    cfg.allow_test_password = test_password_stdin;
    if let Some(plc) = plc_url {
        cfg.plc_directory_url = Url::parse(&plc).map_err(|e| format!("invalid --plc-url: {e}"))?;
    }
    if let Some(pds) = pds_url {
        cfg.pds_override = Some(Url::parse(&pds).map_err(|e| format!("invalid --pds: {e}"))?);
    }

    let mgr = CspAuthManager::new(cfg).map_err(|e| e.to_string())?;
    let profile = if test_password_stdin {
        let mut pw = String::new();
        std::io::stdin()
            .read_to_string(&mut pw)
            .map_err(|e| format!("failed reading password from stdin: {e}"))?;
        let pw = pw.trim_end_matches(['\r', '\n']);
        mgr.login_test_oauth_password(&handle_or_did, pw)
            .await
            .map_err(|e| e.to_string())?
    } else {
        mgr.login_loopback(&handle_or_did, open_browser, Duration::from_secs(300))
            .await
            .map_err(|e| e.to_string())?
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "authenticated": true,
            "did": profile.did,
            "user_uri": format!("atproto/{}", profile.did),
            "pds": profile.pds_url,
            "state_dir": mgr.store().state_dir(),
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

async fn run_logout(args: &[String]) -> Result<(), String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--state-dir" => {
                idx += 1;
                state_dir = Some(PathBuf::from(
                    args.get(idx)
                        .ok_or_else(|| "missing value after --state-dir".to_string())?,
                ));
                idx += 1;
            }
            other => return Err(format!("unknown argument for `csp-backend logout`: {other}")),
        }
    }
    let cfg = CspAuthConfig::new(resolve_state_dir(state_dir)?);
    let mgr = CspAuthManager::new(cfg).map_err(|e| e.to_string())?;
    mgr.logout().await.map_err(|e| e.to_string())?;
    println!("{{\"logged_out\":true}}");
    Ok(())
}

async fn run_status(args: &[String]) -> Result<(), String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--state-dir" => {
                idx += 1;
                state_dir = Some(PathBuf::from(
                    args.get(idx)
                        .ok_or_else(|| "missing value after --state-dir".to_string())?,
                ));
                idx += 1;
            }
            other => return Err(format!("unknown argument for `csp-backend status`: {other}")),
        }
    }
    let cfg = CspAuthConfig::new(resolve_state_dir(state_dir)?);
    let mgr = CspAuthManager::new(cfg).map_err(|e| e.to_string())?;
    let status = mgr.status().await.map_err(|e| e.to_string())?;
    match status {
        Some(p) => println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "authenticated": true,
                "did": p.did,
                "user_uri": format!("atproto/{}", p.did),
                "pds": p.pds_url,
                "scopes": p.scopes,
            }))
            .map_err(|e| e.to_string())?
        ),
        None => println!("{{\"authenticated\":false}}"),
    }
    Ok(())
}

async fn run_init_store(args: &[String]) -> Result<(), String> {
    let mut store_uri: Option<String> = None;
    let mut name: Option<String> = None;
    let mut description: Option<String> = None;
    let mut guidelines: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut audience_str = String::from("personal");
    let mut curator_name = String::from("Curator");
    let mut state_dir: Option<PathBuf> = None;
    let mut plc_url: Option<String> = None;
    let mut pds_url: Option<String> = None;
    let mut allow_test_loopback = false;
    let mut allow_test_password = false;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--store-uri" => {
                idx += 1;
                store_uri = Some(
                    args.get(idx)
                        .ok_or_else(|| "missing value after --store-uri".to_string())?
                        .clone(),
                );
                idx += 1;
            }
            "--name" => {
                idx += 1;
                name = Some(
                    args.get(idx)
                        .ok_or_else(|| "missing value after --name".to_string())?
                        .clone(),
                );
                idx += 1;
            }
            "--description" => {
                idx += 1;
                description = Some(
                    args.get(idx)
                        .ok_or_else(|| "missing value after --description".to_string())?
                        .clone(),
                );
                idx += 1;
            }
            "--guidelines" => {
                idx += 1;
                guidelines = Some(
                    args.get(idx)
                        .ok_or_else(|| "missing value after --guidelines".to_string())?
                        .clone(),
                );
                idx += 1;
            }
            "--tag" => {
                idx += 1;
                tags.push(
                    args.get(idx)
                        .ok_or_else(|| "missing value after --tag".to_string())?
                        .clone(),
                );
                idx += 1;
            }
            "--audience" => {
                idx += 1;
                audience_str = args
                    .get(idx)
                    .ok_or_else(|| "missing value after --audience".to_string())?
                    .clone();
                idx += 1;
            }
            "--curator-name" => {
                idx += 1;
                curator_name = args
                    .get(idx)
                    .ok_or_else(|| "missing value after --curator-name".to_string())?
                    .clone();
                idx += 1;
            }
            "--state-dir" => {
                idx += 1;
                state_dir = Some(PathBuf::from(
                    args.get(idx)
                        .ok_or_else(|| "missing value after --state-dir".to_string())?,
                ));
                idx += 1;
            }
            "--plc-url" => {
                idx += 1;
                plc_url = Some(
                    args.get(idx)
                        .ok_or_else(|| "missing value after --plc-url".to_string())?
                        .clone(),
                );
                idx += 1;
            }
            "--pds" => {
                idx += 1;
                pds_url = Some(
                    args.get(idx)
                        .ok_or_else(|| "missing value after --pds".to_string())?
                        .clone(),
                );
                idx += 1;
            }
            "--allow-test-loopback" => {
                allow_test_loopback = true;
                idx += 1;
            }
            "--allow-test-password" => {
                allow_test_password = true;
                idx += 1;
            }
            other => {
                return Err(format!(
                    "unknown argument for `csp-backend init-store`: {other}"
                ));
            }
        }
    }

    let raw_store_uri = store_uri.ok_or_else(|| "--store-uri is required".to_string())?;
    let store_name = name.ok_or_else(|| "--name is required".to_string())?;
    let scope = match audience_str.as_str() {
        "personal" => AudienceScope::Personal,
        "shared" => AudienceScope::Shared,
        "public" => AudienceScope::Public,
        other => return Err(format!("invalid --audience `{other}` (expected personal|shared|public)")),
    };

    let mut cfg = CspAuthConfig::new(resolve_state_dir(state_dir)?);
    cfg.allow_test_loopback = allow_test_loopback;
    cfg.allow_test_password = allow_test_password;
    if let Some(plc) = plc_url {
        cfg.plc_directory_url = Url::parse(&plc).map_err(|e| format!("invalid --plc-url: {e}"))?;
    }
    if let Some(pds) = pds_url {
        cfg.pds_override = Some(Url::parse(&pds).map_err(|e| format!("invalid --pds: {e}"))?);
    }
    let mgr = Arc::new(CspAuthManager::new(cfg).map_err(|e| e.to_string())?);
    mgr.prime_loopback_pds_fallback()
        .await
        .map_err(|e| e.to_string())?;
    let session = mgr.active_session(None).await.map_err(|e| e.to_string())?;
    let adapter = AtProtoSpaceAdapter::new(
        mgr,
        vec!["csp+at-space://".to_string()],
        true,
        Vec::new(),
    );
    let canon_uri = adapter
        .canonicalize_store_uri(&raw_store_uri)
        .map_err(|e| e.to_string())?;

    let mut meta = Map::new();
    meta.insert("name".into(), Value::String(store_name));
    meta.insert(
        "description".into(),
        Value::String(description.unwrap_or_else(|| "AT Protocol Space CSP Store".to_string())),
    );
    meta.insert(
        "guidelines".into(),
        Value::String(
            guidelines.unwrap_or_else(|| "Follow Craft Sharing Protocol guidelines.".to_string()),
        ),
    );
    if tags.is_empty() {
        tags.push("atproto-space".to_string());
    }
    meta.insert(
        "tags".into(),
        Value::Array(tags.into_iter().map(Value::String).collect()),
    );
    meta.insert(
        "curator".into(),
        serde_json::json!({
            "uri": format!("atproto/{}", session.did.as_str()),
            "name": curator_name,
        }),
    );

    let created = adapter
        .create_store(crate::csp::adapter::CreateStoreInput {
            store_uri: canon_uri,
            metadata_fields: meta,
            audience: Audience { scope },
        })
        .await
        .map_err(|e| e.to_string())?;

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "store": {
                "uri": created.store_uri.as_str(),
                "metadata_digest": created.metadata_digest,
                "audience": created.audience,
            }
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

async fn run_serve(args: &[String]) -> Result<(), String> {
    let mut use_stdio = false;
    let mut memory_fixture: Option<PathBuf> = None;
    let mut memory_stores: Vec<String> = Vec::new();
    let mut state_dir: Option<PathBuf> = None;
    let mut plc_url: Option<String> = None;
    let mut pds_url: Option<String> = None;
    let mut allow_test_loopback = false;
    let mut allow_test_password = false;
    let mut known_stores: Vec<String> = Vec::new();
    let mut actor: Option<String> = None;
    let mut read_only = false;
    let mut prefixes: Vec<String> = Vec::new();
    let mut max_message_bytes: Option<usize> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--stdio" => {
                use_stdio = true;
                idx += 1;
            }
            "--read-only" => {
                read_only = true;
                idx += 1;
            }
            "--memory-fixture" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "--memory-fixture requires a directory path".to_string())?;
                memory_fixture = Some(PathBuf::from(val));
                idx += 1;
            }
            "--memory-store" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "--memory-store requires a StoreUri".to_string())?;
                memory_stores.push(val.clone());
                idx += 1;
            }
            "--state-dir" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "--state-dir requires a directory path".to_string())?;
                state_dir = Some(PathBuf::from(val));
                idx += 1;
            }
            "--plc-url" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "--plc-url requires a URL".to_string())?;
                plc_url = Some(val.clone());
                idx += 1;
            }
            "--pds" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "--pds requires a URL".to_string())?;
                pds_url = Some(val.clone());
                idx += 1;
            }
            "--allow-test-loopback" => {
                allow_test_loopback = true;
                idx += 1;
            }
            "--allow-test-password" => {
                allow_test_password = true;
                idx += 1;
            }
            "--store" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "--store requires a StoreUri".to_string())?;
                known_stores.push(val.clone());
                idx += 1;
            }
            "--actor" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "--actor requires a UserUri".to_string())?;
                actor = Some(val.clone());
                idx += 1;
            }
            "--prefix" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "--prefix requires a StoreUriPrefix".to_string())?;
                prefixes.push(val.clone());
                idx += 1;
            }
            "--max-message-bytes" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "--max-message-bytes requires an integer".to_string())?;
                max_message_bytes = Some(
                    val.parse::<usize>()
                        .map_err(|e| format!("invalid --max-message-bytes: {e}"))?,
                );
                idx += 1;
            }
            other => {
                return Err(format!("unknown argument for `csp-backend serve`: {other}"));
            }
        }
    }

    if !use_stdio {
        return Err("`csp-backend serve` requires `--stdio`".to_string());
    }
    if prefixes.is_empty() {
        prefixes.push("csp+at-space://".to_string());
    }

    let writable = !read_only;
    let adapter: Arc<dyn SpaceStoreAdapter> = if memory_fixture.is_some()
        || !memory_stores.is_empty()
    {
        let mem = if let Some(dir) = memory_fixture {
            Arc::new(MemorySpaceAdapter::load_from_dir(&dir, prefixes, writable)?)
        } else {
            Arc::new(MemorySpaceAdapter::new(prefixes, writable))
        };

        if let Some(ref u) = actor {
            mem.set_actor(Some(u.clone()));
        } else if mem.state().read().unwrap().actor.is_none() && !memory_stores.is_empty() {
            mem.set_actor(Some("atproto/did:plc:memoryactor123456".to_string()));
        }

        let curator_uri = mem
            .state()
            .read()
            .unwrap()
            .actor
            .clone()
            .unwrap_or_else(|| "atproto/did:plc:memoryactor123456".to_string());
        for store_uri in memory_stores {
            mem.init_disposable_store(
                &store_uri,
                "disposable-memory-store",
                &curator_uri,
                "Test Curator",
                Audience {
                    scope: AudienceScope::Personal,
                },
            )?;
        }
        mem
    } else {
        let mut cfg = CspAuthConfig::new(resolve_state_dir(state_dir)?);
        cfg.allow_test_loopback = allow_test_loopback;
        cfg.allow_test_password = allow_test_password;
        if let Some(plc) = plc_url {
            cfg.plc_directory_url =
                Url::parse(&plc).map_err(|e| format!("invalid --plc-url: {e}"))?;
        }
        if let Some(pds) = pds_url {
            cfg.pds_override = Some(Url::parse(&pds).map_err(|e| format!("invalid --pds: {e}"))?);
        }
        let mgr = Arc::new(CspAuthManager::new(cfg).map_err(|e| e.to_string())?);
        mgr.prime_loopback_pds_fallback()
            .await
            .map_err(|e| e.to_string())?;
        let parsed_stores = known_stores
            .into_iter()
            .map(|s| StoreUri::parse(&s))
            .collect::<Result<Vec<_>, _>>()?;
        Arc::new(AtProtoSpaceAdapter::new(
            mgr,
            prefixes,
            writable,
            parsed_stores,
        ))
    };

    let mut cfg = RpcConfig::default();
    if let Some(m) = max_message_bytes {
        cfg.max_message_bytes = m;
    }
    let dispatcher = if writable {
        let handler = Arc::new(CspWriteHandler::new(adapter.clone()));
        RpcDispatcher::new(adapter, cfg).with_write_handler(handler)
    } else {
        cfg.expose_writes = false;
        RpcDispatcher::new(adapter, cfg)
    };
    serve_stdio(&dispatcher).await
}
