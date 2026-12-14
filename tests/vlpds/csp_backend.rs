use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
};

use base64::Engine as _;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
};

use crate::common::{TestServer, spaces::SpaceClient, use_plc};

const SPACE_TYPE: &str = "social.crate.csp.storeSpace";

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn new_typeid_craft() -> String {
    const B32: &[u8] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let mut uuid = rand::random::<[u8; 16]>();
    uuid[6] = (uuid[6] & 0x0f) | 0x40; // UUIDv4
    uuid[8] = (uuid[8] & 0x3f) | 0x80; // RFC 4122 variant
    let mut val = u128::from_be_bytes(uuid);
    let mut suffix = [b'0'; 26];
    for slot in suffix.iter_mut().rev() {
        *slot = B32[(val & 31) as usize];
        val >>= 5;
    }
    format!("craft_{}", std::str::from_utf8(&suffix).unwrap())
}

fn canonical_craft_doc(
    id: &str,
    name: &str,
    actor: &str,
    parent: Option<&str>,
    body: &str,
) -> String {
    let prov = match parent {
        None => format!(
            "provenance:\n  -\n    action: \"created\"\n    at: \"2026-12-09T00:00:00.000Z\"\n    by: \"{actor}\"\n    environment:\n      csp.client.name: \"vlpds-eval\"\n      csp.client.version: \"0.1.0\""
        ),
        Some(p) => format!(
            "provenance:\n  -\n    action: \"created\"\n    at: \"2026-12-09T00:00:00.000Z\"\n    by: \"{actor}\"\n    environment:\n      csp.client.name: \"vlpds-eval\"\n      csp.client.version: \"0.1.0\"\n  -\n    action: \"revised\"\n    at: \"2026-12-09T00:01:00.000Z\"\n    by: \"{actor}\"\n    environment:\n      csp.client.name: \"vlpds-eval\"\n      csp.client.version: \"0.1.0\"\n    parent: \"{p}\""
        ),
    };
    format!(
        "---\n\
authors:\n  -\n    name: \"Member\"\n    uri: \"{actor}\"\n\
csp_spec: \"0.19.0\"\n\
description: \"Live vlpds craft {name}\"\n\
id: \"{id}\"\n\
kinds:\n  - \"procedure\"\n\
name: \"{name}\"\n\
{prov}\n\
tags:\n  - \"vlpds\"\n\
---\n\
{body}\n"
    )
}

async fn run_cli(
    bin: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> Result<String, String> {
    let mut cmd = Command::new(bin);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
    if let Some(bytes) = stdin_bytes {
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(bytes)
            .await
            .map_err(|e| format!("write stdin failed: {e}"))?;
        stdin.shutdown().await.ok();
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| format!("wait failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "CLI {:?} failed ({}):\nstdout: {}\nstderr: {}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

struct StdioRpcClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl StdioRpcClient {
    async fn spawn(bin: &Path, state_dir: &Path, plc_url: &str) -> Self {
        let mut child = Command::new(bin)
            .args([
                "csp-backend",
                "serve",
                "--stdio",
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--plc-url",
                plc_url,
                "--allow-test-loopback",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn csp-backend serve --stdio");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value, (i64, Value)> {
        let id = self.next_id;
        self.next_id += 1;
        let line = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }))
        .unwrap();
        self.stdin
            .write_all(format!("{line}\n").as_bytes())
            .await
            .expect("write stdio rpc line");
        self.stdin.flush().await.expect("flush stdio rpc");

        let mut resp_line = String::new();
        let n = self
            .stdout
            .read_line(&mut resp_line)
            .await
            .expect("read stdio rpc response");
        assert!(n > 0, "unexpected EOF on stdio backend for `{method}`");
        let parsed: Value = serde_json::from_str(&resp_line).expect("valid JSON-RPC response");
        assert_eq!(parsed["id"], id);
        if let Some(err) = parsed.get("error") {
            Err((err["code"].as_i64().unwrap(), err.clone()))
        } else {
            Ok(parsed["result"].clone())
        }
    }

    async fn close(mut self) {
        drop(self.stdin);
        let status = self.child.wait().await.expect("wait stdio backend");
        assert!(status.success(), "stdio backend exited with {status}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csp_real_vlpds_end_to_end() {
    let bin = PathBuf::from(env!("CSP_BACKEND_BIN"));
    let conformance_sh = PathBuf::from(env!("CSP_CONFORMANCE_SH"));

    let plc = vlpds::plc::mock::MockPlc::start().await;
    let pds = TestServer::spawn_with(|config| {
        use_plc(
            config,
            plc.url.clone(),
            Arc::new(vlatproto::crypto::Keypair::generate()),
        );
        config.spaces = true;
        config.dev_mode = true;
    })
    .await;

    let alice = pds
        .create_account_with(
            &format!("{}.{}", crate::common::unique_name("cspalice"), crate::common::HANDLE_DOMAIN),
            crate::oauth::PASSWORD,
        )
        .await;
    let bob = pds
        .create_account_with(
            &format!("{}.{}", crate::common::unique_name("cspbob"), crate::common::HANDLE_DOMAIN),
            crate::oauth::PASSWORD,
        )
        .await;
    let eve = pds
        .create_account_with(
            &format!("{}.{}", crate::common::unique_name("cspeve"), crate::common::HANDLE_DOMAIN),
            crate::oauth::PASSWORD,
        )
        .await;

    let work = ScratchDir::new("csp-vlpds-eval");
    let alice_state = work.path().join("alice-state");
    let bob_state = work.path().join("bob-state");
    let eve_state = work.path().join("eve-state");

    // 1. Real CLI loopback OAuth login (--test-password-stdin) for Alice, Bob, Eve!
    for (acct, state) in [
        (&alice, &alice_state),
        (&bob, &bob_state),
        (&eve, &eve_state),
    ] {
        let login_out = run_cli(
            &bin,
            &[
                "csp-backend",
                "login",
                "--handle-or-did",
                &acct.handle,
                "--state-dir",
                state.to_str().unwrap(),
                "--plc-url",
                &plc.url,
                "--pds",
                &pds.url,
                "--allow-test-loopback",
                "--test-password-stdin",
            ],
            Some(acct.password.as_bytes()),
        )
        .await
        .unwrap();
        let j: Value = serde_json::from_str(&login_out).unwrap();
        assert_eq!(j["authenticated"], true);
        assert_eq!(j["did"], acct.did);
    }

    let status_out = run_cli(
        &bin,
        &[
            "csp-backend",
            "status",
            "--state-dir",
            alice_state.to_str().unwrap(),
        ],
        None,
    )
    .await
    .unwrap();
    let status_json: Value = serde_json::from_str(&status_out).unwrap();
    assert_eq!(status_json["authenticated"], true);
    assert_eq!(status_json["did"], alice.did);

    // 2. Initialize conformance store via CLI `init-store` and run official `csp-conformance --suite craft-writes`!
    let conf_store_uri = format!("csp+at-space://{}/conformance-store", alice.did);
    run_cli(
        &bin,
        &[
            "csp-backend",
            "init-store",
            "--store-uri",
            &conf_store_uri,
            "--name",
            "conformance-store",
            "--audience",
            "personal",
            "--curator-name",
            "Alice",
            "--state-dir",
            alice_state.to_str().unwrap(),
            "--plc-url",
            &plc.url,
            "--allow-test-loopback",
        ],
        None,
    )
    .await
    .unwrap();

    let reg_path = work.path().join("registration.json");
    let reg_json = json!({
        "uri_prefixes": ["csp+at-space://"],
        "transport": "stdio",
        "command": [
            bin.to_str().unwrap(),
            "csp-backend",
            "serve",
            "--stdio",
            "--state-dir",
            alice_state.to_str().unwrap(),
            "--plc-url",
            &plc.url,
            "--allow-test-loopback"
        ]
    });
    std::fs::write(&reg_path, serde_json::to_vec_pretty(&reg_json).unwrap()).unwrap();

    let conf_out = Command::new(&conformance_sh)
        .args([
            "--registration",
            reg_path.to_str().unwrap(),
            "--store",
            &conf_store_uri,
            "--suite",
            "craft-writes",
        ])
        .output()
        .await
        .expect("run csp-conformance");
    assert!(
        conf_out.status.success(),
        "official csp-conformance failed on live vlpds:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&conf_out.stdout),
        String::from_utf8_lossy(&conf_out.stderr)
    );

    // 3. Multi-user Alice + Bob + Eve memberspace scenario over live stdio JSON-RPC!
    let mut rpc_alice = StdioRpcClient::spawn(&bin, &alice_state, &plc.url).await;
    let mut rpc_bob = StdioRpcClient::spawn(&bin, &bob_state, &plc.url).await;
    let mut rpc_eve = StdioRpcClient::spawn(&bin, &eve_state, &plc.url).await;

    let team_store_uri = format!("csp+at-space://{}/team-crafts", alice.did);
    let created = rpc_alice
        .call(
            "stores/create",
            json!({
                "store_uri": team_store_uri,
                "metadata": {
                    "name": "team-crafts",
                    "description": "Multi-user vlpds store",
                    "guidelines": "Strict provenance",
                    "tags": ["vlpds", "shared"],
                    "curator": { "uri": format!("atproto/{}", alice.did), "name": "Alice" }
                },
                "audience": { "scope": "personal" }
            }),
        )
        .await
        .unwrap();
    assert_eq!(created["store"]["audience"]["scope"], "personal");

    // Two stdio backends with the same authority can claim only one metadata version.
    let mut rpc_alice_second = StdioRpcClient::spawn(&bin, &alice_state, &plc.url).await;
    let metadata_update = |description: &str| {
        json!({
            "store_uri": team_store_uri,
            "metadata": {
                "name": "team-crafts",
                "description": description,
                "guidelines": "Strict provenance",
                "tags": ["vlpds", "shared"],
                "curator": { "uri": format!("atproto/{}", alice.did), "name": "Alice" }
            },
            "expected_metadata_digest": created["store"]["metadata_digest"]
        })
    };
    let (a, b) = tokio::join!(
        rpc_alice.call("stores/update", metadata_update("First contender")),
        rpc_alice_second.call("stores/update", metadata_update("Second contender")),
    );
    let (description, code) = match (a, b) {
        (Ok(_), Err((code, _))) => ("First contender", code),
        (Err((code, _)), Ok(_)) => ("Second contender", code),
        other => panic!("expected exactly one metadata update to win: {other:?}"),
    };
    assert_eq!(code, 1007, "expected PreconditionFailed");
    let resolved = rpc_alice_second
        .call("stores/resolve", json!({"store_uri": team_store_uri}))
        .await
        .unwrap();
    assert_eq!(resolved["store"]["metadata"]["description"], description);

    // Eve (non-member) receives NotFound(Store) on both read and write.
    let (code, err) = rpc_eve
        .call("stores/resolve", json!({"store_uri": team_store_uri}))
        .await
        .unwrap_err();
    assert_eq!(code, 1001, "expected NotFound for Eve: {err}");
    assert_eq!(err["data"]["resource"]["kind"], "store");

    // Alice invites Bob via live vlpds `com.atproto.memberspace.putMembers`.
    let alice_admin = SpaceClient::for_account(
        &pds,
        &alice.did,
        &alice.handle,
        &alice.access,
        &format!("space:{SPACE_TYPE}?skey=team-crafts&manage=update&action=read_self"),
    )
    .await;
    let team_space_at = format!("at:space/{}/{SPACE_TYPE}/team-crafts", alice.did);
    alice_admin
        .post(
            "com.atproto.memberspace.putMembers",
            json!({
                "space": team_space_at,
                "members": [{ "did": bob.did, "read": true, "write": true }]
            }),
        )
        .await
        .ok();

    let res_alice = rpc_alice
        .call("stores/resolve", json!({"store_uri": team_store_uri}))
        .await
        .unwrap();
    assert_eq!(res_alice["store"]["audience"]["scope"], "shared");
    let res_bob = rpc_bob
        .call("stores/resolve", json!({"store_uri": team_store_uri}))
        .await
        .unwrap();
    assert_eq!(res_bob["store"]["audience"]["scope"], "shared");

    // Bob publishes Craft with inline script + 90 KiB binary Space blob (`uploadBlob`).
    let craft_id = new_typeid_craft();
    let bob_actor = format!("atproto/{}", bob.did);
    let doc_v1 = canonical_craft_doc(
        &craft_id,
        "vlpds-shared-skill",
        &bob_actor,
        None,
        "Live vlpds body keyword quasar.",
    );
    let large_bin: Vec<u8> = (0..90_000).map(|i| ((i * 17 + 9) % 251) as u8).collect();
    let large_b64 = base64::engine::general_purpose::STANDARD.encode(&large_bin);
    let pub1 = rpc_bob
        .call(
            "crafts/publish",
            json!({
                "craft_uri": format!("{team_store_uri}#{craft_id}"),
                "revision": {
                    "document": doc_v1,
                    "assets": {
                        "scripts/helper.sh": {
                            "text": "#!/bin/sh\necho hi\n",
                            "executable": true,
                            "media_type": "text/x-shellscript"
                        },
                        "assets/payload.bin": {
                            "base64": large_b64,
                            "media_type": "application/octet-stream"
                        }
                    }
                }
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
    assert_eq!(pub1["craft"]["index"]["revisions"][&rev1]["by"], bob_actor);

    // Alice lists, searches (`quasar`), fetches Craft, and fetches the 90 KiB blob via vlpds `space.getBlob`!
    let listed = rpc_alice
        .call("crafts/list", json!({"store_uri": team_store_uri}))
        .await
        .unwrap();
    assert_eq!(listed["crafts"].as_array().unwrap().len(), 1);
    let search = rpc_alice
        .call(
            "crafts/search",
            json!({
                "store_uris": [team_store_uri],
                "query": { "text": "quasar" },
                "target": "all"
            }),
        )
        .await
        .unwrap();
    assert_eq!(search["hits"].as_array().unwrap().len(), 1);
    let fetched = rpc_alice
        .call(
            "crafts/fetch",
            json!({"craft_uri": format!("{team_store_uri}#{craft_id}")}),
        )
        .await
        .unwrap();
    assert_eq!(fetched["craft"]["revision"]["digest"], rev1);
    let asset = rpc_alice
        .call(
            "crafts/assets/fetch",
            json!({
                "craft_uri": format!("{team_store_uri}#{craft_id}@{rev1}"),
                "path": "assets/payload.bin",
                "accept": ["base64"]
            }),
        )
        .await
        .unwrap();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(asset["asset"]["base64"].as_str().unwrap())
        .unwrap();
    assert_eq!(decoded, large_bin);

    // Bob updates to rev2.
    let doc_v2 = canonical_craft_doc(
        &craft_id,
        "vlpds-shared-skill",
        &bob_actor,
        Some(&rev1),
        "Updated body on live vlpds.",
    );
    let upd = rpc_bob
        .call(
            "crafts/update",
            json!({
                "craft_uri": format!("{team_store_uri}#{craft_id}"),
                "expected_index_digest": idx1,
                "revision": { "document": doc_v2 }
            }),
        )
        .await
        .unwrap();
    let rev2 = upd["craft"]["index"]["default_revision_digest"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(rev1, rev2);

    // Alice removes Bob from Space -> Bob immediately loses access (`NotFound(Store)`) while Alice keeps reading Bob's Craft!
    alice_admin
        .post(
            "com.atproto.memberspace.removeMembers",
            json!({ "space": team_space_at, "dids": [bob.did] }),
        )
        .await
        .ok();

    let (code, _) = rpc_bob
        .call("stores/resolve", json!({"store_uri": team_store_uri}))
        .await
        .unwrap_err();
    assert_eq!(code, 1001);
    let (code, _) = rpc_bob
        .call(
            "crafts/fetch",
            json!({"craft_uri": format!("{team_store_uri}#{craft_id}")}),
        )
        .await
        .unwrap_err();
    assert_eq!(code, 1001);

    let alice_after = rpc_alice
        .call(
            "crafts/fetch",
            json!({"craft_uri": format!("{team_store_uri}#{craft_id}")}),
        )
        .await
        .unwrap();
    assert_eq!(
        alice_after["craft"]["index"]["revisions"][&rev2]["by"],
        bob_actor
    );

    // 4. End-to-end official `csp` CLI (`servers.yml`) check against live vlpds!
    if let Some(csp_bin) = std::env::var_os("CSP_CLI_BIN").map(PathBuf::from) {
        let ws = work.path().join("csp-ws");
        run_cli(
            &csp_bin,
            &["--workspace", ws.to_str().unwrap(), "init", "workspace", "--no-telemetry"],
            None,
        )
        .await
        .unwrap();
        let cfg_dir = ws.join("vault").join("config");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let servers_yml = json!({
            "schema_version": 1,
            "servers": {
                "atproto-space": {
                    "transport": "stdio",
                    "uri_prefixes": ["csp+at-space://"],
                    "command": [
                        bin.to_str().unwrap(),
                        "csp-backend",
                        "serve",
                        "--stdio",
                        "--state-dir",
                        alice_state.to_str().unwrap(),
                        "--plc-url",
                        &plc.url,
                        "--allow-test-loopback"
                    ]
                }
            }
        });
        std::fs::write(
            cfg_dir.join("servers.yml"),
            serde_json::to_string_pretty(&servers_yml).unwrap(),
        )
        .unwrap();
        let auditors_yml = json!({
            "schema_version": 1,
            "auditors": {
                "security": {
                    "version": "1",
                    "command": [
                        "/bin/sh",
                        "-c",
                        "cat >/dev/null && printf '{\"schema_version\":1,\"cleared\":true,\"findings\":[],\"message\":\"ok\"}\\n'"
                    ]
                }
            }
        });
        std::fs::write(
            cfg_dir.join("auditors.yml"),
            serde_json::to_string_pretty(&auditors_yml).unwrap(),
        )
        .unwrap();

        let servers_out = run_cli(
            &csp_bin,
            &["--workspace", ws.to_str().unwrap(), "--output", "json", "servers", "list"],
            None,
        )
        .await
        .unwrap();
        let servers_json: Value = serde_json::from_str(&servers_out).unwrap();
        assert_eq!(servers_json["servers"][0]["name"], "atproto-space");

        let status_cli = run_cli(
            &csp_bin,
            &["--workspace", ws.to_str().unwrap(), "--output", "json", "status"],
            None,
        )
        .await
        .unwrap();
        let status_cli_json: Value = serde_json::from_str(&status_cli).unwrap();
        assert!(status_cli_json.is_object(), "unexpected csp status output: {status_cli}");

        let resolved_cli = run_cli(
            &csp_bin,
            &[
                "--workspace",
                ws.to_str().unwrap(),
                "--output",
                "json",
                "store",
                "resolve",
                &team_store_uri,
            ],
            None,
        )
        .await
        .unwrap();
        let resolved_cli_json: Value = serde_json::from_str(&resolved_cli).unwrap();
        assert_eq!(resolved_cli_json["store"]["metadata"]["name"], "team-crafts");
        assert_eq!(resolved_cli_json["store"]["audience"]["scope"], "personal");

        run_cli(
            &csp_bin,
            &[
                "--workspace",
                ws.to_str().unwrap(),
                "--output",
                "json",
                "store",
                "sources",
                "add",
                &team_store_uri,
            ],
            None,
        )
        .await
        .unwrap();

        let search_cli = run_cli(
            &csp_bin,
            &[
                "--workspace",
                ws.to_str().unwrap(),
                "--output",
                "json",
                "craft",
                "search",
                "--include-content",
                "Updated",
            ],
            None,
        )
        .await
        .unwrap();
        let search_cli_json: Value = serde_json::from_str(&search_cli).unwrap();
        let hits = search_cli_json["hits"]
            .as_array()
            .or_else(|| search_cli_json["results"].as_array())
            .expect("search results array");
        assert!(!hits.is_empty(), "csp craft search found no hits: {search_cli}");

        let store_search_cli = run_cli(
            &csp_bin,
            &[
                "--workspace",
                ws.to_str().unwrap(),
                "--output",
                "json",
                "store",
                "search",
                "--store-uri-prefix",
                "csp+at-space://",
            ],
            None,
        )
        .await
        .unwrap();
        let store_search_json: Value = serde_json::from_str(&store_search_cli).unwrap();
        assert!(
            store_search_json["hits"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|h| h["store"]["uri"] == team_store_uri)),
            "csp store search did not return team store: {store_search_cli}"
        );

        let show_cli = run_cli(
            &csp_bin,
            &[
                "--workspace",
                ws.to_str().unwrap(),
                "--output",
                "json",
                "craft",
                "show",
                &format!("{team_store_uri}#{craft_id}"),
            ],
            None,
        )
        .await
        .unwrap();
        let show_cli_json: Value = serde_json::from_str(&show_cli).unwrap();
        assert_eq!(
            show_cli_json["revision"].as_str(),
            Some(rev2.as_str()),
            "unexpected csp craft show JSON: {show_cli}"
        );
    }

    // Alice deletes rev1 -> fetching rev1 or rev1 asset returns 1011 Deleted(Revision).
    let del_rev = rpc_alice
        .call(
            "crafts/revisions/delete",
            json!({
                "craft_uri": format!("{team_store_uri}#{craft_id}@{rev1}"),
                "reason": "superseded",
                "expected_index_digest": alice_after["craft"]["index_digest"]
            }),
        )
        .await
        .unwrap();
    let (code, _) = rpc_alice
        .call(
            "crafts/fetch",
            json!({"craft_uri": format!("{team_store_uri}#{craft_id}@{rev1}")}),
        )
        .await
        .unwrap_err();
    assert_eq!(code, 1011);
    let (code, _) = rpc_alice
        .call(
            "crafts/assets/fetch",
            json!({
                "craft_uri": format!("{team_store_uri}#{craft_id}@{rev1}"),
                "path": "assets/payload.bin",
                "accept": ["base64"]
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(code, 1011);

    // Alice deletes Craft -> 1011 Deleted(Craft).
    rpc_alice
        .call(
            "crafts/delete",
            json!({
                "craft_uri": format!("{team_store_uri}#{craft_id}"),
                "reason": "retired",
                "expected_index_digest": del_rev["craft"]["index_digest"]
            }),
        )
        .await
        .unwrap();
    let (code, _) = rpc_alice
        .call(
            "crafts/fetch",
            json!({"craft_uri": format!("{team_store_uri}#{craft_id}")}),
        )
        .await
        .unwrap_err();
    assert_eq!(code, 1011);

    rpc_alice.close().await;
    rpc_bob.close().await;
    rpc_eve.close().await;

    // Verify `logout` clears encrypted session state cleanly.
    run_cli(
        &bin,
        &[
            "csp-backend",
            "logout",
            "--state-dir",
            alice_state.to_str().unwrap(),
        ],
        None,
    )
    .await
    .unwrap();
    let logged_out = run_cli(
        &bin,
        &[
            "csp-backend",
            "status",
            "--state-dir",
            alice_state.to_str().unwrap(),
        ],
        None,
    )
    .await
    .unwrap();
    let logged_out_json: Value = serde_json::from_str(&logged_out).unwrap();
    assert_eq!(logged_out_json["authenticated"], false);
}
