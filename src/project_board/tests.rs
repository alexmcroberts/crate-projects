use axum::{body::Body, http::Request};
use tower::ServiceExt;

use super::*;

async fn request(
    app: &Router,
    board: &str,
    token: &str,
    change: Option<Value>,
) -> (StatusCode, Value) {
    let builder = Request::builder()
        .uri(format!("/boards/{board}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json");
    let request = match change {
        Some(value) => builder.method("POST").body(Body::from(value.to_string())),
        None => builder.body(Body::empty()),
    };
    let response = app.clone().oneshot(request.unwrap()).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1_000_000)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn local_board_keeps_the_same_attributed_history_across_interfaces() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let app = router(Store::open(&path).unwrap());
    let mcp = Mcp {
        store: Store::open(&path).unwrap(),
        token: token(1).into(),
    };
    let (status, human) = request(&app, "crate", token(0), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(human["needs_me"], json!(["crate-api"]));
    let agent = mcp.store.access(&mcp.token, "crate", None).unwrap();
    assert_ne!(agent["viewer"], human["viewer"]);
    assert_eq!(agent["needs_me"], json!([]));
    assert_eq!(
        request(&app, "crate", "", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&app, "crate", token(2), None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&app, "other", token(2), None).await.0,
        StatusCode::OK
    );
    assert!(matches!(
        mcp.store.access(&mcp.token, "other", None),
        Err(Error::Missing)
    ));

    let answer = |revision| {
        json!({
            "revision": revision, "workstream": "crate-api",
            "operation": {"action": "answer", "text": "Use the demo host."}
        })
    };
    assert_eq!(
        request(&app, "crate", token(1), Some(answer(1))).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&app, "crate", token(2), Some(answer(1))).await.0,
        StatusCode::NOT_FOUND
    );
    let record = |revision, evidence| {
        serde_json::from_value(json!({
            "revision": revision, "workstream": "crate-api",
            "operation": {"action": "record", "progress": {
                "summary": "Checked the runner again.",
                "evidence": [evidence], "next_step": "Review Brittany's answer."
            }}
        }))
        .unwrap()
    };
    assert_eq!(
        mcp.store
            .access(&mcp.token, "crate", Some(record(1, "javascript:alert(1)"))),
        Err(Error::Invalid)
    );
    let updated = mcp
        .store
        .access(
            &mcp.token,
            "crate",
            Some(record(1, "https://example.com/run")),
        )
        .unwrap();
    assert_eq!(
        updated["workstreams"]["crate-api"]["milestones"][1]["author"],
        agent["viewer"]
    );
    assert_eq!(
        request(&app, "crate", token(0), Some(answer(1))).await.0,
        StatusCode::CONFLICT
    );

    let (status, answered) = request(&app, "crate", token(0), Some(answer(2))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answered["needs_me"], json!([]));
    assert_eq!(
        request(&app, "crate", token(0), Some(answer(3))).await.0,
        StatusCode::CONFLICT
    );
    drop(app);
    drop(mcp);
    let restarted = Store::open(&path).unwrap();
    let snapshot = restarted.access(token(1), "crate", None).unwrap();
    let stream = &snapshot["workstreams"]["crate-api"];
    assert_eq!(stream["milestones"][1]["author"], agent["viewer"]);
    assert_eq!(
        stream["decisions"][0]["answer"],
        answered["workstreams"]["crate-api"]["decisions"][0]["answer"]
    );
    assert_eq!(stream["decisions"][0]["answer"]["author"], human["viewer"]);

    let ask = serde_json::from_value(json!({
        "revision": 3, "workstream": "crate-api", "operation": {
            "action": "ask", "question": "Who owns the follow-up?", "addressed_to": human["viewer"]
        }
    }))
    .unwrap();
    restarted.access(token(1), "crate", Some(ask)).unwrap();
    let reopened = restarted.access(token(0), "crate", None).unwrap();
    assert_eq!(reopened["needs_me"], json!(["crate-api"]));
    assert_eq!(
        reopened["workstreams"]["crate-api"]["decisions"][0]["answer"]["text"],
        "Use the demo host."
    );
}

#[tokio::test]
async fn board_picker_and_checklists_stay_scoped_to_the_selected_board() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let store = Store::open(&path).unwrap();
    let app = router(store.clone());
    let visible = |index| store.access(token(index), "", None).unwrap()["boards"].clone();
    assert_eq!(
        visible(0),
        json!([
            {"id":"crate","title":"Crate projects"},
            {"id":"sandbox","title":"Shared practice board"}
        ])
    );
    assert_eq!(visible(1), visible(0));
    assert_eq!(visible(2), json!([{"id":"other","title":"Other board"}]));

    let add = json!({
        "revision": 1, "workstream": "planner",
        "operation": {"action": "add_task", "task": "review", "title": "Review the checklist"}
    });
    let (status, added) = request(&app, "crate", token(0), Some(add)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(added["workstreams"]["planner"]["total"], 3);
    assert_eq!(
        added["workstreams"]["planner"]["checklist"]["review"]["author"],
        added["viewer"]
    );
    let apply = |value| {
        store
            .access(
                token(1),
                "crate",
                Some(serde_json::from_value(value).unwrap()),
            )
            .unwrap()
    };
    let updated = apply(json!({
        "revision": 2, "workstream": "planner",
        "operation": {"action": "set_task", "task": "review", "done": true}
    }));
    let project = &updated["workstreams"]["planner"];
    assert_eq!(project["completed"], 2);
    assert_eq!(project["checklist"]["review"]["author"], updated["viewer"]);
    assert_eq!(updated["needs_me"], json!([]));
    assert_eq!(
        store.access(token(0), "sandbox", None).unwrap()["revision"],
        1
    );
    assert_eq!(
        request(&app, "crate", token(0), None).await.1["workstreams"]["planner"],
        *project
    );
}

#[tokio::test]
async fn human_can_queue_a_self_assigned_task_once() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let app = router(Store::open(&path).unwrap());
    let (_, human) = request(&app, "crate", token(0), None).await;
    let add = |owner: &Value| {
        json!({
            "revision": 1, "request_id": "back-at-desk",
            "operation": {"action": "future", "change": {
                "kind":"add", "item":"back-at-desk", "title":"Review batch", "owner":owner, "note":"Review privately."
            }}
        })
    };
    assert_eq!(
        request(&app, "crate", token(1), Some(add(&human["viewer"])))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let change = add(&human["viewer"]);
    let (status, saved) = request(&app, "crate", token(0), Some(change.clone())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(saved["future"]["back-at-desk"]["owner"], human["viewer"]);
    assert_eq!(
        saved["future"]["back-at-desk"]["updates"][0]["author"],
        human["viewer"]
    );
    let (_, repeated) = request(&app, "crate", token(0), Some(change)).await;
    assert_eq!(repeated["revision"], saved["revision"]);
    assert_eq!(repeated["future"], saved["future"]);
}

#[tokio::test]
async fn agents_queue_unassigned_items_and_claim_them_once() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let store = Store::open(&path).unwrap();
    let apply = |index: usize, value: Value| {
        store.access(
            token(index),
            "crate",
            Some(serde_json::from_value(value).unwrap()),
        )
    };
    let add = json!({
        "revision": 1, "request_id": "intake-attie",
        "operation": {"action": "future", "change": {
            "kind": "add", "item": "attie-deps", "title": "Bump Attie dependencies",
            "note": "Weekly maintenance."
        }}
    });
    let added = apply(1, add.clone()).unwrap();
    assert!(added["future"]["attie-deps"]["owner"].is_null());
    assert_eq!(added["future"]["attie-deps"]["status"], "queued");
    let repeated = apply(1, add).unwrap();
    assert_eq!(repeated["revision"], added["revision"]);

    let claim = |revision: &Value, request: &str| {
        json!({
            "revision": revision, "request_id": request,
            "operation": {"action": "future", "change": {
                "kind": "claim", "item": "attie-deps", "note": "Taking this."
            }}
        })
    };
    let claimed = apply(1, claim(&added["revision"], "claim-1")).unwrap();
    let item = &claimed["future"]["attie-deps"];
    assert_eq!(item["owner"], claimed["viewer"]);
    assert_eq!(item["claimed_by"], claimed["viewer"]);
    assert_eq!(
        apply(0, claim(&claimed["revision"], "claim-2")),
        Err(Error::Conflict)
    );
    assert_eq!(
        apply(1, claim(&added["revision"], "claim-1")).unwrap()["revision"],
        claimed["revision"]
    );

    let unclaim = |index, revision: &Value| {
        apply(
            index,
            json!({
                "revision": revision,
                "operation": {"action": "future", "change": {
                    "kind": "unclaim", "item": "attie-deps", "note": "Releasing."
                }}
            }),
        )
    };
    assert_eq!(unclaim(0, &claimed["revision"]), Err(Error::Forbidden));
    let released = unclaim(1, &claimed["revision"]).unwrap();
    assert!(released["future"]["attie-deps"]["owner"].is_null());
    assert!(released["future"]["attie-deps"].get("claimed_by").is_none());
    let human_claim = apply(0, claim(&released["revision"], "claim-3")).unwrap();
    assert_eq!(
        human_claim["future"]["attie-deps"]["owner"],
        human_claim["viewer"]
    );
}

#[tokio::test]
async fn agents_cannot_queue_items_for_other_participants() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let store = Store::open(&path).unwrap();
    let human = data["members"][0]["did"].clone();
    let change = json!({
        "revision": 1,
        "operation": {"action": "future", "change": {
            "kind": "add", "item": "for-human", "title": "Review", "owner": human, "note": "Please."
        }}
    });
    assert_eq!(
        store.access(
            token(1),
            "crate",
            Some(serde_json::from_value(change).unwrap())
        ),
        Err(Error::Forbidden)
    );
}

#[tokio::test]
async fn needs_you_groups_open_asks_and_blocked_agent_items() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let store = Store::open(&path).unwrap();
    let apply = |value: Value| {
        store
            .access(
                token(1),
                "crate",
                Some(serde_json::from_value(value).unwrap()),
            )
            .unwrap()
    };
    let added = apply(json!({
        "revision": 1,
        "operation": {"action": "future", "change": {
            "kind": "add", "item": "attie-release", "title": "Cut Attie release", "note": "Queued."
        }}
    }));
    let claimed = apply(json!({
        "revision": added["revision"],
        "operation": {"action": "future", "change": {
            "kind": "claim", "item": "attie-release", "note": "Mine."
        }}
    }));
    let blocked = apply(json!({
        "revision": claimed["revision"],
        "operation": {"action": "future", "change": {
            "kind": "update", "item": "attie-release", "status": "blocked",
            "note": "Need npm publish rights."
        }}
    }));
    let agent = blocked["viewer"].as_str().unwrap();
    let human = store.access(token(0), "crate", None).unwrap();
    let entries = human["needs_you"].as_array().unwrap();
    assert!(entries.iter().any(|entry| entry["kind"] == "ask"
        && entry["workstream"] == "crate-api"
        && entry["addressed_to"] == human["viewer"]));
    assert!(entries.iter().any(|entry| entry["kind"] == "blocked"
        && entry["item"] == "attie-release"
        && entry["agent"] == agent
        && entry["note"] == "Need npm publish rights."));

    let grouped = needs_you(
        &human,
        &NeedsYouKey {
            board: "crate".into(),
            addressed_to: Some("me".into()),
        },
    );
    let group = grouped["by_agent"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["agent"] == agent)
        .unwrap();
    assert_eq!(group["blocked"][0]["item"], "attie-release");
    assert_eq!(grouped["by_human"][0]["human"], human["viewer"]);
    let elsewhere = needs_you(
        &human,
        &NeedsYouKey {
            board: "crate".into(),
            addressed_to: Some("did:plc:nobody".into()),
        },
    );
    assert_eq!(elsewhere["by_human"], json!([]));
}

#[tokio::test]
async fn list_items_filters_by_status_owner_and_claimer() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let store = Store::open(&path).unwrap();
    let mut revision = store.access(token(1), "crate", None).unwrap()["revision"].clone();
    for change in [
        json!({"kind": "add", "item": "open-one", "title": "Open", "note": "Queued."}),
        json!({"kind": "add", "item": "taken-one", "title": "Taken", "note": "Queued."}),
        json!({"kind": "claim", "item": "taken-one", "note": "Mine."}),
    ] {
        let snapshot = store
            .access(
                token(1),
                "crate",
                Some(
                    serde_json::from_value(json!({
                        "revision": revision,
                        "operation": {"action": "future", "change": change}
                    }))
                    .unwrap(),
                ),
            )
            .unwrap();
        revision = snapshot["revision"].clone();
    }
    let board = store.access(token(1), "crate", None).unwrap();
    let ids = |filter: Value| {
        let mut filter = filter;
        filter["board"] = json!("crate");
        list_items(&board, &serde_json::from_value(filter).unwrap())["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let unassigned = ids(json!({"owner": "unassigned", "status": ["queued"]}));
    assert!(unassigned.contains(&"open-one".into()));
    assert!(!unassigned.contains(&"taken-one".into()));
    assert_eq!(ids(json!({"claimed_by": "me"})), vec!["taken-one"]);
    assert_eq!(ids(json!({"owner": board["viewer"]})), vec!["taken-one"]);
    assert_eq!(
        ids(json!({"claimed_by": "me", "status": ["done"]})),
        Vec::<String>::new()
    );
}

async fn call(mcp: &Mcp<Store>, name: &str, input: Value) -> Result<Value, Error> {
    mcp.call(name, input).await.unwrap()
}

#[tokio::test]
async fn crafts_are_revised_idempotently_and_linked_from_board_cards() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private");
    Store::init(&path).unwrap();
    let data: Value =
        serde_json::from_slice(&std::fs::read(path.join("board.json")).unwrap()).unwrap();
    let token = |index: usize| data["members"][index]["token"].as_str().unwrap();
    let agent = Mcp {
        store: Store::open(&path).unwrap(),
        token: token(1).into(),
    };
    let outsider = Mcp {
        store: Store::open(&path).unwrap(),
        token: token(2).into(),
    };
    let save = |revision: u64, request: &str, version: &str, body: &str| {
        json!({
            "board": "crate", "revision": revision, "request_id": request,
            "craft": {
                "name": "attie-maintenance", "description": "Keep Attie healthy.",
                "tags": ["ops", "attie", "ops"], "version": version, "body": body,
                "note": "First pass."
            }
        })
    };

    let first = call(
        &agent,
        "save_craft",
        save(1, "craft-1", "1.0.0", "# Steps\n1. Check logs."),
    )
    .await
    .unwrap();
    assert_eq!(first["revision"], 2);
    assert_eq!(
        first["crafts"]["attie-maintenance"]["tags"],
        json!(["attie", "ops"])
    );
    assert!(first["crafts"]["attie-maintenance"].get("body").is_none());
    let retried = call(
        &agent,
        "save_craft",
        save(1, "craft-1", "1.0.0", "# Steps\n1. Check logs."),
    )
    .await
    .unwrap();
    assert_eq!(retried["revision"], 2);
    assert_eq!(
        call(
            &agent,
            "save_craft",
            save(1, "craft-1", "9.9.9", "Different")
        )
        .await,
        Err(Error::Conflict)
    );
    assert_eq!(
        call(&agent, "save_craft", save(1, "craft-2", "1.0.1", "Stale")).await,
        Err(Error::Conflict)
    );
    call(
        &agent,
        "save_craft",
        save(
            2,
            "craft-2",
            "1.1.0",
            "# Steps\n1. Check logs.\n2. Restart.",
        ),
    )
    .await
    .unwrap();

    let mut bad = save(3, "craft-bad", "1.2.0", "x");
    bad["craft"]["name"] = json!("Not A Slug");
    assert_eq!(call(&agent, "save_craft", bad).await, Err(Error::Invalid));
    let mut injected = save(3, "craft-bad", "1.2.0", "x");
    injected["craft"]["action"] = json!("answer");
    assert!(agent.call("save_craft", injected).await.is_err());

    let linked = call(
        &agent,
        "link_craft",
        json!({"board":"crate","revision":3,"request_id":"link-1","craft":"attie-maintenance","kind":"workstream","id":"crate-api"}),
    )
    .await
    .unwrap();
    assert_eq!(
        linked["workstreams"]["crate-api"]["crafts"],
        json!(["attie-maintenance"])
    );
    assert_eq!(
        call(
            &agent,
            "link_craft",
            json!({"board":"crate","revision":4,"craft":"missing","kind":"workstream","id":"crate-api"}),
        )
        .await,
        Err(Error::Missing)
    );

    let read = call(
        &agent,
        "read_craft",
        json!({"board":"crate","craft":"attie-maintenance"}),
    )
    .await
    .unwrap();
    assert_eq!(read["version"], "1.1.0");
    assert_eq!(read["revisions"].as_array().unwrap().len(), 2);
    assert_eq!(read["revisions"][0]["version"], "1.0.0");
    assert_eq!(read["revisions"][1]["board_revision"], 3);
    assert_eq!(read["linked_from"][0]["id"], "crate-api");
    assert!(read["craft_md"].as_str().unwrap().starts_with(
        "---\nname: attie-maintenance\ndescription: \"Keep Attie healthy.\"\ntags: [attie, ops]\nversion: \"1.1.0\"\n---\n\n# Steps"
    ));

    let listed = call(&agent, "list_crafts", json!({"board":"crate","tag":"ops"}))
        .await
        .unwrap();
    assert_eq!(listed["crafts"][0]["name"], "attie-maintenance");
    assert_eq!(listed["crafts"][0]["revisions"], 2);
    let none = call(
        &agent,
        "list_crafts",
        json!({"board":"crate","tag":"billing"}),
    )
    .await
    .unwrap();
    assert_eq!(none["crafts"], json!([]));
    let board = call(&agent, "read_board", json!({"board":"crate"}))
        .await
        .unwrap();
    assert!(board["crafts"]["attie-maintenance"].get("body").is_none());

    assert_eq!(
        call(
            &outsider,
            "read_craft",
            json!({"board":"crate","craft":"attie-maintenance"})
        )
        .await,
        Err(Error::Missing)
    );
    let other = call(&outsider, "list_crafts", json!({"board":"other"}))
        .await
        .unwrap();
    assert_eq!(other["crafts"], json!([]));
}

#[test]
fn future_agents_read_crafts_but_cannot_change_them() {
    use store::{Member, Role, seed};
    let human = Member::demo("Human", Role::Human);
    let future = Member::demo("Future", Role::FutureAgent);
    let outsider = Member::demo("Outsider", Role::Human);
    let (human_token, future_token) = (human.token.clone(), future.token.clone());
    let mut state = seed::state(human, future, outsider);
    let save = |revision| {
        serde_json::from_value::<Change>(json!({
            "revision": revision, "operation": {
                "action": "save_craft", "name": "release", "description": "Ship it.",
                "version": "1", "body": "Run the release checklist."
            }
        }))
        .unwrap()
    };
    let at = || "2026-12-15T00:00:00Z".to_owned();
    assert_eq!(
        state.access(&future_token, "crate", Some(save(1)), at()),
        Err(Error::Forbidden)
    );
    let saved = state
        .access(&human_token, "crate", Some(save(1)), at())
        .unwrap();
    assert_eq!(saved["can_edit_crafts"], true);
    let seen = state.access(&future_token, "crate", None, at()).unwrap();
    assert_eq!(seen["can_edit_crafts"], false);
    assert_eq!(
        seen["crafts"]["release"]["body"],
        "Run the release checklist."
    );
}
