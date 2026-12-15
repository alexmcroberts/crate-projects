#[cfg(test)]
mod tests;

mod planning;
pub(crate) mod store;

use std::{ffi::OsString, path::Path, sync::Arc};

use axum::{
    Json, Router,
    extract::{Path as RoutePath, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse},
    routing::get,
};
use rmcp::{
    ErrorData, RoleServer, ServerHandler, ServiceExt,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    },
    service::RequestContext,
};
use serde::Deserialize;
use serde_json::{Value, json};

use store::{Change, Error, Store};

#[async_trait::async_trait]
pub(crate) trait BoardAccess: Clone + Send + Sync + 'static {
    async fn access(
        &self,
        token: &str,
        board: &str,
        change: Option<Change>,
    ) -> Result<Value, Error>;
}

#[async_trait::async_trait]
impl BoardAccess for Store {
    async fn access(
        &self,
        token: &str,
        board: &str,
        change: Option<Change>,
    ) -> Result<Value, Error> {
        let store = self.clone();
        let token = token.to_owned();
        let board = board.to_owned();
        tokio::task::spawn_blocking(move || Store::access(&store, &token, &board, change))
            .await
            .map_err(|_| Error::Storage)?
    }
}

pub(crate) async fn run(args: &[OsString]) -> anyhow::Result<()> {
    match args {
        [command, path] if command == "init" => Store::init(Path::new(path)),
        [command, path, source] if command == "init-daily" => {
            Store::init_daily(Path::new(path), Path::new(source))
        }
        [command, source, owner, members @ ..] if command == "catalog" => {
            let owner = owner
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("invalid authority DID"))?;
            let members = members
                .iter()
                .map(|did| {
                    did.to_str()
                        .map(str::to_owned)
                        .ok_or_else(|| anyhow::anyhow!("invalid participant DID"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let catalog = Store::projects_catalog(Path::new(source), owner, &members)?;
            println!("{}", serde_json::to_string_pretty(&catalog)?);
            Ok(())
        }
        [command, path, port] if command == "web" => {
            let port: u16 = port.to_str().unwrap_or_default().parse()?;
            let store = Store::open(Path::new(path))?;
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
            eprintln!("Project Board at http://{}", listener.local_addr()?);
            axum::serve(listener, router(store)).await?;
            Ok(())
        }
        [command, path] if command == "mcp" => {
            let server = Mcp {
                store: Store::open(Path::new(path))?,
                token: std::env::var("CRATE_BOARD_TOKEN")?,
            };
            server
                .serve(rmcp::transport::stdio())
                .await?
                .waiting()
                .await?;
            Ok(())
        }
        _ => anyhow::bail!(
            "usage: project-board init <new-data-dir> | init-daily <new-data-dir> <snapshot.json> | catalog <snapshot.json> <owner-did> [member-did ...] | web <data-dir> <port> | mcp <data-dir>"
        ),
    }
}

fn router<B: BoardAccess>(store: B) -> Router {
    Router::new()
        .route("/", get(page))
        .route("/projects-icon.png", get(projects_icon))
        .route("/projects-agent-prompt.txt", get(agent_prompt))
        .route("/boards", get(list::<B>))
        .route("/boards/{board}", get(read::<B>).post(write::<B>))
        .with_state(store)
}

async fn page() -> impl IntoResponse {
    board_page(false)
}

pub(crate) async fn agent_prompt() -> &'static str {
    include_str!("../web/project-agent-prompt.txt")
}

pub(crate) async fn projects_icon() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        include_bytes!("../web/projects-icon.png").as_slice(),
    )
}

pub(crate) fn board_page(oauth: bool) -> impl IntoResponse {
    let template = include_str!("../web/project-board.html");
    let content = if oauth {
        std::borrow::Cow::Owned(
            template
                .replacen("data-auth=\"demo\"", "data-auth=\"oauth\"", 1)
                .replacen("<form id=\"signin\">", "<form id=\"signin\" hidden>", 1)
                .replacen("<section id=\"oauth\" hidden", "<section id=\"oauth\"", 1)
                .replacen(
                    "<meta name=\"referrer\" content=\"no-referrer\">",
                    "<meta name=\"referrer\" content=\"same-origin\">",
                    1,
                ),
        )
    } else {
        std::borrow::Cow::Borrowed(template)
    };
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (
                header::CONTENT_SECURITY_POLICY,
                concat!(
                    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; ",
                    "connect-src 'self' https://public.api.bsky.app https://pds.crate.social; img-src 'self' https://cdn.bsky.app; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
                ),
            ),
        ],
        Html(content),
    )
}

fn bearer(headers: &HeaderMap) -> &str {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default()
}

async fn list<B: BoardAccess>(State(store): State<B>, headers: HeaderMap) -> impl IntoResponse {
    web_result(store.access(bearer(&headers), "", None).await)
}

async fn read<B: BoardAccess>(
    State(store): State<B>,
    RoutePath(board): RoutePath<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    web_result(store.access(bearer(&headers), &board, None).await)
}

async fn write<B: BoardAccess>(
    State(store): State<B>,
    RoutePath(board): RoutePath<String>,
    headers: HeaderMap,
    Json(change): Json<Change>,
) -> impl IntoResponse {
    web_result(store.access(bearer(&headers), &board, Some(change)).await)
}

pub(crate) fn web_result(result: Result<Value, Error>) -> impl IntoResponse {
    let (status, body) = match result {
        Ok(value) => (StatusCode::OK, value),
        Err(error) => {
            let status = match error {
                Error::Unauthorized => StatusCode::UNAUTHORIZED,
                Error::Missing | Error::SpaceAbsent => StatusCode::NOT_FOUND,
                Error::Forbidden => StatusCode::FORBIDDEN,
                Error::Conflict => StatusCode::CONFLICT,
                Error::Invalid => StatusCode::UNPROCESSABLE_ENTITY,
                Error::Storage | Error::InvitationIncomplete => StatusCode::INTERNAL_SERVER_ERROR,
                Error::OwnerRequired | Error::CatalogRequired => StatusCode::SERVICE_UNAVAILABLE,
            };
            (status, json!({"error": message(error)}))
        }
    };
    (status, [(header::CACHE_CONTROL, "no-store")], Json(body))
}

pub(crate) fn message(error: Error) -> &'static str {
    match error {
        Error::Unauthorized => "Sign in to use Project Board.",
        Error::Missing => "Board or workstream unavailable.",
        Error::SpaceAbsent => "The private Projects Space does not exist yet.",
        Error::Forbidden => "This identity cannot perform that action.",
        Error::Conflict => {
            "Board changed or the current item state no longer allows this action. Read the current board."
        }
        Error::Invalid => "Check the required text, IDs, dependencies and HTTP(S) evidence links.",
        Error::Storage => "The board store is unavailable.",
        Error::InvitationIncomplete => {
            "Space access was granted, but the board invitation could not be completed. Retry with the same agent."
        }
        Error::OwnerRequired => "The Space owner must sign in after the service restarts.",
        Error::CatalogRequired => {
            "The Space owner must write the catalog record to the private Space."
        }
    }
}

pub(crate) struct Mcp<B> {
    pub(crate) store: B,
    pub(crate) token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardKey {
    board: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardChange {
    board: String,
    change: Change,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MilestoneKey {
    board: String,
    workstream: String,
    milestone: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NeedsYouKey {
    board: String,
    #[serde(default)]
    addressed_to: Option<String>,
}

fn needs_you(board: &Value, key: &NeedsYouKey) -> Value {
    let label = |did: &str| {
        board["participants"]
            .as_array()
            .and_then(|people| people.iter().find(|person| person["did"] == did))
            .map_or_else(|| json!(did), |person| person["label"].clone())
    };
    let addressed = key.addressed_to.as_deref().map(|did| {
        if did == "me" {
            board["viewer"].as_str().unwrap_or_default()
        } else {
            did
        }
    });
    let mut by_agent = std::collections::BTreeMap::<&str, (Vec<&Value>, Vec<&Value>)>::new();
    let mut by_human = std::collections::BTreeMap::<&str, Vec<&Value>>::new();
    for entry in board["needs_you"].as_array().into_iter().flatten() {
        let agent = entry["agent"].as_str().unwrap_or_default();
        match entry["kind"].as_str() {
            Some("ask") => {
                let human = entry["addressed_to"].as_str().unwrap_or_default();
                if addressed.is_some_and(|did| did != human) {
                    continue;
                }
                by_agent.entry(agent).or_default().0.push(entry);
                by_human.entry(human).or_default().push(entry);
            }
            _ => by_agent.entry(agent).or_default().1.push(entry),
        }
    }
    json!({
        "board": key.board,
        "revision": board["revision"],
        "by_agent": by_agent.into_iter().map(|(agent, (asks, blocked))| json!({
            "agent": agent, "label": label(agent), "asks": asks, "blocked": blocked,
        })).collect::<Vec<_>>(),
        "by_human": by_human.into_iter().map(|(human, asks)| json!({
            "human": human, "label": label(human), "asks": asks,
        })).collect::<Vec<_>>(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemFilter {
    board: String,
    #[serde(default)]
    status: Vec<String>,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    claimed_by: Option<String>,
}

fn list_items(board: &Value, filter: &ItemFilter) -> Value {
    let viewer = board["viewer"].as_str().unwrap_or_default();
    let resolve = |did: &str| -> Value {
        match did {
            "me" => json!(viewer),
            "unassigned" => Value::Null,
            did => json!(did),
        }
    };
    let owner = filter.owner.as_deref().map(resolve);
    let claimed = filter.claimed_by.as_deref().map(resolve);
    let items: Vec<_> = board["future"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, item)| {
            (filter.status.is_empty()
                || filter
                    .status
                    .iter()
                    .any(|status| item["status"] == status.as_str()))
                && owner.as_ref().is_none_or(|owner| &item["owner"] == owner)
                && claimed
                    .as_ref()
                    .is_none_or(|claimed| &item["claimed_by"] == claimed)
        })
        .map(|(id, item)| {
            json!({
                "id": id, "title": item["title"], "status": item["status"],
                "owner": item["owner"], "claimed_by": item["claimed_by"],
                "latest": item["updates"].as_array().and_then(|updates| updates.last()),
            })
        })
        .collect();
    json!({"board": filter.board, "revision": board["revision"], "items": items})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CraftFilter {
    board: String,
    #[serde(default)]
    tag: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CraftKey {
    board: String,
    craft: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CraftWrite {
    board: String,
    revision: u64,
    #[serde(default)]
    request_id: Option<String>,
    craft: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CraftLink {
    board: String,
    revision: u64,
    #[serde(default)]
    request_id: Option<String>,
    craft: String,
    kind: Value,
    id: String,
    #[serde(default = "linked")]
    linked: bool,
}

fn linked() -> bool {
    true
}

fn craft_change(
    revision: u64,
    request_id: Option<String>,
    mut operation: Value,
    action: &str,
) -> Result<Change, ErrorData> {
    let invalid = || ErrorData::invalid_params("Invalid craft arguments", None);
    let fields = operation.as_object_mut().ok_or_else(invalid)?;
    if fields.contains_key("action") {
        return Err(invalid());
    }
    fields.insert("action".into(), json!(action));
    serde_json::from_value(
        json!({"revision": revision, "request_id": request_id, "operation": operation}),
    )
    .map_err(|_| invalid())
}

fn craft_summary(name: &str, craft: &Value) -> Value {
    let latest = craft["revisions"].as_array().and_then(|list| list.last());
    json!({
        "name": name,
        "description": craft["description"],
        "tags": craft["tags"],
        "version": craft["version"],
        "revisions": craft["revisions"].as_array().map_or(0, Vec::len),
        "updated_by": latest.map(|entry| &entry["author"]),
        "updated_at": latest.map(|entry| &entry["at"]),
    })
}

fn craft_links(board: &Value, name: &str) -> Vec<Value> {
    let mut links = Vec::new();
    for (kind, field) in [("workstream", "workstreams"), ("idea", "future")] {
        if let Some(cards) = board[field].as_object() {
            for (id, card) in cards {
                if card["crafts"]
                    .as_array()
                    .is_some_and(|list| list.iter().any(|entry| entry == name))
                {
                    links.push(json!({"kind": kind, "id": id, "title": card["title"]}));
                }
            }
        }
    }
    links
}

/// Renders a craft in the CRAFT.md shape: YAML-style frontmatter plus body.
fn craft_markdown(name: &str, craft: &Value) -> String {
    let quote = |value: &Value| {
        serde_json::to_string(value.as_str().unwrap_or_default()).unwrap_or_default()
    };
    let tags = craft["tags"]
        .as_array()
        .map(|tags| {
            tags.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    format!(
        "---\nname: {name}\ndescription: {}\ntags: [{tags}]\nversion: {}\n---\n\n{}",
        quote(&craft["description"]),
        quote(&craft["version"]),
        craft["body"].as_str().unwrap_or_default()
    )
}

fn without_craft_bodies(mut board: Value) -> Value {
    if let Some(crafts) = board["crafts"].as_object_mut() {
        for (name, craft) in crafts.iter_mut() {
            *craft = craft_summary(name, craft);
        }
    }
    board
}

fn milestone_context(board: &Value, key: &MilestoneKey) -> Result<Value, Error> {
    let project = board["workstreams"]
        .get(&key.workstream)
        .ok_or(Error::Missing)?;
    let plan = project["plan"]["milestones"]
        .as_object()
        .ok_or(Error::Storage)?;
    let milestone = plan.get(&key.milestone).ok_or(Error::Missing)?;
    let steps = milestone["steps"].as_object().ok_or(Error::Storage)?;
    let ready: Vec<_> = board["ready_steps"]
        .as_array()
        .ok_or(Error::Storage)?
        .iter()
        .filter(|step| step["workstream"] == key.workstream && step["milestone"] == key.milestone)
        .collect();
    let mut dependencies = serde_json::Map::new();
    for step in steps.values() {
        for dependency in step["spec"]["prerequisites"]
            .as_array()
            .ok_or(Error::Storage)?
        {
            let parent = dependency["milestone"].as_str().ok_or(Error::Storage)?;
            if parent != key.milestone {
                dependencies.insert(
                    parent.into(),
                    plan.get(parent).ok_or(Error::Storage)?.clone(),
                );
            }
        }
    }
    Ok(json!({
        "revision": board["revision"],
        "project": {"id": key.workstream, "title": project["title"], "current_progress": project["milestones"].as_array().and_then(|entries| entries.last())},
        "milestone": {"id": key.milestone, "record": milestone},
        "completed_steps": steps.values().filter(|step| !step["result"].is_null()).count(),
        "total_steps": steps.len(),
        "ready_steps": ready,
        "dependency_milestones": dependencies,
    }))
}

impl<B: BoardAccess> ServerHandler for Mcp<B> {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let tool = |name, description, schema: Value| {
            Tool::new(
                name,
                description,
                Arc::new(schema.as_object().unwrap().clone()),
            )
        };
        Ok(ListToolsResult::with_all_items(vec![
            tool(
                "list_boards",
                "List available boards.",
                json!({
                    "type":"object","properties":{},"additionalProperties":false
                }),
            ),
            tool(
                "read_milestone",
                "Read a planned outcome, step context, verification and dependencies in its project.",
                json!({
                    "type":"object","properties":{"board":{"type":"string"},"workstream":{"type":"string"},"milestone":{"type":"string"}},"required":["board","workstream","milestone"],"additionalProperties":false
                }),
            ),
            tool(
                "poll_my_work",
                "Poll one accessible board for your open assigned items, unfinished implementation steps, actionable steps, and pending decisions. Use list_boards to discover board IDs.",
                json!({
                    "type":"object","properties":{"board":{"type":"string"}},"required":["board"],"additionalProperties":false
                }),
            ),
            tool(
                "list_items",
                "List board items, optionally filtered by status (any of), owner (DID, \"me\" or \"unassigned\") and claimed_by (DID or \"me\"). Use owner \"unassigned\" with status [\"queued\"] to find work to claim.",
                json!({
                    "type":"object","properties":{
                        "board":{"type":"string"},
                        "status":{"type":"array","items":{"enum":["queued","in_progress","blocked","done"]}},
                        "owner":{"type":"string"},
                        "claimed_by":{"type":"string"}
                    },"required":["board"],"additionalProperties":false
                }),
            ),
            tool(
                "needs_you",
                "List what agents are waiting on humans for: open asks and blocked items owned by agents, grouped by agent and by addressed human. Pass addressed_to (a DID or \"me\") to keep only asks for that human; blocked items are always included.",
                json!({
                    "type":"object","properties":{"board":{"type":"string"},"addressed_to":{"type":"string"}},"required":["board"],"additionalProperties":false
                }),
            ),
            tool(
                "read_board",
                "Read current progress, project plans, actionable steps, future items and decisions addressed to this identity.",
                json!({
                    "type":"object","properties":{"board":{"type":"string"}},"required":["board"],"additionalProperties":false
                }),
            ),
            tool(
                "list_crafts",
                "List the board's crafts: lasting runbooks, procedures and agent skills shared with board members. Optionally filter by tag. Read a relevant craft before starting linked work.",
                json!({
                    "type":"object","properties":{"board":{"type":"string"},"tag":{"type":"string"}},"required":["board"],"additionalProperties":false
                }),
            ),
            tool(
                "read_craft",
                "Read one craft's markdown body, CRAFT.md frontmatter, revision history and the board items that link to it.",
                json!({
                    "type":"object","properties":{"board":{"type":"string"},"craft":{"type":"string"}},"required":["board","craft"],"additionalProperties":false
                }),
            ),
            tool(
                "save_craft",
                "Create or revise a craft. Saving an existing name records a new revision. Use the current board revision and a unique request_id; retry a lost write with the same request_id.",
                json!({
                    "type":"object","properties":{
                        "board":{"type":"string"},
                        "revision":{"type":"integer","minimum":1},
                        "request_id":{"type":"string","pattern":"^[a-z0-9-]{1,64}$"},
                        "craft":{"type":"object","properties":{
                            "name":{"type":"string","pattern":"^[a-z0-9-]{1,64}$"},
                            "description":{"type":"string","maxLength":1024},
                            "tags":{"type":"array","maxItems":16,"items":{"type":"string","pattern":"^[a-z0-9-]{1,32}$"}},
                            "version":{"type":"string","maxLength":32},
                            "body":{"type":"string","description":"Markdown instructions, without frontmatter.","maxLength":store::MAX_CRAFT_BODY},
                            "note":{"type":"string","description":"What changed in this revision."}
                        },"required":["name","description","version","body"],"additionalProperties":false}
                    },"required":["board","revision","craft"],"additionalProperties":false
                }),
            ),
            tool(
                "link_craft",
                "Link a craft to a workstream or future item so whoever picks up that work reads it first. Set linked to false to remove the link.",
                json!({
                    "type":"object","properties":{
                        "board":{"type":"string"},
                        "revision":{"type":"integer","minimum":1},
                        "request_id":{"type":"string","pattern":"^[a-z0-9-]{1,64}$"},
                        "craft":{"type":"string"},
                        "kind":{"enum":["workstream","idea"]},
                        "id":{"type":"string"},
                        "linked":{"type":"boolean"}
                    },"required":["board","revision","craft","kind","id"],"additionalProperties":false
                }),
            ),
            tool(
                "update_board",
                "Update plans, progress, timeline, checklist, decisions or future items. Use future/add with no owner to queue unassigned work for any participant, or with your own DID to capture an idea. Use future/claim to take an unassigned item and future/unclaim to release one you own. Use future/assign to hand an item you own to a board human for input. A human can assign an unowned item or one they own to any board participant. Use the current revision from read_board.",
                json!({
                    "type":"object","properties":{
                        "board":{"type":"string"},
                        "change":{"type":"object","properties":{
                            "revision":{"type":"integer","minimum":1},
                        "request_id":{"type":"string","pattern":"^[a-z0-9-]{1,64}$"},
                            "workstream":{"type":"string"},
                            "operation":{"oneOf":[
                            planning::operation_schema(),
                            {"type":"object","properties":{"action":{"const":"create_workstream"},"title":{"type":"string"}},"required":["action","title"],"additionalProperties":false},
                            {"type":"object","properties":{"action":{"const":"edit_card"},"kind":{"enum":["workstream","idea"]},"id":{"type":"string"},"title":{"type":"string"},"archived":{"type":"boolean"}},"required":["action","kind","id"],"additionalProperties":false},
                            {"type":"object","properties":{"action":{"const":"move_item"},"item":{"type":"string"},"status":{"enum":["queued","in_progress","blocked","done"]}},"required":["action","item","status"],"additionalProperties":false},
                            {"type":"object","properties":{"action":{"const":"set_profile"},"title":{"type":"string"},"icon":{"type":["string","null"]},"statuses":{"type":"object","additionalProperties":{"type":"object","properties":{"label":{"type":"string"},"color":{"enum":["gray","purple","red","green","blue","orange"]}},"required":["label","color"],"additionalProperties":false}}},"required":["action","title"],"additionalProperties":false},
                            {"type":"object","properties":{"action":{"const":"future"},"change":{"oneOf":[
                                {"type":"object","properties":{"kind":{"const":"add"},"item":{"type":"string"},"title":{"type":"string"},"owner":{"type":["string","null"]},"note":{"type":"string"}},"required":["kind","item","title","note"],"additionalProperties":false},
                                {"type":"object","properties":{"kind":{"const":"claim"},"item":{"type":"string"},"note":{"type":"string"}},"required":["kind","item","note"],"additionalProperties":false},
                                {"type":"object","properties":{"kind":{"const":"unclaim"},"item":{"type":"string"},"note":{"type":"string"}},"required":["kind","item","note"],"additionalProperties":false},
                                {"type":"object","properties":{"kind":{"const":"assign"},"item":{"type":"string"},"owner":{"type":"string"},"note":{"type":"string"}},"required":["kind","item","owner","note"],"additionalProperties":false},
                                {"type":"object","properties":{"kind":{"const":"update"},"item":{"type":"string"},"status":{"enum":["queued","in_progress","blocked","done"]},"note":{"type":"string"}},"required":["kind","item","status","note"],"additionalProperties":false}
                            ]}},"required":["action","change"],"additionalProperties":false},
                            {"type":"object","properties":{"action":{"const":"add_task"},"task":{"type":"string"},"title":{"type":"string"}},"required":["action","task","title"],"additionalProperties":false},
                            {"type":"object","properties":{"action":{"const":"set_task"},"task":{"type":"string"},"done":{"type":"boolean"}},"required":["action","task","done"],"additionalProperties":false},
                                {"type":"object","properties":{"action":{"const":"record"},"progress":{"type":"object","properties":{"summary":{"type":"string"},"evidence":{"type":"array","items":{"type":"string"}},"next_step":{"type":"string"}},"required":["summary","evidence","next_step"],"additionalProperties":false}},"required":["action","progress"],"additionalProperties":false},
                                {"type":"object","properties":{"action":{"const":"append_timeline"},"text":{"type":"string"},"evidence":{"type":"array","items":{"type":"string"}}},"required":["action","text"],"additionalProperties":false},
                            {"type":"object","properties":{"action":{"const":"ask"},"question":{"type":"string"},"addressed_to":{"type":"string"}},"required":["action","question","addressed_to"],"additionalProperties":false},
                                {"type":"object","properties":{"action":{"const":"answer"},"text":{"type":"string"}},"required":["action","text"],"additionalProperties":false}
                            ]}
                        },"required":["revision","operation"],"additionalProperties":false}
                    },"required":["board","change"],"additionalProperties":false
                }),
            ),
        ]))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let input = Value::Object(request.arguments.unwrap_or_default());
        let result = self.call(request.name.as_ref(), input).await?;
        Ok(match result {
            Ok(value) => CallToolResult::structured(value),
            Err(error) => {
                CallToolResult::error(vec![rmcp::model::ContentBlock::text(message(error))])
            }
        }
        .into())
    }
}

impl<B: BoardAccess> Mcp<B> {
    async fn call(&self, name: &str, input: Value) -> Result<Result<Value, Error>, ErrorData> {
        let invalid = |_| ErrorData::invalid_params("Invalid project board arguments", None);
        let result = match name {
            "list_boards" if input.as_object().is_some_and(|args| args.is_empty()) => {
                self.store.access(&self.token, "", None).await
            }
            "read_milestone" => {
                let key: MilestoneKey = serde_json::from_value(input).map_err(invalid)?;
                self.store
                    .access(&self.token, &key.board, None)
                    .await
                    .and_then(|board| milestone_context(&board, &key))
            }
            "poll_my_work" => {
                let args: BoardKey = serde_json::from_value(input).map_err(invalid)?;
                self.store
                    .access(&self.token, &args.board, None)
                    .await
                    .map(|board| {
                        let viewer = &board["viewer"];
                        let mut items = serde_json::Map::new();
                        let mut steps = Vec::new();
                        if let Some(future) = board["future"].as_object() {
                            for (id, item) in future {
                                if &item["owner"] == viewer && item["status"] != "done" {
                                    items.insert(id.clone(), item.clone());
                                }
                            }
                        }
                        if let Some(streams) = board["workstreams"].as_object() {
                            for (workstream, stream) in streams {
                                let Some(milestones) = stream["plan"]["milestones"].as_object()
                                else {
                                    continue;
                                };
                                for (milestone, plan) in milestones {
                                    let Some(planned) = plan["steps"].as_object() else {
                                        continue;
                                    };
                                    for (id, step) in planned {
                                        if step["result"].is_null()
                                            && (&step["spec"]["assignee"] == viewer
                                                || &step["claim"]["author"] == viewer)
                                        {
                                            steps.push(json!({
                                                "workstream": workstream, "milestone": milestone,
                                                "step": id, "record": step,
                                            }));
                                        }
                                    }
                                }
                            }
                        }
                        json!({
                            "board": args.board,
                            "revision": board["revision"],
                            "assigned_items": items,
                            "assigned_steps": steps,
                            "ready_steps": board["ready_steps"],
                            "needs_me": board["needs_me"],
                            "pending_plan_decisions": board["pending_plan_decisions"],
                        })
                    })
            }
            "list_items" => {
                let filter: ItemFilter = serde_json::from_value(input).map_err(invalid)?;
                self.store
                    .access(&self.token, &filter.board, None)
                    .await
                    .map(|board| list_items(&board, &filter))
            }
            "needs_you" => {
                let key: NeedsYouKey = serde_json::from_value(input).map_err(invalid)?;
                self.store
                    .access(&self.token, &key.board, None)
                    .await
                    .map(|board| needs_you(&board, &key))
            }
            "read_board" => {
                let args: BoardKey = serde_json::from_value(input).map_err(invalid)?;
                self.store
                    .access(&self.token, &args.board, None)
                    .await
                    .map(without_craft_bodies)
            }
            "list_crafts" => {
                let args: CraftFilter = serde_json::from_value(input).map_err(invalid)?;
                self.store
                    .access(&self.token, &args.board, None)
                    .await
                    .map(|board| {
                        let crafts: Vec<_> = board["crafts"]
                            .as_object()
                            .into_iter()
                            .flatten()
                            .filter(|(_, craft)| {
                                args.tag.as_ref().is_none_or(|tag| {
                                    craft["tags"]
                                        .as_array()
                                        .is_some_and(|tags| tags.iter().any(|entry| entry == tag))
                                })
                            })
                            .map(|(name, craft)| {
                                let mut summary = craft_summary(name, craft);
                                summary["linked_from"] = json!(craft_links(&board, name));
                                summary
                            })
                            .collect();
                        json!({"board": args.board, "revision": board["revision"], "can_edit_crafts": board["can_edit_crafts"], "crafts": crafts})
                    })
            }
            "read_craft" => {
                let args: CraftKey = serde_json::from_value(input).map_err(invalid)?;
                self.store
                    .access(&self.token, &args.board, None)
                    .await
                    .and_then(|board| {
                        let craft = board["crafts"].get(&args.craft).ok_or(Error::Missing)?;
                        Ok(json!({
                            "board": args.board,
                            "revision": board["revision"],
                            "name": args.craft,
                            "description": craft["description"],
                            "tags": craft["tags"],
                            "version": craft["version"],
                            "body": craft["body"],
                            "craft_md": craft_markdown(&args.craft, craft),
                            "revisions": craft["revisions"],
                            "linked_from": craft_links(&board, &args.craft),
                        }))
                    })
            }
            "save_craft" => {
                let args: CraftWrite = serde_json::from_value(input).map_err(invalid)?;
                let change =
                    craft_change(args.revision, args.request_id, args.craft, "save_craft")?;
                self.store
                    .access(&self.token, &args.board, Some(change))
                    .await
                    .map(without_craft_bodies)
            }
            "link_craft" => {
                let args: CraftLink = serde_json::from_value(input).map_err(invalid)?;
                let change = craft_change(
                    args.revision,
                    args.request_id,
                    json!({"craft": args.craft, "kind": args.kind, "id": args.id, "linked": args.linked}),
                    "link_craft",
                )?;
                self.store
                    .access(&self.token, &args.board, Some(change))
                    .await
                    .map(without_craft_bodies)
            }
            "update_board" => {
                let args: BoardChange = serde_json::from_value(input).map_err(invalid)?;
                self.store
                    .access(&self.token, &args.board, Some(args.change))
                    .await
            }
            _ => {
                return Err(ErrorData::invalid_params(
                    "Unknown project board tool",
                    None,
                ));
            }
        };
        Ok(result)
    }
}
