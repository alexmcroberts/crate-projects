use std::{collections::BTreeMap, path::PathBuf};

use atrium_common::store::Store;

use axum::{extract::Path as RoutePath, http::request::Parts};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult,
        PaginatedRequestParams, ServerConfig, Tool,
    },
    service::RequestContext,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::never::NeverSessionManager,
    },
};

use super::{
    projects_sessions::{BrowserSessions, Slot},
    projects_space::{Call, Profile, ProjectGrant, ProjectsSpace, owner_policy_check, xrpc},
    *,
};
use crate::project_board::{
    BoardAccess, Mcp, board_page,
    store::{Change, Error as BoardError, Role},
    web_result,
};

pub(super) type RestoreBrowser =
    Pin<Box<dyn Future<Output = Result<ProjectGrant, BoardError>> + Send>>;

pub(super) const SCOPE: &str = "projects:board";
const RESOURCE: &str = "https://project.crate.social/mcp";
const TARGET: &str = "projects";
pub(super) const SETUP_TARGET: &str = "projects-private-space-setup";
const SETUP_METADATA: &str = "/oauth/atproto/projects-setup-metadata.json";
pub(super) const BROWSER_METADATA: &str = "/oauth/atproto/projects-browser-metadata.json";
pub(super) const PERSONAL_SETUP_METADATA: &str =
    "/oauth/atproto/projects-personal-setup-metadata.json";
pub(super) const PERSONAL_METADATA: &str = "/oauth/atproto/projects-personal-metadata.json";
pub(super) const MEMBERS_TARGET: &str = "projects-space-members";
const OWNED_MEMBERS_METADATA: &str = "/oauth/atproto/projects-owned-members";
pub(super) const MEMBERS_METADATA: &str = "/oauth/atproto/projects-members-metadata.json";
pub(super) const POLICY_TARGET: &str = "projects-policy";
pub(super) const POLICY_METADATA: &str = "/oauth/atproto/projects-policy-metadata.json";
pub(super) const SPACES_METADATA: &str = "/oauth/atproto/projects-spaces-metadata.json";
const CREATE_SPACE_METADATA: &str = "/oauth/atproto/projects-create-space-metadata.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewSpace {
    title: String,
    icon: Option<String>,
}

pub(super) struct SpaceDraft {
    pub(super) id: String,
    pub(super) title: String,
    pub(super) icon: Option<String>,
}

const COOKIE: &str = "__Host-projects-browser";

pub(super) struct ProjectsUpstream<T = crate::dev_cli::HttpsClient> {
    pub(super) upstream: pds::PdsLogin<T>,
    pub(super) space: Arc<ProjectsSpace>,
    pub(super) browsers: Option<BrowserSessions>,
    pub(super) policy_slot: Option<Slot>,
}

impl<T: atrium_xrpc::HttpClient + Clone + Send + Sync + 'static> Upstream for ProjectsUpstream<T> {
    fn start(&self) -> LoginResult<UpstreamFlow> {
        Box::pin(async { Err(()) })
    }

    fn metadata(&self) -> Value {
        self.upstream.metadata()
    }

    fn browser_pds_origin(&self) -> Option<String> {
        self.upstream.browser_pds_origin()
    }

    fn setup_metadata(&self) -> Option<Value> {
        self.upstream
            .clone()
            .with_projects_setup(SETUP_METADATA, self.space.setup_scope())
            .ok()
            .map(|upstream| upstream.metadata())
    }

    fn selects_account(&self) -> bool {
        true
    }

    fn permits_account(&self, did: &str) -> bool {
        pds::plc_did(did).is_ok()
    }

    fn start_for(&self, account: String, setup: bool) -> LoginResult<UpstreamFlow> {
        self.start_account(account, setup, false, false, false, false, None)
    }

    fn start_browser_for(&self, account: String, setup: bool) -> LoginResult<UpstreamFlow> {
        self.start_account(account, setup, true, false, false, false, None)
    }

    fn start_projects_spaces(&self, account: String) -> LoginResult<UpstreamFlow> {
        self.start_account(account, false, true, false, true, false, None)
    }

    fn projects_spaces_metadata(&self, create: bool) -> Option<Value> {
        self.spaces_client(create)
            .ok()
            .map(|client| client.metadata())
    }

    fn start_projects_invited_agent(
        &self,
        account: String,
        locator: String,
    ) -> LoginResult<UpstreamFlow> {
        let upstream = self.upstream.clone();
        let configured = self.space.clone();
        Box::pin(async move {
            let space = invited_workspace(&upstream, &configured, &locator)?;
            let did = upstream.resolve_selected_account(&account).await?;
            if did.as_str() == space.space.space_did.as_str() {
                return Err(());
            }
            let txn = owned_agent_client(upstream, &space.space)?
                .for_projects_did(did.clone())
                .begin_projects_session()
                .await?;
            Ok(UpstreamFlow {
                did: did.as_str().into(),
                authorize: txn.authorize,
                state: txn.state,
                issuer: txn.issuer,
                finish: Box::new(move |params| {
                    Box::pin(async move {
                        let (did, session) = (txn.finish)(params).await?;
                        let mut grant = space.bind(did.clone(), false, true, session).await?;
                        grant
                            .verify_selected_invitation(&locator)
                            .await
                            .map_err(|_| ())?;
                        let subject = did.parse().map_err(|_| ())?;
                        grant.connector_seed = txn
                            .sessions
                            .get(&subject)
                            .await
                            .map_err(|_| ())?
                            .filter(refreshable_session);
                        Ok(VerifiedLogin {
                            did,
                            project: Some(grant),
                            goals: None,
                            weekly: None,
                            weekly_setup: None,
                            rhythms: None,
                            weekly_session: None,
                            rhythm_agent: None,
                        })
                    })
                }),
            })
        })
    }

    fn restore_projects_invited_agent(&self, locator: String, slot: Slot) -> RestoreBrowser {
        let upstream = self.upstream.clone();
        let configured = self.space.clone();
        Box::pin(async move {
            let space = invited_workspace(&upstream, &configured, &locator)
                .map_err(|_| BoardError::Unauthorized)?;
            let client =
                owned_agent_client(upstream, &space.space).map_err(|_| BoardError::Storage)?;
            let did = slot
                .subject()
                .await
                .map_err(|_| BoardError::Storage)?
                .ok_or(BoardError::Unauthorized)?;
            if did.as_str() == space.space.space_did.as_str() {
                return Err(BoardError::Unauthorized);
            }
            let session = client
                .clone()
                .restore_projects(slot.clone(), did.clone())
                .await
                .map_err(|_| BoardError::Unauthorized)?;
            let mut grant = space
                .bind(did.as_str().to_owned(), false, true, session)
                .await
                .map_err(|_| BoardError::Unauthorized)?;
            grant.verify_selected_invitation(&locator).await?;
            grant.call = Arc::new(move |nsid, method, value| {
                let (client, slot, did) = (client.clone(), slot.clone(), did.clone());
                Box::pin(async move {
                    let _lock = slot.lock().await;
                    if slot
                        .subject()
                        .await
                        .map_err(|_| BoardError::Storage)?
                        .as_ref()
                        != Some(&did)
                    {
                        return Err(BoardError::Unauthorized);
                    }
                    let session = client
                        .restore_projects(slot.clone(), did)
                        .await
                        .map_err(|_| BoardError::Unauthorized)?;
                    xrpc(&session, nsid, method, value).await
                })
            });
            Ok(grant)
        })
    }

    fn projects_owned_agent_metadata(&self, authority: &str, key: &str) -> Option<Value> {
        let space = ProjectsSpace::owned_uri(authority, key).ok()?;
        owned_agent_client(self.upstream.clone(), &space)
            .ok()
            .map(|client| client.metadata())
    }

    fn start_projects_members(
        &self,
        account: String,
        space: Option<Arc<ProjectsSpace>>,
    ) -> LoginResult<UpstreamFlow> {
        self.start_account(account, false, true, true, false, false, space)
    }

    fn resolve_projects_invitee(&self, account: String) -> LoginResult<String> {
        let upstream = self.upstream.clone();
        Box::pin(async move {
            upstream
                .resolve_selected_account(&account)
                .await
                .map(|did| did.as_str().to_owned())
        })
    }

    fn projects_workspace_policy_slot(&self, space: &ProjectsSpace) -> Option<Slot> {
        workspace_policy(self.upstream.clone(), space)
            .ok()
            .map(|(_, slot)| slot)
    }

    fn projects_policy_slot(&self) -> Option<Slot> {
        self.policy_slot.clone()
    }

    fn start_projects_policy(
        &self,
        account: String,
        selected: Option<Arc<ProjectsSpace>>,
    ) -> LoginResult<UpstreamFlow> {
        if self.policy_slot.is_none() {
            return Box::pin(async { Err(()) });
        }
        self.start_account(account, false, true, false, false, true, selected)
    }

    fn projects_policy_metadata(&self) -> Option<Value> {
        self.upstream
            .clone()
            .with_projects_client(
                POLICY_METADATA,
                "Projects private Space policy",
                self.space.policy_scope(),
            )
            .and_then(|client| client.with_projects_browser(POLICY_METADATA))
            .ok()
            .map(|client| client.metadata())
    }

    fn projects_owned_policy_metadata(&self, authority: &str, key: &str) -> Option<Value> {
        let space = ProjectsSpace::owned_uri(authority, key).ok()?;
        let path = format!("/oauth/atproto/projects-owned-policy/{authority}/{key}");
        self.upstream
            .clone()
            .with_projects_client(
                &path,
                "Projects private Space policy",
                ProjectsSpace::policy_scope_for(&space),
            )
            .and_then(|client| client.with_projects_browser(&path))
            .ok()
            .map(|client| client.metadata())
    }

    fn projects_owned_members_metadata(&self, authority: &str, key: &str) -> Option<Value> {
        let space = ProjectsSpace::owned_uri(authority, key).ok()?;
        self.upstream
            .clone()
            .with_projects_client(
                &format!("{OWNED_MEMBERS_METADATA}/{authority}/{key}"),
                "Projects Space membership",
                ProjectsSpace::members_scope_for(&space),
            )
            .ok()
            .map(|client| client.metadata())
    }

    fn projects_members_metadata(&self) -> Option<Value> {
        self.upstream
            .clone()
            .with_projects_client(
                MEMBERS_METADATA,
                "Projects Space membership",
                self.space.members_scope(),
            )
            .ok()
            .map(|client| client.metadata())
    }

    fn projects_personal_metadata(&self, setup: bool) -> Option<Value> {
        self.personal_client(setup)
            .ok()
            .map(|client| client.metadata())
    }

    fn projects_browser_sessions(&self) -> Option<&BrowserSessions> {
        self.browsers.as_ref()
    }

    fn projects_browser_metadata(&self) -> Option<Value> {
        self.browsers.as_ref()?;
        self.upstream
            .clone()
            .with_projects_client(BROWSER_METADATA, "Projects", self.space.scope())
            .and_then(|client| client.with_projects_browser(BROWSER_METADATA))
            .ok()
            .map(|client| client.metadata())
    }

    fn restore_projects_browser(&self, slot: Slot) -> RestoreBrowser {
        let upstream = self
            .upstream
            .clone()
            .with_projects_client(BROWSER_METADATA, "Projects", self.space.scope())
            .and_then(|client| client.with_projects_browser(BROWSER_METADATA));
        let owned_upstream = self.spaces_client(false);
        let space = self.space.clone();
        Box::pin(async move {
            let (did, owned_spaces) = {
                let _lock = slot.lock().await;
                slot.browser_identity()
                    .await
                    .map_err(|_| BoardError::Storage)?
                    .ok_or(BoardError::Unauthorized)?
            };
            let actor = did.as_str().to_owned();
            let upstream = if owned_spaces {
                owned_upstream
            } else {
                upstream
            }
            .map_err(|_| BoardError::Storage)?;
            let space = match space.roster.get(&actor) {
                Some(profile)
                    if profile.role == Role::Human
                        && (!owned_spaces || actor == space.space.space_did.as_str()) =>
                {
                    space
                }
                None if owned_spaces => {
                    let pds = upstream.browser_pds_origin().ok_or(BoardError::Storage)?;
                    space
                        .sibling(&actor, space.space.space_key.as_str(), &pds, actor.clone())
                        .map_err(|_| BoardError::Unauthorized)?
                }
                _ => return Err(BoardError::Unauthorized),
            };
            let call: Call = Arc::new(move |nsid, method, value| {
                let (upstream, slot, did) = (upstream.clone(), slot.clone(), did.clone());
                Box::pin(async move {
                    let _lock = slot.lock().await;
                    if slot
                        .subject()
                        .await
                        .map_err(|_| BoardError::Storage)?
                        .as_ref()
                        != Some(&did)
                    {
                        return Err(BoardError::Unauthorized);
                    }
                    let session = upstream
                        .restore_projects(slot.clone(), did)
                        .await
                        .map_err(|_| BoardError::Storage)?;
                    let result = xrpc(&session, nsid, method, value).await;
                    if matches!(result, Err(BoardError::Unauthorized)) {
                        slot.remove().await.map_err(|_| BoardError::Storage)?;
                    }
                    if slot
                        .subject()
                        .await
                        .map_err(|_| BoardError::Storage)?
                        .is_none()
                    {
                        return Err(BoardError::Unauthorized);
                    }
                    result
                })
            });
            let mut grant = space
                .bind_call(actor, false, call)
                .map_err(|_| BoardError::Unauthorized)?;
            grant.owned_spaces = owned_spaces;
            Ok(grant)
        })
    }
}

fn refreshable_session(session: &atrium_oauth::store::session::Session) -> bool {
    session
        .token_set
        .refresh_token
        .as_ref()
        .is_some_and(|token| !token.is_empty())
}

pub(super) fn spaces_scope(create: bool) -> String {
    use super::projects_space::{COLLECTION, SPACE_TYPE};
    format!(
        "space:{SPACE_TYPE}?authority=self&skey=*&action=read&action=read_self&action=create&collection={COLLECTION}{}",
        if create { "&manage=create" } else { "" }
    )
}

impl<T: atrium_xrpc::HttpClient + Clone + Send + Sync + 'static> ProjectsUpstream<T> {
    fn personal_client(&self, setup: bool) -> Result<pds::PdsLogin<T>, ()> {
        let (path, name) = if setup {
            (PERSONAL_SETUP_METADATA, "Projects private Space setup")
        } else {
            (PERSONAL_METADATA, "Projects personal board")
        };
        self.upstream
            .clone()
            .with_projects_client(path, name, self.space.personal_scope(setup))
    }

    fn spaces_client(&self, create: bool) -> Result<pds::PdsLogin<T>, ()> {
        let path = if create {
            CREATE_SPACE_METADATA
        } else {
            SPACES_METADATA
        };
        let client = self.upstream.clone().with_projects_client(
            path,
            "Projects Spaces",
            spaces_scope(create),
        )?;
        if !create
            && self
                .browsers
                .as_ref()
                .is_some_and(BrowserSessions::is_worker)
        {
            client.with_projects_browser(path)
        } else {
            Ok(client)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn start_account(
        &self,
        account: String,
        setup: bool,
        browser: bool,
        manage_members: bool,
        create_space: bool,
        policy: bool,
        member_space: Option<Arc<ProjectsSpace>>,
    ) -> LoginResult<UpstreamFlow> {
        let upstream = self.upstream.clone();
        let space = self.space.clone();
        let personal = self.personal_client(setup);
        let browser_pds = self.upstream.browser_pds_origin();
        let persistent = browser
            && !setup
            && !manage_members
            && !policy
            && !create_space
            && self.browsers.is_some();
        let spaces = self.spaces_client(create_space);
        let hosted = self
            .browsers
            .as_ref()
            .is_none_or(BrowserSessions::is_worker);
        Box::pin(async move {
            let did = upstream.resolve_selected_account(&account).await?;
            let selected_space = member_space.is_some();
            let space = member_space.unwrap_or(space);
            let known = space.roster.contains_key(did.as_str());
            let use_personal = browser && !known;
            let actor = did.as_str();
            if (manage_members || policy) && actor != space.space.space_did {
                return Err(());
            }
            let space = if use_personal {
                let label = if account.starts_with("did:") || account.len() > 120 {
                    actor
                } else {
                    account.trim_start_matches('@')
                };
                space
                    .sibling(
                        actor,
                        space.space.space_key.as_str(),
                        browser_pds.as_deref().ok_or(())?,
                        label.into(),
                    )
                    .map_err(|_| ())?
            } else {
                if setup && actor != space.space.space_did {
                    return Err(());
                }
                space
            };
            let owner = actor == space.space.space_did;
            if create_space && !owner {
                return Err(());
            }
            let owned_spaces = owner
                && browser
                && !setup
                && !manage_members
                && !policy
                && (create_space || hosted);
            let persistent = persistent && (!use_personal || owned_spaces);
            let selected_policy = if selected_space {
                let (policy_client, slot) = workspace_policy(upstream.clone(), &space)?;
                if manage_members {
                    install_policy_restore(&space, policy_client.clone(), slot.clone())
                        .map_err(|_| ())?;
                }
                Some((policy_client, slot))
            } else {
                None
            };
            let upstream = if policy {
                if let Some((client, _)) = &selected_policy {
                    client.clone()
                } else {
                    upstream
                        .with_projects_client(
                            POLICY_METADATA,
                            "Projects private Space policy",
                            space.policy_scope(),
                        )?
                        .with_projects_browser(POLICY_METADATA)?
                }
            } else if owned_spaces {
                spaces?
            } else if manage_members {
                upstream.with_projects_client(
                    &if selected_space {
                        format!("{OWNED_MEMBERS_METADATA}/{actor}/{}", space.space.space_key)
                    } else {
                        MEMBERS_METADATA.into()
                    },
                    "Projects Space membership",
                    space.members_scope(),
                )?
            } else if use_personal {
                personal?
            } else if setup {
                upstream.with_projects_setup(SETUP_METADATA, space.setup_scope())?
            } else if persistent {
                upstream
                    .with_projects_client(BROWSER_METADATA, "Projects", space.scope())?
                    .with_projects_browser(BROWSER_METADATA)?
            } else {
                upstream
            };
            let selected_policy_slot = selected_policy.filter(|_| policy).map(|(_, slot)| slot);
            let txn = tokio::spawn(
                upstream
                    .for_projects_did(did.clone())
                    .begin_projects_session(),
            )
            .await
            .map_err(|_| ())??;
            Ok(UpstreamFlow {
                did: did.as_str().into(),
                authorize: txn.authorize,
                state: txn.state,
                issuer: txn.issuer,
                finish: Box::new(move |params| {
                    Box::pin(async move {
                        let (did, session) = (txn.finish)(params).await?;
                        let mut grant = space.bind(did.clone(), setup, !browser, session).await?;
                        grant.manage_members = manage_members;
                        grant.selected_policy_slot = selected_policy_slot;
                        grant.owned_spaces = owned_spaces;
                        if known && !setup && !use_personal && !owned_spaces && !policy {
                            grant.check_login().await.map_err(|_| ())?;
                        }
                        if persistent || policy {
                            let subject = did.parse().map_err(|_| ())?;
                            grant.browser_seed = txn
                                .sessions
                                .get(&subject)
                                .await
                                .map_err(|_| ())?
                                .filter(refreshable_session);
                            if policy && grant.browser_seed.is_none() {
                                return Err(());
                            }
                        }
                        let project = Some(grant);
                        Ok(VerifiedLogin {
                            did,
                            goals: None,
                            weekly: None,
                            weekly_setup: None,
                            project,
                            rhythms: None,
                            weekly_session: None,
                            rhythm_agent: None,
                        })
                    })
                }),
            })
        })
    }
}

pub(super) fn role_matches(grant: &ProjectGrant, browser: bool, setup: bool) -> bool {
    grant.setup == setup
        && (grant.role == Role::Human) == browser
        && (!setup || (browser && grant.is_owner()))
}

#[derive(Clone)]
struct Access(Option<ProjectGrant>);

#[async_trait::async_trait]
impl BoardAccess for Access {
    async fn access(
        &self,
        _: &str,
        board: &str,
        change: Option<Change>,
    ) -> Result<Value, BoardError> {
        self.0
            .as_ref()
            .ok_or(BoardError::Unauthorized)?
            .access(board, change)
            .await
    }
}

#[derive(Clone)]
struct Tools;

impl Tools {
    fn handler(grant: Option<ProjectGrant>) -> Mcp<Access> {
        Mcp {
            store: Access(grant),
            token: String::new(),
        }
    }
}

impl ServerHandler for Tools {
    fn get_info(&self) -> ServerConfig {
        Self::handler(None).get_info()
    }

    async fn list_tools(
        &self,
        params: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let mut result = Self::handler(None).list_tools(params, context).await?;
        result.tools.push(Tool::new(
            "accept_invitation",
            "Acknowledge a Projects Space invitation issued to your signed-in agent identity.",
            Arc::new(
                json!({
                    "type": "object",
                    "properties": {"invitation": {"type": "string", "maxLength": 512}},
                    "required": ["invitation"],
                    "additionalProperties": false
                })
                .as_object()
                .expect("tool schema is an object")
                .clone(),
            ),
        ));
        Ok(result)
    }

    async fn call_tool(
        &self,
        params: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let grant = context
            .extensions
            .get::<Parts>()
            .and_then(|parts| parts.extensions.get::<ProjectGrant>())
            .cloned();
        if params.name == "accept_invitation" {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct AcceptInvitation {
                invitation: String,
            }
            let args: AcceptInvitation =
                serde_json::from_value(Value::Object(params.arguments.unwrap_or_default()))
                    .map_err(|_| ErrorData::invalid_params("Invalid invitation arguments", None))?;
            return Ok(match grant {
                Some(grant) => match grant.accept_invitation(&args.invitation).await {
                    Ok(receipt) => CallToolResult::structured(receipt),
                    Err(error) => CallToolResult::error(vec![ContentBlock::text(
                        crate::project_board::message(error),
                    )]),
                },
                None => {
                    CallToolResult::error(vec![ContentBlock::text("Sign in as the invited agent.")])
                }
            }
            .into());
        }
        Self::handler(grant).call_tool(params, context).await
    }
}

pub(super) fn mcp_router(resource: &Url) -> Router {
    let host = resource[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
    let config = StreamableHttpServerConfig::default()
        .with_allowed_hosts([host])
        .enforce_origin_validation()
        .with_legacy_session_mode(false)
        .with_json_response(true);
    Router::new().route_service(
        MCP_PATH,
        StreamableHttpService::new(
            || Ok(Tools),
            Arc::new(NeverSessionManager::default()),
            config,
        ),
    )
}

const PAGE_POLICY: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

fn html(title: &str, body: String) -> Response {
    let title = goal_page::escape(title);
    let mut response = no_store(([(header::CONTENT_SECURITY_POLICY, PAGE_POLICY)],
        Html(format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{title} · Project Board</title><style>{}</style></head><body><main><header><a href="/">Project Board</a></header><section><h1>{title}</h1>{body}</section></main></body></html>"#, include_str!("../../web/project-auth.css")))).into_response());
    // Native form navigation needs a same-origin referrer policy in Chromium.
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("same-origin"),
    );
    response
}

pub(super) fn consent_page(
    title: &str,
    description: &str,
    account: &str,
    csrf: &str,
    button: &str,
    first_board: bool,
) -> Response {
    let first_board_field = if first_board {
        r#"<label>Name for a new board <input name="first_board_name" maxlength="120" placeholder="Projects"></label><p>If this Space is empty, Projects will create your first board. Existing boards keep their names.</p>"#
    } else {
        ""
    };
    html(
        title,
        format!(
            r#"<p>{description}</p>{account}<form action="/oauth/consent" method="post"><input type="hidden" name="csrf" value="{csrf}">{first_board_field}<div class="actions"><button name="decision" value="allow">{button}</button><button class="secondary" name="decision" value="deny">Cancel</button></div></form>"#
        ),
    )
}

async fn hosted_agent_prompt(State(broker): State<Arc<Broker>>) -> Response {
    (
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        include_str!("../../web/project-agent-prompt.txt")
            .replace(RESOURCE, broker.resource.as_str()),
    )
        .into_response()
}

async fn agent_setup_page(State(broker): State<Arc<Broker>>) -> Response {
    let resource = goal_page::escape(broker.resource.as_str());
    let script_nonce = nonce();
    let prompt = goal_page::escape(
        &include_str!("../../web/project-agent-prompt.txt")
            .trim()
            .replace(RESOURCE, broker.resource.as_str()),
    );
    let mut response = html(
        "Connect a coding agent",
        format!(
            r#"
        <ol><li>Add the Projects MCP server to your agent's connector using <code>{resource}</code>. Projects supports Claude, ChatGPT with CIMD, and the native Codex OAuth connector.</li>
        <li>Have the Space owner authorize the agent's own AT Protocol identity for this private Space and board. Agent onboarding is currently configured separately by the operator.</li>
        <li>Sign in through the connector as the agent and approve Projects access, then give the agent this prompt. In Codex, run <code>codex mcp login projects --oauth-client-registration cimd</code> after adding the server as projects.</li></ol>
        <label for="prompt">Coding agent prompt</label>
        <textarea id="prompt" readonly rows="12">{prompt}</textarea>
        <button id="copy" type="button" hidden>Copy prompt</button>
        <span id="copy-status" role="status"></span>
        <script nonce="{script_nonce}">
          const prompt = document.getElementById('prompt');
          const copy = document.getElementById('copy');
          const status = document.getElementById('copy-status');
          copy.hidden = false;
          copy.addEventListener('click', async () => {{
            try {{
              await navigator.clipboard.writeText(prompt.value);
              status.textContent = 'Prompt copied.';
            }} catch {{
              prompt.focus();
              prompt.select();
              status.textContent = 'Prompt selected. Copy it to your clipboard.';
            }}
          }});
        </script>"#
        ),
    );
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_str(&format!("{PAGE_POLICY}; script-src 'nonce-{script_nonce}'"))
            .expect("generated script nonce"),
    );
    response
}

pub(super) fn agent_account_page(request: &Authorize) -> Response {
    use super::goal_page::escape;
    let query = [
        ("response_type", request.response_type.as_str()),
        ("client_id", request.client_id.as_str()),
        ("redirect_uri", request.redirect_uri.as_str()),
        ("resource", request.resource.as_str()),
        ("scope", SCOPE),
        ("state", request.state.as_str()),
        ("code_challenge", request.code_challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    let hidden: String = query
        .into_iter()
        .chain(
            request
                .project_invitation
                .as_deref()
                .map(|locator| ("project_invitation", locator)),
        )
        .map(|(name, value)| {
            format!(
                "<input type=\"hidden\" name=\"{name}\" value=\"{}\">",
                escape(value)
            )
        })
        .collect();
    let invite = if request.project_invitation.is_none() {
        r#"<label>Space invitation (optional) <input name="project_invitation" maxlength="512"></label>"#
    } else {
        ""
    };
    let script_nonce = nonce();
    let mut response = html(
        "Sign in as your agent",
        format!(
            r#"<form id="agent-sign-in" method="get" action="/oauth/authorize">{hidden}<label>Agent handle or DID <input name="account" required maxlength="253" autocomplete="username"></label>{invite}<button>Continue to AT Protocol</button></form>
            <script nonce="{script_nonce}">
              const form = document.getElementById('agent-sign-in');
              const account = form.elements.account;
              const invitation = form.elements.project_invitation;
              if (invitation?.type === 'text') {{
                let loadedAccount;
                const identity = () => account.value.trim().toLowerCase();
                const key = name => 'projects-invitation:' + name;
                const restore = () => {{
                  const name = identity();
                  if (name === loadedAccount) return;
                  loadedAccount = name;
                  invitation.value = '';
                  try {{
                    if (name) invitation.value = localStorage.getItem(key(name)) ?? '';
                  }} catch {{}}
                }};
                account.addEventListener('input', restore);
                invitation.addEventListener('focus', restore);
                window.addEventListener('pageshow', restore);
                restore();
                form.addEventListener('submit', () => {{
                  try {{
                    restore();
                    const name = identity();
                    if (!name) return;
                    const value = invitation.value.trim();
                    if (value) localStorage.setItem(key(name), value);
                    else localStorage.removeItem(key(name));
                  }} catch {{}}
                }});
              }}
            </script>"#
        ),
    );
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_str(&format!("{PAGE_POLICY}; script-src 'nonce-{script_nonce}'"))
            .expect("generated script nonce"),
    );
    response
}

fn account_form(action: &str, button: &str) -> String {
    format!(
        "<form method=\"post\" action=\"{action}\"><label>AT Protocol handle or DID <input name=\"account\" required maxlength=\"253\" autocomplete=\"username\"></label><button>{button}</button></form>"
    )
}

async fn sign_in_page(State(broker): State<Arc<Broker>>, headers: HeaderMap) -> Response {
    if session(&broker, &headers).await.is_ok() {
        return no_store(axum::response::Redirect::to("/").into_response());
    }
    sign_in_form()
}

fn sign_in_form() -> Response {
    html(
        "Sign in to Projects",
        format!(
            "{}<p>First time? <a href=\"/auth/setup\">Set up your private Projects Space</a>.</p><p><a href=\"/auth/bootstrap\">Initialize the board</a> after signing in.</p>",
            account_form("/auth/human", "Continue to AT Protocol")
        ),
    )
}

async fn setup_page() -> Response {
    html(
        "Set up your private Space",
        format!(
            "<p>Authorize Projects to connect to your private Space. If it already exists, Projects verifies that it is private. Otherwise, Projects creates it with private access.</p>{}",
            account_form("/auth/setup", "Continue with private Space setup")
        ),
    )
}

async fn browser_metadata(State(broker): State<Arc<Broker>>) -> Response {
    broker
        .upstream
        .projects_browser_metadata()
        .map(json_response)
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

async fn personal_setup_metadata(State(broker): State<Arc<Broker>>) -> Response {
    personal_metadata(&broker, true)
}

async fn personal_board_metadata(State(broker): State<Arc<Broker>>) -> Response {
    personal_metadata(&broker, false)
}

fn personal_metadata(broker: &Broker, setup: bool) -> Response {
    broker
        .upstream
        .projects_personal_metadata(setup)
        .map(json_response)
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

async fn policy_metadata(State(broker): State<Arc<Broker>>) -> Response {
    broker
        .upstream
        .projects_policy_metadata()
        .map(json_response)
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

async fn members_metadata(State(broker): State<Arc<Broker>>) -> Response {
    broker
        .upstream
        .projects_members_metadata()
        .map(json_response)
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

async fn owned_members_metadata(
    State(broker): State<Arc<Broker>>,
    RoutePath((authority, key)): RoutePath<(String, String)>,
) -> Response {
    broker
        .upstream
        .projects_owned_members_metadata(&authority, &key)
        .map(json_response)
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

async fn authorize_members(State(broker): State<Arc<Broker>>, headers: HeaderMap) -> Response {
    if !same_origin(&broker, &headers) {
        return error(StatusCode::FORBIDDEN, "origin_mismatch");
    }
    let Ok(project) = session(&broker, &headers).await else {
        return error(StatusCode::UNAUTHORIZED, "access_denied");
    };
    if !project.is_owner() || project.actor != broker.operator {
        return error(StatusCode::FORBIDDEN, "access_denied");
    }
    start_browser(&broker, project.actor, MEMBERS_TARGET).await
}

async fn owned_agent_metadata(
    State(broker): State<Arc<Broker>>,
    RoutePath((authority, key)): RoutePath<(String, String)>,
) -> Response {
    broker
        .upstream
        .projects_owned_agent_metadata(&authority, &key)
        .map(json_response)
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

async fn owned_policy_metadata(
    State(broker): State<Arc<Broker>>,
    RoutePath((authority, key)): RoutePath<(String, String)>,
) -> Response {
    broker
        .upstream
        .projects_owned_policy_metadata(&authority, &key)
        .map(json_response)
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

async fn authorize_owned_members(
    State(broker): State<Arc<Broker>>,
    RoutePath(key): RoutePath<String>,
    headers: HeaderMap,
) -> Response {
    authorize_owned_space(&broker, &headers, &key, MEMBERS_TARGET).await
}

async fn authorize_owned_policy(
    State(broker): State<Arc<Broker>>,
    RoutePath(key): RoutePath<String>,
    headers: HeaderMap,
) -> Response {
    authorize_owned_space(&broker, &headers, &key, POLICY_TARGET).await
}

fn workspace_policy_enabled() -> bool {
    env::var("PROJECTS_POLICY_WORKER").as_deref() == Ok("1")
        && env::var_os("PROJECTS_POLICY_SESSION_KEY_PATH").is_some()
}

async fn authorize_owned_space(
    broker: &Broker,
    headers: &HeaderMap,
    key: &str,
    target: &str,
) -> Response {
    if !same_origin(broker, headers) || !workspace_policy_enabled() {
        return error(StatusCode::FORBIDDEN, "origin_mismatch");
    }
    let Ok(project) = session(broker, headers).await else {
        return error(StatusCode::UNAUTHORIZED, "access_denied");
    };
    let space = if target == POLICY_TARGET {
        project.workspace_policy_runtime(key)
    } else {
        project.owned_space_runtime(key)
    };
    let Ok(space) = space else {
        return error(StatusCode::FORBIDDEN, "access_denied");
    };
    start_authorization_with_space(
        broker,
        browser_request(project.actor, target, broker.resource.as_str()),
        None,
        Some(space),
    )
    .await
}

async fn authorize_policy(State(broker): State<Arc<Broker>>, headers: HeaderMap) -> Response {
    if !same_origin(&broker, &headers) || broker.upstream.projects_policy_slot().is_none() {
        return error(StatusCode::FORBIDDEN, "access_denied");
    }
    let Ok(project) = session(&broker, &headers).await else {
        return error(StatusCode::UNAUTHORIZED, "access_denied");
    };
    if !project.is_owner() || project.actor != broker.operator {
        return error(StatusCode::FORBIDDEN, "access_denied");
    }
    start_browser(&broker, project.actor, POLICY_TARGET).await
}

async fn remove_owned_policy(
    State(broker): State<Arc<Broker>>,
    RoutePath(key): RoutePath<String>,
    headers: HeaderMap,
) -> Response {
    if !same_origin(&broker, &headers) {
        return error(StatusCode::FORBIDDEN, "origin_mismatch");
    }
    let project = match session(&broker, &headers).await {
        Ok(project) => project,
        Err(error) => return web_result(Err(error)).into_response(),
    };
    let Ok(space) = project.workspace_policy_runtime(&key) else {
        return error(StatusCode::FORBIDDEN, "access_denied");
    };
    let Some(slot) = broker.upstream.projects_workspace_policy_slot(&space) else {
        return error(StatusCode::FORBIDDEN, "access_denied");
    };
    let _lock = slot.lock().await;
    let Ok(subject) = project.actor.parse() else {
        return error(StatusCode::FORBIDDEN, "access_denied");
    };
    match slot.subject().await {
        Ok(Some(owner)) if owner == subject => {
            if slot.remove().await.is_err() {
                return web_result(Err(BoardError::Storage)).into_response();
            }
        }
        Ok(None) => {}
        Ok(Some(_)) => return error(StatusCode::FORBIDDEN, "access_denied"),
        Err(_) => return web_result(Err(BoardError::Storage)).into_response(),
    }
    redirect(&format!("{}/?space={key}", broker.issuer), cookie("", 0))
}

async fn remove_policy(State(broker): State<Arc<Broker>>, headers: HeaderMap) -> Response {
    if !same_origin(&broker, &headers) {
        return error(StatusCode::FORBIDDEN, "origin_mismatch");
    }
    let Ok(project) = session(&broker, &headers).await else {
        return error(StatusCode::UNAUTHORIZED, "access_denied");
    };
    if !project.is_owner() || project.actor != broker.operator {
        return error(StatusCode::FORBIDDEN, "access_denied");
    }
    let Some(slot) = broker.upstream.projects_policy_slot() else {
        return error(StatusCode::NOT_FOUND, "not_found");
    };
    let _lock = slot.lock().await;
    if slot.prepare_policy_mutation().await.is_err() || slot.remove().await.is_err() {
        return web_result(Err(BoardError::Storage)).into_response();
    }
    redirect(&format!("{}/", broker.issuer), cookie("", 0))
}

pub(super) async fn complete_policy(
    broker: &Broker,
    login: VerifiedLogin,
    allow: bool,
) -> Response {
    if !allow {
        return cancel(broker);
    }
    let Some(project) = login.project.filter(|grant| {
        grant.is_owner() && (grant.actor == broker.operator || grant.selected_policy_slot.is_some())
    }) else {
        return error(StatusCode::FORBIDDEN, "access_denied");
    };
    let Some(slot) = project
        .selected_policy_slot
        .clone()
        .or_else(|| broker.upstream.projects_policy_slot())
    else {
        return error(StatusCode::FORBIDDEN, "access_denied");
    };
    let Ok(subject) = project.actor.parse() else {
        return error(StatusCode::FORBIDDEN, "access_denied");
    };
    let Some(seed) = project.browser_seed.clone() else {
        return error(StatusCode::FORBIDDEN, "access_denied");
    };
    let _lock = slot.lock().await;
    if slot.prepare_policy_mutation().await.is_err() {
        return web_result(Err(BoardError::Storage)).into_response();
    }
    if let Err(error) = project.verify_owner_policy().await {
        return web_result(Err(error)).into_response();
    }
    if slot.replace(seed, &subject).await.is_err() {
        return web_result(Err(BoardError::Storage)).into_response();
    }
    let location = if project.selected_policy_slot.is_some() {
        format!(
            "{}/?space={}",
            broker.issuer,
            project.workspace_key().expect("scoped workspace policy")
        )
    } else {
        format!("{}/", broker.issuer)
    };
    redirect(&location, cookie("", 0))
}

async fn setup_metadata(State(broker): State<Arc<Broker>>) -> Response {
    broker
        .upstream
        .setup_metadata()
        .map(json_response)
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignIn {
    account: String,
}

async fn sign_in(State(broker): State<Arc<Broker>>, headers: HeaderMap, body: Bytes) -> Response {
    begin_browser(&broker, &headers, &body, TARGET).await
}

async fn setup(State(broker): State<Arc<Broker>>, headers: HeaderMap, body: Bytes) -> Response {
    begin_browser(&broker, &headers, &body, SETUP_TARGET).await
}

async fn begin_browser(
    broker: &Broker,
    headers: &HeaderMap,
    body: &Bytes,
    target: &str,
) -> Response {
    if !same_origin(broker, headers) {
        return error(StatusCode::FORBIDDEN, "origin_mismatch");
    }
    let Some(account) = form::<SignIn>(headers, body)
        .map(|form| form.account.trim().to_owned())
        .filter(|account| !account.is_empty() && account.len() <= 253)
    else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    start_browser(broker, account, target).await
}

async fn start_browser(broker: &Broker, account: String, target: &str) -> Response {
    start_authorization(
        broker,
        browser_request(account, target, broker.resource.as_str()),
    )
    .await
}

fn browser_request(account: String, target: &str, resource: &str) -> Authorize {
    Authorize {
        response_type: String::new(),
        client_id: goal_page::BROWSER_CLIENT.into(),
        redirect_uri: String::new(),
        resource: resource.into(),
        scope: Some(SCOPE.into()),
        state: String::new(),
        code_challenge: String::new(),
        code_challenge_method: String::new(),
        account: Some(account),
        project_invitation: None,
        browser_goal: Some(target.into()),
    }
}

async fn new_space(State(broker): State<Arc<Broker>>, headers: HeaderMap, body: Bytes) -> Response {
    if !same_origin(&broker, &headers) {
        return error(StatusCode::FORBIDDEN, "origin_mismatch");
    }
    let Ok(project) = session(&broker, &headers).await else {
        return error(StatusCode::UNAUTHORIZED, "access_denied");
    };
    if !project.is_owner() {
        return error(StatusCode::FORBIDDEN, "access_denied");
    }
    let Some(input) = form::<NewSpace>(&headers, &body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let title = input.title.trim().to_owned();
    let icon = input.icon.filter(|icon| !icon.is_empty());
    if title.is_empty()
        || title.chars().count() > 120
        || title.chars().any(char::is_control)
        || icon.as_ref().is_some_and(|icon| {
            icon.chars().count() > 12
                || icon.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        })
    {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let id: String = rand::random::<[u8; 16]>()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let draft = SpaceDraft { id, title, icon };
    start_authorization_with_space(
        &broker,
        browser_request(project.actor, TARGET, broker.resource.as_str()),
        Some(draft),
        None,
    )
    .await
}

pub(super) async fn complete_space_creation(
    broker: &Broker,
    login: VerifiedLogin,
    draft: &SpaceDraft,
) -> Response {
    let Some(project) = login.project.as_ref() else {
        return error(StatusCode::FORBIDDEN, "access_denied");
    };
    let key = match project.create_owned_space(draft).await {
        Ok(key) => key,
        Err(error) => return web_result(Err(error)).into_response(),
    };
    let mut response = complete(broker, login, true, None).await;
    if response.status() == StatusCode::SEE_OTHER {
        response.headers_mut().insert(
            header::LOCATION,
            header::HeaderValue::from_str(&format!("{}/?space={key}", broker.issuer))
                .expect("generated Space key"),
        );
    }
    response
}

async fn spaces_metadata(State(broker): State<Arc<Broker>>) -> Response {
    owned_metadata(&broker, false)
}

async fn create_space_metadata(State(broker): State<Arc<Broker>>) -> Response {
    owned_metadata(&broker, true)
}

fn owned_metadata(broker: &Broker, create: bool) -> Response {
    broker
        .upstream
        .projects_spaces_metadata(create)
        .map(json_response)
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

pub(super) async fn finish_setup(broker: &Broker, login: VerifiedLogin, allow: bool) -> Response {
    if !allow {
        return cancel(broker);
    }
    let Some(project) = login.project.as_ref() else {
        return error(StatusCode::FORBIDDEN, "access_denied");
    };
    if let Err(error) = project.install_space().await {
        return web_result(Err(error)).into_response();
    }
    start_browser(broker, login.did, TARGET).await
}

async fn bootstrap_page(State(broker): State<Arc<Broker>>, headers: HeaderMap) -> Response {
    if !session(&broker, &headers)
        .await
        .is_ok_and(|project| project.is_owner())
    {
        return html("Initialize your board", "<p>Sign in as the Space owner before initializing your board.</p><p><a href=\"/auth/human\">Sign in</a> · <a href=\"/auth/setup\">Set up the private Space</a></p>".into());
    }
    html("Initialize your board", "<p>Start a new owner-only Projects board. Existing board content stays intact.</p><form method=\"post\" action=\"/auth/bootstrap\"><button name=\"confirm\" value=\"initialize\">Initialize empty private board</button></form><p><a href=\"/\">Back to Projects</a></p>".into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bootstrap {
    confirm: String,
}

async fn bootstrap(State(broker): State<Arc<Broker>>, headers: HeaderMap, body: Bytes) -> Response {
    if !same_origin(&broker, &headers) {
        return error(StatusCode::FORBIDDEN, "origin_mismatch");
    }
    if !form::<Bootstrap>(&headers, &body).is_some_and(|form| form.confirm == "initialize") {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let project = match session(&broker, &headers).await {
        Ok(project) if project.is_owner() => project,
        Ok(_) | Err(BoardError::Unauthorized) => {
            return error(StatusCode::FORBIDDEN, "access_denied");
        }
        Err(error) => return web_result(Err(error)).into_response(),
    };
    match project.bootstrap_catalog("Projects").await {
        Ok(()) => no_store(axum::response::Redirect::to("/").into_response()),
        Err(BoardError::Conflict) => (StatusCode::CONFLICT,
            html("Your board already exists", "<p>This Space already has Projects data. <a href=\"/\">Open the existing board</a>.</p>".into())).into_response(),
        Err(error) => web_result(Err(error)).into_response(),
    }
}

fn same_origin(broker: &Broker, headers: &HeaderMap) -> bool {
    let mut origin = headers.get_all(header::ORIGIN).iter();
    origin
        .next()
        .is_some_and(|value| value.as_bytes() == broker.issuer.as_bytes())
        && origin.next().is_none()
}

fn browser_cookie(token: &str, age: u64) -> String {
    format!("{COOKIE}={token}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={age}")
}

pub(super) fn cancel(broker: &Broker) -> Response {
    redirect(&format!("{}/", broker.issuer), cookie("", 0))
}

pub(super) async fn complete(
    broker: &Broker,
    login: VerifiedLogin,
    allow: bool,
    first_board_name: Option<&str>,
) -> Response {
    if !allow {
        return cancel(broker);
    }
    let Some(project) = login.project.as_ref().filter(|project| !project.setup) else {
        return error(StatusCode::FORBIDDEN, "access_denied");
    };
    if project.is_owner()
        && let Some(name) = first_board_name
    {
        let name = if name.trim().is_empty() {
            "Projects"
        } else {
            name
        };
        match project.bootstrap_catalog(name).await {
            Ok(()) | Err(BoardError::Conflict | BoardError::SpaceAbsent) => {}
            Err(error) => return web_result(Err(error)).into_response(),
        }
    }
    if let Some(browsers) = broker
        .upstream
        .projects_browser_sessions()
        .filter(|_| project.browser_seed.is_some())
    {
        let token = nonce();
        let slot = browsers.slot(&token).expect("generated browser token");
        let Ok(did) = project.actor.parse() else {
            return error(StatusCode::FORBIDDEN, "access_denied");
        };
        let Some(seed) = project.browser_seed.clone() else {
            return error(StatusCode::FORBIDDEN, "access_denied");
        };
        {
            let _lock = slot.lock().await;
            if slot.create(seed, &did).await.is_err() {
                return web_result(Err(BoardError::Storage)).into_response();
            }
        }
        let restored = broker.upstream.restore_projects_browser(slot.clone()).await;
        let activated = match restored {
            Ok(grant) => grant.activate_owner().await,
            Err(error) => Err(error),
        };
        if let Err(error) = activated
            && !(project.owned_spaces && error == BoardError::SpaceAbsent)
        {
            let _lock = slot.lock().await;
            let _ = slot.remove().await;
            return web_result(Err(error)).into_response();
        }
        return browser_redirect(broker, &token, slot.max_age());
    }
    if let Err(error) = project.activate_owner().await
        && !(project.owned_spaces && error == BoardError::SpaceAbsent)
    {
        if error == BoardError::SpaceAbsent {
            return html("Set up your private Space", "<p>Projects needs a private Space for this account.</p><p><a class=\"button\" href=\"/auth/setup\">Set up your private Space</a></p>".into());
        }
        return web_result(Err(error)).into_response();
    }
    let workspace_location = project
        .managed_workspace_key()
        .map(|key| format!("{}/?space={key}", broker.issuer));
    let mut store = broker.store.lock().await;
    store.prune();
    if store.grants.len() >= LIMIT {
        return sign_in_busy();
    }
    let token = nonce();
    store.grants.insert(
        fingerprint(&token),
        Grant {
            expires: Instant::now() + TOKEN_TTL,
            client: goal_page::BROWSER_CLIENT.into(),
            browser_goal: Some(TARGET.into()),
            connector_family: None,
            login,
        },
    );
    let mut response = browser_redirect(broker, &token, TOKEN_TTL.as_secs());
    if let Some(location) = workspace_location {
        response.headers_mut().insert(
            header::LOCATION,
            header::HeaderValue::from_str(&location).expect("validated workspace redirect"),
        );
    }
    response
}

fn browser_redirect(broker: &Broker, token: &str, age: u64) -> Response {
    let mut response = cancel(broker);
    response.headers_mut().append(
        header::SET_COOKIE,
        header::HeaderValue::from_str(&browser_cookie(token, age)).expect("generated cookie"),
    );
    response
}

async fn session(broker: &Broker, headers: &HeaderMap) -> Result<ProjectGrant, BoardError> {
    let token = cookie_value(headers, COOKIE).ok_or(BoardError::Unauthorized)?;
    {
        let mut store = broker.store.lock().await;
        store.prune();
        if let Some(grant) = store
            .grants
            .get(&fingerprint(token))
            .filter(|grant| {
                grant.client == goal_page::BROWSER_CLIENT
                    && grant.browser_goal.as_deref() == Some(TARGET)
            })
            .and_then(|grant| grant.login.project.clone())
        {
            return Ok(grant);
        }
    }
    let Some(slot) = broker
        .upstream
        .projects_browser_sessions()
        .and_then(|browsers| browsers.slot(token))
    else {
        return Err(BoardError::Unauthorized);
    };
    let grant = broker.upstream.restore_projects_browser(slot).await?;
    // An owner returning in a new process reestablishes the policy source.
    if let Err(error) = grant.activate_owner().await
        && !(grant.owned_spaces && error == BoardError::SpaceAbsent)
    {
        return Err(error);
    }
    Ok(grant)
}

async fn browser_access(
    broker: &Broker,
    headers: &HeaderMap,
    key: &str,
    change: Option<Change>,
) -> Response {
    let result = match session(broker, headers).await {
        Ok(grant) => {
            let mut result = grant.browser_access(key, change).await;
            if let Ok(view) = &mut result
                && view["eligible_agents"].is_array()
            {
                let workspace_slot = grant
                    .workspace_policy_runtime(key)
                    .ok()
                    .and_then(|space| broker.upstream.projects_workspace_policy_slot(&space));
                let owned = workspace_slot.is_some();
                if let Some(slot) = workspace_slot {
                    let _lock = slot.lock().await;
                    if slot.subject().await.is_ok_and(|subject| subject.is_some()) {
                        view["workspace_policy_remove_path"] =
                            json!(format!("/auth/policy/{key}/remove"));
                    }
                }
                view["can_authorize_member_management"] = json!(
                    owned
                        || (grant.is_owner()
                            && grant.actor == broker.operator
                            && !key.starts_with("workspace-"))
                );
                if owned {
                    view["workspace_policy_path"] = json!(format!("/auth/policy/{key}"));
                    if grant.managed_workspace_key().is_none() {
                        view["workspace_members_path"] = json!(format!("/auth/members/{key}"));
                    }
                }
            }
            if grant.actor == broker.operator
                && broker.upstream.projects_policy_slot().is_some()
                && let Ok(view) = &mut result
                && view["eligible_agents"].is_array()
                && !key.starts_with("workspace-")
            {
                view["can_authorize_policy"] = json!(true);
                if let Some(slot) = broker.upstream.projects_policy_slot() {
                    let _lock = slot.lock().await;
                    view["has_saved_policy"] =
                        json!(slot.subject().await.is_ok_and(|subject| subject.is_some()));
                }
            }
            result
        }
        Err(error) => Err(error),
    };
    web_result(result).into_response()
}

async fn boards(State(broker): State<Arc<Broker>>, headers: HeaderMap) -> Response {
    browser_access(&broker, &headers, "", None).await
}

async fn board(
    State(broker): State<Arc<Broker>>,
    RoutePath(key): RoutePath<String>,
    headers: HeaderMap,
) -> Response {
    browser_access(&broker, &headers, &key, None).await
}

async fn write(
    State(broker): State<Arc<Broker>>,
    RoutePath(key): RoutePath<String>,
    headers: HeaderMap,
    axum::Json(change): axum::Json<Change>,
) -> Response {
    if !same_origin(&broker, &headers) {
        return error(StatusCode::FORBIDDEN, "origin_mismatch");
    }
    browser_access(&broker, &headers, &key, Some(change)).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueInvitation {
    recipient: String,
}

async fn issue_invitation(
    State(broker): State<Arc<Broker>>,
    RoutePath(key): RoutePath<String>,
    headers: HeaderMap,
    axum::Json(invite): axum::Json<IssueInvitation>,
) -> Response {
    if !same_origin(&broker, &headers) {
        return error(StatusCode::FORBIDDEN, "origin_mismatch");
    }
    let result = match session(&broker, &headers).await {
        Ok(grant) => {
            let board = match grant.invitation_board(&key) {
                Ok(board) => board,
                Err(error) => return web_result(Err(error)).into_response(),
            };
            let recipient = invite.recipient.trim();
            if recipient.is_empty() || recipient.len() > 253 {
                return web_result(Err(BoardError::Invalid)).into_response();
            }
            match broker
                .upstream
                .resolve_projects_invitee(recipient.to_owned())
                .await
            {
                Ok(did) => grant.issue_invitation(board, &did).await,
                Err(()) => Err(BoardError::Invalid),
            }
        }
        Err(error) => Err(error),
    };
    web_result(result).into_response()
}

async fn sign_out(State(broker): State<Arc<Broker>>, headers: HeaderMap) -> Response {
    if !same_origin(&broker, &headers) {
        return error(StatusCode::FORBIDDEN, "origin_mismatch");
    }
    if let Some(token) = cookie_value(&headers, COOKIE) {
        if let Some(slot) = broker
            .upstream
            .projects_browser_sessions()
            .and_then(|browsers| browsers.slot(token))
        {
            let _lock = slot.lock().await;
            if slot.remove_browser().await.is_err() {
                return web_result(Err(BoardError::Storage)).into_response();
            }
        }
        broker.store.lock().await.grants.remove(&fingerprint(token));
    }
    no_store(
        (
            [(header::SET_COOKIE, browser_cookie("", 0))],
            StatusCode::NO_CONTENT,
        )
            .into_response(),
    )
}

pub(super) fn browser_router(broker: Arc<Broker>) -> Router {
    Router::new()
        .route("/", get(|| async { board_page(true) }))
        .route(
            "/projects-icon.png",
            get(crate::project_board::projects_icon),
        )
        .route("/auth/human", get(sign_in_page).post(sign_in))
        .route("/auth/setup", get(setup_page).post(setup))
        .route("/auth/bootstrap", get(bootstrap_page).post(bootstrap))
        .route(SETUP_METADATA, get(setup_metadata))
        .route(MEMBERS_METADATA, get(members_metadata))
        .route(
            "/oauth/atproto/projects-owned-members/{authority}/{key}",
            get(owned_members_metadata),
        )
        .route(POLICY_METADATA, get(policy_metadata))
        .route(
            "/oauth/atproto/projects-owned-policy/{authority}/{key}",
            get(owned_policy_metadata),
        )
        .route(
            "/oauth/atproto/projects-owned-agent/{authority}/{key}",
            get(owned_agent_metadata),
        )
        .route("/auth/policy/{key}", post(authorize_owned_policy))
        .route("/auth/policy/{key}/remove", post(remove_owned_policy))
        .route("/auth/policy", post(authorize_policy))
        .route("/auth/policy/remove", post(remove_policy))
        .route("/auth/members", post(authorize_members))
        .route("/auth/members/{key}", post(authorize_owned_members))
        .route("/auth/spaces", post(new_space))
        .route(SPACES_METADATA, get(spaces_metadata))
        .route(CREATE_SPACE_METADATA, get(create_space_metadata))
        .route(PERSONAL_SETUP_METADATA, get(personal_setup_metadata))
        .route(PERSONAL_METADATA, get(personal_board_metadata))
        .route(BROWSER_METADATA, get(browser_metadata))
        .route("/auth/agent", get(agent_setup_page))
        .route("/projects-agent-prompt.txt", get(hosted_agent_prompt))
        .route("/auth/signout", post(sign_out))
        .route("/boards", get(boards))
        .route("/boards/{board}", get(board).post(write))
        .route("/boards/{board}/invitations", post(issue_invitation))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(broker)
}

fn invited_workspace<T: atrium_xrpc::HttpClient + Clone + Send + Sync + 'static>(
    upstream: &pds::PdsLogin<T>,
    configured: &ProjectsSpace,
    locator: &str,
) -> Result<Arc<ProjectsSpace>, ()> {
    let address = ProjectGrant::invitation_address(locator).map_err(|_| ())?;
    let authority = address.space.space_did.as_str();
    let key = address.space.space_key.as_str();
    if ProjectsSpace::owned_uri(authority, key).map_err(|_| ())? != address.space {
        return Err(());
    }
    let pds = upstream.browser_pds_origin().ok_or(())?;
    let space = configured
        .sibling(authority, key, &pds, "Space owner".into())
        .map_err(|_| ())?;
    let (policy, slot) = workspace_policy(upstream.clone(), &space)?;
    install_policy_restore(&space, policy, slot).map_err(|_| ())?;
    Ok(space)
}

fn owned_agent_client<T: atrium_xrpc::HttpClient + Clone + Send + Sync + 'static>(
    upstream: pds::PdsLogin<T>,
    space: &atproto_space::SpaceUri,
) -> Result<pds::PdsLogin<T>, ()> {
    let path = format!(
        "/oauth/atproto/projects-owned-agent/{}/{}",
        space.space_did, space.space_key
    );
    upstream
        .with_projects_client(
            &path,
            "Projects invited agent",
            ProjectsSpace::agent_scope_for(space),
        )?
        .with_projects_browser(&path)
}

fn workspace_policy<T: atrium_xrpc::HttpClient + Clone + Send + Sync + 'static>(
    upstream: pds::PdsLogin<T>,
    space: &ProjectsSpace,
) -> Result<(pds::PdsLogin<T>, Slot), ()> {
    if !workspace_policy_enabled() {
        return Err(());
    }
    let pds = upstream.browser_pds_origin().ok_or(())?;
    let path = format!(
        "/oauth/atproto/projects-owned-policy/{}/{}",
        space.space.space_did, space.space.space_key,
    );
    let client = upstream
        .with_projects_client(&path, "Projects private Space policy", space.policy_scope())?
        .with_projects_browser(&path)?;
    let key = env::var_os("PROJECTS_POLICY_SESSION_KEY_PATH").ok_or(())?;
    let slot = open_policy_slot(
        space,
        &client.metadata(),
        endpoint(&pds).map_err(|_| ())?,
        key.into(),
        None,
        true,
    )
    .map_err(|_| ())?;
    Ok((client, slot))
}

fn open_policy_slot(
    space: &ProjectsSpace,
    metadata: &Value,
    pds: Url,
    key: PathBuf,
    directory: Option<PathBuf>,
    scoped: bool,
) -> Result<Slot, String> {
    let client_id = metadata["client_id"]
        .as_str()
        .ok_or("missing policy client ID")?;
    let scopes: Vec<String> = metadata["scope"]
        .as_str()
        .ok_or("missing policy scope")?
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    if scopes != ["atproto".to_owned(), space.policy_scope()] {
        return Err("Projects policy scope does not match the selected Space".into());
    }
    let policy = if let Some(directory) = directory {
        BrowserSessions::open(directory, key, pds, client_id, scopes)
    } else {
        BrowserSessions::open_worker_policy(key, pds, client_id, scopes)
    }
    .map_err(|error| format!("could not open Projects policy session storage: {error}"))?;
    Ok(policy.owner_policy_slot(&space.space.to_string(), scoped))
}

pub(super) fn install_policy_restore<T: atrium_xrpc::HttpClient + Clone + Send + Sync + 'static>(
    space: &ProjectsSpace,
    client: pds::PdsLogin<T>,
    slot: Slot,
) -> Result<(), String> {
    let subject = space
        .space
        .space_did
        .parse::<atrium_api::types::string::Did>()
        .map_err(|_| "invalid Projects authority DID")?;
    let stored = slot.clone();
    let call: Call = Arc::new(move |nsid, method, body| {
        let (client, slot, subject) = (client.clone(), stored.clone(), subject.clone());
        Box::pin(async move {
            let _lock = slot.lock().await;
            if slot
                .subject()
                .await
                .map_err(|_| BoardError::Storage)?
                .as_ref()
                != Some(&subject)
            {
                return Err(BoardError::OwnerRequired);
            }
            let session = client
                .restore_projects(slot.clone(), subject)
                .await
                .map_err(|_| BoardError::OwnerRequired)?;
            xrpc(&session, nsid, method, body).await
        })
    });
    // Siblings may already have the saved grant attached; it is the same slot.
    let _ = space
        .durable_policy
        .set(owner_policy_check(call, space.space.clone()));
    Ok(())
}

fn rehearsal_plc(resource: &Url, pds: &str, directory: &str) -> Result<Url, String> {
    if !resource.host_str().is_some_and(|host| {
        host.starts_with("projects-rehearsal.") && host.ends_with(".workers.dev")
    }) || endpoint(pds)?.as_str() != "https://pds-mcp-preview.crate.social/"
    {
        return Err(
            "private PLC requires the isolated Projects rehearsal origin and preview PDS".into(),
        );
    }
    let directory = endpoint(directory)?;
    if directory.path() != "/" {
        return Err("expected a bare HTTPS rehearsal PLC origin".into());
    }
    Ok(directory)
}

pub(crate) async fn run() -> Result<(), String> {
    if let Some(path) = env::var_os("PROJECTS_MCP_SESSION_KEY_PATH") {
        crate::backup_job::storage::encryption_key(Path::new(&path))
            .map_err(|error| format!("could not open Projects MCP session key: {error}"))?;
    }
    let setting = |name| {
        env::var(name)
            .ok()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| format!("set {name}"))
    };
    let resource = endpoint(&env::var("PROJECTS_RESOURCE").unwrap_or_else(|_| RESOURCE.into()))?;
    if resource.path() != MCP_PATH {
        return Err("Projects resource must use /mcp".into());
    }
    let issuer = resource.origin().ascii_serialization();
    let operator = setting("PROJECTS_AUTHORITY_DID")?;
    let pds = setting("PROJECTS_PDS")?;
    let key = setting("PROJECTS_SPACE_KEY")?;
    let roster: BTreeMap<String, Profile> = serde_json::from_str(&setting("PROJECTS_ROSTER")?)
        .map_err(|_| "invalid PROJECTS_ROSTER")?;
    let plc = env::var("PROJECTS_REHEARSAL_PLC")
        .ok()
        .map(|directory| rehearsal_plc(&resource, &pds, &directory))
        .transpose()?;
    let capability = env::var("PROJECTS_REHEARSAL_INGRESS").ok();
    if capability.is_some() && plc.is_none() {
        return Err(
            "Projects preview ingress requires the isolated rehearsal configuration".into(),
        );
    }
    let space = ProjectsSpace::new_with_plc(
        &operator,
        &key,
        &pds,
        roster,
        plc.clone(),
        capability.as_deref(),
    )?;
    let mut upstream =
        pds::PdsLogin::new_private(&issuer, &operator, &pds, &setting("PROJECTS_AT_JWK_PATH")?)?
            .with_projects_scope(space.agent_scope());
    if let Some(plc) = plc {
        upstream = upstream.with_projects_plc(plc, capability.as_deref())?;
    }
    let browser_directory = env::var_os("PROJECTS_BROWSER_SESSION_DIR");
    let browser_worker = env::var("PROJECTS_BROWSER_WORKER").as_deref() == Ok("1");
    if browser_worker && browser_directory.is_some() {
        return Err("choose only one Projects browser storage backend".into());
    }
    let browsers = if browser_worker || browser_directory.is_some() {
        let browser = upstream
            .clone()
            .with_projects_client(BROWSER_METADATA, "Projects", space.scope())
            .and_then(|client| client.with_projects_browser(BROWSER_METADATA))
            .map_err(|_| "could not configure Projects browser OAuth metadata")?
            .metadata();
        let key = PathBuf::from(setting("PROJECTS_BROWSER_SESSION_KEY_PATH")?);
        let pds = endpoint(&pds)?;
        let client_id = browser["client_id"]
            .as_str()
            .ok_or("missing browser client ID")?;
        let scopes = browser["scope"]
            .as_str()
            .ok_or("missing browser scope")?
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        Some(
            match browser_directory {
                Some(directory) => {
                    BrowserSessions::open(directory.into(), key, pds, client_id, scopes)
                }
                None => BrowserSessions::open_worker_browser(
                    key,
                    pds,
                    client_id,
                    scopes,
                    vec!["atproto".into(), spaces_scope(false)],
                ),
            }
            .map_err(|error| format!("could not open Projects browser session storage: {error}"))?,
        )
    } else {
        None
    };
    let policy_directory = env::var_os("PROJECTS_POLICY_SESSION_DIR");
    let policy_worker = env::var("PROJECTS_POLICY_WORKER").as_deref() == Ok("1");
    if policy_worker && policy_directory.is_some() {
        return Err("choose only one Projects policy storage backend".into());
    }
    let policy_slot = if policy_worker || policy_directory.is_some() {
        let client = upstream
            .clone()
            .with_projects_client(
                POLICY_METADATA,
                "Projects private Space policy",
                space.policy_scope(),
            )
            .and_then(|client| client.with_projects_browser(POLICY_METADATA))
            .map_err(|_| "could not configure Projects policy OAuth metadata")?;
        let key = PathBuf::from(setting("PROJECTS_POLICY_SESSION_KEY_PATH")?);
        let slot = open_policy_slot(
            &space,
            &client.metadata(),
            endpoint(&pds)?,
            key,
            policy_directory.map(PathBuf::from),
            false,
        )?;
        install_policy_restore(&space, client, slot.clone())?;
        Some(slot)
    } else {
        None
    };
    if workspace_policy_enabled() {
        let upstream = upstream.clone();
        space.set_saved_policy(Arc::new(move |space| {
            if let Ok((client, slot)) = workspace_policy(upstream.clone(), space) {
                let _ = install_policy_restore(space, client, slot);
            }
        }));
    }
    let broker = Arc::new(Broker {
        resource,
        issuer,
        operator,
        scope: SCOPE,
        goal_editing: false,
        goal_space_key: None,
        clients: HashMap::new(),
        upstream: Box::new(ProjectsUpstream {
            upstream,
            space,
            browsers,
            policy_slot,
        }),
        store: Default::default(),
        starts: tokio::sync::Semaphore::new(4),
    });
    let bind = env::var("PROJECTS_BIND").unwrap_or_else(|_| "127.0.0.1:8084".into());
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|error| error.to_string())?;
    axum::serve(listener, router(Catalog::default(), broker))
        .await
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rehearsal_plc_is_limited_to_preview_pds_and_worker() {
        let sample = endpoint("https://projects-rehearsal.fixture.workers.dev/mcp").unwrap();
        let prod = endpoint(RESOURCE).unwrap();
        let pds = "https://pds-mcp-preview.crate.social";
        let plc = "https://projects-plc.fixture.workers.dev";
        assert_eq!(
            rehearsal_plc(&sample, pds, plc).unwrap().as_str(),
            "https://projects-plc.fixture.workers.dev/"
        );
        assert!(rehearsal_plc(&prod, pds, plc).is_err());
        assert!(rehearsal_plc(&sample, "https://pds.crate.social", plc).is_err());
        assert!(rehearsal_plc(&sample, pds, "http://projects-plc.example").is_err());
        assert!(rehearsal_plc(&sample, pds, "https://projects-plc.example/path").is_err());
    }

    #[tokio::test]
    async fn native_projects_forms_keep_same_origin_post_provenance() {
        for response in [
            sign_in_form(),
            setup_page().await,
            consent_page("Consent", "Description", "", "csrf", "Allow", true),
        ] {
            assert_eq!(response.headers()[header::REFERRER_POLICY], "same-origin");
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert!(
                response.headers()[header::CONTENT_SECURITY_POLICY]
                    .to_str()
                    .unwrap()
                    .contains("form-action 'self'")
            );
        }
    }
}
