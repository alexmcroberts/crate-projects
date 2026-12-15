use std::{
    collections::{BTreeMap, BTreeSet},
    hash::{DefaultHasher, Hash, Hasher},
};

use atproto_space::{RecordUri, SpaceUri};
use atrium_xrpc::{InputDataOrBytes, OutputDataOrBytes, XrpcClient, XrpcRequest};
use axum::http::Method;
use crate_projects::projects_invitation::{
    ACCEPTANCE_COLLECTION, INVITATION_COLLECTION, owner_invitation, verify_invitation,
};
use crate_projects::shared_sync::SharedSync;
use serde::Serialize;

use super::*;
use crate::project_board::store::{
    Board, Change, Error as BoardError, Member, Role, State as BoardState,
};

pub(super) const SPACE_TYPE: &str = "social.crate.projects.boardSpace";
pub(super) const COLLECTION: &str = "social.crate.projects.event";
const INVITATION_REQUEST_PREFIX: &str = "invite-";
pub(super) type Call = Arc<
    dyn Fn(
            &'static str,
            Method,
            Value,
        ) -> Pin<Box<dyn Future<Output = Result<Value, BoardError>> + Send>>
        + Send
        + Sync,
>;

pub(super) type PolicyCheck =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<(), BoardError>> + Send>> + Send + Sync>;

pub(super) struct ProjectsSpace {
    pub(super) space: SpaceUri,
    pub(super) roster: BTreeMap<String, Profile>,
    sync: SharedSync,
    pds: String,
    pub(super) plc: Option<Url>,
    #[cfg(test)]
    pub(super) fixture_records: std::sync::Mutex<Option<Vec<crate_projects::shared::SharedRecord>>>,
    owner_policy: tokio::sync::Mutex<Option<(Instant, PolicyCheck)>>,
    pub(super) durable_policy: std::sync::OnceLock<PolicyCheck>,
    saved_policy: Arc<std::sync::OnceLock<SavedPolicy>>,
}

/// Reattaches an owner's saved policy grant to a personal Space rebuilt after a restart.
pub(super) type SavedPolicy = Arc<dyn Fn(&ProjectsSpace) + Send + Sync>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Profile {
    pub(super) label: String,
    pub(super) role: Role,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    board: String,
    change: Change,
    at: String,
}

#[derive(Clone)]
pub(super) struct ProjectGrant {
    space: Arc<ProjectsSpace>,
    pub(super) actor: String,
    pub(super) role: Role,
    pub(super) setup: bool,
    pub(super) manage_members: bool,
    pub(super) owned_spaces: bool,
    pub(super) call: Call,
    pub(super) selected_policy_slot: Option<super::projects_sessions::Slot>,
    pub(super) connector_seed: Option<atrium_oauth::store::session::Session>,
    pub(super) browser_seed: Option<atrium_oauth::store::session::Session>,
}

impl ProjectsSpace {
    #[cfg(test)]
    pub(super) fn new(
        authority: &str,
        key: &str,
        pds: &str,
        roster: BTreeMap<String, Profile>,
    ) -> Result<Arc<Self>, String> {
        Self::new_with_plc(authority, key, pds, roster, None, None)
    }

    pub(super) fn new_with_plc(
        authority: &str,
        key: &str,
        pds: &str,
        roster: BTreeMap<String, Profile>,
        plc: Option<Url>,
        capability: Option<&str>,
    ) -> Result<Arc<Self>, String> {
        let mut sync = SharedSync::new(pds, pds, &[])?;
        if let Some(directory) = &plc {
            sync = sync.with_plc_directory(directory.as_str())?;
        }
        if let Some(capability) = capability {
            sync = sync.with_projects_snapshot_ingress(capability)?;
        }
        Self::new_with_transport(authority, key, pds, roster, plc, sync, Default::default())
    }

    fn new_with_transport(
        authority: &str,
        key: &str,
        pds: &str,
        roster: BTreeMap<String, Profile>,
        plc: Option<Url>,
        sync: SharedSync,
        saved_policy: Arc<std::sync::OnceLock<SavedPolicy>>,
    ) -> Result<Arc<Self>, String> {
        let space = SpaceUri::parse(&format!("at:space/{authority}/{SPACE_TYPE}/{key}"))
            .map_err(|_| "invalid Projects Space URI")?;
        if !(1..=16).contains(&roster.len())
            || roster
                .get(authority)
                .is_none_or(|profile| profile.role != Role::Human)
            || roster.iter().any(|(did, profile)| {
                let valid = did.strip_prefix("did:plc:").is_some_and(|value| {
                    value.len() == 24
                        && value
                            .bytes()
                            .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
                });
                !valid || profile.label.trim().is_empty() || profile.label.len() > 120
            })
        {
            return Err("Projects requires a fixed roster of verified PLC DIDs including the human Space authority".into());
        }
        Ok(Arc::new(Self {
            space,
            roster,
            sync,
            plc,
            pds: pds.into(),
            #[cfg(test)]
            fixture_records: Default::default(),
            owner_policy: Default::default(),
            durable_policy: Default::default(),
            saved_policy,
        }))
    }

    pub(super) fn set_saved_policy(&self, restore: SavedPolicy) {
        let _ = self.saved_policy.set(restore);
    }

    pub(super) fn sibling(
        &self,
        authority: &str,
        key: &str,
        pds: &str,
        label: String,
    ) -> Result<Arc<Self>, String> {
        if super::endpoint(pds)? != super::endpoint(&self.pds)? {
            return Err("Projects Space must use the configured PDS".into());
        }
        Self::new_with_transport(
            authority,
            key,
            pds,
            BTreeMap::from([(
                authority.to_owned(),
                Profile {
                    label,
                    role: Role::Human,
                },
            )]),
            self.plc.clone(),
            self.sync.clone().without_projects_snapshot_ingress(),
            self.saved_policy.clone(),
        )
        .inspect(|space| {
            if key.starts_with(ProjectGrant::OWNED_PREFIX)
                && let Some(restore) = self.saved_policy.get()
            {
                restore(space);
            }
        })
    }

    // Owned Space grants are reconstructed for each request. Serialize their
    // revision checks and writes by Space URI, even across separate grants.
    fn transaction(&self) -> &'static tokio::sync::Mutex<()> {
        const STRIPES: usize = 64;
        static LOCKS: [tokio::sync::Mutex<()>; STRIPES] =
            [const { tokio::sync::Mutex::const_new(()) }; STRIPES];
        let mut hash = DefaultHasher::new();
        self.space.to_string().hash(&mut hash);
        &LOCKS[(hash.finish() % STRIPES as u64) as usize]
    }

    pub(super) fn personal_scope(&self, setup: bool) -> String {
        let key = &self.space.space_key;
        if setup {
            format!("space:{SPACE_TYPE}?authority=self&skey={key}&action=read_self&manage=create")
        } else {
            format!(
                "space:{SPACE_TYPE}?authority=self&skey={key}&action=read&action=read_self&action=create&collection={COLLECTION}"
            )
        }
    }

    pub(super) fn scope(&self) -> String {
        format!(
            "space:{SPACE_TYPE}?authority={}&skey={}&action=read&action=read_self&action=create&collection={COLLECTION}",
            self.space.space_did, self.space.space_key
        )
    }

    pub(super) fn agent_scope(&self) -> String {
        Self::agent_scope_for(&self.space)
    }

    pub(super) fn agent_scope_for(space: &SpaceUri) -> String {
        format!(
            "space:{SPACE_TYPE}?authority={}&skey={}&action=read&action=read_self&action=create&collection={COLLECTION}&collection={ACCEPTANCE_COLLECTION}",
            space.space_did, space.space_key
        )
    }

    pub(super) fn members_scope(&self) -> String {
        Self::members_scope_for(&self.space)
    }

    pub(super) fn members_scope_for(space: &SpaceUri) -> String {
        format!(
            "space:{SPACE_TYPE}?authority={}&skey={}&action=read&action=read_self&action=create&collection={COLLECTION}&collection={INVITATION_COLLECTION}&manage=update",
            space.space_did, space.space_key
        )
    }

    pub(super) fn owned_uri(authority: &str, key: &str) -> Result<SpaceUri, BoardError> {
        if pds::plc_did(authority).is_err()
            || !key.starts_with(ProjectGrant::OWNED_PREFIX)
            || !key_is_safe(key)
        {
            return Err(BoardError::Invalid);
        }
        SpaceUri::parse(&format!("at:space/{authority}/{SPACE_TYPE}/{key}"))
            .map_err(|_| BoardError::Invalid)
    }

    pub(super) fn policy_scope(&self) -> String {
        Self::policy_scope_for(&self.space)
    }

    pub(super) fn policy_scope_for(space: &SpaceUri) -> String {
        format!(
            "space:{SPACE_TYPE}?authority={}&skey={}&action=read_self",
            space.space_did, space.space_key
        )
    }

    pub(super) fn setup_scope(&self) -> String {
        format!("{}&manage=create", self.policy_scope())
    }

    pub(super) async fn bind(
        self: &Arc<Self>,
        actor: String,
        setup: bool,
        allow_invitee: bool,
        pds: impl XrpcClient + Sync + 'static,
    ) -> Result<ProjectGrant, ()> {
        let session = Arc::new(pds);
        let call = Arc::new(move |nsid, method, value| {
            let session = session.clone();
            Box::pin(async move { xrpc(session.as_ref(), nsid, method, value).await })
                as Pin<Box<dyn Future<Output = Result<Value, BoardError>> + Send>>
        });
        if self.roster.contains_key(&actor) {
            return self.bind_call(actor, setup, call);
        }
        if !allow_invitee || setup || pds::plc_did(&actor).is_err() {
            return Err(());
        }
        let grant = self.grant(actor, Role::Agent, false, call);
        grant.check_invitee_login().await.map_err(|_| ())?;
        Ok(grant)
    }

    pub(super) fn bind_call(
        self: &Arc<Self>,
        actor: String,
        setup: bool,
        call: Call,
    ) -> Result<ProjectGrant, ()> {
        let role = self.roster.get(&actor).ok_or(())?.role;
        Ok(self.grant(actor, role, setup, call))
    }

    fn grant(self: &Arc<Self>, actor: String, role: Role, setup: bool, call: Call) -> ProjectGrant {
        ProjectGrant {
            space: self.clone(),
            actor,
            role,
            setup,
            call,
            selected_policy_slot: None,
            connector_seed: None,
            browser_seed: None,
            manage_members: false,
            owned_spaces: false,
        }
    }

    fn members(
        &self,
        rows: &[crate_projects::shared::SharedRecord],
    ) -> Result<Vec<Member>, BoardError> {
        let mut members: BTreeMap<_, _> = self
            .roster
            .iter()
            .map(|(did, profile)| {
                (
                    did.clone(),
                    Member {
                        did: did.clone(),
                        label: profile.label.clone(),
                        role: profile.role,
                        token: did.clone(),
                    },
                )
            })
            .collect();
        // A signed owner-authored board addition is historical roster evidence.
        // Live access for an unconfigured agent separately requires an invitation.
        let owner_additions = rows
            .iter()
            .filter(|row| {
                row.repo == self.space.space_did
                    && row.collection == COLLECTION
                    && row.verified_cid.is_some()
                    && row.value["$type"] == COLLECTION
            })
            .filter_map(|row| {
                let event: Event = serde_json::from_value(row.value["event"].clone()).ok()?;
                if row.rkey != format!("{}-{}", event.board, event.change.revision) {
                    return None;
                }
                event.change.agent_to_add().map(str::to_owned)
            });
        for did in owner_additions {
            if pds::plc_did(&did).is_err() {
                continue;
            }
            members.entry(did.clone()).or_insert_with(|| Member {
                did: did.clone(),
                label: did.clone(),
                role: Role::Agent,
                token: did,
            });
        }
        if members.len() > 16 {
            return Err(BoardError::Storage);
        }
        Ok(members.into_values().collect())
    }
}

impl ProjectGrant {
    pub(super) fn is_owner(&self) -> bool {
        self.role == Role::Human && self.actor == self.space.space.space_did
    }

    const OWNED_PREFIX: &str = "workspace-";

    pub(super) fn owned_space_runtime(&self, key: &str) -> Result<Arc<ProjectsSpace>, BoardError> {
        if !self.owned_spaces
            || !self.is_owner()
            || ProjectsSpace::owned_uri(&self.actor, key).is_err()
        {
            return Err(BoardError::Forbidden);
        }
        let profile = self
            .space
            .roster
            .get(&self.actor)
            .ok_or(BoardError::Forbidden)?;
        self.space
            .sibling(&self.actor, key, &self.space.pds, profile.label.clone())
            .map_err(|_| BoardError::Invalid)
    }

    fn owned_space(&self, key: &str) -> Result<Self, BoardError> {
        self.owned_space_runtime(key)?
            .bind_call(self.actor.clone(), false, self.call.clone())
            .map_err(|_| BoardError::Forbidden)
    }

    pub(super) async fn create_owned_space(
        &self,
        draft: &super::projects::SpaceDraft,
    ) -> Result<String, BoardError> {
        let key = format!("{}{}", Self::OWNED_PREFIX, draft.id);
        let mut grant = self.owned_space(&key)?;
        grant.setup = true;
        grant.install_space().await?;
        let uri = grant.space.space.to_string();
        let record = catalog_record(&self.actor, &draft.title, draft.icon.as_deref());
        match grant.create_event(&uri, "catalog", record).await {
            Ok(()) | Err(BoardError::Conflict) => Ok(key),
            Err(error) => Err(error),
        }
    }

    pub(super) fn workspace_policy_runtime(
        &self,
        key: &str,
    ) -> Result<Arc<ProjectsSpace>, BoardError> {
        if self.managed_workspace_key() == Some(key) {
            return Ok(self.space.clone());
        }
        self.owned_space_runtime(key)
    }

    pub(super) fn workspace_key(&self) -> Option<&str> {
        let key = self.space.space.space_key.as_str();
        key.starts_with(Self::OWNED_PREFIX).then_some(key)
    }

    pub(super) fn managed_workspace_key(&self) -> Option<&str> {
        (self.is_owner() && self.manage_members)
            .then(|| self.workspace_key())
            .flatten()
    }

    pub(super) async fn browser_access(
        &self,
        board: &str,
        change: Option<Change>,
    ) -> Result<Value, BoardError> {
        if let Some(key) = self.managed_workspace_key() {
            if board == key {
                return self.access("crate", change).await;
            }
            if !board.is_empty() || change.is_some() {
                return Err(BoardError::Forbidden);
            }
            let mut listing = self.access("", None).await?;
            let boards = listing["boards"]
                .as_array_mut()
                .ok_or(BoardError::Storage)?;
            boards.retain(|board| board["id"] == "crate");
            for board in boards {
                board["id"] = json!(key);
            }
            return Ok(listing);
        }
        if !self.owned_spaces || !self.is_owner() {
            return self.access(board, change).await;
        }
        if board.starts_with(Self::OWNED_PREFIX) {
            let grant = self.owned_space(board)?;
            grant.activate_owner().await?;
            return grant.access("crate", change).await;
        }
        if !board.is_empty() {
            return self.access(board, change).await;
        }
        let mut listing = match self.access("", None).await {
            Ok(listing) => listing,
            Err(
                BoardError::SpaceAbsent | BoardError::OwnerRequired | BoardError::CatalogRequired,
            ) => json!({"boards": [], "viewer": self.actor}),
            Err(error) => return Err(error),
        };
        listing["can_create_space"] = json!(true);
        let mut cursor = None;
        let mut seen = BTreeSet::new();
        let boards = listing["boards"]
            .as_array_mut()
            .ok_or(BoardError::Storage)?;
        for page_index in 0..10 {
            let mut query = json!({"spaceType": SPACE_TYPE, "spaceDid": self.actor, "limit": 100});
            if let Some(cursor) = cursor {
                query["cursor"] = Value::String(cursor);
            }
            let page = match (self.call)("com.atproto.space.listSpaces", Method::GET, query).await {
                Ok(page) => page,
                Err(BoardError::Missing) if page_index == 0 && !boards.is_empty() => {
                    listing["can_create_space"] = json!(false);
                    return Ok(listing);
                }
                Err(error) => return Err(error),
            };
            for entry in page["spaces"].as_array().ok_or(BoardError::Storage)? {
                let Some(uri) = entry["space"]
                    .as_str()
                    .and_then(|uri| SpaceUri::parse(uri).ok())
                else {
                    continue;
                };
                let key = uri.space_key.to_string();
                if uri.space_did != self.actor || !key.starts_with(Self::OWNED_PREFIX) {
                    continue;
                }
                let grant = self.owned_space(&key)?;
                if uri.to_string() != grant.space.space.to_string() {
                    continue;
                }
                match verify_policy(&self.call, &uri).await {
                    Ok(()) => {}
                    Err(BoardError::Forbidden | BoardError::SpaceAbsent) => continue,
                    Err(error) => return Err(error),
                }
                match (self.call)("com.atproto.space.getRecord", Method::GET, json!({
                    "space": uri.to_string(), "repo": self.actor, "collection": COLLECTION, "rkey": "catalog",
                })).await {
                    Ok(record) => {
                        if record["value"]["$type"] == COLLECTION
                            && let Some(title) = record["value"]["catalog"]["crate"]["title"].as_str()
                        {
                            boards.push(json!({"id": key, "title": title, "icon": record["value"]["catalog"]["crate"]["icon"]}));
                        }
                    }
                    Err(BoardError::Missing | BoardError::SpaceAbsent) => {}
                    Err(error) => return Err(error),
                }
            }
            match page["cursor"].as_str() {
                None => return Ok(listing),
                Some(next) if seen.insert(next.to_owned()) => cursor = Some(next.to_owned()),
                Some(_) => return Err(BoardError::Storage),
            }
        }
        Err(BoardError::Storage)
    }

    pub(super) async fn install_space(&self) -> Result<(), BoardError> {
        if !self.setup || !self.is_owner() {
            return Err(BoardError::Forbidden);
        }
        tokio::time::timeout(Duration::from_secs(25), async {
            let _transaction = self.space.transaction().lock().await;
            let space = &self.space.space;
            match verify_policy(&self.call, space).await {
                Ok(()) => return Ok(()),
                Err(BoardError::SpaceAbsent) => {}
                Err(error) => return Err(error),
            }
            let result = (self.call)(
                "com.atproto.space.createSpace",
                Method::POST,
                json!({
                    "spaceType": SPACE_TYPE, "skey": space.space_key.to_string(),
                    "policy": {"$type":"com.atproto.memberspace.policy","publicRead":false,
                        "publicWrite":false,"publishPolicy":false,"publishMembers":false}
                }),
            )
            .await;
            match result {
                Ok(value) if value["space"] == space.to_string() => {}
                Ok(_) => return Err(BoardError::Forbidden),
                Err(BoardError::Conflict) => {}
                Err(error) => return Err(error),
            }
            verify_policy(&self.call, space).await
        })
        .await
        .map_err(|_| BoardError::Storage)?
    }

    pub(super) async fn bootstrap_catalog(&self, title: &str) -> Result<(), BoardError> {
        if self.setup || !self.is_owner() {
            return Err(BoardError::Forbidden);
        }
        let title = title.trim();
        if title.is_empty() || title.chars().count() > 120 || title.chars().any(char::is_control) {
            return Err(BoardError::Invalid);
        }
        tokio::time::timeout(Duration::from_secs(25), async {
            let _transaction = self.space.transaction().lock().await;
            let space = &self.space.space;
            verify_policy(&self.call, space).await?;
            let token = self.delegation().await?;
            let rows = self.records(&token).await?;
            if rows.iter().any(|row| row.collection == COLLECTION) {
                return Err(BoardError::Conflict);
            }
            let uri = space.to_string();
            let record = catalog_record(&self.actor, title, None);
            self.create_event(&uri, "catalog", record).await?;
            Ok(())
        })
        .await
        .map_err(|_| BoardError::Storage)?
    }

    pub(super) async fn check_login(&self) -> Result<(), BoardError> {
        tokio::time::timeout(Duration::from_secs(15), async {
            let token = self.delegation().await?;
            #[cfg(test)]
            if self.space.fixture_records.lock().unwrap().is_some() {
                return Ok(());
            }
            self.space
                .sync
                .check_projects_access(&self.space.space, &token)
                .await
                .map_err(space_error)
        })
        .await
        .map_err(|_| BoardError::Storage)?
    }

    async fn delegation(&self) -> Result<String, BoardError> {
        let response = (self.call)(
            "com.atproto.space.getDelegationToken",
            Method::GET,
            json!({"space": self.space.space.to_string()}),
        )
        .await?;
        response["token"]
            .as_str()
            .filter(|token| !token.is_empty() && token.len() <= 8192)
            .map(str::to_owned)
            .ok_or(BoardError::Forbidden)
    }

    pub(super) async fn verify_owner_policy(&self) -> Result<(), BoardError> {
        if self.setup || !self.is_owner() {
            return Err(BoardError::Forbidden);
        }
        verify_policy(&self.call, &self.space.space).await
    }

    pub(super) async fn activate_owner(&self) -> Result<(), BoardError> {
        if self.setup {
            return Err(BoardError::Forbidden);
        }
        if self.is_owner() {
            let mut check = owner_policy_check(self.call.clone(), self.space.space.clone());
            if let Err(error) = check().await {
                // Fall back to the saved grant so agents keep working.
                let Some(saved) = self.space.durable_policy.get().cloned() else {
                    return Err(error);
                };
                if saved().await.is_err() {
                    return Err(error);
                }
                check = saved;
            }
            *self.space.owner_policy.lock().await =
                Some((Instant::now() + Duration::from_secs(1800), check));
        }
        Ok(())
    }

    pub(super) async fn access(
        &self,
        board: &str,
        change: Option<Change>,
    ) -> Result<Value, BoardError> {
        if change
            .as_ref()
            .and_then(|change| change.request_id.as_deref())
            .is_some_and(|id| id.starts_with(INVITATION_REQUEST_PREFIX))
        {
            return Err(BoardError::Invalid);
        }
        if self.setup {
            return Err(BoardError::Forbidden);
        }
        tokio::time::timeout(Duration::from_secs(25), self.access_inner(board, change))
            .await
            .map_err(|_| BoardError::Storage)?
    }

    async fn access_inner(&self, board: &str, change: Option<Change>) -> Result<Value, BoardError> {
        let _transaction = self.space.transaction().lock().await;
        let rows = self.checked_records().await?;
        if self.space.roster.contains_key(&self.actor) {
            return self.access_records(board, change, rows).await;
        }
        let accepted: BTreeSet<_> = rows
            .iter()
            .filter_map(|row| owner_invitation(&self.space.space, row))
            .filter(|invite| {
                invite.recipient() == self.actor
                    && rows.iter().any(|row| invite.matches_acceptance(row))
            })
            .map(|invite| invite.board)
            .collect();
        if !board.is_empty() && !accepted.contains(board) {
            return Err(BoardError::Forbidden);
        }
        let mut result = self.access_records(board, change, rows).await?;
        if board.is_empty() {
            result["boards"]
                .as_array_mut()
                .ok_or(BoardError::Storage)?
                .retain(|entry| entry["id"].as_str().is_some_and(|id| accepted.contains(id)));
        }
        Ok(result)
    }

    async fn check_invitee_login(&self) -> Result<(), BoardError> {
        tokio::time::timeout(Duration::from_secs(25), async {
            let _lock = self.space.transaction().lock().await;
            let rows = self.checked_records().await?;
            let invited: BTreeSet<_> = rows
                .iter()
                .filter_map(|row| owner_invitation(&self.space.space, row))
                .filter(|invite| invite.recipient() == self.actor)
                .map(|invite| invite.board)
                .collect();
            if invited.is_empty() {
                return Err(BoardError::Forbidden);
            }
            let board_access = self.access_records("", None, rows).await?;
            if !board_access["boards"].as_array().is_some_and(|boards| {
                boards
                    .iter()
                    .any(|entry| entry["id"].as_str().is_some_and(|id| invited.contains(id)))
            }) {
                return Err(BoardError::Forbidden);
            }
            Ok(())
        })
        .await
        .map_err(|_| BoardError::Storage)?
    }

    async fn checked_records(
        &self,
    ) -> Result<Vec<crate_projects::shared::SharedRecord>, BoardError> {
        let owner = self
            .space
            .owner_policy
            .lock()
            .await
            .as_ref()
            .filter(|(expires, _)| *expires > Instant::now())
            .map(|(_, call)| call.clone())
            .or_else(|| self.space.durable_policy.get().cloned())
            .ok_or(BoardError::OwnerRequired)?;
        owner().await?;
        let token = self.delegation().await?;
        self.records(&token).await
    }

    pub(super) fn invitation_address(locator: &str) -> Result<RecordUri, BoardError> {
        if locator.len() > 512 {
            return Err(BoardError::Forbidden);
        }
        let address = RecordUri::parse(locator).map_err(|_| BoardError::Invalid)?;
        if address.author_did != address.space.space_did
            || address.collection != INVITATION_COLLECTION
        {
            return Err(BoardError::Forbidden);
        }
        Ok(address)
    }

    pub(super) async fn verify_selected_invitation(&self, locator: &str) -> Result<(), BoardError> {
        let address = Self::invitation_address(locator)?;
        if self.role != Role::Agent || address.space != self.space.space {
            return Err(BoardError::Forbidden);
        }
        tokio::time::timeout(Duration::from_secs(25), async {
            let rows = self.checked_records().await?;
            let invitation = rows
                .iter()
                .find_map(|row| verify_invitation(&self.space.space, locator, &self.actor, row))
                .ok_or(BoardError::Forbidden)?;
            self.access_records(&invitation.board, None, rows).await?;
            Ok(())
        })
        .await
        .map_err(|_| BoardError::Storage)?
    }

    pub(super) async fn accept_invitation(&self, locator: &str) -> Result<Value, BoardError> {
        if self.setup || self.role != Role::Agent {
            return Err(BoardError::Forbidden);
        }
        let address = Self::invitation_address(locator)?;
        if address.space != self.space.space {
            return Err(BoardError::Forbidden);
        }
        tokio::time::timeout(Duration::from_secs(25), async {
            let _transaction = self.space.transaction().lock().await;
            let rows = self.checked_records().await?;
            let find_invitation = |rows: &[crate_projects::shared::SharedRecord]| {
                rows.iter()
                    .find_map(|row| verify_invitation(&self.space.space, locator, &self.actor, row))
                    .ok_or(BoardError::Forbidden)
            };
            let invitation = find_invitation(&rows)?;
            let already_accepted = rows.iter().any(|row| invitation.matches_acceptance(row));
            self.access_records(&invitation.board, None, rows).await?;
            if !already_accepted {
                let at = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now())
                    .to_rfc3339();
                let created = self
                    .create_record(
                        &address.space.to_string(),
                        ACCEPTANCE_COLLECTION,
                        &address.rkey,
                        invitation.acceptance_record(&at),
                    )
                    .await;
                match created {
                    Ok(()) => {}
                    Err(BoardError::Conflict) => {
                        // Another writer may have committed while our snapshot was stale.
                        // Recheck access and the signed receipt before accepting the conflict.
                        let rows = self.checked_records().await?;
                        let current = find_invitation(&rows)?;
                        if current.board != invitation.board
                            || !rows.iter().any(|row| current.matches_acceptance(row))
                        {
                            return Err(BoardError::Conflict);
                        }
                        self.access_records(&current.board, None, rows).await?;
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok(json!({"board": invitation.board, "accepted": true}))
        })
        .await
        .map_err(|_| BoardError::Storage)?
    }

    /// Resolve a browser board selector against the Space covered by this grant.
    pub(super) fn invitation_board<'a>(&self, selector: &'a str) -> Result<&'a str, BoardError> {
        if !self.is_owner() || !self.manage_members {
            return Err(BoardError::Forbidden);
        }
        if let Some(scoped_key) = self.managed_workspace_key() {
            return (selector == scoped_key)
                .then_some("crate")
                .ok_or(BoardError::Forbidden);
        }
        if selector.starts_with(Self::OWNED_PREFIX) {
            return Err(BoardError::Forbidden);
        }
        Ok(selector)
    }

    pub(super) async fn issue_invitation(
        &self,
        board: &str,
        recipient: &str,
    ) -> Result<Value, BoardError> {
        if self.setup
            || !self.is_owner()
            || !self.manage_members
            || !key_is_safe(board)
            || recipient == self.actor
            || pds::plc_did(recipient).is_err()
            || self
                .space
                .roster
                .get(recipient)
                .is_some_and(|p| p.role != Role::Agent)
        {
            return Err(BoardError::Forbidden);
        }
        tokio::time::timeout(Duration::from_secs(25), async {
            let _transaction = self.space.transaction().lock().await;
            if self.managed_workspace_key().is_some() {
                let policy = self
                    .space
                    .durable_policy
                    .get()
                    .ok_or(BoardError::OwnerRequired)?;
                policy().await?;
            }
            let rows = self.checked_records().await?;
            let uri = self.space.space.to_string();
            let existing = rows.iter().find_map(|row| {
                if row.collection != INVITATION_COLLECTION {
                    return None;
                }
                let locator = format!("{uri}/{}/{INVITATION_COLLECTION}/{}", self.actor, row.rkey);
                verify_invitation(&self.space.space, &locator, recipient, row)
                    .filter(|invite| invite.board == board)
                    .map(|_| locator)
            });
            let mut state = self.replay_records(rows)?;
            let now = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now());
            let at = now.to_rfc3339();
            let snapshot = state.access(&self.actor, board, None, at.clone())?;
            let added = snapshot["participants"]
                .as_array()
                .ok_or(BoardError::Storage)?
                .iter()
                .any(|person| person["did"] == recipient && person["role"] == "agent");
            let key = if let Some(locator) = existing.as_deref() {
                RecordUri::parse(locator)
                    .map_err(|_| BoardError::Storage)?
                    .rkey
            } else {
                atrium_api::types::string::Tid::from_datetime(
                    atrium_api::types::LimitedU32::try_from(0).expect("valid clock ID"),
                    now,
                )
                .as_str()
                .to_owned()
            };
            let locator = format!("{uri}/{}/{INVITATION_COLLECTION}/{key}", self.actor);
            let event = if added {
                None
            } else {
                if !state.members.iter().any(|member| member.did == recipient) {
                    if state.members.len() >= 16 {
                        return Err(BoardError::Conflict);
                    }
                    state.members.push(Member {
                        did: recipient.into(),
                        label: recipient.into(),
                        token: recipient.into(),
                        role: Role::Agent,
                    });
                }
                let revision = snapshot["revision"].as_u64().ok_or(BoardError::Storage)?;
                let change = Change::add_agent(
                    revision,
                    format!("{INVITATION_REQUEST_PREFIX}{key}"),
                    recipient.into(),
                );
                let projected = state.access_with_owner(
                    &self.actor,
                    board,
                    Some(change.clone()),
                    at.clone(),
                    Some(&self.space.space.space_did),
                )?;
                if projected["revision"].as_u64() != revision.checked_add(1) {
                    return Err(BoardError::Conflict);
                }
                #[cfg(test)]
                let fixture = self.space.fixture_records.lock().unwrap().is_some();
                #[cfg(not(test))]
                let fixture = false;
                if !fixture {
                    self.space
                        .sync
                        .check_projects_account(recipient)
                        .await
                        .map_err(space_error)?;
                }
                Some((
                    revision,
                    Event {
                        board: board.into(),
                        change,
                        at: at.clone(),
                    },
                ))
            };
            if existing.is_none() {
                self.create_record(
                    &uri,
                    INVITATION_COLLECTION,
                    &key,
                    json!({
                        "$type":INVITATION_COLLECTION, "board":board, "recipient":recipient,
                        "role":"agent","createdAt":at
                    }),
                )
                .await?;
            }
            if let Some((revision, event)) = event {
                self.put_space_member(recipient).await?;
                self.create_event(
                    &uri,
                    &format!("{board}-{revision}"),
                    json!({"$type":COLLECTION,"event":event}),
                )
                .await
                .map_err(|_| BoardError::InvitationIncomplete)?;
            }
            Ok(json!({"invitation":locator}))
        })
        .await
        .map_err(|_| BoardError::Storage)?
    }

    fn replay_records(
        &self,
        rows: Vec<crate_projects::shared::SharedRecord>,
    ) -> Result<BoardState, BoardError> {
        let space = &self.space.space;
        let members = self.space.members(&rows)?;
        let mut catalog: Option<BTreeMap<String, Board>> = None;
        let mut events = Vec::new();
        for row in rows.into_iter().filter(|row| row.collection == COLLECTION) {
            if row.value["$type"] != COLLECTION {
                return Err(BoardError::Storage);
            }
            if row.rkey == "catalog" && row.repo == space.space_did {
                if catalog.is_some() {
                    return Err(BoardError::Storage);
                }
                catalog = Some(
                    serde_json::from_value(row.value["catalog"].clone())
                        .map_err(|_| BoardError::Storage)?,
                );
                continue;
            }
            let event: Event = serde_json::from_value(row.value["event"].clone())
                .map_err(|_| BoardError::Storage)?;
            if row.rkey != format!("{}-{}", event.board, event.change.revision) {
                return Err(BoardError::Storage);
            }
            events.push((event, row.repo));
        }
        let boards = catalog.ok_or(BoardError::CatalogRequired)?;
        if boards.is_empty()
            || boards.iter().any(|(key, board)| {
                !key_is_safe(key)
                    || board.members.is_empty()
                    || !board.members.contains(&space.space_did)
                    || board
                        .members
                        .iter()
                        .any(|did| !members.iter().any(|member| &member.did == did))
            })
        {
            return Err(BoardError::Storage);
        }
        let mut state = BoardState { members, boards };
        events.sort_by(|(left, _), (right, _)| {
            (&left.board, left.change.revision).cmp(&(&right.board, right.change.revision))
        });
        for (event, author) in events {
            state
                .access_with_owner(
                    &author,
                    &event.board,
                    Some(event.change),
                    event.at,
                    Some(&space.space_did),
                )
                .map_err(|_| BoardError::Storage)?;
        }
        Ok(state)
    }

    async fn access_records(
        &self,
        board: &str,
        change: Option<Change>,
        rows: Vec<crate_projects::shared::SharedRecord>,
    ) -> Result<Value, BoardError> {
        let space = &self.space.space;
        let uri = space.to_string();
        let invitations = if self.is_owner() && !self.setup && !board.is_empty() {
            rows.iter()
                .filter_map(|row| owner_invitation(space, row))
                .filter(|invite| invite.board == board)
                .map(|invite| {
                    json!({
                        "recipient": invite.recipient(),
                        "invitation": invite.locator(),
                        "accepted": rows.iter().any(|row| invite.matches_acceptance(row)),
                    })
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let mut state = self.replay_records(rows)?;
        let at = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()).to_rfc3339();
        let before = state.access(&self.actor, board, None, at.clone())?["revision"].as_u64();
        let mut view = state.access_with_owner(
            &self.actor,
            board,
            change.clone(),
            at.clone(),
            Some(&space.space_did),
        )?;
        if let Some(change) = change.filter(|_| view["revision"].as_u64() != before) {
            if let Some(did) = change.agent_to_add().filter(|_| self.manage_members) {
                self.add_space_member(did).await?;
            }
            let key = format!("{board}-{}", change.revision);
            let record =
                json!({"$type":COLLECTION,"event":Event { board: board.into(), change, at }});
            self.create_event(&uri, &key, record).await?;
        }
        if self.is_owner() && !board.is_empty() {
            view["can_manage_space_members"] = json!(self.manage_members);
            view["agent_invitations"] = json!(invitations);
            let participants = view["participants"].as_array().ok_or(BoardError::Storage)?;
            view["eligible_agents"] = json!(
                self.space
                    .roster
                    .iter()
                    .filter(|(did, profile)| matches!(
                        profile.role,
                        Role::Agent | Role::FutureAgent
                    ) && !participants
                        .iter()
                        .any(|entry| entry["did"].as_str() == Some(did.as_str())))
                    .map(|(did, profile)| json!({"did":did,"label":profile.label}))
                    .collect::<Vec<_>>()
            );
        }
        Ok(view)
    }
    async fn add_space_member(&self, did: &str) -> Result<(), BoardError> {
        if self.setup
            || !self.manage_members
            || !self.is_owner()
            || !self
                .space
                .roster
                .get(did)
                .is_some_and(|profile| matches!(profile.role, Role::Agent | Role::FutureAgent))
        {
            return Err(BoardError::Forbidden);
        }
        self.put_space_member(did).await
    }

    async fn put_space_member(&self, did: &str) -> Result<(), BoardError> {
        (self.call)(
            "com.atproto.memberspace.putMembers",
            Method::POST,
            json!({
                "space": self.space.space.to_string(),
                "members": [{"did":did,"read":true,"write":true}]
            }),
        )
        .await?;
        Ok(())
    }

    async fn records(
        &self,
        token: &str,
    ) -> Result<Vec<crate_projects::shared::SharedRecord>, BoardError> {
        #[cfg(test)]
        if let Some(rows) = self.space.fixture_records.lock().unwrap().as_ref() {
            return Ok(rows.clone());
        }
        self.space
            .sync
            .pull_project_records(&self.space.space, token, |rows| {
                self.space
                    .members(rows)
                    .map(|members| members.into_iter().map(|member| member.did).collect())
                    .map_err(|_| "invalid Projects Space roster".into())
            })
            .await
            .map_err(space_error)
    }

    async fn create_event(&self, uri: &str, key: &str, record: Value) -> Result<(), BoardError> {
        self.create_record(uri, COLLECTION, key, record).await
    }

    async fn create_record(
        &self,
        uri: &str,
        collection: &str,
        key: &str,
        record: Value,
    ) -> Result<(), BoardError> {
        #[cfg(test)]
        if let Some(rows) = self.space.fixture_records.lock().unwrap().as_mut() {
            if rows.iter().any(|row| {
                row.repo == self.actor && row.collection == collection && row.rkey == key
            }) {
                return Err(BoardError::Conflict);
            }
            rows.push(crate_projects::shared::SharedRecord {
                repo: self.actor.clone(),
                collection: collection.into(),
                rkey: key.into(),
                // Fixture records model an already verified snapshot.
                verified_cid: matches!(
                    collection,
                    COLLECTION | INVITATION_COLLECTION | ACCEPTANCE_COLLECTION
                )
                .then(|| {
                    "QmYwAPJzv5CZsnAzt8auVZRnGi2C7HHtT2pVnqAeAYwvyy"
                        .parse()
                        .unwrap()
                }),
                value: record,
            });
            return Ok(());
        }
        let created = (self.call)(
            "com.atproto.space.createRecord", Method::POST,
            json!({"space":uri,"repo":self.actor,"collection":collection,"rkey":key,"record":record}),
        ).await?;
        if created["uri"] != format!("{uri}/{}/{collection}/{key}", self.actor)
            || created["cid"].as_str().is_none_or(str::is_empty)
        {
            return Err(BoardError::Storage);
        }
        Ok(())
    }
}

fn catalog_record(owner: &str, title: &str, icon: Option<&str>) -> Value {
    json!({"$type": COLLECTION, "catalog": {"crate": {
        "title": title, "icon": icon, "members": [owner], "revision": 1, "streams": {}
    }}})
}

fn space_error(error: String) -> BoardError {
    if error == "Space authority denied fresh access" {
        BoardError::Forbidden
    } else {
        BoardError::Storage
    }
}

fn key_is_safe(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 48
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub(super) fn owner_policy_check(call: Call, space: SpaceUri) -> PolicyCheck {
    Arc::new(move || {
        let (call, space) = (call.clone(), space.clone());
        Box::pin(async move { verify_policy(&call, &space).await })
    })
}

async fn verify_policy(call: &Call, space: &SpaceUri) -> Result<(), BoardError> {
    let uri = space.to_string();
    let response = call(
        "com.atproto.space.getSpace",
        Method::GET,
        json!({"space":uri}),
    )
    .await?;
    let policy = &response["policy"];
    if response["space"] != uri
        || policy["$type"] != "com.atproto.memberspace.policy"
        || [
            "publicRead",
            "publicWrite",
            "publishPolicy",
            "publishMembers",
        ]
        .iter()
        .any(|flag| policy[*flag] != false)
    {
        return Err(BoardError::Forbidden);
    }
    Ok(())
}

pub(super) async fn xrpc(
    session: &(impl XrpcClient + Sync),
    nsid: &str,
    method: Method,
    value: Value,
) -> Result<Value, BoardError> {
    let get = method == Method::GET;
    let request = XrpcRequest {
        method,
        nsid: nsid.into(),
        parameters: get.then(|| value.clone()),
        input: (!get).then_some(InputDataOrBytes::Data(value)),
        encoding: (!get).then(|| "application/json".into()),
    };
    match session.send_xrpc::<Value, Value, Value, ()>(&request).await {
        Ok(OutputDataOrBytes::Data(data)) => Ok(data),
        Ok(OutputDataOrBytes::Bytes(body))
            if nsid == "com.atproto.memberspace.putMembers" && body.is_empty() =>
        {
            Ok(Value::Null)
        }
        Err(atrium_xrpc::Error::XrpcResponse(error)) => {
            let code = match error.error {
                Some(atrium_xrpc::error::XrpcErrorKind::Undefined(body)) => body.error,
                _ => None,
            };
            Err(match (error.status.as_u16(), code.as_deref()) {
                (401, _) => BoardError::Unauthorized,
                (403, _) => BoardError::Forbidden,
                (400 | 404, Some("SpaceNotFound")) => BoardError::SpaceAbsent,
                (400 | 409, Some("SpaceAlreadyExists" | "RecordAlreadyExists")) | (409, _) => {
                    BoardError::Conflict
                }
                (404, _) => BoardError::Missing,
                _ => BoardError::Storage,
            })
        }
        _ => Err(BoardError::Storage),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authority() -> &'static str {
        "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
    }

    fn profile(role: Role) -> BTreeMap<String, Profile> {
        BTreeMap::from([(
            authority().into(),
            Profile {
                label: "Disposable authority".into(),
                role,
            },
        )])
    }

    fn policy(value: Value) -> Call {
        Arc::new(move |nsid, method, _| {
            assert_eq!((nsid, method), ("com.atproto.space.getSpace", Method::GET));
            let value = value.clone();
            Box::pin(async move { Ok(value) })
        })
    }

    #[tokio::test]
    async fn saved_owner_policy_survives_a_simulated_restart() {
        let key = "workspace-0123456789abcdef0123456789abcdef";
        let restored = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // A "process" is a configured Space plus the saved-policy hook that
        // startup installs. Nothing in memory carries over between them.
        let start_process = || {
            let configured = ProjectsSpace::new(
                authority(),
                "projects",
                "https://pds.example",
                profile(Role::Human),
            )
            .unwrap();
            let counter = restored.clone();
            configured.set_saved_policy(Arc::new(move |space| {
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let saved = policy(json!({"space":space.space.to_string(),
                    "policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,
                    "publicWrite":false,"publishPolicy":false,"publishMembers":false}}));
                let _ = space
                    .durable_policy
                    .set(owner_policy_check(saved, space.space.clone()));
            }));
            configured
        };
        let before = start_process();
        let first = before
            .sibling(authority(), key, "https://pds.example", "Owner".into())
            .unwrap();
        assert!(first.durable_policy.get().is_some());
        drop((before, first));

        let after = start_process();
        let rebuilt = after
            .sibling(authority(), key, "https://pds.example", "Owner".into())
            .unwrap();
        assert!(rebuilt.durable_policy.get().is_some());
        assert_eq!(restored.load(std::sync::atomic::Ordering::Relaxed), 2);
        assert!(
            after
                .sibling(
                    authority(),
                    "projects",
                    "https://pds.example",
                    "Owner".into()
                )
                .unwrap()
                .durable_policy
                .get()
                .is_none()
        );

        // The owner's live session is gone after the restart; the saved grant answers.
        let expired: Call = Arc::new(|_, _, _| Box::pin(async { Err(BoardError::OwnerRequired) }));
        let owner = rebuilt
            .bind_call(authority().into(), false, expired.clone())
            .unwrap();
        owner.activate_owner().await.unwrap();
        assert!(rebuilt.owner_policy.lock().await.is_some());

        // Without a saved grant the owner must still sign in.
        let bare = after
            .sibling(
                authority(),
                "projects",
                "https://pds.example",
                "Owner".into(),
            )
            .unwrap();
        let owner = bare.bind_call(authority().into(), false, expired).unwrap();
        assert_eq!(owner.activate_owner().await, Err(BoardError::OwnerRequired));
    }

    #[test]
    fn only_signed_owner_additions_extend_the_historical_writer_roster() {
        use crate_projects::shared::SharedRecord;
        let agent = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        let space = ProjectsSpace::new(
            authority(),
            "projects",
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        let cid = Some(
            "QmYwAPJzv5CZsnAzt8auVZRnGi2C7HHtT2pVnqAeAYwvyy"
                .parse()
                .unwrap(),
        );
        let invitation = SharedRecord {
            repo: authority().into(),
            collection: INVITATION_COLLECTION.into(),
            rkey: "3222222222222".into(),
            verified_cid: cid.clone(),
            value: json!({"$type":INVITATION_COLLECTION,"board":"crate","recipient":agent,
                "role":"agent","createdAt":"2026-11-30T00:00:00Z"}),
        };
        let mut addition = SharedRecord {
            repo: agent.into(),
            collection: COLLECTION.into(),
            rkey: "crate-1".into(),
            verified_cid: cid,
            value: json!({"$type":COLLECTION,"event":{"board":"crate","at":"2026-11-30T00:00:00Z",
                "change":{"revision":1,"request_id":"add-agent","operation":{"action":"add_agent","did":agent}}}}),
        };
        let contains_agent = |rows: &[SharedRecord]| {
            space
                .members(rows)
                .unwrap()
                .iter()
                .any(|member| member.did == agent && member.role == Role::Agent)
        };
        assert!(!contains_agent(std::slice::from_ref(&invitation)));
        assert!(!contains_agent(&[invitation.clone(), addition.clone()]));
        addition.repo = authority().into();
        assert!(contains_agent(&[invitation.clone(), addition.clone()]));
        assert!(contains_agent(std::slice::from_ref(&addition)));
        addition.verified_cid = None;
        assert!(!contains_agent(&[invitation, addition]));
    }

    #[tokio::test]
    async fn unconfigured_agent_must_accept_before_seeing_board() {
        use crate_projects::shared::SharedRecord;
        let agent = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        let stranger = "did:plc:cccccccccccccccccccccccc";
        let space = ProjectsSpace::new(
            authority(),
            "projects",
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        let uri = space.space.to_string();
        *space.fixture_records.lock().unwrap() = Some(vec![SharedRecord {
            repo: authority().into(),
            collection: COLLECTION.into(),
            rkey: "catalog".into(),
            verified_cid: None,
            value: catalog_record(authority(), "Test board", None),
        }]);
        let owner_policy = policy(json!({"space":uri,
            "policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":false,
            "publishPolicy":false,"publishMembers":false}}));
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let writes = attempts.clone();
        let owner_call: Call = Arc::new(move |nsid, method, body| match nsid {
            "com.atproto.space.getDelegationToken" => {
                Box::pin(async { Ok(json!({"token":"owner"})) })
            }
            "com.atproto.memberspace.putMembers" => {
                assert_eq!(method, Method::POST);
                assert_eq!(
                    body["members"],
                    json!([{"did":agent,"read":true,"write":true}])
                );
                let prior = writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Box::pin(async move {
                    if prior == 0 {
                        Err(BoardError::Storage)
                    } else {
                        Ok(Value::Null)
                    }
                })
            }
            _ => owner_policy(nsid, method, body),
        });
        let mut owner = space
            .bind_call(authority().into(), false, owner_call)
            .unwrap();
        owner.activate_owner().await.unwrap();
        owner.manage_members = true;
        assert!(matches!(
            owner.issue_invitation("crate", agent).await,
            Err(BoardError::Storage)
        ));
        let invitation_key = space.fixture_records.lock().unwrap().as_ref().unwrap()[1]
            .rkey
            .clone();
        let colliding_change: Change = serde_json::from_value(json!({
            "revision":1,"request_id":format!("invite-{invitation_key}"),
            "operation":{"action":"set_profile","title":"Existing board"}
        }))
        .unwrap();
        assert!(matches!(
            owner.access("crate", Some(colliding_change.clone())).await,
            Err(BoardError::Invalid)
        ));
        // An older version did not reserve this namespace. A historical
        // collision must be detected before attempting a membership grant.
        owner
            .create_event(
                &uri,
                "crate-1",
                json!({"$type":COLLECTION,"event":Event {
                    board:"crate".into(), change:colliding_change, at:"2026-11-30T00:00:00Z".into(),
                }}),
            )
            .await
            .unwrap();
        assert!(matches!(
            owner.issue_invitation("crate", agent).await,
            Err(BoardError::Conflict)
        ));
        assert_eq!(attempts.load(std::sync::atomic::Ordering::Relaxed), 1);
        space
            .fixture_records
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .pop();
        let issued = owner.issue_invitation("crate", agent).await.unwrap();
        assert_eq!(
            owner.issue_invitation("crate", agent).await.unwrap(),
            issued
        );
        assert_eq!(attempts.load(std::sync::atomic::Ordering::Relaxed), 2);
        let locator = issued["invitation"].as_str().unwrap();
        let call: Call = Arc::new(|nsid, _, _| {
            assert_eq!(nsid, "com.atproto.space.getDelegationToken");
            Box::pin(async { Ok(json!({"token":"fixture"})) })
        });
        let other = space.grant(stranger.into(), Role::Agent, false, call.clone());
        assert!(matches!(
            other.check_invitee_login().await,
            Err(BoardError::Forbidden)
        ));
        let grant = space.grant(agent.into(), Role::Agent, false, call);
        assert!(grant.check_invitee_login().await.is_ok());
        assert_eq!(grant.access("", None).await.unwrap()["boards"], json!([]));
        assert!(matches!(
            grant.access("crate", None).await,
            Err(BoardError::Forbidden)
        ));
        grant.accept_invitation(locator).await.unwrap();
        assert_eq!(
            grant.access("", None).await.unwrap()["boards"][0]["id"],
            "crate"
        );
        assert!(grant.access("crate", None).await.is_ok());
        space
            .fixture_records
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .retain(|row| row.collection != INVITATION_COLLECTION);
        assert!(matches!(
            grant.access("crate", None).await,
            Err(BoardError::Forbidden)
        ));
        assert!(matches!(
            grant.check_invitee_login().await,
            Err(BoardError::Forbidden)
        ));
        let owner_view = owner.access("crate", None).await.unwrap();
        assert_eq!(owner_view["revision"], 2);
        assert!(
            owner_view["participants"]
                .as_array()
                .unwrap()
                .iter()
                .any(|member| member["did"] == agent)
        );
    }

    #[tokio::test]
    async fn agent_accepts_an_owner_invitation_only_with_current_space_access() {
        exercise_invitation_with_current_access("projects").await;
    }

    #[tokio::test]
    async fn workspace_invitation_uses_saved_policy_and_denies_withdrawn_agent() {
        exercise_invitation_with_current_access("workspace-0123456789abcdef0123456789abcdef").await;
    }

    async fn exercise_invitation_with_current_access(space_key: &str) {
        use crate_projects::{projects_invitation::INVITATION_COLLECTION, shared::SharedRecord};
        let agent = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
        let mut roster = profile(Role::Human);
        roster.insert(
            agent.into(),
            Profile {
                label: "Agent".into(),
                role: Role::Agent,
            },
        );
        let space =
            ProjectsSpace::new(authority(), space_key, "https://pds.example", roster).unwrap();
        let uri = space.space.to_string();
        let key = "3222222222222";
        let locator = format!("{uri}/{}/{INVITATION_COLLECTION}/{key}", authority());
        *space.fixture_records.lock().unwrap() = Some(vec![
            SharedRecord {
                repo: authority().into(),
                collection: COLLECTION.into(),
                rkey: "catalog".into(),
                verified_cid: None,
                value: json!({"$type":COLLECTION,"catalog":{"crate":{
                    "title":"Shared board","members":[authority(),agent],"revision":1,"streams":{}
                }}}),
            },
            SharedRecord {
                repo: authority().into(),
                collection: INVITATION_COLLECTION.into(),
                rkey: key.into(),
                verified_cid: Some(
                    "QmYwAPJzv5CZsnAzt8auVZRnGi2C7HHtT2pVnqAeAYwvyy"
                        .parse()
                        .unwrap(),
                ),
                value: json!({"$type":INVITATION_COLLECTION,"board":"crate","recipient":agent,
                   "role":"agent","createdAt":"2026-11-30T00:00:00Z"}),
            },
        ]);
        let owner_policy = policy(json!({"space":uri,
            "policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":false,
            "publishPolicy":false,"publishMembers":false}}));
        let restored_policy = owner_policy_check(owner_policy.clone(), space.space.clone());
        let owner_call: Call = Arc::new(move |nsid, method, body| {
            if nsid == "com.atproto.space.getDelegationToken" {
                Box::pin(async { Ok(json!({"token":"owner-fixture"})) })
            } else {
                owner_policy(nsid, method, body)
            }
        });
        let mut owner = space
            .bind_call(authority().into(), false, owner_call)
            .unwrap();
        owner.activate_owner().await.unwrap();
        assert!(matches!(
            owner.issue_invitation("crate", agent).await,
            Err(BoardError::Forbidden)
        ));
        owner.manage_members = true;
        if owner.workspace_key().is_some() {
            assert_eq!(
                owner.issue_invitation("crate", agent).await,
                Err(BoardError::OwnerRequired)
            );
            assert!(space.durable_policy.set(restored_policy).is_ok());
            assert_eq!(owner.invitation_board(space_key), Ok("crate"));
        }

        assert_eq!(
            owner.issue_invitation("crate", agent).await.unwrap(),
            json!({"invitation":locator})
        );
        assert!(matches!(
            owner.issue_invitation("crate", authority()).await,
            Err(BoardError::Forbidden)
        ));

        let allowed = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let pds_access = allowed.clone();
        let call: Call = Arc::new(move |nsid, _, _| {
            assert_eq!(nsid, "com.atproto.space.getDelegationToken");
            let access = pds_access.load(std::sync::atomic::Ordering::Relaxed);
            Box::pin(async move {
                if access {
                    Ok(json!({"token":"fixture"}))
                } else {
                    Err(BoardError::Forbidden)
                }
            })
        });
        if owner.workspace_key().is_some() {
            *space.owner_policy.lock().await = None;
        }
        let grant = space.bind_call(agent.into(), false, call).unwrap();
        assert!(grant.verify_selected_invitation(&locator).await.is_ok());
        assert_eq!(
            grant.accept_invitation(&locator).await.unwrap(),
            json!({"board":"crate","accepted":true})
        );
        {
            let mut snapshot = space.fixture_records.lock().unwrap();
            let rows = snapshot.as_mut().unwrap();
            assert_eq!(rows.len(), 3);
            assert_eq!(rows[2].collection, ACCEPTANCE_COLLECTION);
            assert_eq!(rows[2].repo, agent);
            rows[2].verified_cid = None;
        }
        assert!(matches!(
            grant.accept_invitation(&locator).await,
            Err(BoardError::Conflict)
        ));
        {
            let mut snapshot = space.fixture_records.lock().unwrap();
            let rows = snapshot.as_mut().unwrap();
            assert_eq!(rows.len(), 3);
            // Simulate the verified CID returned after the next repository sync.
            rows[2].verified_cid = rows[1].verified_cid.clone();
        }
        assert_eq!(
            grant.accept_invitation(&locator).await.unwrap(),
            json!({"board":"crate","accepted":true})
        );
        assert_eq!(
            space
                .fixture_records
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .len(),
            3
        );
        assert!(grant.access("crate", None).await.is_ok());
        allowed.store(false, std::sync::atomic::Ordering::Relaxed);
        assert!(matches!(
            grant.accept_invitation(&locator).await,
            Err(BoardError::Forbidden)
        ));
        assert!(matches!(
            grant.access("crate", None).await,
            Err(BoardError::Forbidden)
        ));
    }

    #[tokio::test]
    async fn separate_grants_serialize_writes_to_the_same_space() {
        let new_space = || {
            ProjectsSpace::new(
                authority(),
                "workspace-0123456789abcdef0123456789abcdef",
                "https://pds.example",
                profile(Role::Human),
            )
            .unwrap()
        };
        let first = new_space();
        let second = new_space();

        let guard = first.transaction().lock().await;
        assert!(second.transaction().try_lock().is_err());
        drop(guard);
        let _guard = second.transaction().lock().await;
    }

    #[tokio::test]
    async fn created_owned_space_is_discovered_in_a_fresh_grant() {
        let space = ProjectsSpace::new(
            authority(),
            "projects",
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        let key = "workspace-0123456789abcdef0123456789abcdef";
        assert!(
            space
                .sibling(
                    authority(),
                    key,
                    "https://other-pds.example",
                    "Owner".into()
                )
                .is_err()
        );
        let uri = format!("at:space/{}/{SPACE_TYPE}/{key}", authority());
        let repository = Arc::new(std::sync::Mutex::new((false, None::<Value>)));
        let call: Call = Arc::new(move |method, _, body| {
            let mut state = repository.lock().unwrap();
            let value = match method {
                "com.atproto.space.getSpace" => {
                    assert_eq!(body["space"], uri);
                    if state.0 {
                        Ok(
                            json!({"space":uri,"policy":{"$type":"com.atproto.memberspace.policy","publicRead":false,"publicWrite":false,"publishPolicy":false,"publishMembers":false}}),
                        )
                    } else {
                        Err(BoardError::SpaceAbsent)
                    }
                }
                "com.atproto.space.createSpace" => {
                    assert_eq!(body["skey"], key);
                    assert_eq!(body["policy"]["publicRead"], false);
                    state.0 = true;
                    Ok(json!({"space":uri}))
                }
                "com.atproto.space.createRecord" => {
                    assert_eq!(body["space"], uri);
                    assert_eq!(body["repo"], authority());
                    assert_eq!(body["rkey"], "catalog");
                    state.1 = Some(body["record"].clone());
                    Ok(
                        json!({"uri":format!("{uri}/{}/{COLLECTION}/catalog", authority()),"cid":"test"}),
                    )
                }
                "com.atproto.space.listSpaces" => {
                    assert_eq!(body["spaceDid"], authority());
                    assert_eq!(body["spaceType"], SPACE_TYPE);
                    Ok(
                        json!({"spaces":[{"space":format!("at:space/did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/{SPACE_TYPE}/{key}")},{"space":uri}]}),
                    )
                }
                "com.atproto.space.getRecord" => {
                    assert_eq!(body["space"], uri);
                    Ok(json!({"value":state.1.as_ref().unwrap()}))
                }
                _ => panic!("unexpected call {method}"),
            };
            Box::pin(async move { value })
        });
        let draft = super::super::projects::SpaceDraft {
            id: key.strip_prefix("workspace-").unwrap().into(),
            title: "Workspace".into(),
            icon: Some("rocket".into()),
        };
        let mut creator = space
            .bind_call(authority().into(), false, call.clone())
            .unwrap();
        assert_eq!(
            creator.create_owned_space(&draft).await,
            Err(BoardError::Forbidden)
        );
        creator.owned_spaces = true;
        assert_eq!(creator.create_owned_space(&draft).await.unwrap(), key);
        drop(creator);
        let mut returning = space.bind_call(authority().into(), false, call).unwrap();
        returning.owned_spaces = true;
        let runtime = returning.owned_space_runtime(key).unwrap();
        assert_eq!(
            runtime.members_scope(),
            format!(
                "space:{SPACE_TYPE}?authority={}&skey={key}&action=read&action=read_self&action=create&collection={COLLECTION}&collection={INVITATION_COLLECTION}&manage=update",
                authority(),
            ),
        );
        let mut selected = returning.owned_space(key).unwrap();
        assert_eq!(selected.invitation_board(key), Err(BoardError::Forbidden));
        selected.manage_members = true;
        assert_eq!(selected.invitation_board(key), Ok("crate"));
        assert_eq!(
            selected.invitation_board("crate"),
            Err(BoardError::Forbidden)
        );
        assert_eq!(
            selected.invitation_board("workspace-other"),
            Err(BoardError::Forbidden)
        );
        let boards = returning.browser_access("", None).await.unwrap();
        assert_eq!(
            boards["boards"],
            json!([{"id":key,"title":"Workspace","icon":"rocket"}])
        );
    }

    #[tokio::test]
    async fn empty_private_space_creates_one_named_board() {
        let space = ProjectsSpace::new(
            authority(),
            "projects",
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        *space.fixture_records.lock().unwrap() = Some(vec![]);
        let uri = space.space.to_string();
        let call: Call = Arc::new(move |nsid, method, _| {
            assert_eq!(method, Method::GET);
            let value = match nsid {
                "com.atproto.space.listSpaces" => {
                    return Box::pin(async { Err(BoardError::Missing) });
                }
                "com.atproto.space.getSpace" => json!({
                    "space": uri, "policy": {"$type": "com.atproto.memberspace.policy",
                    "publicRead": false, "publicWrite": false, "publishPolicy": false, "publishMembers": false},
                }),
                "com.atproto.space.getDelegationToken" => json!({"token": "fixture"}),
                _ => panic!("unexpected bootstrap call: {nsid}"),
            };
            Box::pin(async move { Ok(value) })
        });
        let mut owner = space.bind_call(authority().into(), false, call).unwrap();
        owner.bootstrap_catalog("First board").await.unwrap();
        assert_eq!(
            owner.bootstrap_catalog("Replacement").await,
            Err(BoardError::Conflict)
        );
        owner.activate_owner().await.unwrap();
        let board = owner.access("crate", None).await.unwrap();
        assert_eq!(board["title"], "First board");
        assert_eq!(board["workstreams"], json!({}));
        assert_eq!(board["participants"].as_array().unwrap().len(), 1);
        assert_eq!(board["revision"], 1);
        owner.owned_spaces = true;
        let listing = owner.browser_access("", None).await.unwrap();
        assert_eq!(listing["boards"][0]["title"], "First board");
        assert_eq!(listing["can_create_space"], false);
    }

    #[tokio::test]
    async fn crafts_are_space_events_that_replay_for_board_members() {
        let space = ProjectsSpace::new(
            authority(),
            "projects",
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        *space.fixture_records.lock().unwrap() = Some(vec![]);
        let uri = space.space.to_string();
        let call: Call = Arc::new(move |nsid, _, _| {
            let value = match nsid {
                "com.atproto.space.listSpaces" => {
                    return Box::pin(async { Err(BoardError::Missing) });
                }
                "com.atproto.space.getSpace" => json!({
                    "space": uri, "policy": {"$type": "com.atproto.memberspace.policy",
                    "publicRead": false, "publicWrite": false, "publishPolicy": false, "publishMembers": false},
                }),
                "com.atproto.space.getDelegationToken" => json!({"token": "fixture"}),
                _ => Value::Null,
            };
            Box::pin(async move { Ok(value) })
        });
        let owner = space.bind_call(authority().into(), false, call).unwrap();
        owner.bootstrap_catalog("First board").await.unwrap();
        owner.activate_owner().await.unwrap();
        let save: Change = serde_json::from_value(json!({
            "revision": 1, "request_id": "craft-1", "operation": {
                "action": "save_craft", "name": "attie-maintenance",
                "description": "Keep Attie healthy.", "tags": ["ops"],
                "version": "1.0.0", "body": "Check the logs first."
            }
        }))
        .unwrap();
        owner.access("crate", Some(save)).await.unwrap();
        let rows = space.fixture_records.lock().unwrap().clone().unwrap();
        let event = rows.iter().find(|row| row.rkey == "crate-1").unwrap();
        assert_eq!(event.collection, COLLECTION);
        assert_eq!(
            event.value["event"]["change"]["operation"]["action"],
            "save_craft"
        );
        let replayed = owner.access("crate", None).await.unwrap();
        assert_eq!(replayed["revision"], 2);
        assert_eq!(
            replayed["crafts"]["attie-maintenance"]["revisions"][0]["author"],
            authority()
        );
    }

    #[tokio::test]
    async fn projects_requires_the_exact_private_space_before_sync() {
        assert!(
            ProjectsSpace::new(
                authority(),
                "projects",
                "https://pds.example",
                profile(Role::Agent)
            )
            .is_err()
        );
        let runtime = ProjectsSpace::new(
            authority(),
            "projects",
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        let mut response = json!({
            "space": runtime.space.to_string(),
            "policy": {"$type": "com.atproto.memberspace.policy",
                "publicRead": false, "publicWrite": false, "publishPolicy": false, "publishMembers": false},
        });
        assert!(
            verify_policy(&policy(response.clone()), &runtime.space)
                .await
                .is_ok()
        );
        response["policy"]["publicRead"] = json!(true);
        assert!(matches!(
            verify_policy(&policy(response.clone()), &runtime.space).await,
            Err(BoardError::Forbidden)
        ));
        response["policy"]["publicRead"] = json!(false);
        response["space"] = json!(format!("at:space/{}/{SPACE_TYPE}/another", authority()));
        assert!(matches!(
            verify_policy(&policy(response), &runtime.space).await,
            Err(BoardError::Forbidden)
        ));
        let grant = ProjectGrant {
            space: runtime,
            actor: authority().into(),
            role: Role::Human,
            setup: false,
            call: Arc::new(|_, _, _| panic!("no network call is allowed before owner sign-in")),
            selected_policy_slot: None,
            connector_seed: None,
            browser_seed: None,
            manage_members: false,
            owned_spaces: false,
        };
        assert!(matches!(
            grant.access("crate", None).await,
            Err(BoardError::OwnerRequired)
        ));
    }

    #[tokio::test]
    async fn owner_setup_creates_only_on_exact_absence_and_reuses_existing_private_space() {
        let space = ProjectsSpace::new(
            authority(),
            "projects",
            "https://pds.example",
            profile(Role::Human),
        )
        .unwrap();
        let uri = space.space.to_string();
        let private = json!({"space":uri,"policy":{"$type":"com.atproto.memberspace.policy",
            "publicRead":false,"publicWrite":false,"publishPolicy":false,"publishMembers":false}});
        let setup_scope = space.setup_scope();
        assert!(setup_scope.contains("skey=projects") && setup_scope.contains("manage=create"));
        assert!(!setup_scope.contains("action=create") && !space.scope().contains("manage="));
        let steps = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from([
            ("com.atproto.space.getSpace", Err(BoardError::SpaceAbsent)),
            ("com.atproto.space.createSpace", Ok(json!({"space":uri}))),
            ("com.atproto.space.getSpace", Ok(private.clone())),
            ("com.atproto.space.getSpace", Ok(private)),
        ])));
        let calls = steps.clone();
        let call: Call = Arc::new(move |nsid, method, body| {
            let (expected, value) = calls.lock().unwrap().pop_front().unwrap();
            assert_eq!(nsid, expected);
            if method == Method::POST {
                assert_eq!(body["skey"], "projects");
                assert_eq!(body["spaceType"], SPACE_TYPE);
                for flag in [
                    "publicRead",
                    "publicWrite",
                    "publishPolicy",
                    "publishMembers",
                ] {
                    assert_eq!(body["policy"][flag], false);
                }
            }
            Box::pin(async move { value })
        });
        let mut grant = ProjectGrant {
            space,
            actor: authority().into(),
            role: Role::Human,
            setup: true,
            call,
            selected_policy_slot: None,
            connector_seed: None,
            browser_seed: None,
            manage_members: false,
            owned_spaces: false,
        };
        assert!(matches!(
            grant.access("", None).await,
            Err(BoardError::Forbidden)
        ));
        assert!(matches!(
            grant.bootstrap_catalog("Projects").await,
            Err(BoardError::Forbidden)
        ));
        grant.install_space().await.unwrap();
        grant.install_space().await.unwrap();
        assert!(steps.lock().unwrap().is_empty());
        grant.setup = false;
        assert!(matches!(
            grant.install_space().await,
            Err(BoardError::Forbidden)
        ));
    }
}
