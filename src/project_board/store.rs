use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::SystemTime,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::planning::{PendingDecision, Plan, PlanChange, ReadyStep};

#[derive(Clone)]
pub(super) struct Store(PathBuf);

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Role {
    Human,
    Agent,
    FutureAgent,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Member {
    pub did: String,
    pub label: String,
    pub role: Role,
    pub(crate) token: String,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct State {
    pub(crate) members: Vec<Member>,
    pub(crate) boards: BTreeMap<String, Board>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Board {
    #[serde(default)]
    title: String,
    #[serde(default)]
    pub(crate) icon: Option<String>,
    #[serde(default)]
    pub(crate) statuses: BTreeMap<String, StatusStyle>,
    pub(crate) members: Vec<String>,
    revision: u64,
    streams: BTreeMap<String, Workstream>,
    #[serde(default)]
    future: BTreeMap<String, FutureItem>,
    #[serde(default)]
    requests: BTreeMap<String, String>,
    #[serde(default)]
    crafts: BTreeMap<String, Craft>,
}

/// Lasting team know-how (runbooks, procedures, agent skills) in the CRAFT.md
/// shape: markdown body plus name, description, tags and version frontmatter.
#[derive(Serialize, Deserialize)]
pub(super) struct Craft {
    description: String,
    tags: Vec<String>,
    version: String,
    body: String,
    revisions: Vec<CraftRevision>,
}

#[derive(Serialize, Deserialize)]
struct CraftRevision {
    version: String,
    board_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    note: Option<String>,
    #[serde(flatten)]
    attribution: Attribution,
}

#[derive(Serialize, Deserialize)]
#[serde(from = "WorkstreamData")]
pub(super) struct Workstream {
    pub title: String,
    pub archived: bool,
    pub milestones: Vec<Milestone>,
    pub timeline: Vec<TimelineEntry>,
    pub plan: Plan,
    pub decisions: Vec<Decision>,
    pub checklist: BTreeMap<String, Task>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crafts: Vec<String>,
    pub completed: usize,
    pub total: usize,
}

#[derive(Deserialize)]
struct WorkstreamData {
    #[serde(default)]
    archived: bool,
    #[serde(default)]
    plan: Plan,
    #[serde(default)]
    timeline: Vec<TimelineEntry>,
    pub title: String,
    pub milestones: Vec<Milestone>,
    pub decisions: Vec<Decision>,
    #[serde(default)]
    checklist: BTreeMap<String, Task>,
    #[serde(default)]
    crafts: Vec<String>,
}

impl From<WorkstreamData> for Workstream {
    fn from(data: WorkstreamData) -> Self {
        let completed = data.checklist.values().filter(|task| task.done).count();
        let total = data.checklist.len();
        Self {
            title: data.title,
            archived: data.archived,
            milestones: data.milestones,
            timeline: data.timeline,
            plan: data.plan,
            decisions: data.decisions,
            checklist: data.checklist,
            crafts: data.crafts,
            completed,
            total,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct TimelineEntry {
    text: String,
    evidence: Vec<String>,
    #[serde(flatten)]
    attribution: Attribution,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Task {
    title: String,
    done: bool,
    #[serde(flatten)]
    attribution: Attribution,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Attribution {
    pub author: String,
    pub at: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Milestone {
    pub progress: Progress,
    #[serde(flatten)]
    pub attribution: Attribution,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Progress {
    pub summary: String,
    pub evidence: Vec<String>,
    pub next_step: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Decision {
    pub question: String,
    pub addressed_to: String,
    pub opened: Attribution,
    pub answer: Option<Answer>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Answer {
    pub text: String,
    #[serde(flatten)]
    pub attribution: Attribution,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum FutureStatus {
    Queued,
    InProgress,
    Blocked,
    Done,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StatusStyle {
    label: String,
    color: String,
}

#[derive(Serialize, Deserialize)]
struct FutureItem {
    title: String,
    #[serde(default)]
    archived: bool,
    owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claimed_by: Option<String>,
    status: FutureStatus,
    updates: Vec<FutureUpdate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    crafts: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct FutureUpdate {
    note: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    status_only: bool,
    owner: Option<String>,
    status: FutureStatus,
    #[serde(flatten)]
    attribution: Attribution,
}

impl FutureItem {
    fn update(&mut self, note: String, attribution: Attribution) {
        self.updates.push(FutureUpdate {
            note,
            status_only: false,
            owner: self.owner.clone(),
            status: self.status,
            attribution,
        });
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum FutureChange {
    Add {
        item: String,
        title: String,
        #[serde(default)]
        owner: Option<String>,
        note: String,
    },
    Claim {
        item: String,
        note: String,
    },
    Unclaim {
        item: String,
        note: String,
    },
    Assign {
        item: String,
        owner: String,
        note: String,
    },
    Update {
        item: String,
        status: FutureStatus,
        note: String,
    },
}

#[derive(Serialize)]
pub(super) struct Snapshot<'a> {
    viewer: &'a str,
    viewer_label: &'a str,
    title: &'a str,
    icon: Option<&'a str>,
    statuses: &'a BTreeMap<String, StatusStyle>,
    can_edit_profile: bool,
    archived_cards: Vec<ArchivedCard<'a>>,
    revision: u64,
    participants: Vec<Participant<'a>>,
    workstreams: BTreeMap<&'a str, &'a Workstream>,
    needs_me: Vec<&'a str>,
    needs_you: Vec<Attention<'a>>,
    future: BTreeMap<&'a str, &'a FutureItem>,
    ready_steps: Vec<ReadyStep<'a>>,
    pending_plan_decisions: Vec<PendingDecision<'a>>,
    can_edit_crafts: bool,
    crafts: &'a BTreeMap<String, Craft>,
}

#[derive(Serialize)]
struct ArchivedCard<'a> {
    kind: CardKind,
    id: &'a str,
    title: &'a str,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Attention<'a> {
    Ask {
        agent: &'a str,
        addressed_to: &'a str,
        workstream: &'a str,
        title: &'a str,
        question: &'a str,
        at: &'a str,
    },
    Blocked {
        agent: &'a str,
        item: &'a str,
        title: &'a str,
        note: Option<&'a str>,
        at: Option<&'a str>,
    },
}

#[derive(Serialize)]
struct Participant<'a> {
    did: &'a str,
    label: &'a str,
    role: Role,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Change {
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub workstream: String,
    operation: Action,
}

impl Change {
    fn requires_owner(&self) -> bool {
        matches!(
            self.operation,
            Action::AddAgent { .. }
                | Action::SetProfile { .. }
                | Action::MoveItem { .. }
                | Action::EditCard { .. }
        )
    }
}

impl Change {
    pub(crate) fn add_agent(revision: u64, request_id: String, did: String) -> Self {
        Self {
            revision,
            request_id: Some(request_id),
            workstream: String::new(),
            operation: Action::AddAgent { did },
        }
    }

    pub(crate) fn agent_to_add(&self) -> Option<&str> {
        match &self.operation {
            Action::AddAgent { did } => Some(did),
            _ => None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Action {
    CreateWorkstream {
        title: String,
    },
    EditCard {
        kind: CardKind,
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        archived: Option<bool>,
    },
    SetProfile {
        title: String,
        icon: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        statuses: Option<BTreeMap<String, StatusStyle>>,
    },
    MoveItem {
        item: String,
        status: FutureStatus,
    },
    AddAgent {
        did: String,
    },
    Future {
        change: FutureChange,
    },
    Plan {
        change: PlanChange,
    },
    AddTask {
        task: String,
        title: String,
    },
    SetTask {
        task: String,
        done: bool,
    },
    Record {
        progress: Progress,
    },
    AppendTimeline {
        text: String,
        #[serde(default)]
        evidence: Vec<String>,
    },
    Ask {
        question: String,
        addressed_to: String,
    },
    Answer {
        text: String,
    },
    SaveCraft {
        name: String,
        description: String,
        #[serde(default)]
        tags: Vec<String>,
        version: String,
        body: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    LinkCraft {
        craft: String,
        kind: CardKind,
        id: String,
        linked: bool,
    },
}

/// Who may write crafts and link them to cards. Kept in one place so a
/// per-Space role configuration can replace it without touching callers.
pub(super) fn can_edit_crafts(role: Role) -> bool {
    matches!(role, Role::Human | Role::Agent)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum CardKind {
    Workstream,
    Idea,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Unauthorized,
    Missing,
    Forbidden,
    Conflict,
    Invalid,
    Storage,
    OwnerRequired,
    CatalogRequired,
    InvitationIncomplete,
    SpaceAbsent,
}

impl Store {
    pub fn init(path: &Path) -> anyhow::Result<()> {
        let (state, credentials) = seed::demo();
        Self::initialize(path, state, credentials)
    }

    pub fn init_daily(path: &Path, source: &Path) -> anyhow::Result<()> {
        let input = serde_json::from_reader(File::open(source)?)?;
        let (state, credentials) = seed::daily(input)?;
        Self::initialize(path, state, credentials)
    }

    pub fn projects_catalog(
        source: &Path,
        authority: &str,
        participants: &[String],
    ) -> anyhow::Result<serde_json::Value> {
        let valid_did = |did: &str| {
            did.strip_prefix("did:plc:").is_some_and(|value| {
                value.len() == 24
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
            })
        };
        anyhow::ensure!(
            valid_did(authority) && participants.iter().all(|did| valid_did(did)),
            "use verified PLC DIDs"
        );
        let mut members = vec![authority.to_owned()];
        members.extend(participants.iter().cloned());
        members.sort();
        members.dedup();
        anyhow::ensure!(
            members.len() <= 16,
            "Projects supports at most 16 participants per Space"
        );
        let (mut state, _) = seed::daily(serde_json::from_reader(File::open(source)?)?)?;
        for board in state.boards.values_mut() {
            board.members = members.clone();
            for stream in board.streams.values_mut() {
                for decision in &mut stream.decisions {
                    decision.addressed_to = authority.into();
                }
            }
        }
        Ok(serde_json::json!({"$type":"social.crate.projects.event","catalog":state.boards}))
    }

    fn initialize(
        path: &Path,
        state: State,
        credentials: Vec<(String, String)>,
    ) -> anyhow::Result<()> {
        DirBuilder::new().mode(0o700).create(path)?;
        let store = Self::open(path)?;
        store.save(&state)?;
        for (label, token) in credentials {
            println!("{label} token: {token}");
        }
        Ok(())
    }

    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let meta = fs::symlink_metadata(path)?;
        anyhow::ensure!(
            meta.is_dir() && meta.permissions().mode() & 0o077 == 0,
            "board data directory must be private (mode 0700)"
        );
        Ok(Self(path.canonicalize()?))
    }

    fn save(&self, state: &State) -> anyhow::Result<()> {
        let mut temp = tempfile::NamedTempFile::new_in(&self.0)?;
        serde_json::to_writer(&mut temp, state)?;
        temp.flush()?;
        temp.as_file().sync_all()?;
        temp.persist(self.0.join("board.json"))?;
        File::open(&self.0)?.sync_all()?;
        Ok(())
    }

    pub fn access(
        &self,
        token: &str,
        board_id: &str,
        change: Option<Change>,
    ) -> Result<serde_json::Value, Error> {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(self.0.join("board.lock"))
            .map_err(|_| Error::Storage)?;
        flock(&lock, FlockOperation::LockExclusive).map_err(|_| Error::Storage)?;
        let file = File::open(self.0.join("board.json")).map_err(|_| Error::Storage)?;
        let mut state: State = serde_json::from_reader(file).map_err(|_| Error::Storage)?;
        let changed = change.is_some();
        let snapshot = state.access(
            token,
            board_id,
            change,
            chrono::DateTime::<chrono::Utc>::from(SystemTime::now()).to_rfc3339(),
        )?;
        if changed {
            self.save(&state).map_err(|_| Error::Storage)?;
        }
        Ok(snapshot)
    }
}

impl State {
    pub fn access(
        &mut self,
        token: &str,
        board_id: &str,
        change: Option<Change>,
        at: String,
    ) -> Result<serde_json::Value, Error> {
        self.access_with_owner(token, board_id, change, at, None)
    }

    pub(crate) fn access_with_owner(
        &mut self,
        token: &str,
        board_id: &str,
        change: Option<Change>,
        at: String,
        owner: Option<&str>,
    ) -> Result<serde_json::Value, Error> {
        let member = self
            .members
            .iter()
            .find(|member| bool::from(member.token.as_bytes().ct_eq(token.as_bytes())))
            .ok_or(Error::Unauthorized)?;
        if board_id.is_empty() && change.is_none() {
            let boards: Vec<_> = self
                .boards
                .iter()
                .filter(|(_, board)| board.members.contains(&member.did))
                .map(|(id, board)| {
                    let mut entry = serde_json::json!({"id": id, "title": board.title});
                    if let Some(icon) = &board.icon {
                        entry["icon"] = serde_json::json!(icon);
                    }
                    entry
                })
                .collect();
            return Ok(
                serde_json::json!({"boards": boards, "viewer": member.did, "viewer_label": member.label}),
            );
        }
        let board = self
            .boards
            .get_mut(board_id)
            .filter(|board| board.members.contains(&member.did))
            .ok_or(Error::Missing)?;

        let can_edit_profile =
            member.role == Role::Human && owner.is_none_or(|did| did == member.did);
        if change.as_ref().is_some_and(Change::requires_owner)
            && (!can_edit_profile
                || (owner.is_none()
                    && matches!(
                        change.as_ref().map(|change| &change.operation),
                        Some(Action::AddAgent { .. })
                    )))
        {
            return Err(Error::Forbidden);
        }

        let request = change
            .as_ref()
            .and_then(|change| change.request_id.as_ref().map(|id| (id, change)))
            .map(|(id, change)| {
                if !valid_key(id) {
                    return Err(Error::Invalid);
                }
                let encoded = serde_json::to_vec(change).map_err(|_| Error::Storage)?;
                let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(encoded));
                Ok((format!("{}:{id}", member.did), digest))
            })
            .transpose()?;
        let repeated = match request
            .as_ref()
            .and_then(|(key, _)| board.requests.get(key))
        {
            Some(existing)
                if request
                    .as_ref()
                    .is_some_and(|(_, digest)| digest == existing) =>
            {
                true
            }
            Some(_) => return Err(Error::Conflict),
            None => false,
        };

        if let Some(change) = change.filter(|_| !repeated) {
            if board.revision != change.revision {
                return Err(Error::Conflict);
            }
            let attribution = Attribution {
                author: member.did.clone(),
                at,
            };
            match change.operation {
                Action::CreateWorkstream { title } => {
                    if !matches!(member.role, Role::Human | Role::Agent) {
                        return Err(Error::Forbidden);
                    }
                    if !valid_key(&change.workstream) || !valid_text(&title) {
                        return Err(Error::Invalid);
                    }
                    if board.streams.contains_key(&change.workstream) {
                        return Err(Error::Conflict);
                    }
                    board.streams.insert(
                        change.workstream,
                        WorkstreamData {
                            title: title.trim().into(),
                            archived: false,
                            plan: Default::default(),
                            timeline: vec![],
                            milestones: vec![],
                            decisions: vec![],
                            checklist: Default::default(),
                            crafts: vec![],
                        }
                        .into(),
                    );
                }
                Action::EditCard {
                    kind,
                    id,
                    title,
                    archived,
                } => {
                    if !change.workstream.is_empty()
                        || (title.is_none() && archived.is_none())
                        || title.as_deref().is_some_and(|text| !valid_text(text))
                    {
                        return Err(Error::Invalid);
                    }
                    let (name, hidden) = match kind {
                        CardKind::Workstream => {
                            let card = board.streams.get_mut(&id).ok_or(Error::Missing)?;
                            (&mut card.title, &mut card.archived)
                        }
                        CardKind::Idea => {
                            let card = board.future.get_mut(&id).ok_or(Error::Missing)?;
                            (&mut card.title, &mut card.archived)
                        }
                    };
                    if let Some(title) = title {
                        *name = title.trim().into();
                    }
                    if let Some(archived) = archived {
                        *hidden = archived;
                    }
                }
                Action::SetProfile {
                    title,
                    icon,
                    statuses,
                } => {
                    if !change.workstream.is_empty()
                        || title.trim().is_empty()
                        || title.chars().count() > 120
                        || title.chars().any(char::is_control)
                        || icon.as_ref().is_some_and(|icon| {
                            icon.trim().is_empty()
                                || icon.chars().count() > 12
                                || icon.chars().any(char::is_whitespace)
                                || icon.chars().any(char::is_control)
                        })
                    {
                        return Err(Error::Invalid);
                    }
                    if let Some(statuses) = statuses {
                        if statuses.iter().any(|(key, style)| {
                            !matches!(key.as_str(), "queued" | "in_progress" | "blocked" | "done")
                                || style.label.trim().is_empty()
                                || style.label.chars().count() > 32
                                || style.label.chars().any(char::is_control)
                                || !matches!(
                                    style.color.as_str(),
                                    "gray" | "purple" | "red" | "green" | "blue" | "orange"
                                )
                        }) {
                            return Err(Error::Invalid);
                        }
                        board.statuses = statuses;
                    }
                    board.title = title.trim().into();
                    board.icon = icon;
                }
                Action::MoveItem { item, status } => {
                    if !change.workstream.is_empty() {
                        return Err(Error::Invalid);
                    }
                    let record = board.future.get_mut(&item).ok_or(Error::Missing)?;
                    record.status = status;
                    record.updates.push(FutureUpdate {
                        note: "Changed status.".into(),
                        status_only: true,
                        owner: record.owner.clone(),
                        status,
                        attribution,
                    });
                }
                Action::AddAgent { did } => {
                    if change.request_id.is_none() || !change.workstream.is_empty() {
                        return Err(Error::Invalid);
                    }
                    if !self.members.iter().any(|candidate| {
                        candidate.did == did
                            && matches!(candidate.role, Role::Agent | Role::FutureAgent)
                    }) {
                        return Err(Error::Forbidden);
                    }
                    if board.members.contains(&did) {
                        return Err(Error::Conflict);
                    }
                    board.members.push(did);
                }
                Action::Future { change } => {
                    let future_members = self
                        .members
                        .iter()
                        .filter(|candidate| {
                            board.members.contains(&candidate.did)
                                && match &change {
                                    FutureChange::Assign { .. } if member.role != Role::Human => {
                                        candidate.role == Role::Human
                                    }
                                    _ => true,
                                }
                        })
                        .map(|candidate| candidate.did.as_str())
                        .collect::<Vec<_>>();
                    apply_future(
                        &mut board.future,
                        &future_members,
                        member,
                        change,
                        attribution,
                    )?;
                }
                Action::SaveCraft {
                    name,
                    description,
                    tags,
                    version,
                    body,
                    note,
                } => {
                    if !can_edit_crafts(member.role) {
                        return Err(Error::Forbidden);
                    }
                    if !change.workstream.is_empty()
                        || !valid_key(&name)
                        || !valid_text(&description)
                        || description.len() > 1024
                        || tags.len() > 16
                        || tags.iter().any(|tag| !valid_key(tag) || tag.len() > 32)
                        || version.is_empty()
                        || version.len() > 32
                        || version.chars().any(|c| c.is_whitespace() || c.is_control())
                        || body.trim().is_empty()
                        || body.len() > MAX_CRAFT_BODY
                        || note.as_deref().is_some_and(|note| !valid_text(note))
                    {
                        return Err(Error::Invalid);
                    }
                    let mut tags = tags;
                    tags.sort();
                    tags.dedup();
                    let revision = CraftRevision {
                        version: version.clone(),
                        board_revision: change.revision + 1,
                        note,
                        attribution,
                    };
                    let craft = board.crafts.entry(name).or_insert_with(|| Craft {
                        description: String::new(),
                        tags: vec![],
                        version: String::new(),
                        body: String::new(),
                        revisions: vec![],
                    });
                    craft.description = description.trim().into();
                    craft.tags = tags;
                    craft.version = version;
                    craft.body = body;
                    craft.revisions.push(revision);
                }
                Action::LinkCraft {
                    craft,
                    kind,
                    id,
                    linked,
                } => {
                    if !can_edit_crafts(member.role) {
                        return Err(Error::Forbidden);
                    }
                    if !change.workstream.is_empty() {
                        return Err(Error::Invalid);
                    }
                    if !board.crafts.contains_key(&craft) {
                        return Err(Error::Missing);
                    }
                    let links = match kind {
                        CardKind::Workstream => {
                            &mut board.streams.get_mut(&id).ok_or(Error::Missing)?.crafts
                        }
                        CardKind::Idea => {
                            &mut board.future.get_mut(&id).ok_or(Error::Missing)?.crafts
                        }
                    };
                    let present = links.contains(&craft);
                    if linked == present {
                        return Err(Error::Conflict);
                    }
                    if linked {
                        if links.len() >= 16 {
                            return Err(Error::Invalid);
                        }
                        links.push(craft);
                    } else {
                        links.retain(|existing| existing != &craft);
                    }
                }
                Action::Plan { change: plan } => {
                    let participants = self
                        .members
                        .iter()
                        .filter(|candidate| board.members.contains(&candidate.did))
                        .collect::<Vec<_>>();
                    let stream = board
                        .streams
                        .get_mut(&change.workstream)
                        .ok_or(Error::Missing)?;
                    stream
                        .plan
                        .apply(plan, member, &participants, attribution)?;
                }
                operation => {
                    let stream = board
                        .streams
                        .get_mut(&change.workstream)
                        .ok_or(Error::Missing)?;
                    match operation {
                        Action::AddTask { task, title } => {
                            if !matches!(member.role, Role::Human | Role::Agent) {
                                return Err(Error::Forbidden);
                            }
                            if !valid_key(&task) || !valid_text(&title) {
                                return Err(Error::Invalid);
                            }
                            if stream.checklist.contains_key(&task) {
                                return Err(Error::Conflict);
                            }
                            stream.checklist.insert(
                                task,
                                Task {
                                    title,
                                    done: false,
                                    attribution,
                                },
                            );
                            stream.total += 1;
                        }
                        Action::SetTask { task, done } => {
                            if member.role != Role::Agent {
                                return Err(Error::Forbidden);
                            }
                            let item = stream.checklist.get_mut(&task).ok_or(Error::Missing)?;
                            if item.done != done {
                                item.done = done;
                                item.attribution = attribution;
                                stream.completed =
                                    stream.checklist.values().filter(|task| task.done).count();
                            }
                        }
                        Action::Record { progress } => {
                            if member.role != Role::Agent {
                                return Err(Error::Forbidden);
                            }
                            progress.validate()?;
                            stream.milestones.push(Milestone {
                                progress,
                                attribution,
                            });
                        }
                        Action::AppendTimeline { text, evidence } => {
                            if member.role != Role::Agent {
                                return Err(Error::Forbidden);
                            }
                            if !valid_text(&text) || !valid_evidence(&evidence) {
                                return Err(Error::Invalid);
                            }
                            stream.timeline.push(TimelineEntry {
                                text,
                                evidence,
                                attribution,
                            });
                        }
                        Action::Ask {
                            question,
                            addressed_to,
                        } => {
                            if member.role != Role::Agent
                                || !board.members.contains(&addressed_to)
                                || !self.members.iter().any(|member| {
                                    member.did == addressed_to && member.role == Role::Human
                                })
                            {
                                return Err(Error::Forbidden);
                            }
                            if stream
                                .decisions
                                .last()
                                .is_some_and(|decision| decision.answer.is_none())
                            {
                                return Err(Error::Conflict);
                            }
                            if !valid_text(&question) {
                                return Err(Error::Invalid);
                            }
                            stream.decisions.push(Decision {
                                question,
                                addressed_to,
                                opened: attribution,
                                answer: None,
                            });
                        }
                        Action::CreateWorkstream { .. }
                        | Action::EditCard { .. }
                        | Action::SetProfile { .. }
                        | Action::MoveItem { .. }
                        | Action::AddAgent { .. }
                        | Action::Future { .. }
                        | Action::SaveCraft { .. }
                        | Action::LinkCraft { .. }
                        | Action::Plan { .. } => {
                            unreachable!()
                        }
                        Action::Answer { text } => {
                            let decision = stream
                                .decisions
                                .last_mut()
                                .filter(|decision| decision.addressed_to == member.did)
                                .ok_or(Error::Forbidden)?;
                            if decision.answer.is_some() {
                                return Err(Error::Conflict);
                            }
                            if !valid_text(&text) {
                                return Err(Error::Invalid);
                            }
                            decision.answer = Some(Answer { text, attribution });
                        }
                    }
                }
            }
            board.revision = board.revision.checked_add(1).ok_or(Error::Storage)?;
            if let Some((key, digest)) = request {
                board.requests.insert(key, digest);
            }
        }

        serde_json::to_value(Snapshot {
            viewer: &member.did,
            viewer_label: &member.label,
            title: &board.title,
            icon: board.icon.as_deref(),
            statuses: &board.statuses,
            can_edit_profile,
            archived_cards: if can_edit_profile {
                board
                    .streams
                    .iter()
                    .filter(|(_, stream)| stream.archived)
                    .map(|(id, stream)| ArchivedCard {
                        kind: CardKind::Workstream,
                        id,
                        title: &stream.title,
                    })
                    .chain(board.future.iter().filter(|(_, item)| item.archived).map(
                        |(id, item)| ArchivedCard {
                            kind: CardKind::Idea,
                            id,
                            title: &item.title,
                        },
                    ))
                    .collect()
            } else {
                vec![]
            },
            revision: board.revision,
            can_edit_crafts: can_edit_crafts(member.role),
            crafts: &board.crafts,
            participants: self
                .members
                .iter()
                .filter(|member| board.members.contains(&member.did))
                .map(|member| Participant {
                    did: &member.did,
                    label: &member.label,
                    role: member.role,
                })
                .collect(),
            workstreams: board
                .streams
                .iter()
                .filter(|(_, stream)| !stream.archived)
                .map(|(id, stream)| (id.as_str(), stream))
                .collect(),
            future: board
                .future
                .iter()
                .filter(|(_, item)| !item.archived)
                .map(|(id, item)| (id.as_str(), item))
                .collect(),
            ready_steps: board
                .streams
                .iter()
                .filter(|(_, stream)| !stream.archived)
                .flat_map(|(id, stream)| stream.plan.ready(id, member))
                .collect(),
            pending_plan_decisions: board
                .streams
                .iter()
                .filter(|(_, stream)| !stream.archived)
                .flat_map(|(id, stream)| stream.plan.pending(id, member))
                .collect(),
            needs_you: board
                .streams
                .iter()
                .filter(|(_, stream)| !stream.archived)
                .filter_map(|(id, stream)| {
                    let decision = stream.decisions.last()?;
                    decision.answer.is_none().then_some(Attention::Ask {
                        agent: &decision.opened.author,
                        addressed_to: &decision.addressed_to,
                        workstream: id,
                        title: &stream.title,
                        question: &decision.question,
                        at: &decision.opened.at,
                    })
                })
                .chain(
                    board
                        .future
                        .iter()
                        .filter(|(_, item)| {
                            !item.archived && matches!(item.status, FutureStatus::Blocked)
                        })
                        .filter_map(|(id, item)| {
                            let owner = item.owner.as_deref()?;
                            self.members
                                .iter()
                                .any(|candidate| {
                                    candidate.did == owner
                                        && matches!(candidate.role, Role::Agent | Role::FutureAgent)
                                })
                                .then(|| {
                                    let last = item.updates.last();
                                    Attention::Blocked {
                                        agent: owner,
                                        item: id,
                                        title: &item.title,
                                        note: last.map(|update| update.note.as_str()),
                                        at: last.map(|update| update.attribution.at.as_str()),
                                    }
                                })
                        }),
                )
                .collect(),
            needs_me: board
                .streams
                .iter()
                .filter(|(_, stream)| !stream.archived)
                .filter_map(|(id, stream)| {
                    stream
                        .decisions
                        .last()
                        .filter(|decision| {
                            decision.answer.is_none() && decision.addressed_to == member.did
                        })
                        .map(|_| id.as_str())
                })
                .collect(),
        })
        .map_err(|_| Error::Storage)
    }
}

fn apply_future(
    items: &mut BTreeMap<String, FutureItem>,
    owners: &[&str],
    actor: &Member,
    change: FutureChange,
    attribution: Attribution,
) -> Result<(), Error> {
    match change {
        FutureChange::Add {
            item,
            title,
            owner,
            note,
        } => {
            let allowed = match owner.as_deref() {
                None => matches!(actor.role, Role::Human | Role::Agent),
                Some(owner) => {
                    owner == actor.did || (actor.role == Role::Human && owners.contains(&owner))
                }
            };
            if !allowed {
                return Err(Error::Forbidden);
            }
            if !valid_key(&item) || !valid_text(&title) || !valid_text(&note) {
                return Err(Error::Invalid);
            }
            if items.contains_key(&item) {
                return Err(Error::Conflict);
            }
            let mut record = FutureItem {
                title,
                archived: false,
                owner,
                claimed_by: None,
                status: FutureStatus::Queued,
                updates: Vec::new(),
                crafts: Vec::new(),
            };
            record.update(note, attribution);
            items.insert(item, record);
        }
        FutureChange::Assign { item, owner, note } => {
            if !owners.contains(&owner.as_str()) {
                return Err(Error::Forbidden);
            }
            if !valid_text(&note) {
                return Err(Error::Invalid);
            }
            let record = items.get_mut(&item).ok_or(Error::Missing)?;
            if record.owner.as_deref() != Some(&actor.did)
                && (record.owner.is_some() || actor.role != Role::Human)
            {
                return Err(Error::Conflict);
            }
            record.owner = Some(owner);
            record.claimed_by = None;
            record.update(note, attribution);
        }
        FutureChange::Claim { item, note } => {
            if !matches!(actor.role, Role::Human | Role::Agent) {
                return Err(Error::Forbidden);
            }
            if !valid_text(&note) {
                return Err(Error::Invalid);
            }
            let record = items.get_mut(&item).ok_or(Error::Missing)?;
            if record.archived || matches!(record.status, FutureStatus::Done) {
                return Err(Error::Invalid);
            }
            if record.owner.is_some() {
                return Err(Error::Conflict);
            }
            record.owner = Some(actor.did.clone());
            record.claimed_by = Some(actor.did.clone());
            record.update(note, attribution);
        }
        FutureChange::Unclaim { item, note } => {
            if !valid_text(&note) {
                return Err(Error::Invalid);
            }
            let record = items.get_mut(&item).ok_or(Error::Missing)?;
            if record.owner.as_deref() != Some(&actor.did) {
                return Err(Error::Forbidden);
            }
            record.owner = None;
            record.claimed_by = None;
            if matches!(record.status, FutureStatus::InProgress) {
                record.status = FutureStatus::Queued;
            }
            record.update(note, attribution);
        }
        FutureChange::Update { item, status, note } => {
            let record = items.get_mut(&item).ok_or(Error::Missing)?;
            if !matches!(actor.role, Role::Human | Role::Agent | Role::FutureAgent)
                || record.owner.as_deref() != Some(&actor.did)
            {
                return Err(Error::Forbidden);
            }
            if !valid_text(&note) {
                return Err(Error::Invalid);
            }
            record.status = status;
            record.update(note, attribution);
        }
    }
    Ok(())
}

pub(super) const MAX_CRAFT_BODY: usize = 32 * 1024;

pub(super) fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

impl Progress {
    fn validate(&self) -> Result<(), Error> {
        if valid_text(&self.summary)
            && valid_text(&self.next_step)
            && valid_evidence(&self.evidence)
        {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}

pub(super) fn valid_evidence(evidence: &[String]) -> bool {
    evidence.len() <= 20
        && evidence.iter().all(|link| {
            link.len() <= 2048
                && url::Url::parse(link).is_ok_and(|url| {
                    matches!(url.scheme(), "http" | "https")
                        && url.host().is_some()
                        && url.username().is_empty()
                        && url.password().is_none()
                })
        })
}

pub(super) fn valid_text(text: &str) -> bool {
    !text.trim().is_empty() && text.len() <= 4096
}

impl Member {
    pub fn demo(label: &str, role: Role) -> Self {
        let did = format!(
            "did:plc:{}",
            rand::random::<[u8; 24]>()
                .into_iter()
                .map(|byte| char::from(b"abcdefghijklmnopqrstuvwxyz234567"[usize::from(byte & 31)]))
                .collect::<String>()
        );
        Self {
            did,
            label: label.into(),
            role,
            token: URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>()),
        }
    }
}

#[path = "seed.rs"]
pub(super) mod seed;
