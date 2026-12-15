use super::*;

pub(super) fn demo() -> (State, Vec<(String, String)>) {
    let human = Member::demo("Brittany (demo)", Role::Human);
    let agent = Member::demo("Coordinator (demo)", Role::Agent);
    let outsider = Member::demo("Other board (demo)", Role::Human);
    let credentials = [&human, &agent, &outsider]
        .into_iter()
        .map(|member| (member.label.clone(), member.token.clone()))
        .collect();
    (state(human, agent, outsider), credentials)
}

pub(in crate::project_board) fn state(human: Member, agent: Member, outsider: Member) -> State {
    let attribution = || Attribution {
        author: agent.did.clone(),
        at: "2026-11-29T12:00:00-08:00".into(),
    };
    let rows = [
        (
            "book-club",
            "Book Club",
            "Two fictional clubs have isolated agendas in the local browser and MCP preview.",
            None,
            "Test a real Group Host sign-in and agenda read.",
        ),
        (
            "planner",
            "Planner",
            "Linked period planning passed post-merge CI.",
            None::<&str>,
            "Verify the integrated hosted experience.",
        ),
        (
            "lexicon",
            "Create a Lexicon",
            "A fresh agent authored a community-event schema and validated examples.",
            None,
            "Review the local Skill for release.",
        ),
        (
            "crate-api",
            "Crate API deployment",
            "The demo release is ready for a hosting decision.",
            None,
            "Choose a host with the board owner.",
        ),
    ];
    let streams = rows
        .into_iter()
        .map(|(id, title, summary, evidence, next_step)| {
            (
                id.into(),
                Workstream {
                    archived: false,
                    title: title.into(),
                    crafts: Vec::new(),
                    checklist: BTreeMap::from([
                        (
                            "initial-review".into(),
                            Task {
                                title: summary.into(),
                                done: true,
                                attribution: attribution(),
                            },
                        ),
                        (
                            "follow-up".into(),
                            Task {
                                title: next_step.into(),
                                done: false,
                                attribution: attribution(),
                            },
                        ),
                    ]),
                    timeline: Vec::new(),
                    plan: Plan::default(),
                    completed: 1,
                    total: 2,
                    milestones: vec![Milestone {
                        progress: Progress {
                            summary: summary.into(),
                            evidence: evidence.into_iter().map(str::to_owned).collect(),
                            next_step: next_step.into(),
                        },
                        attribution: attribution(),
                    }],
                    decisions: (id == "crate-api")
                        .then(|| Decision {
                            question: "Which host should run the Crate API now?".into(),
                            addressed_to: human.did.clone(),
                            opened: attribution(),
                            answer: None,
                        })
                        .into_iter()
                        .collect(),
                },
            )
        })
        .collect();
    let boards = BTreeMap::from([
        (
            "crate".into(),
            Board {
                icon: None,
                statuses: Default::default(),
                title: "Crate projects".into(),
                members: vec![human.did.clone(), agent.did.clone()],
                revision: 1,
                future: BTreeMap::new(),
                requests: BTreeMap::new(),
                crafts: BTreeMap::new(),
                streams,
            },
        ),
        (
            "sandbox".into(),
            Board {
                icon: None,
                statuses: Default::default(),
                title: "Shared practice board".into(),
                members: vec![human.did.clone(), agent.did.clone()],
                revision: 1,
                future: BTreeMap::new(),
                requests: BTreeMap::new(),
                crafts: BTreeMap::new(),
                streams: BTreeMap::new(),
            },
        ),
        (
            "other".into(),
            Board {
                icon: None,
                statuses: Default::default(),
                title: "Other board".into(),
                members: vec![outsider.did.clone()],
                revision: 1,
                future: BTreeMap::new(),
                requests: BTreeMap::new(),
                crafts: BTreeMap::new(),
                streams: BTreeMap::new(),
            },
        ),
    ]);
    State {
        members: vec![human, agent, outsider],
        boards,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::project_board) struct Daily {
    at: String,
    #[serde(default)]
    extra_implementation_agent: bool,
    streams: BTreeMap<String, Stream>,
    future: BTreeMap<String, Idea>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stream {
    #[serde(default)]
    plan: Vec<PlanChange>,
    title: String,
    progress: Progress,
    question: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Idea {
    title: String,
    note: String,
}

pub(in crate::project_board) fn daily(
    input: Daily,
) -> anyhow::Result<(State, Vec<(String, String)>)> {
    anyhow::ensure!(
        !input.streams.is_empty(),
        "the daily snapshot needs workstreams"
    );
    chrono::DateTime::parse_from_rfc3339(&input.at)?;
    let human = Member::demo("Brittany (disposable)", Role::Human);
    let otto = Member::demo("Otto (disposable)", Role::Agent);
    let muse = Member::demo("Muse (disposable)", Role::FutureAgent);
    let attribution = || Attribution {
        author: "Coordinator notes (imported)".into(),
        at: input.at.clone(),
    };
    let streams = input
        .streams
        .into_iter()
        .map(|(id, row)| {
            anyhow::ensure!(
                valid_key(&id) && valid_text(&row.title) && row.progress.validate().is_ok(),
                "invalid workstream {id}"
            );
            anyhow::ensure!(
                row.question.as_deref().is_none_or(valid_text),
                "invalid decision in {id}"
            );
            let mut plan = Plan::default();
            for change in row.plan {
                plan.apply(change, &human, &[&human, &otto, &muse], attribution())
                    .map_err(|error| anyhow::anyhow!("invalid initial plan in {id}: {error:?}"))?;
            }
            let decisions = row
                .question
                .into_iter()
                .map(|question| Decision {
                    question,
                    addressed_to: human.did.clone(),
                    opened: attribution(),
                    answer: None,
                })
                .collect();
            Ok((
                id,
                Workstream {
                    archived: false,
                    title: row.title,
                    milestones: vec![Milestone {
                        progress: row.progress,
                        attribution: attribution(),
                    }],
                    timeline: Vec::new(),
                    plan,
                    decisions,
                    crafts: Vec::new(),
                    checklist: BTreeMap::new(),
                    completed: 0,
                    total: 0,
                },
            ))
        })
        .collect::<anyhow::Result<_>>()?;
    let future = input
        .future
        .into_iter()
        .map(|(id, idea)| {
            anyhow::ensure!(
                valid_key(&id) && valid_text(&idea.title) && valid_text(&idea.note),
                "invalid future idea {id}"
            );
            let mut item = FutureItem {
                archived: false,
                title: idea.title,
                owner: None,
                claimed_by: None,
                status: FutureStatus::Queued,
                updates: Vec::new(),
                crafts: Vec::new(),
            };
            item.update(idea.note, attribution());
            Ok((id, item))
        })
        .collect::<anyhow::Result<_>>()?;
    let mut members = vec![human, otto, muse];
    if input.extra_implementation_agent {
        members.push(Member::demo("Reviewer (disposable)", Role::Agent));
    }
    let boards = BTreeMap::from([(
        "crate".into(),
        Board {
            icon: None,
            statuses: Default::default(),
            title: "Crate".into(),
            members: members.iter().map(|member| member.did.clone()).collect(),
            revision: 1,
            streams,
            future,
            requests: BTreeMap::new(),
            crafts: BTreeMap::new(),
        },
    )]);
    let credentials = members
        .iter()
        .map(|member| (member.label.clone(), member.token.clone()))
        .collect();
    Ok((State { members, boards }, credentials))
}
