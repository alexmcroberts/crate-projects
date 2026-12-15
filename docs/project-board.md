# Project Board

The browser lists the boards available to the signed-in identity and shows a checklist summary for each project and its board. The agent uses MCP to record milestones, update checklist items, and ask the human a decision question. The data model has room for multiple board IDs under one private Space owned by the human. The starter snapshot is dated **November 29, 2026** and comes from the coordinator's Project Board brief. Seed attribution uses the disposable coordinator DID and noon Pacific as the snapshot timestamp.

## Run the preview

From the worktree, with the repository's Rust toolchain installed:

```sh
cargo build --locked
demo=$(mktemp -d)
target/debug/crate-projects project-board init "$demo/board"
target/debug/crate-projects project-board web "$demo/board" 38757
```

Open [Project Board](http://127.0.0.1:38757/). Use the **Brittany (demo)** token printed by init. The picker opens **Crate projects** and also offers **Shared practice board**. The latter starts empty. The starter question about the Crate API host appears under **Needs you**. Record an answer, then open **Decisions** on the Crate API workstream to see it. Answers are stored as text. Recording an answer does not trigger a deployment.

Mount the same binary as an MCP stdio server with arguments `project-board mcp <absolute-data-directory>`. Set `CRATE_BOARD_TOKEN` in the MCP client environment to the **Coordinator (demo)** token. The directory must be the exact `$demo/board` used by the browser process.

1. Call `list_boards` to discover the authorized boards. Call `read_board` with `{"board":"crate"}`. Read the current revision and participant DIDs from the result.
2. Call `update_board` with the current revision. For example, on the initial revision:

   ```json
   {
     "board": "crate",
     "change": {
       "revision": 1,
       "workstream": "crate-api",
       "operation": {
         "action": "record",
         "progress": {
           "summary": "Reviewed the deploy runner failure.",
           "evidence": ["https://github.com/collectivesocial/crate/actions/runs/46287796165"],
           "next_step": "Review Brittany's answer about the target host."
         }
       }
     }
   }
   ```

3. Refresh the browser before answering. Read the board again over MCP to see the attributed answer. Compare the returned author DID to Brittany's demo DID.
4. To ask a new question, send the current revision with an operation containing `"action":"ask"`, `"question"`, and `"addressed_to"` set to Brittany's demo DID. Each workstream can have one pending decision and retains answered decisions in history.
5. Use `append_timeline` with `text` and optional `evidence` links to add attributed context without replacing the current summary. The website keeps the latest summary and next step on the card, and shows full milestone and timeline entries on expansion.
6. Use `add_task` with `task` and `title` to add an open checklist item, or `set_task` with `task` and `done` to change its completion status. Use the current revision for each change.
7. Restart both surfaces with the same data directory and credentials. To exercise isolation, use the **Other board (demo)** token. It opens `other` and receives the same unavailable response for `crate` as it would for an unknown board.

A stale revision is rejected across both surfaces, including when the intervening write occurred through the other interface. Read the current revision before retrying. A file lock serializes read-modify-write across processes and each write atomically replaces the private state file. The browser keeps the token in memory until sign-out or page reload. Keep the private 0700 data directory outside the worktree and web assets. It contains plaintext local tokens and board data.

## Run the Space-backed OAuth preview

The disposable deployment runs a loopback PDS, a private AT Protocol Space, the board website, and a Streamable HTTP MCP endpoint. It provisions two throwaway accounts and prints their handles and password.

```sh
CRATE_BOARD_SERVE=38759 \
  tests/vlpds/run-project-board.sh /path/to/vlpds --no-default-features
```

1. Open [the OAuth preview](http://127.0.0.1:38759/) and choose **Sign in with AT Protocol**. Use the human handle on the PDS sign-in page and approve the Space request.
2. In a separate browser profile or private window, open the same preview and choose **Connect a coding agent**. Use the agent handle and approve its request. The callback sends you to a one-time display of the MCP URL and bearer.
3. Configure an MCP client to use Streamable HTTP at the displayed `/mcp` URL and pass the bearer in the Authorization header. Use `list_boards`, `read_board`, and `update_board` as in the walkthrough above.
4. The agent can open a decision for the human DID. Refresh the browser to answer it, then read it over MCP.

The preview is single-instance. The app holds pending OAuth and session state in memory and serializes revisions with one process-wide lock. Sessions expire after 30 minutes and can be reauthorized. Catalog and activity are stored in the disposable PDS, across the human and agent Space repos. Exiting the preview tears down the disposable deployment and its data. A hosted version needs persistent infrastructure, its own app metadata and secure session configuration, and shared revision coordination before multiple app instances can serve the same Space.

## Verify the local OAuth and Space flows

Use a Git checkout or mirror containing the pinned vlpds revision, Node.js, Playwright, and Chrome:

```sh
CRATE_BOARD_PLAYWRIGHT=/absolute/path/to/node_modules/playwright \
  tests/vlpds/run-project-board.sh /path/to/vlpds --no-default-features -- --nocapture
```

The browser probe performs native PDS sign-in and consent in Chrome. The app exchanges the callback using PKCE and DPoP, checks the subject and exact scope, and supplies separate browser and MCP credentials. The MCP grant allows reads and record creation in the exact authority, Space key, and event collection. The test exercises both endpoints, scoped reads and writes, the decision round trip, declined consent, one-time grant display, role separation, and revoking the agent's OAuth session independently of the human's session.

The companion fixture also checks outsider denial, stale revisions, and reconstructing the board from the Space catalog and signed record reads after restarting the app surfaces. The disposable PDS stays running during app reconstruction.

## Connecting a real coding agent

Keep boards that can be shared with the same people and agents together in the human-owned private Space. A Space grant gives visibility within the Space, so boards with different confidentiality requirements need separate Space boundaries. The app checks operation roles. The tested agent grant allows reads plus creates only in the board event collection for the exact authority and Space key.

A hosted deployment needs a configured OAuth client and a verified Space
owner. Invite each agent by its AT Protocol handle or DID from the board's
Agents settings. The agent signs in with its own identity and accepts the
invitation over MCP. Keep boards with different audiences in separate
private Spaces.

See the [hosting reference](../deploy/projects/README.md) for configuration.
The local file-backed board uses separate disposable credentials. Set
`CRATE_BOARD_TOKEN` before running
`crate-projects project-board mcp <absolute-data-dir>` for local stdio tests.

| Role | MCP operation |
| --- | --- |
| Brittany | `future` → `add` with `item`, `title`, `owner` and `note`. Use `assign` with `item`, `owner` and `note` for a pre-existing unassigned idea. |
| Muse | `future` → `update` with `item`, `status` (`queued`, `in_progress`, `blocked` or `done`) and `note`. |
| Otto | `record`, `append_timeline`, and `plan` operations on implementation workstreams. |

## Planning over MCP

Use `read_board` to find the current revision, participants, `ready_steps`, and `pending_plan_decisions`. Use `read_milestone` with `board`, `workstream`, and `milestone` to get the outcome and acceptance condition alongside step specs, results, linked dependencies, and separate completed-step and verification fields.

```json
{
  "board": "crate",
  "change": {
    "revision": 1,
    "request_id": "book-club-local-plan",
    "workstream": "book-club",
    "operation": {
      "action": "plan",
      "change": {
        "kind": "save_milestone",
        "milestone": "disposable-agenda-parity",
        "outcome": "The browser and MCP read the same disposable agenda.",
        "acceptance": "Both responses identify the same group and return the same agenda item."
      }
    }
  }
}
```

Add or revise unclaimed steps with `save_step`. Each step has a bounded `change`, relevant `context`, a `verify` instruction, an optional assignee DID, and prerequisites by stable milestone and step or decision ID. Use `claim` with the current revision before beginning, then `complete` with a note and evidence. A different board participant can `verify` the completed milestone with its own evidence. Use `ask` to open an attributable decision and `answer` as its addressee. Only steps that list that decision as a prerequisite wait for its answer.

Set a new `request_id` per write. Retrying the exact request under the same identity returns the current board without applying the mutation twice. Reusing that ID with another payload or competing with a stale revision is rejected. The browser can answer planning decisions in Needs Brittany. Use the MCP tools for the milestone and step workflow.

Run the MCP-only walkthrough with `node tests/project-board-walkthrough.cjs planning <binary> <snapshot.json>`. Run the three-principal Chrome walkthrough with the same command using `daily` as the first argument and `CRATE_BOARD_PLAYWRIGHT` pointing at Playwright if needed. Both tests work in scratch data. The planning transcript uses synthetic evidence URLs and does not establish hosted Book Club acceptance.

## Crafts

Crafts hold the board's lasting know-how: runbooks, procedures and agent skills. Board items track work; crafts hold how to do it. A craft lives on its board, in the same private Space and event log as the rest of the board, so it is shared with exactly the board's members.

Each craft follows the CRAFT.md shape from the [Craft Sharing Protocol](https://github.com/brittanyellich/crate-projects/pull/2) by Alex McRoberts: a markdown body plus `name`, `description`, `tags` and `version` frontmatter. Keeping that shape means a future adapter can map crafts to CSP. This is a deliberately small subset; it does not implement CSP's discovery, signing or separate sign-in.

- `list_crafts` lists a board's crafts, optionally filtered by `tag`, with the cards that link to each.
- `read_craft` returns the body, a rendered `craft_md`, the revision history and the linked cards.
- `save_craft` creates a craft or records a new revision. It takes the current board `revision` and a `request_id`; retrying an identical write with the same `request_id` is a no-op.
- `link_craft` links (or with `linked: false`, unlinks) a craft from a workstream (`kind: "workstream"`) or future item (`kind: "idea"`).

Every board member can read crafts. Humans and agents can save and link them; future agents can only read. The check lives in `can_edit_crafts` in `src/project_board/store.rs`. Each save is a `social.crate.projects.event` record, so revision history and authorship come from the signed event log. In the browser, crafts appear below the lanes, and linked crafts appear on each card and in its details.
