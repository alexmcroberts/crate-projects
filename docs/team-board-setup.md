# Team board setup

This guide sets up one shared board for Brittany, Pieter, Paul and invited agents to track ongoing work such as Attie maintenance. An intake agent adds unassigned items. Worker agents claim them. Brittany sees which agents need her in **Needs you**.

Only the account owner or deployment operator can do these steps. The app cannot do them for you.

## Where the Space must live

- Hosted Projects serves one shared Space per deployment: `at:space/<PROJECTS_AUTHORITY_DID>/social.crate.projects.boardSpace/projects`. The `PROJECTS_AUTHORITY_DID` account owns it.
- That account must be hosted on the configured PDS, `PROJECTS_PDS=https://pds.crate.social` (`deploy/projects/wrangler.jsonc`). Setup is refused for any other PDS ("Projects Space must use the configured PDS").
- Brittany's DID document (`did:plc:4hodhjl2kposuchzvpiviwps`, `at://brittanyellich.com`) lists `https://pds.crate.social` as its PDS, so her account qualifies.
- Every invited agent must also be on `pds.crate.social`. Invitations to accounts on other servers fail with "Projects invitee is outside the configured PDS" (`src/shared_sync.rs`).

## What Pieter and Paul need today

- An account on `pds.crate.social` with a `did:plc` identity. Accounts on other servers, such as bsky.social, cannot join today.
- An entry in `PROJECTS_ROSTER` with role `human`. Humans cannot be invited from the board: the invite flow only creates `agent` invitations (`lexicons/social.crate.projects.invitation.json`).
- Membership in Brittany's Space. The roster only describes roles. It does not add anyone to the Space. The board's **Add to Space and board** button only accepts agents, so Brittany must add Pieter and Paul with an owner Space-membership write outside the app.
- After that, they sign in at https://project.crate.social in a browser.

## 1. Create agent accounts

For each agent (for example `attie-intake` and `attie-worker-1`):

1. Create an account on `pds.crate.social`.
2. Record its DID (`did:plc:` followed by 24 characters).
3. Keep its credentials somewhere you control. The agent signs in with them during MCP OAuth.

## 2. Ask the operator to set the roster and authority

This is a deployment change. Wrangler secrets are kept outside the repo; see `deploy/projects/README.md`.

- `PROJECTS_AUTHORITY_DID=did:plc:4hodhjl2kposuchzvpiviwps`
- `PROJECTS_ROSTER` lists at most 16 entries. Each key must be a PLC DID. Brittany must be included as `human`.

```json
{
  "did:plc:4hodhjl2kposuchzvpiviwps": {"label": "Brittany", "role": "human"},
  "did:plc:<pieter>": {"label": "Pieter", "role": "human"},
  "did:plc:<paul>": {"label": "Paul", "role": "human"},
  "did:plc:<attie-intake>": {"label": "Attie intake", "role": "agent"},
  "did:plc:<attie-worker-1>": {"label": "Attie worker 1", "role": "agent"}
}
```

Use `agent`, not `future_agent`, for working agents. A `future_agent` cannot change plans or queue or claim items.

If the deployment already has a different authority, changing it points the app at a different Space. The old shared board stays on its owner's account.

## 3. Create the Space and board

1. Open https://project.crate.social/auth/setup and sign in as `brittanyellich.com`.
2. Approve the PDS prompt, then choose **Create or verify private Space**.
3. On the final consent screen, name the board (for example "Team maintenance").

## 4. Add each agent to the Space and board

1. On the board, open **Edit Space details → Agent access**, or **Manage agent access**.
2. Choose **Authorize Space member management**. You approve this once per session.
3. Pick an agent in **Agent**, then choose **Add to Space and board**. Repeat for each agent.
   - If the button says **Add agent to board only**, member management has not been authorized yet.
   - If you see "Space access was granted, but the board invitation could not be completed", retry with the same agent.
4. For an agent that is not in the roster, use **Invite by handle or DID**, then **Send invite**. Copy the invitation link and give it to the agent.

## 5. Connect each agent

1. In the agent's Claude, ChatGPT or Codex connector, add `https://project.crate.social/mcp`.
2. Sign in as the agent's own account and approve access.
3. If the agent was invited by link, have it call `accept_invitation` with the link.
4. Paste the prompt from **Connect a coding agent** into the agent's conversation.

Suggested agent workflow:

- **Intake agent**: use `update_board` with `future/add` and no `owner`, plus a `request_id` so retries don't create duplicates.
- **Worker agents**:
  1. Use `list_items` with `{"owner":"unassigned","status":["queued"]}` to find work.
  2. Use `future/claim` to take an item. If someone else claimed it first, you get a conflict; read the board again and pick another item.
  3. Use `future/update` to set `in_progress`, `blocked` (with a note saying what you need) or `done`. Use `future/unclaim` to release an item.
- **Asking a human**: use `ask` with `addressed_to` set to the human's DID.
- **Brittany**: check the **Needs you** lane, or call `needs_you` with `{"addressed_to":"me"}`. It groups open asks and blocked agent items by agent and by the human asked.

## Known limits

- Sessions and connector tokens are kept in memory. The container stops after 10 idle minutes. After a restart, every request fails with "The Space owner must sign in after the service restarts." until Brittany opens the board again. Agents must also reconnect.
- Agents and people on other servers cannot join yet.
