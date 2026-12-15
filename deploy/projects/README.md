# Hosted Projects

The website is `https://project.crate.social/`. The Streamable HTTP resource and OAuth audience are exactly `https://project.crate.social/mcp`. Its protected-resource metadata is `/.well-known/oauth-protected-resource/mcp`. Projects supports pinned public OAuth clients for Claude, ChatGPT, and Codex. Codex uses the published native client ID and an ephemeral loopback callback, and ChatGPT uses its exact hosted callback with PKCE and its advertised public-client method. Projects returns the issuer in connector callbacks. The release does not use dynamic registration, pasted demo tokens, or a local PDS fixture.

## Routing and storage

See [Projects records and storage](records.md) for the Lexicon, replay model, and browser storage boundaries.

The dedicated `crate-projects` Worker restricts host and path and forwards browser, OAuth and MCP requests to one named `ProjectsContainer` on port 8084. It follows Planner's named-container overlay and does not share the container or secrets with Planner or Chat. It checks readiness before forwarding and never retries a forwarded write. Ten idle minutes stop the lite container. Keep one instance while it serializes board revisions in memory. Records are in the PDS, so container replacement does not reset board revisions or history.

On the hosted release, in-flight OAuth transactions are in memory. With `PROJECTS_BROWSER_KEY_B64`, `PROJECTS_MCP_KEY_B64` and `PROJECTS_POLICY_KEY_B64` set, browser sessions, MCP connector refresh tokens and the owner's saved policy grants are sealed with those keys and stored in the Worker's Durable Object storage (`projects-policy-store.internal`), so they survive container replacement and idle shutdown. Without those keys they are in memory and must be reauthorized after a restart. When no saved policy grant exists, the authority must sign in after a container restart to establish its private policy session before any records are read. With a saved grant (**Let agents reconnect after a restart** on the shared board, or the policy toggle on a personal Space), the grant is reattached when the Space is rebuilt and is used whenever the owner's live session cannot answer, so agents keep working without the owner reopening the board. That session can validate policy for up to 30 minutes and is checked on each access. Browser and connector access tokens have the broker's five-minute lifetime. An independently revoked PDS grant fails the next delegation request. Signed Space reads and record creation are bound to the verified actor and exact authority, Space key and collection. The existing shared Space keeps its fixed roster. Other browser users with PLC identities on the configured PDS can set up their own private Projects Space. Personal board sign-in requests an OAuth scope limited by `authority=self` to the same Space type, key and collection. Personal grants use the hosted session lifetime. Personal Spaces start owner-only. Browser owners can create and switch between their own private Projects Spaces on this PDS. Creation uses a separate consent flow and persists the board catalog, name and icon. Cross-PDS onboarding and invitations for these Spaces remain separate work.

## Returning browsers in local deployments

For an HTTPS fixture or a private single-process deployment, set both `PROJECTS_BROWSER_SESSION_DIR` and `PROJECTS_BROWSER_SESSION_KEY_PATH`. Create the directory outside the repository and static files with mode 0700, and supply a private, process-owned 32-byte random key file with mode 0600 outside the directory. Keep the same directory, key, OAuth signing key, client URL and Space configuration across restarts. Losing or changing them requires a new sign-in.

Expose `/oauth/atproto/projects-browser-metadata.json` at the app origin for the browser refresh client. Browser consent uses that separate client for normal board access. Setup and MCP continue using their existing clients and lifetimes. The cookie is an opaque HTTPS-only identifier, with a 400-day maximum age. The OAuth token set and DPoP key are encrypted with AES-256-GCM, bound to the cookie fingerprint, PDS, client and exact scopes, and saved atomically after a refresh. One process holds the store lock. Logout removes the local session. An issuer that rejects the refresh grant requires the browser to sign in again. Issuer grant lifetimes, revocation, and browser cookie retention can shorten the session. The inspected vlpds source allows confidential clients up to 730 days from consent and a 91-day rolling refresh interval, with access tokens lasting at most 15 minutes. These are source defaults, not an acceptance result for the deployed issuer. An interrupted issuer rotation can also require a new sign-in.

The owner can reestablish the private policy check by reopening the board after restart. Agents still require their own MCP consent and an active owner policy source, which a saved policy grant provides. On Cloudflare, the Worker provides this store through Durable Object storage when `PROJECTS_BROWSER_KEY_B64` is set; see the persistence notes below. Planner can reuse the encrypted-store and SDK rotation pattern with its own client, scope binding, key and storage namespace.

## Connect a coding agent

Open **Connect a coding agent** from the board, add the listed MCP URL in the Claude, ChatGPT, or Codex connector, and copy the workflow prompt into the agent's conversation. The Space owner and deployment operator must first verify the agent's own AT Protocol identity, grant it membership in the private Space, configure its roster role, and ensure the board catalog allows that identity. The agent then signs in and approves its own connector access.

On the configured shared board, open **Edit Space details → Agent access** or **Manage agent access**. Choose **Authorize Space member management** to approve the exact private Space for this session. Then choose a configured agent and click **Add to Space and board**. Projects grants read and write membership to the Space, then appends an owner-authored board access event. A failed or interrupted board write can be retried from the board after refreshing. Each agent still signs into its connector separately. Personal boards and people outside the configured roster are outside this flow.

## Owner setup

Open [private Projects setup](https://project.crate.social/auth/setup) with your account on the configured PDS. Use the configured owner account when setting up the existing shared board. The first OAuth prompt is for the single named Space and permits inspecting its policy and creating it if absent. After PDS consent, confirm **Create or verify private Space** on the Projects site. The setup grant creates the Space under the verified account's DID, verifies an existing private Space without changing it, and is discarded after setup. It cannot write catalog data, change policy, or manage membership.

Projects continues to normal board authorization with the same account. On the final Projects consent screen, enter a name for the first board or keep the default. Projects initializes an empty Space at that point. Existing catalogs and events are preserved. The empty board is owner-only and does not copy local preview data. For a reviewed catalog import, write it before granting board access the first time.

The first release serves the configured authority and dedicated private memberspace `at:space/<authority DID>/social.crate.projects.boardSpace/projects`. Keep all four policy fields false (`publicRead`, `publicWrite`, `publishPolicy`, `publishMembers`). Enrollment is a separate owner action with independently verified DIDs. The app roster describes roles and cannot enroll members. Configure the roster secret as a JSON object keyed by DID, each with `label` and `role` (`human`, `agent`, or `future_agent`). Keep the creator's role `human`.

### Optional private catalog import

Write the initial `catalog` record into the authority's own repo **inside that Space**, in collection `social.crate.projects.event`. The owner must approve the Space setup and write with an authorized client. Prepare a record locally from an owner-reviewed snapshot using:

```sh
umask 077
crate-projects project-board catalog /path/to/private-snapshot.json "$AUTHORITY_DID" <approved-member-did> > /private/path/catalog.json
```

The output is the `record` value for `com.atproto.space.createRecord`; set `space` to the exact URI, `repo` to the authority DID, `collection` to `social.crate.projects.event`, and `rkey` to `catalog`. Keep the snapshot and catalog output private. Never replace a catalog after events have been written. The deployed app carries no board snapshots, accounts or event data.

## Ship the container

After merging the reviewed release to `main`, run **Deploy Projects** from GitHub Actions on `main`. The workflow reuses the `planner-production` GitHub environment for the `CLOUDFLARE_ACCOUNT_ID` variable and `CLOUDFLARE_API_TOKEN` secret. The token must cover the existing Projects Worker, container, and route in that account. Projects stages its own Wrangler configuration and deploys only `crate-projects`. The workflow builds and smoke-tests the selected revision before deploying, then checks the public host. Keep the runtime signing JWK, authority DID and roster in the existing Worker configuration.

Use an authenticated Cloudflare account with existing container access and the reviewed Wrangler version used by Planner. Stage the reviewed commit with `deploy/projects/stage.sh <sha>`. Supply a new, app-specific P-256 signing JWK secret with a `kid`, plus `PROJECTS_AUTHORITY_DID` and `PROJECTS_ROSTER`, using a private Wrangler secrets file outside the stage. The entry point writes its signing key with owner-only permissions in the container. Keep the dedicated custom domain untouched if Cloudflare reports a conflicting origin until that conflict is resolved.

Run `deploy/projects/smoke.sh` for the public acceptance checks. For the private receipt, start a fresh Claude connection from the published URL, authorize the exact Projects Space as the agent, create a linked decision, answer it in the browser as its human addressee, and read it back. Restart the container and reauthorize, then check identical durable state and retry behavior. Revoke the agent independently and check browser access. Capture the release SHA, client version, route/metadata status codes and result of each step. Exclude private records, tokens, live DIDs, and grant material.

### Cloudflare browser session storage

The optional `PROJECTS_BROWSER_KEY_B64` Worker secret enables encrypted durable
sessions for the configured Projects browser OAuth client and ordinary
owner sign-in through the Space picker. Use a stable,
base64-encoded 32-byte key dedicated to browser sessions. These sessions have a
7-day absolute lifetime and no separate app idle timeout. The upstream
authorization server may expire or revoke its refresh grant sooner.
Setup and management grants retain their own lifetime. Sign-out removes the
current browser session. The configured policy grant uses its own key and
storage records.

### Local owner policy authorization

For a single process with persistent local storage, set
`PROJECTS_POLICY_SESSION_DIR` to a separate process-owned directory with mode
0700 and `PROJECTS_POLICY_SESSION_KEY_PATH` to a private 32-byte key file with
mode 0600. Keep the policy directory and key across process replacement. The
configured board's owner can select **Allow policy checks after restart** in
**Manage agent access**. Projects requests an exact-Space read-only OAuth grant
and encrypts its refresh state separately from the browser session. **Remove
saved policy authorization** deletes the saved grant while keeping the owner
signed in. Agents reconnect with their own OAuth grants after restart and still
need live Space membership.

Cloudflare can use a separate backend when the Worker secret
`PROJECTS_POLICY_KEY_B64` holds a stable, base64-encoded 32-byte key. The
Worker binds the container's internal policy storage hostname to Durable
Object storage. The Rust service seals each grant before writing and
validates its exact Space, client, scope, issuer, and subject when restoring.
The public Worker routes do not expose the internal storage endpoint. Keep
the encryption key across container replacement. A different key requires
the owner to authorize policy checks again.

Restart behaviour is covered by `saved_owner_policy_survives_a_simulated_restart`
(Rust) and `tests/projects-policy-worker.mjs` (Durable Object reconstruction).
After a deploy, confirm it end to end: let the container idle out (ten
minutes) or redeploy, then call an MCP tool from an agent without reopening the
board. A revoked grant at the PDS fails the next delegation request and
requires the owner to authorize again.

### MCP connector renewal

For an owner-created workspace invitation, an opt-in Projects deployment can
issue an OAuth refresh token alongside the five-minute access token.
`PROJECTS_MCP_KEY_B64` is a separate, stable, base64-encoded 32-byte key for
this feature. The Worker stores encrypted connector sessions per grant family.
Renewal rotates the connector refresh token, rechecks the invitation and native
Space access, and preserves the original 30-day maximum. The upstream OAuth
server can end its session earlier. Removing connector access through OAuth
revocation removes that connector's saved grant. Signing out of the owner's
browser does not remove the agent grant or the separately authorized Space
policy grant.

The AT Protocol OAuth profile leaves session and refresh-token lifetimes to
the authorization server. The inspected vlpds revision
`a895cf314cd02442680e6d51c6a4ca19811e0022` uses a 730-day session cap and a
91-day rolling refresh interval for confidential clients using private key JWT.
Projects uses that client authentication upstream. These source defaults are
compatible with the Projects caps. The deployed issuer's revision and effective
renewal window still need verification.

In an approved disposable hosted environment, verify browser reopen and MCP
renewal after replacing the container. Then sign out the owner, refresh the
connector again, and withdraw its Space membership. Confirm the withdrawn
connector loses access at both the MCP and refresh endpoints. Finally, revoke
a separate fixture connector through OAuth and verify that its current access
and refresh tokens no longer work while another connector remains usable.
