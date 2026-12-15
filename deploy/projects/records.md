# Projects records and storage

Projects uses one record collection, [`social.crate.projects.event`](../../lexicons/social.crate.projects.event.json), inside a private AT Protocol memberspace with the Space type `social.crate.projects.boardSpace`. The hosted service currently binds one authority, Space key, and PDS per deployment. The Space policy and membership come from the PDS. A deployment roster supplies approved account roles and display labels.

## Record layout

| Record | Where it lives | Contents |
| --- | --- | --- |
| Catalog | Space authority’s repo in the private Space, key `catalog` | Initial boards keyed by board ID. Each board has a title, member DIDs, revision, and workstreams. It can also include an icon, named status styles, future items, and request history. |
| Event | Acting account’s repo in the same private Space, key `<board>-<base revision>` | Board ID, timestamp, and a change with the base revision, optional idempotency key, optional workstream key, and an operation. The signed repo supplies the author. |

The server reads the catalog and signed Space records, validates ownership and access, and replays events in revision order. Browser and MCP reads use the same projection. Board counts, current assignments, ready steps, and decisions pending for the viewer are derived at read time.

| Operation | Persisted data |
| --- | --- |
| `set_profile` | Board title, optional icon ID or legacy text icon, and status labels and palette tokens. The stable status keys are `queued`, `in_progress`, `blocked`, and `done`. |
| `create_workstream`, `edit_card` | Workstream creation and owner-controlled title changes or reversible archiving of a workstream or idea. |
| `move_item` | Owner-initiated future-item status change and attribution. |
| `add_agent` | Board membership addition. Private Space membership is a separate PDS check. |
| `future` | Idea creation, assignment or handoff, status and attributed notes. Agents capture ideas under their own DID and hand them off explicitly. |
| `plan` | Milestone outcomes and acceptance, step specifications and prerequisites, claims, completion evidence, verification, and decisions. |
| `add_task`, `set_task` | Checklist titles and completion. |
| `record`, `append_timeline` | Progress summary, next step, history and evidence links. |
| `ask`, `answer` | Workstream decision and response. |
| `save_craft`, `link_craft` | Craft (runbook, procedure or agent skill) name, description, tags, version and markdown body, with an attributed revision entry per save; links from workstreams and future items. See [`social.crate.projects.craft`](../../lexicons/social.crate.projects.craft.json). |

For example, the following event names a board, picks an icon, and changes the In progress label and color. The next event for this board uses base revision 5.

```json
{
  "$type": "social.crate.projects.event",
  "event": {
    "board": "work",
    "at": "2026-11-30T22:00:00Z",
    "change": {
      "revision": 4,
      "request_id": "work-style",
      "operation": {
        "action": "set_profile",
        "title": "Work",
        "icon": "briefcase",
        "statuses": {
          "in_progress": {"label": "Building", "color": "blue"}
        }
      }
    }
  }
}
```

The published-format schema describes the envelope and the profile and move fields. The catalog map and operation payload are open fields in the Lexicon today. [Board records and operations](../../src/project_board/store.rs) and [planning operations](../../src/project_board/planning.rs) define and validate the complete wire format. The app does not download the Lexicon at runtime. Publishing the Lexicon as a record and giving external clients exhaustive machine-readable schemas for catalog and all operations remain separate work.

## Outside the private Space

- The browser persists the color theme only. Unsubmitted Space setup selections live in page memory. An older setup draft is loaded into page memory and removed from browser storage when its authenticated owner opens the setup drawer.
- OAuth grants and keys are auth state. The browser uses an HTTP-only session cookie. Hosted grants and policy checks are kept in memory. The optional durable browser configuration encrypts auth state server-side.
- Bluesky profile labels and avatars and public ident.link endorsements are looked up separately. These are suggestions and display data. Access comes from the private Space and board policies.
- The disposable loopback mode uses a file-backed fixture. The production entry point loads the private Space and ships without fixture boards or demo credentials.

## Invitation records

On the configured shared board, the owner enables Space member management
and enters an agent handle or DID under **Manage agent access**. Projects
resolves the recipient, validates the configured PDS, saves the invitation,
adds Space membership, and records the board addition. If interrupted, the
owner can retry with the same account. Agents outside the configured roster
sign in as the invited DID and pass the locator as the `invitation` argument to
`accept_invitation`. The board stays hidden for those agents until acceptance.
Personal and newly created Spaces still need invitee onboarding.

| Record | Author | Purpose |
| --- | --- | --- |
| [Invitation](../../lexicons/social.crate.projects.invitation.json) | Space authority | Names the board, recipient DID, and agent role. |
| [Acceptance](../../lexicons/social.crate.projects.invitationAcceptance.json) | Invited agent | Acknowledges the exact invitation URI and CID. |

Both records belong in the same private Space. The reader must verify the
signed repository authors, exact invitation reference, current Space membership,
and current board role. An acceptance never grants membership by itself. A
duplicate acceptance should return the existing result. Revoking access must
stop fresh board reads and writes while preserving the historical authors
needed to replay the board. Signed owner board additions preserve that history
if the invitation is later removed.

The production container does not persist the local OAuth session directory
across replacement. Before enabling invitations, the hosted service needs a
durable, encrypted store for a separately consented owner grant that can read
the private policy for the selected Space. Keep that grant separate from
browser sessions and MCP authorizations. Verify a disposable invite end to
end, including an unrelated DID, a container replacement, and removal of the
invitee's membership.
