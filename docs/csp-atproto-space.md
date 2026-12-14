# CSP 0.19.0 AT Protocol Spaces Backend

`crate-projects csp-backend` implements a Craft Sharing Protocol (CSP `0.19.0`) storage backend backed by AT Protocol Spaces (`com.atproto.memberspace.policy`) over newline-delimited stdio JSON-RPC 2.0, alongside an in-memory adapter (`MemorySpaceAdapter`) for conformance and offline testing.

## Architecture and URI mapping

| Concept | CSP representation | AT Protocol Space representation |
| --- | --- | --- |
| Store | `csp+at-space://<authority_did>/<skey>` | `at:space/<authority_did>/social.crate.csp.storeSpace/<skey>` |
| Craft | `csp+at-space://<authority_did>/<skey>#craft_<typeid_v4>[@sha256:<64-hex>]` | Event-sourced records for `craft_<typeid_v4>` replayed across verified writer repos |
| Actor / User | `atproto/<did>` | Verified AT Protocol DID from OAuth / DPoP session |

- **Core modules (`src/csp/`)**:
  - `uri.rs`, `canonical.rs`, `model.rs`, `verify.rs`: CSP `0.19.0` URI and TypeID `0.3.0` UUIDv4 grammar, RFC 8785 canonical JSON, YAML `1.2.2` Core frontmatter parser, canonical `CRAFT.md` serializer, NFC/collision/integrity checks, and audience publication boundaries.
  - `errors.rs`, `stdio.rs`, `rpc.rs`, `search.rs`, `writes.rs`, `replay.rs`: JSON-RPC 2.0 + CSP `1001..1012` error catalog, strict `>= 48 MiB` stdio framing, `rpc.discover` (OpenRPC `1.4.1`), read/search/asset endpoints, deterministic multi-writer event replay, and write methods with idempotent retries (`§4.1.1`) and `PreconditionFailed` conflict checks.
  - `auth.rs`: Loopback AT Protocol OAuth + PKCE + DPoP client requesting exact `space:social.crate.csp.storeSpace?...` + `blob:*/*` scopes, sealed in AES-256-GCM at `$XDG_STATE_HOME/crate-projects/csp-session` (default `~/.local/state/crate-projects/csp-session`, mode `0700`).
  - `atproto_adapter.rs`: `AtProtoSpaceAdapter` implementing `SpaceStoreAdapter` over AT Protocol Spaces (`createSpace`, `listSpaces`, `listWriters`, `getRepo` STAR verification, `uploadBlob`/`getBlob`, `putRecord`/`createRecord`/`deleteRecord`).

## AT Protocol Space Lexicons

Definitions live in [lexicons/](../lexicons/):

- [`social.crate.csp.storeSpace`](../lexicons/social.crate.csp.storeSpace.json): Space type declaring the CSP collections below.
- [`social.crate.csp.storeMeta`](../lexicons/social.crate.csp.storeMeta.json): Authority repository records storing canonical `csp_store.json` fields, `metadata_digest`, and `initial_audience`. The initial record is `self` (including existing stores). Updates atomically claim the next key (`v1`, `v2`, …) using `createRecord`, since Space writes do not support `swapRecord`. Readers use the latest contiguous version. Upgrade all backend instances for a store together: older instances only read and overwrite `self`. If the initial metadata write fails, retry the same `stores/create` request to initialize the existing compatible Space.
- [`social.crate.csp.revision`](../lexicons/social.crate.csp.revision.json): Immutable writer repository record (`rkey = <manifest-sha256-hex>`) containing `craft_manifest.json`, `CRAFT.md`, and assets. Small files stay inline (`base64`); larger files (`> 16 KiB` single asset / `> 48 KiB` inline budget, up to CSP's `16 MiB` file and `32 MiB` revision limits) are stored via `com.atproto.repo.uploadBlob` and fetched lazily via `com.atproto.space.getBlob`.
- [`social.crate.csp.event`](../lexicons/social.crate.csp.event.json): Append-only lifecycle events (`publish`, `update`, `deprecate`, `undeprecate`, `revoke`, `unrevoke`, `delete_revision`, `delete_craft`) carrying `craft_id`, `seq`, `prev_index_digest`, monotonic `at`, and `by`.

Readers verify every writer repository CAR/STAR stream (both `#repoWrite` active writers and `#repoRemoved` historical writers so crafts authored by removed members remain readable while their access is revoked) and deterministically replay events into `craft_index.json` or a tombstone. Only authority-authored deletions enter replay. CSP hides deleted content, but the underlying revision records and blobs are retained: a late event from another writer can still win the conflict, so a deletion acknowledgement is not proof that physical removal is safe. CSP deletion is not an erasure mechanism for AT Protocol data.

## Unified memberspace policy and audience mapping

Every store created by `csp-backend` uses `com.atproto.memberspace.policy` under `social.crate.csp.storeSpace`. `organization` audience requests are refused on `stores/create`.

| Observed Space policy / membership | Derived CSP `store.audience` | Effective tier |
| --- | --- | --- |
| `publicRead == true` | `{"scope": "public"}` | `admin` for authority, `write` for active write members, `read` otherwise |
| `publicRead == false`, only authority in memberspace (no external read/write members) | `{"scope": "personal"}` | `admin` / `write` / `read` for authority; `1001 NotFound (store)` for outsiders |
| `publicRead == false`, one or more non-authority members (or non-authority reader cannot call `listMembers`) | `{"scope": "shared"}` | `write` for read+write members, `read` for read-only members, `1001 NotFound (store)` for non-members |

`AtProtoSpaceAdapter` maps `SpaceNotFound`, `NotAuthorized`, `CredentialRevoked`, and `SpaceDeleted` on access checks to `1001 NotFound` (`resource.kind: "store"`) to prevent store existence disclosure to unauthorized actors.

## Local setup and CSP CLI `servers.yml` integration

1. **Build the binary**:

   ```sh
   cargo build --locked --bin crate-projects
   ```

2. **Authenticate via loopback AT Protocol OAuth**:

   ```sh
   target/debug/crate-projects csp-backend login --handle-or-did alice.bsky.social
   target/debug/crate-projects csp-backend status
   ```

   (`--state-dir <dir>` overrides the encrypted session directory; `--no-browser` prints the authorization URL instead of launching a browser. `--allow-test-loopback` and `--test-password-stdin` are strictly for disposable local `vlpds` harnesses.)

3. **Create a store (optional — `csp store create` also works)**:

   ```sh
   target/debug/crate-projects csp-backend init-store \
     --store-uri "csp+at-space://did:plc:.../team-crafts" \
     --name "team-crafts" \
     --description "Shared crafts" \
     --guidelines "Clean before publish" \
     --audience personal \
     --curator-name "Alice"
   ```

4. **Register the backend in CSP CLI (`~/.csp/vault/config/servers.yml`)**:

   ```yaml
   schema_version: 1
   servers:
     atproto-space:
       transport: stdio
       uri_prefixes:
         - csp+at-space://
       command:
         - /absolute/path/to/crate-projects
         - csp-backend
         - serve
         - --stdio
   ```

   Pass `--state-dir <dir>` inside `command` if you use a non-default session directory, and `--read-only` to disable write RPC methods and restrict `rpc.discover` to read operations.

5. **Use with the `csp` CLI**:

   ```sh
   csp servers list
   csp status
   csp store search --store-uri-prefix csp+at-space://
   csp store resolve "csp+at-space://did:plc:.../team-crafts"
   csp store sources add "csp+at-space://did:plc:.../team-crafts"
   csp craft search --include-content "retry"
   csp craft show "csp+at-space://did:plc:.../team-crafts#craft_..."
   ```

6. **Sign out**:

   ```sh
   target/debug/crate-projects csp-backend logout
   ```

## Verification and evaluations

- **Data-model conformance, framing, read/write RPC, and synthetic Space sync**:

  ```sh
  cargo test --locked
  ```

- **Official `csp-conformance` against in-memory adapter**:

  ```sh
  scripts/run-csp-conformance.sh
  ```

- **End-to-end live `vlpds` + `MockPlc` + official `csp-conformance` + `csp` CLI `servers.yml` eval** (requires a local `vlpds` checkout at `target/vlpds` pinned to `ae0b5f8eb736527e7628c91aafc42fb75e7d7549`):

  ```sh
  tests/vlpds/run-csp-backend.sh target/vlpds
  ```

## Troubleshooting

- **`Unauthenticated (-32000 / 1002)` on `rpc` calls**: Run `crate-projects csp-backend status` to verify session state, or re-run `csp-backend login`. If the directory already exists, `--state-dir` must have owner-only permissions (`chmod 0700 <dir>`).
- **`NotFound (1001, store)` for an invited member**: Verify Space membership (`com.atproto.memberspace.listMembers`) and confirm the member's local session belongs to the invited DID (`csp-backend status`). Non-members intentionally receive `NotFound` rather than `PermissionDenied`.
- **`PermissionDenied (1003)` on publish/update or deletion**: Read-only members can fetch/search but cannot write (`write: false` in memberspace); only the Space authority (`actor == authority_did`) may execute `stores/update`, `crafts/delete`, or `crafts/revisions/delete`.
- **`PreconditionFailed (1005)` on concurrent writes**: Re-fetch the store metadata (`stores/resolve`) or Craft index (`crafts/fetch`) to obtain the latest `metadata_digest` / `index_digest` and retry; `crafts/publish`, `crafts/update`, and lifecycle operations support exact-payload idempotent retries.
- **`--allow-test-loopback` / `--allow-test-password`**: Never pass these flags in production `servers.yml` registrations; SSRF guards reject loopback, RFC 1918, and link-local hosts unless `--allow-test-loopback` is explicitly set.

## Follow-up: Hosted HTTP Transport (`deploy/projects/`)

CSP `0.19.0` also defines `transport: "http"` (`backend_registration.schema.json#/$defs/HttpRegistration`) with `endpoint_template` / `backend_endpoint` over HTTPS. A follow-up hosted deployment can reuse the existing Axum + Cloudflare Worker + Durable Object stack in [deploy/projects/](../deploy/projects/):

1. **HTTP JSON-RPC 2.0 endpoint in Axum**: Expose `POST /csp/rpc` (and protected resource metadata `/.well-known/oauth-protected-resource/csp`) dispatching into the same `RpcDispatcher` / `CspWriteHandler` with bearer/OAuth authentication mapped to `AtProtoSpaceAdapter` per-user Space grants.
2. **OAuth broker & encrypted grant persistence**: Reuse [src/hosted_signin/pds.rs](../src/hosted_signin/pds.rs), [src/hosted_signin/projects_sessions.rs](../src/hosted_signin/projects_sessions.rs), and the Worker Durable Object encrypted storage pattern (`ProjectsPolicyStore` in [deploy/projects/projects-worker.js](../deploy/projects/projects-worker.js)) to store encrypted AT Proto OAuth + DPoP refresh grants bound to the caller DID and exact `space:social.crate.csp.storeSpace?...` scope across container idle restarts.
3. **Worker routing & request limits**: Add CSP endpoints to the Worker allowlist without retrying non-idempotent forwarded HTTP writes (relying instead on CSP's idempotent retry verification), and enforce `max_message_bytes >= 48 MiB` (or chunked/presigned upload limits compatible with Worker body size caps) before advertising writable RPC methods in `rpc.discover`.
4. **Distributed write serialization**: Replace the single-process `WriteLockRegistry` (`projects_space.rs`) or restrict `AtProtoSpaceAdapter` HTTP instances to a single named Durable Object container (`ProjectsContainer`-style routing per Space authority/key) so concurrent writes do not contend needlessly across multiple replicas.
