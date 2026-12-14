# JSON Schemas

These JSON Schema Draft 2020-12 contracts define the field structure for the CSP 0.19.0.
The data model and protocol define requirements that schema validation cannot check.

| Resource | Schema |
| --- | --- |
| Shared identity, address, timestamp, and deletion types | [common.schema.json](common.schema.json) |
| Craft metadata (`CRAFT.md` frontmatter) | [craft_metadata.schema.json](craft_metadata.schema.json) |
| Published Craft metadata (`CRAFT.md` frontmatter accepted for publication) | [craft_metadata_published.schema.json](craft_metadata_published.schema.json) |
| Store metadata (`csp_store.json`) | [store_metadata.schema.json](store_metadata.schema.json) |
| Craft index (`craft_index.json`) | [craft_index.schema.json](craft_index.schema.json) |
| Craft tombstone (`craft_index.json` of a deleted Craft) | [craft_tombstone.schema.json](craft_tombstone.schema.json) |
| Craft catalog (`crafts_catalog.json`) | [crafts_catalog.schema.json](crafts_catalog.schema.json) |
| Shared integrity manifest | [integrity_manifest.schema.json](integrity_manifest.schema.json) |
| Craft manifest (`craft_manifest.json`) | [craft_manifest.schema.json](craft_manifest.schema.json) |
| Shared evidence and environment metadata | [evidence.schema.json](evidence.schema.json) |
| Audience scope | [audience.schema.json](audience.schema.json) |
| Shared topic tags | [tags.schema.json](tags.schema.json) |
| Backend registration | [backend_registration.schema.json](backend_registration.schema.json) |

Download related schemas together. File-relative references retain their filenames.
Shared scalar definitions live in `common.schema.json`. Existing catalog definition
pointers remain aliases for consumers that reference them directly.
Method signatures and RPC projections are listed in the [OpenRPC bundle](../openrpc.json).
