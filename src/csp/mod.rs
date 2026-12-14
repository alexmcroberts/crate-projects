//! Craft Sharing Protocol (CSP 0.19.0) core model, canonicalization, verifier, and backend modules.

pub mod adapter;
pub mod atproto_adapter;
pub mod auth;
pub mod canonical;
pub mod cli;
pub mod errors;
pub mod model;
pub mod replay;
pub mod rpc;
pub mod schemas;
pub mod search;
pub mod stdio;
pub mod uri;
pub mod verify;
pub mod writes;

pub const CSP_SPEC_VERSION: &str = "0.19.0";
pub const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_REVISION_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_METADATA_BYTES: usize = 65_536;
pub const MAX_MANIFEST_BYTES: usize = 65_536;
pub const MAX_DOCUMENT_BYTES: usize = 1_048_576;
pub const MAX_EXTENSION_VALUE_BYTES: usize = 8_192;
pub const MAX_EXTENSIONS_BYTES: usize = 65_536;

pub const CRAFT_DOCUMENT_FILENAME: &str = "CRAFT.md";
pub const CRAFT_MANIFEST_FILENAME: &str = "craft_manifest.json";
pub const CRAFT_INDEX_FILENAME: &str = "craft_index.json";
pub const STORE_METADATA_FILENAME: &str = "csp_store.json";
pub const CRAFT_CATALOG_FILENAME: &str = "crafts_catalog.json";
