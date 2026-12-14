//! Offline template manifest model and validation.

mod package;
mod package_files;
pub mod csp;
pub mod personal;
pub mod planner;
pub mod projects_invitation;
pub mod realign;
mod schema;
pub mod shared;
pub mod shared_sync;

pub use package::TemplatePackage;

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Map, Value};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplateManifest {
    pub id: String,
    pub version: String,
    pub space_type: String,
    pub policy: SpacePolicy,
    pub collections: BTreeMap<String, Collection>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpacePolicy {
    PersonalSpace,
    MemberSpace,
}

#[derive(Debug, Deserialize)]
pub struct Collection {
    pub examples: Vec<Map<String, Value>>,
}

impl TemplateManifest {
    /// Parse and check the manifest and example collection declarations offline.
    pub fn parse(json: &str) -> Result<Self, String> {
        let manifest: Self = serde_json::from_str(json).map_err(|error| error.to_string())?;

        if manifest.id.is_empty()
            || !manifest.id.as_bytes()[0].is_ascii_lowercase()
            || !manifest
                .id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err("id must start with a lowercase letter and contain only lowercase letters, digits, or hyphens".into());
        }
        semver::Version::parse(&manifest.version).map_err(|error| format!("version: {error}"))?;
        if !is_nsid(&manifest.space_type) {
            return Err("spaceType must be a valid NSID".into());
        }
        if manifest.collections.is_empty() {
            return Err("collections must declare at least one collection".into());
        }
        for (nsid, collection) in &manifest.collections {
            if !is_nsid(nsid) {
                return Err(format!("collections.{nsid}: expected a valid NSID"));
            }
            if collection.examples.is_empty() {
                return Err(format!("collections.{nsid}.examples must contain a record"));
            }
            for (index, example) in collection.examples.iter().enumerate() {
                check_record_type(nsid, example)
                    .map_err(|error| format!("collections.{nsid}.examples[{index}].{error}"))?;
            }
        }
        Ok(manifest)
    }
}

fn check_record_type(collection: &str, record: &Map<String, Value>) -> Result<(), String> {
    if record.get("$type").and_then(Value::as_str) != Some(collection) {
        return Err(format!("$type must equal {collection}"));
    }
    Ok(())
}

fn is_nsid(nsid: &str) -> bool {
    let Some((authority, name)) = nsid.rsplit_once('.') else {
        return false;
    };
    let starts_with_letter = |value: &str| {
        value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
    };
    authority.contains('.')
        && authority.len() <= 253
        && starts_with_letter(authority)
        && authority.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        && name.len() <= 63
        && starts_with_letter(name)
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric())
}
