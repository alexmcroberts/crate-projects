use std::collections::BTreeMap;

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::{Mutex, MutexGuard};

use crate::csp::CSP_SPEC_VERSION;
use crate::csp::errors::{ErrorReason, ResourceKind, RpcError};
use crate::csp::model::{
    CraftIndex, CraftTombstone, DeletionRecord, LifecycleEvent, RevisionPublication, StoredIndex,
};
use crate::csp::uri::{StoreUri, check_craft_id, check_datetime, check_digest, check_user_uri};
use crate::csp::verify::{sha256_hex, validate_index_value};

const LOCK_STRIPES: usize = 64;

/// 64-stripe per-Space write lock table so writes within the same Space serialize cleanly
/// without blocking independent Spaces.
pub struct SpaceWriteLocks {
    stripes: Vec<Mutex<()>>,
}

impl Default for SpaceWriteLocks {
    fn default() -> Self {
        Self::new()
    }
}

impl SpaceWriteLocks {
    pub fn new() -> Self {
        let mut stripes = Vec::with_capacity(LOCK_STRIPES);
        for _ in 0..LOCK_STRIPES {
            stripes.push(Mutex::new(()));
        }
        Self { stripes }
    }

    pub async fn lock_store(&self, store_uri: &str) -> MutexGuard<'_, ()> {
        let hash_hex = sha256_hex(store_uri.as_bytes());
        let first_byte = u8::from_str_radix(&hash_hex[..2], 16).unwrap_or(0) as usize;
        self.stripes[first_byte % LOCK_STRIPES].lock().await
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CraftEventKind {
    Publish {
        revision_digest: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        source: Option<String>,
    },
    Update {
        revision_digest: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        source: Option<String>,
        prev_index_digest: String,
    },
    Deprecate {
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        replaced_by: Option<Vec<String>>,
        prev_index_digest: String,
    },
    Undeprecate {
        prev_index_digest: String,
    },
    Revoke {
        revision_digest: String,
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        replaced_by: Option<Vec<String>>,
        prev_index_digest: String,
    },
    Unrevoke {
        revision_digest: String,
        prev_index_digest: String,
    },
    DeleteRevision {
        revision_digest: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        prev_index_digest: String,
    },
    DeleteCraft {
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        prev_index_digest: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CraftEvent {
    pub craft_id: String,
    pub seq: u64,
    pub at: String,
    pub by: String,
    #[serde(flatten)]
    pub kind: CraftEventKind,
}

impl CraftEvent {
    pub fn prev_index_digest(&self) -> Option<&str> {
        match &self.kind {
            CraftEventKind::Publish { .. } => None,
            CraftEventKind::Update {
                prev_index_digest, ..
            }
            | CraftEventKind::Deprecate {
                prev_index_digest, ..
            }
            | CraftEventKind::Undeprecate { prev_index_digest }
            | CraftEventKind::Revoke {
                prev_index_digest, ..
            }
            | CraftEventKind::Unrevoke {
                prev_index_digest, ..
            }
            | CraftEventKind::DeleteRevision {
                prev_index_digest, ..
            }
            | CraftEventKind::DeleteCraft {
                prev_index_digest, ..
            } => Some(prev_index_digest.as_str()),
        }
    }
}

/// Format current UTC timestamp in CSP's canonical millisecond `...Z` format, guaranteed
/// strictly greater than `previous` (incrementing by 1 ms when needed).
pub fn next_monotonic_timestamp(now: Option<DateTime<Utc>>, previous: Option<&str>) -> String {
    let mut dt = now.unwrap_or_else(Utc::now);
    // Truncate to millisecond precision first
    let millis = dt.timestamp_millis();
    dt = DateTime::from_timestamp_millis(millis).unwrap_or(dt);
    if let Some(prev_str) = previous
        && let Ok(prev_dt) = DateTime::parse_from_rfc3339(prev_str)
    {
        let prev_utc = prev_dt.with_timezone(&Utc);
        let prev_ms = DateTime::from_timestamp_millis(prev_utc.timestamp_millis()).unwrap_or(prev_utc);
        if dt <= prev_ms {
            dt = prev_ms + Duration::milliseconds(1);
        }
    }
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Apply one `CraftEvent` to `current` producing the next validated `StoredIndex`.
pub fn apply_craft_event(
    current: Option<&StoredIndex>,
    event: &CraftEvent,
    store_uri: &StoreUri,
) -> Result<StoredIndex, RpcError> {
    check_craft_id(&event.craft_id).map_err(|e| {
        RpcError::invalid_stored_data(ErrorReason::InvalidData, ResourceKind::CraftIndex, None, e)
    })?;
    check_datetime(&event.at).map_err(|e| {
        RpcError::invalid_stored_data(ErrorReason::InvalidData, ResourceKind::CraftIndex, None, e)
    })?;
    check_user_uri(&event.by).map_err(|e| {
        RpcError::invalid_stored_data(ErrorReason::InvalidData, ResourceKind::CraftIndex, None, e)
    })?;

    match (&event.kind, current) {
        (
            CraftEventKind::Publish {
                revision_digest,
                source,
            },
            None,
        ) => {
            check_digest(revision_digest).map_err(|e| {
                RpcError::invalid_stored_data(
                    ErrorReason::InvalidData,
                    ResourceKind::CraftIndex,
                    None,
                    e,
                )
            })?;
            let mut revs = BTreeMap::new();
            revs.insert(
                revision_digest.clone(),
                RevisionPublication {
                    published_at: event.at.clone(),
                    by: event.by.clone(),
                    source: source.clone(),
                    revoked: None,
                    deleted: None,
                },
            );
            build_and_validate_index(
                store_uri,
                &event.craft_id,
                revision_digest,
                &event.at,
                None,
                &revs,
            )
        }
        (CraftEventKind::Publish { .. }, Some(StoredIndex::Tombstone(_))) => {
            Err(RpcError::deleted(ResourceKind::Craft))
        }
        (CraftEventKind::Publish { .. }, Some(StoredIndex::Index(_))) => {
            Err(RpcError::already_exists(ResourceKind::Craft))
        }
        (_, None) => Err(RpcError::not_found(ResourceKind::Craft)),
        (_, Some(StoredIndex::Tombstone(_))) => Err(RpcError::deleted(ResourceKind::Craft)),
        (kind, Some(StoredIndex::Index(idx))) => {
            if event.at <= idx.updated_at {
                return Err(RpcError::invalid_stored_data(
                    ErrorReason::InvalidData,
                    ResourceKind::CraftIndex,
                    None,
                    format!(
                        "event timestamp {} did not advance updated_at {}",
                        event.at, idx.updated_at
                    ),
                ));
            }
            let current_digest = idx.index_digest().map_err(|e| {
                RpcError::invalid_stored_data(
                    ErrorReason::InvalidData,
                    ResourceKind::CraftIndex,
                    None,
                    e,
                )
            })?;
            let expected_prev = event.prev_index_digest().unwrap_or("");
            if expected_prev != current_digest {
                return Err(RpcError::precondition_failed(
                    ResourceKind::CraftIndex,
                    Some("/expected_index_digest"),
                ));
            }
            match kind {
                CraftEventKind::Publish { .. } => unreachable!(),
                CraftEventKind::Update {
                    revision_digest,
                    source,
                    ..
                } => {
                    check_digest(revision_digest).map_err(|e| {
                        RpcError::invalid_stored_data(
                            ErrorReason::InvalidData,
                            ResourceKind::CraftIndex,
                            None,
                            e,
                        )
                    })?;
                    let mut revs = idx.revisions.clone();
                    if let Some(existing_rev) = revs.get(revision_digest) {
                        if existing_rev.deleted.is_some() {
                            return Err(RpcError::deleted(ResourceKind::Revision));
                        }
                    } else {
                        revs.insert(
                            revision_digest.clone(),
                            RevisionPublication {
                                published_at: event.at.clone(),
                                by: event.by.clone(),
                                source: source.clone(),
                                revoked: None,
                                deleted: None,
                            },
                        );
                    }
                    build_and_validate_index(
                        store_uri,
                        &event.craft_id,
                        revision_digest,
                        &event.at,
                        idx.deprecated.as_ref(),
                        &revs,
                    )
                }
                CraftEventKind::Deprecate {
                    reason,
                    replaced_by,
                    ..
                } => {
                    let dep = LifecycleEvent {
                        at: event.at.clone(),
                        by: event.by.clone(),
                        reason: reason.clone(),
                        replaced_by: replaced_by.clone(),
                    };
                    build_and_validate_index(
                        store_uri,
                        &event.craft_id,
                        &idx.default_revision_digest,
                        &event.at,
                        Some(&dep),
                        &idx.revisions,
                    )
                }
                CraftEventKind::Undeprecate { .. } => build_and_validate_index(
                    store_uri,
                    &event.craft_id,
                    &idx.default_revision_digest,
                    &event.at,
                    None,
                    &idx.revisions,
                ),
                CraftEventKind::Revoke {
                    revision_digest,
                    reason,
                    replaced_by,
                    ..
                } => {
                    let mut revs = idx.revisions.clone();
                    let Some(rec) = revs.get_mut(revision_digest) else {
                        return Err(RpcError::not_found(ResourceKind::Revision));
                    };
                    if rec.deleted.is_some() {
                        return Err(RpcError::deleted(ResourceKind::Revision));
                    }
                    rec.revoked = Some(LifecycleEvent {
                        at: event.at.clone(),
                        by: event.by.clone(),
                        reason: reason.clone(),
                        replaced_by: replaced_by.clone(),
                    });
                    build_and_validate_index(
                        store_uri,
                        &event.craft_id,
                        &idx.default_revision_digest,
                        &event.at,
                        idx.deprecated.as_ref(),
                        &revs,
                    )
                }
                CraftEventKind::Unrevoke {
                    revision_digest, ..
                } => {
                    let mut revs = idx.revisions.clone();
                    let Some(rec) = revs.get_mut(revision_digest) else {
                        return Err(RpcError::not_found(ResourceKind::Revision));
                    };
                    if rec.deleted.is_some() {
                        return Err(RpcError::deleted(ResourceKind::Revision));
                    }
                    rec.revoked = None;
                    build_and_validate_index(
                        store_uri,
                        &event.craft_id,
                        &idx.default_revision_digest,
                        &event.at,
                        idx.deprecated.as_ref(),
                        &revs,
                    )
                }
                CraftEventKind::DeleteRevision {
                    revision_digest,
                    reason,
                    ..
                } => {
                    if revision_digest == &idx.default_revision_digest {
                        return Err(RpcError::invalid_params(
                            ErrorReason::DefaultRevisionDeletion,
                            None,
                        ));
                    }
                    let mut revs = idx.revisions.clone();
                    let Some(rec) = revs.get_mut(revision_digest) else {
                        return Err(RpcError::not_found(ResourceKind::Revision));
                    };
                    if rec.deleted.is_some() {
                        return Err(RpcError::deleted(ResourceKind::Revision));
                    }
                    rec.revoked = None;
                    rec.deleted = Some(DeletionRecord {
                        at: event.at.clone(),
                        by: event.by.clone(),
                        reason: reason.clone(),
                    });
                    build_and_validate_index(
                        store_uri,
                        &event.craft_id,
                        &idx.default_revision_digest,
                        &event.at,
                        idx.deprecated.as_ref(),
                        &revs,
                    )
                }
                CraftEventKind::DeleteCraft { reason, .. } => build_and_validate_tombstone(
                    store_uri,
                    &event.craft_id,
                    &event.at,
                    DeletionRecord {
                        at: event.at.clone(),
                        by: event.by.clone(),
                        reason: reason.clone(),
                    },
                ),
            }
        }
    }
}

/// Replay an ordered sequence of `CraftEvent` records for a single Craft into `StoredIndex`.
/// Events from multiple writers are ordered canonically by `(seq, at, by)` before replay;
/// non-monotonic timestamps from concurrent writers are normalized forward via `+1ms` during
/// causal chain replay unless a causal `prev_index_digest` conflict occurs, in which case
/// `InvalidStoredData` is returned cleanly.
pub fn replay_craft_events(
    events: &[CraftEvent],
    store_uri: &StoreUri,
) -> Result<StoredIndex, RpcError> {
    if events.is_empty() {
        return Err(RpcError::not_found(ResourceKind::Craft));
    }
    let mut ordered = events.to_vec();
    ordered.sort_by(|a, b| {
        a.seq
            .cmp(&b.seq)
            .then_with(|| a.at.cmp(&b.at))
            .then_with(|| a.by.cmp(&b.by))
    });

    let mut state: Option<StoredIndex> = None;
    let mut pre_seq_state: Option<(u64, Option<StoredIndex>, String, String)> = None;
    for ev in &ordered {
        if let Some((prev_seq, ref base_state, ref base_digest, ref winner_by)) = pre_seq_state
            && ev.seq == prev_seq
            && ev.by != *winner_by
            && ev.prev_index_digest() == Some(base_digest.as_str())
        {
            // Different writer raced at the exact same seq and base digest; verify the fork
            // itself is structurally valid against the pre-seq state, then deterministically
            // discard the non-winning fork event in favor of the canonical (seq, at, by) winner.
            let mut fork_check = ev.clone();
            if let Some(base) = base_state
                && fork_check.at.as_str() <= base.updated_at()
            {
                fork_check.at = next_monotonic_timestamp(None, Some(base.updated_at()));
            }
            if apply_craft_event(base_state.as_ref(), &fork_check, store_uri).is_ok() {
                continue;
            }
        }

        let base_snapshot = state.clone();
        let base_digest = match &state {
            Some(StoredIndex::Index(idx)) => idx.index_digest().map_err(|e| {
                RpcError::invalid_stored_data(
                    ErrorReason::InvalidData,
                    ResourceKind::CraftIndex,
                    None,
                    e,
                )
            })?,
            _ => String::new(),
        };

        let mut adjusted = ev.clone();
        if let Some(ref cur) = state
            && adjusted.at.as_str() <= cur.updated_at()
        {
            adjusted.at = next_monotonic_timestamp(None, Some(cur.updated_at()));
        }
        let next = apply_craft_event(state.as_ref(), &adjusted, store_uri).map_err(|err| {
            RpcError::invalid_stored_data(
                ErrorReason::InvalidData,
                ResourceKind::CraftIndex,
                None,
                format!("craft event replay failed for {} seq {}: {err}", ev.craft_id, ev.seq),
            )
        })?;
        pre_seq_state = Some((ev.seq, base_snapshot, base_digest, ev.by.clone()));
        state = Some(next);
    }
    state.ok_or_else(|| RpcError::not_found(ResourceKind::Craft))
}

pub fn build_and_validate_index(
    store_uri: &StoreUri,
    craft_id: &str,
    default_revision_digest: &str,
    updated_at: &str,
    deprecated: Option<&LifecycleEvent>,
    revisions: &BTreeMap<String, RevisionPublication>,
) -> Result<StoredIndex, RpcError> {
    let mut obj = Map::new();
    obj.insert("csp_spec".into(), Value::String(CSP_SPEC_VERSION.to_string()));
    obj.insert("id".into(), Value::String(craft_id.to_string()));
    obj.insert(
        "default_revision_digest".into(),
        Value::String(default_revision_digest.to_string()),
    );
    obj.insert("updated_at".into(), Value::String(updated_at.to_string()));
    if let Some(dep) = deprecated {
        obj.insert(
            "deprecated".into(),
            serde_json::to_value(dep).map_err(|e| RpcError::internal_with_log(e.to_string()))?,
        );
    }
    let mut revs_map = Map::new();
    for (k, v) in revisions {
        revs_map.insert(
            k.clone(),
            serde_json::to_value(v).map_err(|e| RpcError::internal_with_log(e.to_string()))?,
        );
    }
    obj.insert("revisions".into(), Value::Object(revs_map));
    let val = Value::Object(obj);
    validate_index_value(&val, store_uri, craft_id).map_err(|e| {
        RpcError::invalid_submission(
            ErrorReason::InvalidData,
            ResourceKind::CraftIndex,
            None,
            format!("invalid craft index: {e}"),
        )
    })
}

pub fn build_and_validate_tombstone(
    store_uri: &StoreUri,
    craft_id: &str,
    updated_at: &str,
    deleted: DeletionRecord,
) -> Result<StoredIndex, RpcError> {
    let mut obj = Map::new();
    obj.insert("csp_spec".into(), Value::String(CSP_SPEC_VERSION.to_string()));
    obj.insert("id".into(), Value::String(craft_id.to_string()));
    obj.insert("updated_at".into(), Value::String(updated_at.to_string()));
    obj.insert(
        "deleted".into(),
        serde_json::to_value(deleted).map_err(|e| RpcError::internal_with_log(e.to_string()))?,
    );
    let val = Value::Object(obj);
    validate_index_value(&val, store_uri, craft_id).map_err(|e| {
        RpcError::invalid_submission(
            ErrorReason::InvalidData,
            ResourceKind::CraftIndex,
            None,
            format!("invalid craft tombstone: {e}"),
        )
    })
}

#[allow(dead_code)]
fn _keep_types_used(_a: &CraftIndex, _b: &CraftTombstone) {}
