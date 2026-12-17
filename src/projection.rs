//! One projection per (login context, domain) with strictly increasing revisions.
//!
//! A revision is only comparable inside one `login_generation` /
//! `backend_id` / `source_generation` triple, and a new source generation
//! restarts at 1. All mutation goes through [`Projection::commit`], which is the
//! single place that decides whether an update may be applied.

use std::collections::BTreeMap;

use serde_json::Value as Json;

use crate::model::{Cursor, Delta, Resource, Snapshot};
use crate::protocol::{backend_for_domain, is_write_capability, Health, ServiceError};

#[derive(Debug, Clone)]
pub struct Projection {
    pub domain: String,
    pub login_id: String,
    pub login_generation: String,
    pub source_generation: String,
    pub revision: u64,
    pub observed_at: u64,
    pub health: Health,
    pub capabilities: BTreeMap<String, Json>,
    /// Reason each closed write capability was closed for; diagnostics only.
    pub capability_reasons: BTreeMap<String, String>,
    pub resources: BTreeMap<(String, String), Resource>,
}

impl Projection {
    pub fn new(
        domain: impl Into<String>,
        login_id: impl Into<String>,
        login_generation: impl Into<String>,
        source_generation: impl Into<String>,
    ) -> Self {
        Self {
            domain: domain.into(),
            login_id: login_id.into(),
            login_generation: login_generation.into(),
            source_generation: source_generation.into(),
            revision: 0,
            observed_at: 0,
            health: Health::Connecting,
            capabilities: BTreeMap::new(),
            capability_reasons: BTreeMap::new(),
            resources: BTreeMap::new(),
        }
    }

    pub fn backend_id(&self) -> &'static str {
        backend_for_domain(&self.domain).unwrap_or("unknown")
    }

    pub fn cursor(&self) -> Cursor {
        Cursor::new(
            self.login_generation.clone(),
            self.backend_id(),
            self.source_generation.clone(),
            self.revision,
        )
    }

    /// Switch to a new backend source generation (C-94).
    ///
    /// Resources, capabilities and revisions from the old generation are dropped
    /// here, never carried over, so a stale resource generation cannot be
    /// addressed afterwards.
    pub fn begin_source(&mut self, source_generation: &str, health: Health) {
        self.source_generation = source_generation.to_string();
        self.revision = 0;
        self.resources.clear();
        self.capabilities.clear();
        self.capability_reasons.clear();
        self.health = health;
    }

    /// Close every write capability; read capabilities and the last observed
    /// values stay in place.
    pub fn close_write_capabilities(&mut self, reason: &str) {
        let write_keys: Vec<String> = self
            .capabilities
            .keys()
            .filter(|key| is_write_capability(&self.domain, key))
            .cloned()
            .collect();
        for key in write_keys {
            self.capabilities.insert(key.clone(), Json::Bool(false));
            self.capability_reasons.insert(key, reason.to_string());
        }
    }

    /// Apply one backend update and return the resulting delta, if anything changed.
    ///
    /// An update that changes no field, capability or health leaves the
    /// projection untouched and returns `None`, so revisions stay meaningful.
    pub fn commit(
        &mut self,
        resources: Vec<Resource>,
        removed: Vec<(String, String)>,
        capabilities: Option<BTreeMap<String, Json>>,
        health: Option<Health>,
        observed_at: u64,
    ) -> Option<Delta> {
        let mut changed: Vec<Resource> = Vec::new();
        let mut changed_fields: Vec<String> = Vec::new();
        for resource in resources {
            let previously_reported = changed_fields.len();
            let key = (resource.kind.clone(), resource.id.clone());
            if let Some(previous) = self.resources.get(&key) {
                if previous.generation != resource.generation {
                    changed_fields.push(format!("{}:generation", resource.id));
                } else {
                    for (name, value) in &resource.fields {
                        if previous.fields.get(name) != Some(value) {
                            changed_fields.push(format!("{}:{}", resource.id, name));
                        }
                    }
                }
            } else {
                changed_fields.push(format!("{}:added", resource.id));
            }
            self.resources.insert(key, resource.clone());
            if changed_fields.len() > previously_reported {
                changed.push(resource);
            }
        }
        let mut removed_reported: Vec<(String, String)> = Vec::new();
        for key in removed {
            if self.resources.remove(&key).is_some() {
                changed_fields.push(format!("{}:removed", key.1));
                removed_reported.push(key);
            }
        }
        let capability_change = match capabilities {
            Some(caps) if caps != self.capabilities => {
                self.capabilities = caps.clone();
                Some(caps)
            }
            Some(_) => None,
            None => None,
        };
        let health_changed = match health {
            Some(next) if next != self.health => {
                self.health = next;
                true
            }
            _ => false,
        };
        if changed_fields.is_empty()
            && removed_reported.is_empty()
            && capability_change.is_none()
            && !health_changed
        {
            return None;
        }
        self.revision += 1;
        self.observed_at = observed_at;
        Some(Delta {
            domain: self.domain.clone(),
            backend_id: self.backend_id().to_string(),
            login_id: self.login_id.clone(),
            login_generation: self.login_generation.clone(),
            source_generation: self.source_generation.clone(),
            revision: self.revision,
            observed_at,
            health: self.health,
            resources: changed,
            removed: removed_reported,
            changed_fields,
            capabilities: capability_change,
            cursor: self.cursor().encode(),
        })
    }

    /// Health-only transition; a health flip is a projection change (C-94).
    pub fn mark_health(&mut self, health: Health, observed_at: u64) -> Option<Delta> {
        if health == self.health {
            return None;
        }
        self.health = health;
        self.revision += 1;
        self.observed_at = observed_at;
        Some(Delta {
            domain: self.domain.clone(),
            backend_id: self.backend_id().to_string(),
            login_id: self.login_id.clone(),
            login_generation: self.login_generation.clone(),
            source_generation: self.source_generation.clone(),
            revision: self.revision,
            observed_at,
            health: self.health,
            resources: Vec::new(),
            removed: Vec::new(),
            changed_fields: vec!["health".to_string()],
            capabilities: None,
            cursor: self.cursor().encode(),
        })
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            domain: self.domain.clone(),
            backend_id: self.backend_id().to_string(),
            login_id: self.login_id.clone(),
            login_generation: self.login_generation.clone(),
            source_generation: self.source_generation.clone(),
            revision: self.revision,
            observed_at: self.observed_at,
            health: self.health,
            capabilities: self.capabilities.clone(),
            capability_reasons: self.capability_reasons.clone(),
            resources: self.resources.values().cloned().collect(),
            cursor: self.cursor().encode(),
        }
    }

    pub fn find(&self, kind: &str, id: &str) -> Option<&Resource> {
        self.resources.get(&(kind.to_string(), id.to_string()))
    }

    /// Resolve a target reference, or reject with the design's stable code.
    ///
    /// Existence and generation are checked before the revision, so a removed
    /// target is `target_gone` even when the caller's revision is current.
    pub fn require(
        &self,
        kind: &str,
        id: &str,
        generation: &str,
    ) -> Result<&Resource, ServiceError> {
        match self.resources.get(&(kind.to_string(), id.to_string())) {
            Some(resource) if resource.generation == generation => Ok(resource),
            _ => Err(ServiceError::with_fields(
                "target_gone",
                None,
                "luwe.services.error.target_gone",
                serde_json::json!({"kind": kind, "id": id}),
            )),
        }
    }

    /// True when `cursor` cannot be resumed on this projection.
    ///
    /// The service keeps no replay buffer, so a cursor behind the current
    /// revision is as unusable as one ahead of it: both need a full reload.
    pub fn cursor_matches(&self, cursor: &Cursor) -> bool {
        cursor.login_generation == self.login_generation
            && cursor.backend_id == self.backend_id()
            && cursor.source_generation == self.source_generation
            && cursor.revision == self.revision
    }
}

/// C-98: the target is still valid but the caller's view moved on.
pub fn check_revision(projection: &Projection, expected: u64) -> Result<(), ServiceError> {
    if projection.revision != expected {
        return Err(ServiceError::with_fields(
            "stale_revision",
            None,
            "luwe.services.error.stale_revision",
            serde_json::json!({"expected_revision": expected, "current_revision": projection.revision}),
        ));
    }
    Ok(())
}

/// Stable resync detail for a cursor that cannot be resumed.
pub fn cursor_gap_detail(projection: &Projection, cursor: &Cursor) -> &'static str {
    if cursor.source_generation != projection.source_generation
        || cursor.backend_id != projection.backend_id()
        || cursor.login_generation != projection.login_generation
    {
        "source_changed"
    } else {
        "cursor_expired"
    }
}
