//! Action lifecycle: one state machine, one ledger (C-96, C-93).

use std::collections::{BTreeMap, HashMap};

use serde_json::Value as Json;
use zbus::zvariant::Value;

use crate::model::Resource;
use crate::protocol::{is_terminal, Health, Scope, ServiceError, ValueMap};
use crate::{PROTOCOL_MAJOR, PROTOCOL_MINOR};

/// A dispatched action with no terminal state after 30 s is `unknown`.
pub const TERMINAL_TIMEOUT_S: f64 = 30.0;
/// An adapter must accept or reject within 5 s of dispatch.
pub const ACCEPT_TIMEOUT_S: f64 = 5.0;
/// Terminal records stay queryable for 10 minutes.
pub const RECORD_TTL_S: f64 = 600.0;

pub const ACTION_RECEIVED: &str = "received";
pub const ACTION_REJECTED: &str = "rejected";
pub const ACTION_ACCEPTED: &str = "accepted";
pub const ACTION_APPLIED: &str = "applied";
pub const ACTION_FAILED: &str = "failed";
pub const ACTION_UNKNOWN: &str = "unknown";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetRef {
    pub kind: String,
    pub id: String,
    pub generation: String,
}

#[derive(Debug, Clone)]
pub struct ActionRequest {
    pub request_id: String,
    pub kind: String,
    pub purpose: String,
    pub scope: Scope,
    pub login_id: String,
    pub login_generation: String,
    pub source_generation: String,
    pub expected_revision: u64,
    pub targets: Vec<TargetRef>,
    pub values: BTreeMap<String, Json>,
}

impl ActionRequest {
    /// Everything that must match for a retry to be the same request.
    pub fn fingerprint(&self) -> String {
        let targets: Vec<(String, String, String)> = self
            .targets
            .iter()
            .map(|t| (t.kind.clone(), t.id.clone(), t.generation.clone()))
            .collect();
        let values: BTreeMap<&String, String> = self
            .values
            .iter()
            .map(|(k, v)| (k, v.to_string()))
            .collect();
        serde_json::json!({
            "kind": self.kind,
            "purpose": self.purpose,
            "scope": self.scope.as_str(),
            "login_id": self.login_id,
            "login_generation": self.login_generation,
            "source_generation": self.source_generation,
            "expected_revision": self.expected_revision,
            "targets": targets,
            "values": values,
        })
        .to_string()
    }

    pub fn target(&self, kind: &str) -> Option<&TargetRef> {
        self.targets.iter().find(|target| target.kind == kind)
    }
}

/// Projection facts captured when the action is recorded, so the result can
/// carry the same version, generation, revision and health as the snapshot.
#[derive(Debug, Clone)]
pub struct ActionContext {
    pub domain: String,
    pub backend_id: String,
    pub login_id: String,
    pub login_generation: String,
    pub source_generation: String,
    pub revision: u64,
    pub observed_at: u64,
    pub health: Health,
}

#[derive(Debug, Clone)]
pub struct ActionRecord {
    pub request: ActionRequest,
    pub state: String,
    pub reason_code: Option<String>,
    pub reason_detail: Option<String>,
    pub dispatched: bool,
    pub submitted_at: f64,
    pub dispatched_at: Option<f64>,
    pub terminal_at: Option<f64>,
    pub confirmations: Vec<String>,
    pub domain: String,
    pub backend_id: String,
    pub login_id: String,
    pub login_generation: String,
    pub source_generation: String,
    pub revision: u64,
    pub observed_at: u64,
    pub health: Health,
}

impl ActionRecord {
    pub fn terminal(&self) -> bool {
        is_terminal(&self.state)
    }

    /// Wire representation of an action result (C-94 field set).
    pub fn as_value_map(&self) -> ValueMap {
        let mut map = ValueMap::new();
        map.insert("protocol_major".into(), Value::from(PROTOCOL_MAJOR));
        map.insert("protocol_minor".into(), Value::from(PROTOCOL_MINOR));
        map.insert(
            "request_id".into(),
            Value::from(self.request.request_id.clone()),
        );
        map.insert("action".into(), Value::from(self.request.kind.clone()));
        map.insert("state".into(), Value::from(self.state.clone()));
        map.insert("domain".into(), Value::from(self.domain.clone()));
        map.insert("backend_id".into(), Value::from(self.backend_id.clone()));
        map.insert("login_id".into(), Value::from(self.login_id.clone()));
        map.insert(
            "login_generation".into(),
            Value::from(self.login_generation.clone()),
        );
        map.insert(
            "source_generation".into(),
            Value::from(self.source_generation.clone()),
        );
        map.insert("revision".into(), Value::from(self.revision));
        map.insert("observed_at".into(), Value::from(self.observed_at));
        map.insert("health".into(), Value::from(self.health.as_str()));
        if let Some(code) = &self.reason_code {
            map.insert("reason_code".into(), Value::from(code.clone()));
        }
        if let Some(detail) = &self.reason_detail {
            map.insert("reason_detail".into(), Value::from(detail.clone()));
        }
        map
    }
}

#[derive(Debug, Default)]
pub struct ActionLedger {
    records: HashMap<String, ActionRecord>,
    pub now: f64,
}

impl ActionLedger {
    pub fn with_now(now: f64) -> Self {
        Self {
            records: HashMap::new(),
            now,
        }
    }

    /// Expire timers; return the ids whose state changed.
    pub fn advance_clock(&mut self, now: f64) -> Vec<String> {
        let mut changed = Vec::new();
        for (id, record) in self.records.iter_mut() {
            if record.terminal() {
                continue;
            }
            if record.state == ACTION_RECEIVED
                && now - record.dispatched_at.unwrap_or(record.submitted_at) >= ACCEPT_TIMEOUT_S
            {
                record.state = ACTION_FAILED.to_string();
                record.reason_code = Some("failed".into());
                record.reason_detail = Some("backend_timeout".into());
                record.terminal_at = Some(now);
                changed.push(id.clone());
            } else if record.state == ACTION_ACCEPTED {
                let since = record.dispatched_at.unwrap_or(record.submitted_at);
                if now - since >= TERMINAL_TIMEOUT_S {
                    record.state = ACTION_UNKNOWN.to_string();
                    record.reason_code = Some("unknown".into());
                    record.reason_detail = Some("terminal_timeout".into());
                    record.terminal_at = Some(now);
                    changed.push(id.clone());
                }
            }
        }
        changed
    }

    /// Drop terminal records past their 10-minute query window.
    pub fn prune(&mut self, now: f64) {
        self.records.retain(|_, record| match record.terminal_at {
            Some(at) => now - at < RECORD_TTL_S,
            None => true,
        });
    }

    pub fn get(&self, request_id: &str) -> Option<&ActionRecord> {
        self.records.get(request_id)
    }

    pub fn record_mut(&mut self, request_id: &str) -> Option<&mut ActionRecord> {
        self.records.get_mut(request_id)
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Idempotent retry: same id and same parameters returns the record.
    ///
    /// A reused id with different parameters is an error, never a second write.
    pub fn lookup(&self, request: &ActionRequest) -> Result<Option<&ActionRecord>, ServiceError> {
        match self.records.get(&request.request_id) {
            None => Ok(None),
            Some(existing) if existing.request.fingerprint() == request.fingerprint() => {
                Ok(Some(existing))
            }
            Some(_) => Err(ServiceError::with_fields(
                "not_authorized",
                Some("duplicate_request"),
                "luwe.services.error.request_id_reused",
                serde_json::json!({"request_id": request.request_id}),
            )),
        }
    }

    fn build(
        request: ActionRequest,
        context: &ActionContext,
        state: &str,
        code: Option<&str>,
        detail: Option<&str>,
        now: f64,
    ) -> ActionRecord {
        ActionRecord {
            request,
            state: state.to_string(),
            reason_code: code.map(str::to_string),
            reason_detail: detail.map(str::to_string),
            dispatched: false,
            submitted_at: now,
            dispatched_at: None,
            terminal_at: if is_terminal(state) { Some(now) } else { None },
            confirmations: Vec::new(),
            domain: context.domain.clone(),
            backend_id: context.backend_id.clone(),
            login_id: context.login_id.clone(),
            login_generation: context.login_generation.clone(),
            source_generation: context.source_generation.clone(),
            revision: context.revision,
            observed_at: context.observed_at,
            health: context.health,
        }
    }

    pub fn reject(
        &mut self,
        request: ActionRequest,
        context: &ActionContext,
        error: &ServiceError,
        now: f64,
    ) -> ActionRecord {
        // A retry with the same id must never rewrite the terminal record that
        // already answered it; the first outcome is the idempotent result.
        if let Some(existing) = self.records.get(&request.request_id) {
            return existing.clone();
        }
        let detail = reason_detail(error);
        let record = Self::build(
            request,
            context,
            ACTION_REJECTED,
            Some(error.code()),
            detail.as_deref(),
            now,
        );
        self.records
            .insert(record.request.request_id.clone(), record.clone());
        record
    }

    pub fn open(
        &mut self,
        request: ActionRequest,
        context: &ActionContext,
        now: f64,
    ) -> ActionRecord {
        let record = Self::build(request, context, ACTION_RECEIVED, None, None, now);
        self.records
            .insert(record.request.request_id.clone(), record.clone());
        record
    }

    /// Stamp the dispatch time; the state stays `received` until the backend
    /// answers, because `accepted` is reserved for a real acceptance.
    pub fn note_dispatch(&mut self, request_id: &str, now: f64) {
        if let Some(record) = self.records.get_mut(request_id) {
            if record.state == ACTION_RECEIVED {
                record.dispatched = true;
                record.dispatched_at = Some(now);
            }
        }
    }

    /// The backend explicitly accepted the request.
    pub fn accept(&mut self, request_id: &str) {
        if let Some(record) = self.records.get_mut(request_id) {
            if record.state == ACTION_RECEIVED {
                record.state = ACTION_ACCEPTED.to_string();
            }
        }
    }

    /// Mark `applied` with the authoritative observation that proved it.
    pub fn apply(
        &mut self,
        request_id: &str,
        confirmed_by: &str,
        now: f64,
    ) -> Result<(), ServiceError> {
        if confirmed_by.is_empty() {
            return Err(ServiceError::new(
                "unknown",
                Some("unspecified"),
                "luwe.services.error.missing_confirmation",
            ));
        }
        if let Some(record) = self.records.get_mut(request_id) {
            if record.state == ACTION_ACCEPTED {
                record.confirmations.push(confirmed_by.to_string());
                record.state = ACTION_APPLIED.to_string();
                record.terminal_at = Some(now);
            }
        }
        Ok(())
    }

    pub fn fail(&mut self, request_id: &str, code: &str, detail: Option<&str>, now: f64) {
        if let Some(record) = self.records.get_mut(request_id) {
            if record.terminal() {
                return;
            }
            record.state = ACTION_FAILED.to_string();
            record.reason_code = Some(code.to_string());
            record.reason_detail = detail.map(str::to_string);
            record.terminal_at = Some(now);
        }
    }

    /// A challenge was cancelled or replaced: its original pair action is a
    /// user-cancelled rejection. This authoritative cancellation supersedes
    /// any non-applied terminal, so a cancellation that loses the completion
    /// race still yields one stable terminal.
    pub fn cancel_request(&mut self, request_id: &str, detail: &str, now: f64) {
        if let Some(record) = self.records.get_mut(request_id) {
            if record.state == ACTION_APPLIED
                || (record.state == ACTION_REJECTED
                    && record.reason_detail.as_deref() == Some(detail))
            {
                return;
            }
            record.state = ACTION_REJECTED.to_string();
            record.reason_code = Some("failed".into());
            record.reason_detail = Some(detail.to_string());
            record.terminal_at = Some(now);
        }
    }

    pub fn unknown(&mut self, request_id: &str, detail: &str, now: f64) {
        if let Some(record) = self.records.get_mut(request_id) {
            if record.terminal() {
                return;
            }
            record.state = ACTION_UNKNOWN.to_string();
            record.reason_code = Some("unknown".into());
            record.reason_detail = Some(detail.to_string());
            record.terminal_at = Some(now);
        }
    }

    /// Normal shutdown: undispatched actions are cancelled, not replayed.
    pub fn cancel_unsubmitted(&mut self, now: f64) {
        for record in self.records.values_mut() {
            if record.terminal() || record.dispatched {
                continue;
            }
            record.state = ACTION_REJECTED.to_string();
            record.reason_code = Some("failed".into());
            record.reason_detail = Some("user_cancelled".into());
            record.terminal_at = Some(now);
        }
    }

    /// A source/login generation changed under a dispatched action.
    pub fn orphan_dispatched(&mut self, detail: &str, now: f64) {
        for record in self.records.values_mut() {
            if record.terminal() {
                continue;
            }
            record.state = if record.dispatched {
                ACTION_UNKNOWN.to_string()
            } else {
                ACTION_REJECTED.to_string()
            };
            record.reason_code = Some("unknown".into());
            record.reason_detail = Some(detail.to_string());
            record.terminal_at = Some(now);
        }
    }
}

/// ADR-004 option A authorization artifact.
///
/// It is bound to the IPC caller, the login generation, the request id, the
/// action and the target; a backend must consume it rather than trust the
/// service identity. Until a backend-specific proof exists the gate issues
/// none, which keeps every system write closed.
#[derive(Debug, Clone)]
pub struct Permit {
    pub token: String,
    pub backend_id: String,
    pub request_id: String,
    pub subject: String,
    pub login_id: String,
    pub login_generation: String,
    pub target: String,
}

/// Resource helper used by the action service to inspect target facts.
pub fn resource_scope(resource: &Resource) -> Scope {
    resource.scope
}

pub fn reason_detail(error: &ServiceError) -> Option<String> {
    let payload = match error {
        ServiceError::Unauthenticated(p)
        | ServiceError::NotAuthorized(p)
        | ServiceError::AuthorizationUnavailable(p)
        | ServiceError::CredentialsRequired(p)
        | ServiceError::Unsupported(p)
        | ServiceError::InvalidPurpose(p)
        | ServiceError::BackendUnavailable(p)
        | ServiceError::BackendIncompatible(p)
        | ServiceError::StaleRevision(p)
        | ServiceError::TargetGone(p)
        | ServiceError::ChallengeExpired(p)
        | ServiceError::Busy(p)
        | ServiceError::ResourceLimit(p)
        | ServiceError::ProtocolMismatch(p)
        | ServiceError::ResyncRequired(p)
        | ServiceError::RequestExpired(p)
        | ServiceError::Failed(p)
        | ServiceError::Unknown(p)
        | ServiceError::ServiceUnavailable(p) => p,
        ServiceError::ZBus(_) => return None,
    };
    let parsed: serde_json::Value = serde_json::from_str(payload).ok()?;
    parsed
        .get("reason_detail")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}
