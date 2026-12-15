//! Action validation and dispatch (C-96, C-98, C-99, C-100).
//!
//! The order of checks is contractual, not incidental:
//!
//! ```text
//! login/source generation → target references → backend revision →
//! authorization → dispatch
//! ```
//!
//! Every rejection happens before the adapter is touched, so a rejected action
//! provably makes no backend write.

use std::sync::Arc;

use serde_json::Value as Json;

use crate::actions::{ActionContext, ActionLedger, ActionRecord, ActionRequest, Permit};
use crate::adapters::{Adapter, AdapterContext, DispatchResult};
use crate::identity::Caller;
use crate::model::Resource;
use crate::projection::{check_revision, Projection};
use crate::protocol::{
    action_domain, derived_scope, failed_invalid_field, needs_permit, purpose_allowed, Health,
    Scope, ServiceError,
};

/// ADR-004 option A: issue a permit bound to the caller, login, action and target.
///
/// A backend must consume the permit itself. The default implementation issues
/// nothing, which is the "writes stay closed" half of the decision.
pub trait Authorization: Send + Sync {
    fn authorize(&self, caller: &Caller, request: &ActionRequest) -> Result<Permit, ServiceError>;
    /// Whether a permit could be issued for this backend at all. Capability
    /// publication uses this: no proven route means every shared write stays
    /// closed even before a caller asks.
    fn can_authorize(&self, backend_id: &str) -> bool;
}

#[derive(Debug, Default)]
pub struct DenyAll;

impl Authorization for DenyAll {
    fn authorize(&self, _caller: &Caller, request: &ActionRequest) -> Result<Permit, ServiceError> {
        Err(ServiceError::with_fields(
            "authorization_unavailable",
            None,
            "luwe.services.error.subject_binding_unproven",
            serde_json::json!({"action": request.kind}),
        ))
    }

    fn can_authorize(&self, _backend_id: &str) -> bool {
        false
    }
}

/// What the backend reported for a dispatched request.
#[derive(Debug, Clone)]
pub enum DispatchOutcome {
    /// Backend accepted the request; `evidence` is the authoritative read-back
    /// (empty means accepted without a terminal state yet).
    Accepted { evidence: String },
    /// Backend or authorization refused; the action is `rejected`.
    Rejected {
        code: String,
        detail: Option<String>,
    },
    /// Backend confirmed an execution error; the action is `failed`.
    Failed { detail: Option<String> },
}

/// Result of the first (locked) half of an action submission.
#[derive(Debug)]
pub enum ActionStart {
    /// Same request id and parameters: return the original record, no write.
    Existing(ActionRecord),
    /// A new request is recorded and ready to dispatch; the caller must call
    /// [`ActionService::complete`] with the adapter result.
    Dispatch {
        record: ActionRecord,
        permit: Option<Permit>,
    },
}

#[derive(Debug, Default)]
pub struct ActionService {
    pub ledger: ActionLedger,
    pub now: f64,
}

impl ActionService {
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply the contractual checks in order; return the first failure.
    pub fn validate(
        &self,
        request: &ActionRequest,
        projection: &Projection,
    ) -> Result<(), ServiceError> {
        if !crate::protocol::ACTION_KINDS.contains(&request.kind.as_str()) {
            return Err(ServiceError::with_fields(
                "unsupported",
                None,
                "luwe.services.error.unsupported_action",
                serde_json::json!({"action": request.kind}),
            ));
        }
        if !purpose_allowed(&request.kind, &request.purpose) {
            return Err(ServiceError::with_fields(
                "invalid_purpose",
                None,
                "luwe.services.error.invalid_purpose",
                serde_json::json!({"action": request.kind, "purpose": request.purpose}),
            ));
        }
        if request.login_generation != projection.login_generation {
            return Err(ServiceError::new(
                "stale_revision",
                Some("login_changed"),
                "luwe.services.error.stale_login",
            ));
        }
        if request.source_generation != projection.source_generation {
            return Err(ServiceError::new(
                "stale_revision",
                Some("source_changed"),
                "luwe.services.error.stale_source",
            ));
        }
        Self::validate_targets(request, projection)?;
        check_revision(projection, request.expected_revision)?;
        // The client's scope is only an input constraint; the required scope is
        // derived from the action kind and the target resources.
        let required_scope = derived_scope(&request.kind);
        if request.scope != required_scope {
            return Err(ServiceError::with_fields(
                "not_authorized",
                None,
                "luwe.services.error.scope_mismatch",
                serde_json::json!({
                    "action": request.kind,
                    "required_scope": required_scope.as_str(),
                }),
            ));
        }
        Self::validate_audio(request, projection)?;
        Ok(())
    }

    /// Whether this request needs a caller-bound permit.
    pub fn request_needs_permit(request: &ActionRequest) -> bool {
        needs_permit(&request.kind)
    }

    fn validate_targets(
        request: &ActionRequest,
        projection: &Projection,
    ) -> Result<(), ServiceError> {
        match request.kind.as_str() {
            "network.activate_saved" => {
                Self::require_targets(request, projection, &["device", "profile"])?
            }
            "network.disconnect" => {
                Self::require_targets(request, projection, &["active_connection"])?
            }
            "audio.set_stream_volume"
            | "audio.set_stream_mute"
            | "audio.set_device_volume"
            | "audio.set_route" => Self::require_targets(request, projection, &["node"])?,
            "power.suspend" | "power.hibernate" | "power.reboot" | "power.poweroff" => {
                if !request.targets.is_empty() {
                    return Err(ServiceError::with_fields(
                        "failed",
                        Some("invalid_field"),
                        "luwe.services.error.system_target_not_allowed",
                        serde_json::json!({"action": request.kind}),
                    ));
                }
            }
            "bluetooth.set_adapter_powered" => {
                Self::require_targets(request, projection, &["adapter"])?
            }
            "bluetooth.pair" | "bluetooth.unpair" => {
                Self::require_targets(request, projection, &["device"])?
            }
            "bluetooth.respond_pairing_challenge" => {
                Self::require_targets(request, projection, &["device"])?;
                Self::validate_challenge(request, projection)?;
            }
            "volume.mount" | "volume.unmount" => {
                Self::require_targets(request, projection, &["block"])?
            }
            "display.propose_brightness" => {
                Self::require_targets(request, projection, &["output"])?;
                if !request.values.contains_key("brightness") {
                    return Err(failed_invalid_field(
                        "luwe.services.error.missing_brightness",
                    ));
                }
            }
            "keyboard.set_backlight" => Self::require_targets(request, projection, &["keyboard"])?,
            "account.set_avatar" => Self::require_targets(request, projection, &["account"])?,
            "system.set_timezone" | "system.set_default_layout" => {
                if !request.targets.is_empty() {
                    return Err(ServiceError::with_fields(
                        "failed",
                        Some("invalid_field"),
                        "luwe.services.error.system_target_not_allowed",
                        serde_json::json!({"action": request.kind}),
                    ));
                }
            }
            _ => {
                return Err(ServiceError::new(
                    "unsupported",
                    None,
                    "luwe.services.error.unsupported_action",
                ))
            }
        }
        Ok(())
    }

    fn require_targets(
        request: &ActionRequest,
        projection: &Projection,
        expected: &[&str],
    ) -> Result<(), ServiceError> {
        let got: Vec<&str> = request.targets.iter().map(|t| t.kind.as_str()).collect();
        if got != expected {
            return Err(ServiceError::with_fields(
                "failed",
                Some("invalid_field"),
                "luwe.services.error.target_shape",
                serde_json::json!({"expected": expected, "got": got}),
            ));
        }
        for target in &request.targets {
            projection.require(&target.kind, &target.id, &target.generation)?;
        }
        Ok(())
    }

    fn validate_audio(
        request: &ActionRequest,
        projection: &Projection,
    ) -> Result<(), ServiceError> {
        match request.kind.as_str() {
            "audio.set_stream_volume" => {
                let resource = Self::audio_target(request, projection)?;
                Self::require_stream(resource)?;
                Self::validate_volume(request)
            }
            "audio.set_stream_mute" => {
                let resource = Self::audio_target(request, projection)?;
                Self::require_stream(resource)?;
                Self::validate_mute(request)
            }
            "audio.set_device_volume" => {
                let resource = Self::audio_target(request, projection)?;
                Self::require_shared_device(resource)?;
                Self::validate_volume(request)
            }
            "audio.set_route" => {
                let resource = Self::audio_target(request, projection)?;
                Self::require_shared_device(resource)?;
                let direction = request
                    .values
                    .get("direction")
                    .and_then(Json::as_str)
                    .ok_or_else(|| failed_invalid_field("luwe.services.error.missing_direction"))?;
                if !matches!(direction, "output" | "input") {
                    return Err(failed_invalid_field(
                        "luwe.services.error.invalid_direction",
                    ));
                }
                if resource.field_str("direction") != Some(direction) {
                    return Err(ServiceError::new(
                        "target_gone",
                        Some("wrong_direction"),
                        "luwe.services.error.wrong_direction",
                    ));
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn audio_target<'a>(
        request: &ActionRequest,
        projection: &'a Projection,
    ) -> Result<&'a Resource, ServiceError> {
        let target = &request.targets[0];
        projection.require(&target.kind, &target.id, &target.generation)
    }

    fn require_stream(resource: &Resource) -> Result<(), ServiceError> {
        if resource.field_bool("is_stream") == Some(true) && resource.scope == Scope::Login {
            Ok(())
        } else {
            Err(ServiceError::with_fields(
                "not_authorized",
                Some("not_owned"),
                "luwe.services.error.not_login_stream",
                serde_json::json!({}),
            ))
        }
    }

    fn require_shared_device(resource: &Resource) -> Result<(), ServiceError> {
        if resource.field_bool("is_stream") == Some(false) && resource.scope != Scope::Login {
            Ok(())
        } else {
            Err(ServiceError::with_fields(
                "not_authorized",
                Some("not_owned"),
                "luwe.services.error.not_shared_device",
                serde_json::json!({}),
            ))
        }
    }

    fn validate_volume(request: &ActionRequest) -> Result<(), ServiceError> {
        let volume = request.values.get("volume").and_then(Json::as_i64);
        match volume {
            Some(value) if (0..=100).contains(&value) => Ok(()),
            _ => Err(ServiceError::with_fields(
                "failed",
                Some("invalid_field"),
                "luwe.services.error.volume_range",
                serde_json::json!({"volume": volume}),
            )),
        }
    }

    fn validate_mute(request: &ActionRequest) -> Result<(), ServiceError> {
        match request.values.get("mute").and_then(Json::as_bool) {
            Some(_) => Ok(()),
            None => Err(failed_invalid_field("luwe.services.error.mute_boolean")),
        }
    }

    fn validate_challenge(
        request: &ActionRequest,
        projection: &Projection,
    ) -> Result<(), ServiceError> {
        let decision = request.values.get("decision").and_then(Json::as_str);
        if !matches!(decision, Some("confirm") | Some("cancel")) {
            return Err(failed_invalid_field("luwe.services.error.bad_decision"));
        }
        let challenge_id = request.values.get("challenge_id").and_then(Json::as_str);
        let Some(challenge_id) = challenge_id else {
            return Err(failed_invalid_field("luwe.services.error.bad_challenge"));
        };
        let target = &request.targets[0];
        let resource = projection.require(&target.kind, &target.id, &target.generation)?;
        match resource.fields.get("pairing_challenge") {
            None => Err(ServiceError::new(
                "target_gone",
                None,
                "luwe.services.error.no_challenge",
            )),
            Some(value) => {
                let matches = value
                    .get("challenge_id")
                    .and_then(Json::as_str)
                    .map(|id| id == challenge_id)
                    .unwrap_or(false);
                if matches {
                    Ok(())
                } else {
                    Err(ServiceError::new(
                        "target_gone",
                        None,
                        "luwe.services.error.challenge_replaced",
                    ))
                }
            }
        }
    }

    /// First half of a submission: idempotency, validation, authorization and
    /// recording. Returns a dispatchable permit or an existing record; no
    /// backend I/O happens here.
    pub fn begin(
        &mut self,
        request: ActionRequest,
        projection: &Projection,
        context: &ActionContext,
        caller: &Caller,
        authorization: &dyn Authorization,
    ) -> Result<ActionStart, ServiceError> {
        if let Some(existing) = self.ledger.lookup(&request)? {
            return Ok(ActionStart::Existing(existing.clone()));
        }
        if let Err(error) = self.validate(&request, projection) {
            self.ledger.reject(request, context, &error, self.now);
            return Err(error);
        }
        let permit = if Self::request_needs_permit(&request) {
            match authorization.authorize(caller, &request) {
                Ok(permit) => Some(permit),
                Err(error) => {
                    self.ledger.reject(request, context, &error, self.now);
                    return Err(error);
                }
            }
        } else {
            None
        };
        let record = self.ledger.open(request, context, self.now);
        // `dispatched` is stamped only when the adapter call actually starts;
        // preparing an action does not make it submitted.
        Ok(ActionStart::Dispatch { record, permit })
    }

    /// Second half: apply the adapter outcome to the recorded action.
    pub fn complete(
        &mut self,
        request_id: &str,
        outcome: DispatchOutcome,
        now: f64,
    ) -> Option<ActionRecord> {
        match outcome {
            DispatchOutcome::Accepted { evidence } => {
                self.ledger.accept(request_id);
                if !evidence.is_empty() {
                    let _ = self.ledger.apply(request_id, &evidence, now);
                }
            }
            DispatchOutcome::Rejected { code, detail } => {
                if let Some(record) = self.ledger.record_mut(request_id) {
                    if !record.terminal() {
                        record.state = "rejected".to_string();
                        record.reason_code = Some(code);
                        record.reason_detail = detail;
                        record.terminal_at = Some(now);
                    }
                }
            }
            DispatchOutcome::Failed { detail } => {
                self.ledger
                    .fail(request_id, "failed", detail.as_deref(), now);
            }
        }
        self.ledger.get(request_id).cloned()
    }

    /// Convenience wrapper for callers that already own the adapter I/O; the
    /// daemon uses `begin`/`complete` so no lock is held across the call.
    #[allow(clippy::too_many_arguments)]
    pub async fn submit(
        &mut self,
        request: ActionRequest,
        projection: &Projection,
        context: &ActionContext,
        caller: &Caller,
        authorization: &dyn Authorization,
        adapter: Arc<dyn Adapter>,
        adapter_context: &AdapterContext,
    ) -> Result<ActionRecord, ServiceError> {
        match self.begin(request, projection, context, caller, authorization)? {
            ActionStart::Existing(record) => Ok(record),
            ActionStart::Dispatch { record, permit } => {
                let request_id = record.request.request_id.clone();
                self.ledger.note_dispatch(&request_id, self.now);
                let result = adapter
                    .execute(adapter_context, &record.request, permit.as_ref())
                    .await;
                let outcome = outcome_from_result(&result);
                Ok(self
                    .complete(&request_id, outcome, self.now)
                    .unwrap_or(record))
            }
        }
    }
}

pub fn outcome_from_result(result: &DispatchResult) -> DispatchOutcome {
    if result.accepted {
        DispatchOutcome::Accepted {
            evidence: result.evidence.clone(),
        }
    } else {
        let failure = result.failure.clone().unwrap_or_default();
        match failure.as_str() {
            "target_gone"
            | "not_authorized"
            | "authorization_unavailable"
            | "invalid_field"
            | "invalid_purpose"
            | "unsupported"
            | "backend_unavailable"
            | "backend_incompatible"
            | "credentials_required"
            | "challenge_expired"
            | "busy" => DispatchOutcome::Rejected {
                code: failure,
                detail: None,
            },
            "" => DispatchOutcome::Failed {
                detail: Some("unspecified".into()),
            },
            other => DispatchOutcome::Failed {
                detail: Some(other.to_string()),
            },
        }
    }
}

/// Domain that owns an action kind, or `None` for an unknown kind.
pub fn domain_for_action(kind: &str) -> Option<&'static str> {
    action_domain(kind)
}

/// Health gate applied before any adapter call (C-95/C-96).
pub fn health_gate(health: Health) -> Result<(), ServiceError> {
    match health {
        Health::Online => Ok(()),
        Health::Incompatible => Err(ServiceError::new(
            "backend_incompatible",
            None,
            "luwe.services.error.backend_incompatible",
        )),
        Health::Stale | Health::Offline | Health::Connecting => Err(ServiceError::new(
            "backend_unavailable",
            None,
            "luwe.services.error.backend_unavailable",
        )),
    }
}
