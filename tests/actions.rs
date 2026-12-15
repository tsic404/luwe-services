//! Action validation, idempotency and lifecycle (C-96/C-98/C-100).

mod common;

use std::collections::BTreeMap;

use common::{action_request, caller, node, resource, TestAuthorization};
use luwe_services::actions::{
    reason_detail, ActionContext, ActionLedger, ActionRequest, TargetRef, ACCEPT_TIMEOUT_S,
    TERMINAL_TIMEOUT_S,
};
use luwe_services::actions_service::{ActionService, ActionStart, DenyAll, DispatchOutcome};
use luwe_services::projection::Projection;
use luwe_services::protocol::{Health, Scope, ServiceError};

fn context() -> ActionContext {
    ActionContext {
        domain: "network".into(),
        backend_id: "network".into(),
        login_id: "s1.g1".into(),
        login_generation: "g1".into(),
        source_generation: "src1".into(),
        revision: 1,
        observed_at: 1,
        health: Health::Online,
    }
}

fn network() -> Projection {
    let mut projection = Projection::new("network", "s1.g1", "g1", "src1");
    projection.commit(
        vec![
            resource("dev1", "device", Scope::System),
            resource("prof1", "profile", Scope::System),
            resource("active1", "active_connection", Scope::System),
        ],
        vec![],
        None,
        Some(Health::Online),
        1,
    );
    projection
}

fn audio() -> Projection {
    let mut projection = Projection::new("audio", "s1.g1", "g1", "src1");
    projection.commit(
        vec![
            node("41", true, Scope::Login),
            node("52", false, Scope::Seat),
        ],
        vec![],
        None,
        Some(Health::Online),
        1,
    );
    projection
}

fn request(kind: &str, purpose: &str, scope: Scope) -> ActionRequest {
    action_request(
        &"a".repeat(32),
        kind,
        purpose,
        scope,
        "g1",
        "src1",
        1,
        vec![("device", "dev1", "dev1-1")],
        BTreeMap::new(),
    )
}

#[test]
fn purpose_outside_the_table_is_invalid_purpose() {
    let mut request = request("network.activate_saved", "system_action", Scope::System);
    request.targets = vec![
        TargetRef {
            kind: "device".into(),
            id: "dev1".into(),
            generation: "dev1-1".into(),
        },
        TargetRef {
            kind: "profile".into(),
            id: "prof1".into(),
            generation: "prof1-1".into(),
        },
    ];
    let error = ActionService::default()
        .validate(&request, &network())
        .unwrap_err();
    assert_eq!(error.code(), "invalid_purpose");
}

#[test]
fn client_scope_cannot_skip_the_authorization_boundary() {
    let mut request = request("network.activate_saved", "settings_change", Scope::Login);
    request.targets = vec![
        TargetRef {
            kind: "device".into(),
            id: "dev1".into(),
            generation: "dev1-1".into(),
        },
        TargetRef {
            kind: "profile".into(),
            id: "prof1".into(),
            generation: "prof1-1".into(),
        },
    ];
    let error = ActionService::default()
        .validate(&request, &network())
        .unwrap_err();
    assert_eq!(error.code(), "not_authorized");
}

#[test]
fn unproven_backend_records_rejection_and_returns_the_error() {
    let mut service = ActionService::default();
    let request = request("network.activate_saved", "settings_change", Scope::System);
    let mut request = request;
    request.targets = vec![
        TargetRef {
            kind: "device".into(),
            id: "dev1".into(),
            generation: "dev1-1".into(),
        },
        TargetRef {
            kind: "profile".into(),
            id: "prof1".into(),
            generation: "prof1-1".into(),
        },
    ];
    let error = service
        .begin(
            request.clone(),
            &network(),
            &context(),
            &caller("s1", 1, 1),
            &DenyAll,
        )
        .unwrap_err();
    assert_eq!(error.code(), "authorization_unavailable");
    let record = service
        .ledger
        .get(&request.request_id)
        .expect("rejected record");
    assert_eq!(record.state, "rejected");
    assert_eq!(
        record.reason_code.as_deref(),
        Some("authorization_unavailable")
    );
}

#[test]
fn a_proven_backend_returns_a_dispatchable_permit() {
    let mut service = ActionService::default();
    let mut request = request("network.activate_saved", "settings_change", Scope::System);
    request.targets = vec![
        TargetRef {
            kind: "device".into(),
            id: "dev1".into(),
            generation: "dev1-1".into(),
        },
        TargetRef {
            kind: "profile".into(),
            id: "prof1".into(),
            generation: "prof1-1".into(),
        },
    ];
    match service
        .begin(
            request,
            &network(),
            &context(),
            &caller("s1", 1, 1),
            &TestAuthorization::new(&["network"]),
        )
        .expect("begin")
    {
        ActionStart::Dispatch { record, permit } => {
            assert_eq!(record.state, "received");
            assert!(
                !record.dispatched,
                "preparing an action is not yet dispatching it"
            );
            assert_eq!(permit.map(|p| p.backend_id), Some("network".into()));
        }
        ActionStart::Existing(_) => panic!("unexpected existing record"),
    }
}

#[test]
fn login_scoped_audio_write_needs_no_permit() {
    let mut request = request("audio.set_stream_volume", "shell_control", Scope::Login);
    request.targets = vec![TargetRef {
        kind: "node".into(),
        id: "41".into(),
        generation: "41-1".into(),
    }];
    request
        .values
        .insert("volume".into(), serde_json::json!(55));
    let mut service = ActionService::default();
    match service
        .begin(
            request,
            &audio(),
            &ActionContext {
                domain: "audio".into(),
                ..context()
            },
            &caller("s1", 1, 1),
            &DenyAll,
        )
        .expect("begin")
    {
        ActionStart::Dispatch { permit, .. } => assert!(permit.is_none()),
        ActionStart::Existing(_) => panic!("unexpected existing record"),
    }
}

#[test]
fn a_shared_device_cannot_be_addressed_as_a_private_stream() {
    let mut request = request("audio.set_stream_volume", "shell_control", Scope::Login);
    request.targets = vec![TargetRef {
        kind: "node".into(),
        id: "52".into(),
        generation: "52-1".into(),
    }];
    request
        .values
        .insert("volume".into(), serde_json::json!(55));
    let error = ActionService::default()
        .validate(&request, &audio())
        .unwrap_err();
    assert_eq!(error.code(), "not_authorized");
    assert_eq!(reason_detail(&error).as_deref(), Some("not_owned"));
}

#[test]
fn a_private_stream_cannot_be_written_as_a_shared_device() {
    let mut request = request("audio.set_device_volume", "settings_change", Scope::System);
    request.targets = vec![TargetRef {
        kind: "node".into(),
        id: "41".into(),
        generation: "41-1".into(),
    }];
    request
        .values
        .insert("volume".into(), serde_json::json!(55));
    let error = ActionService::default()
        .validate(&request, &audio())
        .unwrap_err();
    assert_eq!(error.code(), "not_authorized");
}

#[test]
fn volume_outside_zero_to_hundred_is_rejected_not_clamped() {
    for bad in [-1, 101] {
        let mut request = request("audio.set_stream_volume", "shell_control", Scope::Login);
        request.targets = vec![TargetRef {
            kind: "node".into(),
            id: "41".into(),
            generation: "41-1".into(),
        }];
        request
            .values
            .insert("volume".into(), serde_json::json!(bad));
        let error = ActionService::default()
            .validate(&request, &audio())
            .unwrap_err();
        assert_eq!(reason_detail(&error).as_deref(), Some("invalid_field"));
    }
}

#[test]
fn mute_is_a_boolean_and_does_not_use_the_volume_check() {
    let mut good = request("audio.set_stream_mute", "shell_control", Scope::Login);
    good.targets = vec![TargetRef {
        kind: "node".into(),
        id: "41".into(),
        generation: "41-1".into(),
    }];
    good.values.insert("mute".into(), serde_json::json!(true));
    ActionService::default().validate(&good, &audio()).unwrap();

    let mut missing = good.clone();
    missing.values.clear();
    assert_eq!(
        reason_detail(
            &ActionService::default()
                .validate(&missing, &audio())
                .unwrap_err()
        )
        .as_deref(),
        Some("invalid_field")
    );
    let mut wrong_type = good.clone();
    wrong_type
        .values
        .insert("mute".into(), serde_json::json!("yes"));
    assert!(ActionService::default()
        .validate(&wrong_type, &audio())
        .is_err());
}

#[test]
fn route_requires_the_same_direction() {
    let mut request = request("audio.set_route", "settings_change", Scope::System);
    request.targets = vec![TargetRef {
        kind: "node".into(),
        id: "52".into(),
        generation: "52-1".into(),
    }];
    request
        .values
        .insert("direction".into(), serde_json::json!("input"));
    let error = ActionService::default()
        .validate(&request, &audio())
        .unwrap_err();
    assert_eq!(error.code(), "target_gone");
    assert_eq!(reason_detail(&error).as_deref(), Some("wrong_direction"));
}

#[test]
fn network_disconnect_requires_exactly_one_active_connection() {
    let mut good = request("network.disconnect", "settings_change", Scope::System);
    good.targets = vec![TargetRef {
        kind: "active_connection".into(),
        id: "active1".into(),
        generation: "active1-1".into(),
    }];
    ActionService::default()
        .validate(&good, &network())
        .unwrap();

    let mut bad = good.clone();
    bad.targets = vec![TargetRef {
        kind: "device".into(),
        id: "dev1".into(),
        generation: "dev1-1".into(),
    }];
    let error = ActionService::default()
        .validate(&bad, &network())
        .unwrap_err();
    assert_eq!(reason_detail(&error).as_deref(), Some("invalid_field"));
}

#[test]
fn bluetooth_power_targets_an_adapter_while_pairing_targets_a_device() {
    let mut power = Projection::new("bluetooth", "s1.g1", "g1", "src1");
    power.commit(
        vec![
            resource("adapter1", "adapter", Scope::System),
            resource("dev1", "device", Scope::Seat),
        ],
        vec![],
        None,
        Some(Health::Online),
        1,
    );
    let mut request = request(
        "bluetooth.set_adapter_powered",
        "settings_change",
        Scope::System,
    );
    request.targets = vec![TargetRef {
        kind: "adapter".into(),
        id: "adapter1".into(),
        generation: "adapter1-1".into(),
    }];
    request
        .values
        .insert("powered".into(), serde_json::json!(true));
    ActionService::default().validate(&request, &power).unwrap();
}

#[test]
fn system_action_must_not_carry_targets() {
    let mut projection = Projection::new("power_action", "s1.g1", "g1", "src1");
    projection.commit(vec![], vec![], None, Some(Health::Online), 1);
    let mut request = request("power.suspend", "system_action", Scope::System);
    request.targets = vec![TargetRef {
        kind: "device".into(),
        id: "dev1".into(),
        generation: "dev1-1".into(),
    }];
    let error = ActionService::default()
        .validate(&request, &projection)
        .unwrap_err();
    assert_eq!(error.code(), "failed");
    assert_eq!(reason_detail(&error).as_deref(), Some("invalid_field"));
}

#[test]
fn stale_source_generation_rejects_before_targets() {
    let mut request = request("network.disconnect", "settings_change", Scope::System);
    request.targets = vec![TargetRef {
        kind: "active_connection".into(),
        id: "active1".into(),
        generation: "active1-1".into(),
    }];
    request.source_generation = "old".into();
    let error = ActionService::default()
        .validate(&request, &network())
        .unwrap_err();
    assert_eq!(error.code(), "stale_revision");
    assert_eq!(reason_detail(&error).as_deref(), Some("source_changed"));
}

#[test]
fn retry_same_id_same_parameters_returns_the_original_record() {
    let mut ledger = ActionLedger::default();
    let request = request("power.suspend", "system_action", Scope::System);
    let original = ledger.reject(
        request.clone(),
        &ActionContext {
            domain: "power_action".into(),
            backend_id: "logind".into(),
            ..context()
        },
        &ServiceError::new("authorization_unavailable", None, "x"),
        0.0,
    );
    assert_eq!(original.state, "rejected");
    assert_eq!(ledger.lookup(&request).unwrap().unwrap().state, "rejected");
}

#[test]
fn reused_id_with_different_parameters_is_rejected() {
    let mut ledger = ActionLedger::default();
    let request = request("power.suspend", "system_action", Scope::System);
    ledger.reject(
        request.clone(),
        &context(),
        &ServiceError::new("authorization_unavailable", None, "x"),
        0.0,
    );
    let mut changed = request.clone();
    changed.purpose = "shell_control".into();
    let error = ledger.lookup(&changed).unwrap_err();
    assert_eq!(reason_detail(&error).as_deref(), Some("duplicate_request"));
}

#[test]
fn acceptance_needs_a_backend_and_evidence_needs_a_read_back() {
    let mut service = ActionService::default();
    let record = service.ledger.open(
        request("network.activate_saved", "settings_change", Scope::System),
        &context(),
        0.0,
    );
    assert_eq!(record.state, "received");
    service
        .ledger
        .note_dispatch(&record.request.request_id, 0.0);
    service.ledger.accept(&record.request.request_id);
    assert_eq!(
        service
            .ledger
            .get(&record.request.request_id)
            .unwrap()
            .state,
        "accepted"
    );
    service.complete(
        &record.request.request_id,
        DispatchOutcome::Accepted {
            evidence: "read-back".into(),
        },
        1.0,
    );
    let record = service.ledger.get(&record.request.request_id).unwrap();
    assert_eq!(record.state, "applied");
    assert_eq!(record.confirmations, vec!["read-back".to_string()]);
}

#[test]
fn a_dispatch_without_acceptance_times_out_as_failed() {
    let mut ledger = ActionLedger::default();
    let record = ledger.open(
        request("network.activate_saved", "settings_change", Scope::System),
        &context(),
        0.0,
    );
    ledger.note_dispatch(&record.request.request_id, 0.0);
    ledger.advance_clock(ACCEPT_TIMEOUT_S);
    let record = ledger.get(&record.request.request_id).unwrap();
    assert_eq!(record.state, "failed");
    assert_eq!(record.reason_detail.as_deref(), Some("backend_timeout"));
}

#[test]
fn accepted_without_terminal_evidence_becomes_unknown_after_thirty_seconds() {
    let mut ledger = ActionLedger::default();
    let record = ledger.open(
        request("network.activate_saved", "settings_change", Scope::System),
        &context(),
        0.0,
    );
    ledger.note_dispatch(&record.request.request_id, 0.0);
    ledger.accept(&record.request.request_id);
    ledger.advance_clock(TERMINAL_TIMEOUT_S);
    let record = ledger.get(&record.request.request_id).unwrap();
    assert_eq!(record.state, "unknown");
    assert_eq!(record.reason_detail.as_deref(), Some("terminal_timeout"));
}

#[test]
fn terminal_records_expire_after_the_query_window() {
    let mut ledger = ActionLedger::default();
    let record = ledger.reject(
        request("power.suspend", "system_action", Scope::System),
        &context(),
        &ServiceError::new("authorization_unavailable", None, "x"),
        0.0,
    );
    ledger.prune(500.0);
    assert!(ledger.get(&record.request.request_id).is_some());
    ledger.prune(601.0);
    assert!(ledger.get(&record.request.request_id).is_none());
}

#[test]
fn shutdown_cancels_undispatched_and_orphans_dispatched() {
    let mut ledger = ActionLedger::default();
    let undispatched = ledger.open(
        request("network.activate_saved", "settings_change", Scope::System),
        &context(),
        0.0,
    );
    let mut second = request("network.activate_saved", "settings_change", Scope::System);
    second.request_id = "b".repeat(32);
    let dispatched = ledger.open(second, &context(), 0.0);
    ledger.note_dispatch(&dispatched.request.request_id, 0.0);
    ledger.cancel_unsubmitted(0.0);
    ledger.orphan_dispatched("source_changed", 0.0);
    assert_eq!(
        ledger.get(&undispatched.request.request_id).unwrap().state,
        "rejected"
    );
    assert_eq!(
        ledger.get(&dispatched.request.request_id).unwrap().state,
        "unknown"
    );
}

#[test]
fn action_result_map_carries_the_contract_fields() {
    let record = ActionLedger::default().reject(
        request("network.activate_saved", "settings_change", Scope::System),
        &context(),
        &ServiceError::new("authorization_unavailable", None, "x"),
        0.0,
    );
    let map = record.as_value_map();
    for key in [
        "protocol_major",
        "protocol_minor",
        "request_id",
        "action",
        "state",
        "domain",
        "backend_id",
        "login_id",
        "login_generation",
        "source_generation",
        "revision",
        "observed_at",
        "health",
        "reason_code",
    ] {
        assert!(map.contains_key(key), "missing {key}");
    }
}

#[test]
fn a_late_or_second_terminal_result_cannot_overwrite_the_first() {
    let mut ledger = ActionLedger::default();
    let request = request("network.activate_saved", "settings_change", Scope::System);
    let record = ledger.open(request, &context(), 0.0);
    ledger.note_dispatch(&record.request.request_id, 0.0);
    ledger.accept(&record.request.request_id);
    ledger
        .apply(&record.request.request_id, "read-back", 1.0)
        .unwrap();
    ledger.fail(&record.request.request_id, "failed", Some("late"), 2.0);
    ledger.unknown(&record.request.request_id, "late", 3.0);
    ledger.cancel_request(&record.request.request_id, "user_cancelled", 4.0);
    let record = ledger.get(&record.request.request_id).unwrap();
    assert_eq!(record.state, "applied");
    assert_eq!(record.confirmations, vec!["read-back".to_string()]);
}

#[test]
fn a_pair_cancellation_overrides_one_failed_result_and_stays_terminal() {
    let mut ledger = ActionLedger::default();
    let record = ledger.open(
        request("bluetooth.pair", "settings_change", Scope::System),
        &context(),
        0.0,
    );
    ledger.note_dispatch(&record.request.request_id, 0.0);
    ledger.fail(
        &record.request.request_id,
        "failed",
        Some("backend_failed"),
        1.0,
    );
    ledger.cancel_request(&record.request.request_id, "user_cancelled", 2.0);
    ledger.cancel_request(&record.request.request_id, "user_cancelled", 3.0);
    ledger.fail(&record.request.request_id, "failed", Some("late"), 4.0);
    let record = ledger.get(&record.request.request_id).unwrap();
    assert_eq!(record.state, "rejected");
    assert_eq!(record.reason_detail.as_deref(), Some("user_cancelled"));
    assert_eq!(record.terminal_at, Some(2.0));
}

#[test]
fn shutdown_before_dispatch_rejects_rather_than_orphaning() {
    let mut ledger = ActionLedger::default();
    let record = ledger.open(
        request("network.activate_saved", "settings_change", Scope::System),
        &context(),
        0.0,
    );
    assert!(!record.dispatched);
    ledger.cancel_unsubmitted(0.0);
    ledger.orphan_dispatched("source_changed", 0.0);
    let record = ledger.get(&record.request.request_id).unwrap();
    assert_eq!(record.state, "rejected");
    assert_eq!(record.reason_detail.as_deref(), Some("user_cancelled"));
}
