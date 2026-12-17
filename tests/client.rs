//! Client state machine: revision continuity, generation changes, heartbeat timeout.

use std::collections::{BTreeMap, HashMap};

use luwe_services::client::{ApplyOutcome, SubscriptionState, HEARTBEAT_TIMEOUT_NS};
use zbus::zvariant::{OwnedValue, Value};

fn owned(value: Value<'static>) -> OwnedValue {
    OwnedValue::try_from(value).unwrap()
}

fn delta(
    domain: &str,
    backend: &str,
    login: &str,
    source: &str,
    revision: u64,
    health: &str,
    cursor: &str,
) -> HashMap<String, OwnedValue> {
    let mut map = HashMap::new();
    map.insert("domain".into(), owned(Value::from(domain.to_string())));
    map.insert("backend_id".into(), owned(Value::from(backend.to_string())));
    map.insert(
        "login_generation".into(),
        owned(Value::from(login.to_string())),
    );
    map.insert(
        "source_generation".into(),
        owned(Value::from(source.to_string())),
    );
    map.insert("revision".into(), owned(Value::from(revision)));
    map.insert("health".into(), owned(Value::from(health.to_string())));
    map.insert("cursor".into(), owned(Value::from(cursor.to_string())));
    map
}

fn state() -> SubscriptionState {
    SubscriptionState {
        domain: "network".into(),
        backend_id: "network".into(),
        login_generation: "g1".into(),
        source_generation: "src1".into(),
        revision: 7,
        health: "online".into(),
        cursor: "c7".into(),
        last_heartbeat_ns: 0,
        unavailable: false,
        subscription_id: None,
        resources: BTreeMap::new(),
        capabilities: BTreeMap::new(),
    }
}

#[test]
fn consecutive_revisions_apply() {
    let mut state = state();
    assert_eq!(
        state.apply_delta(&delta(
            "network", "network", "g1", "src1", 8, "online", "c8"
        )),
        ApplyOutcome::Applied
    );
    assert_eq!(state.revision, 8);
    assert_eq!(
        state.apply_delta(&delta(
            "network", "network", "g1", "src1", 9, "online", "c9"
        )),
        ApplyOutcome::Applied
    );
    assert_eq!(state.cursor, "c9");
}

#[test]
fn a_missing_revision_requires_a_full_reload() {
    let mut state = state();
    assert_eq!(
        state.apply_delta(&delta(
            "network", "network", "g1", "src1", 9, "online", "c9"
        )),
        ApplyOutcome::Resync("delta_gap")
    );
    assert_eq!(state.revision, 7, "the gap must not be applied");
}

#[test]
fn a_foreign_or_old_generation_never_updates_the_projection() {
    let mut state = state();
    assert_eq!(
        state.apply_delta(&delta(
            "network", "network", "g1", "src2", 8, "online", "c8"
        )),
        ApplyOutcome::Resync("source_changed")
    );
    assert_eq!(
        state.apply_delta(&delta("audio", "audio", "g1", "src1", 8, "online", "c8")),
        ApplyOutcome::Resync("source_changed")
    );
    assert_eq!(state.revision, 7);
}

#[test]
fn a_duplicate_revision_is_ignored() {
    let mut state = state();
    assert_eq!(
        state.apply_delta(&delta(
            "network", "network", "g1", "src1", 7, "online", "c7"
        )),
        ApplyOutcome::Duplicate
    );
    assert_eq!(
        state.apply_delta(&delta(
            "network", "network", "g1", "src1", 3, "online", "c3"
        )),
        ApplyOutcome::Resync("stale_revision")
    );
}

#[test]
fn a_resync_marks_the_domain_unavailable_until_the_next_heartbeat() {
    let mut state = state();
    state.on_resync();
    assert!(state.unavailable);
    state.on_heartbeat(1_000);
    assert!(!state.unavailable);
}

#[test]
fn thirty_seconds_without_a_heartbeat_marks_the_domain_unavailable() {
    let mut state = state();
    state.on_heartbeat(1_000);
    assert!(!state.check_heartbeat(1_000 + HEARTBEAT_TIMEOUT_NS));
    assert!(state.check_heartbeat(1_000 + HEARTBEAT_TIMEOUT_NS + 1));
}

#[test]
fn a_service_restart_requires_a_new_snapshot() {
    let mut state = state();
    assert_eq!(
        state.apply_delta(&delta(
            "network",
            "network",
            "g2",
            "src1",
            1,
            "connecting",
            "c1"
        )),
        ApplyOutcome::Resync("source_changed")
    );
}

#[test]
fn a_client_that_never_received_a_heartbeat_still_expires() {
    let mut state = state();
    state.last_heartbeat_ns = 1_000;
    assert!(state.check_heartbeat(1_000 + HEARTBEAT_TIMEOUT_NS + 1));
}

#[test]
fn a_delta_applies_resources_removals_and_capabilities() {
    let mut state = state();
    let mut map = delta("network", "network", "g1", "src1", 8, "online", "c8");
    let resource = serde_json::json!({"id": "dev1", "kind": "device", "generation": "dev1-1"});
    map.insert(
        "resources".into(),
        owned(Value::from(vec![
            "dev1".to_string(),
            "device".to_string(),
            "dev1-1".to_string(),
        ])),
    );
    let _ = resource;
    map.insert("capabilities".into(), owned(Value::from("")));
    // Use a shape the wire encoder produces: aa{sv} / a{sv}.
    let resource_map = HashMap::from([
        ("id".to_string(), Value::from("dev1")),
        ("kind".to_string(), Value::from("device")),
        ("generation".to_string(), Value::from("dev1-1")),
    ]);
    map.insert("resources".into(), owned(Value::from(vec![resource_map])));
    let caps = HashMap::from([("activate".to_string(), Value::from(false))]);
    map.insert("capabilities".into(), owned(Value::from(caps)));
    assert_eq!(state.apply_delta(&map), ApplyOutcome::Applied);
    assert!(state
        .resources
        .contains_key(&("device".into(), "dev1".into())));
    assert_eq!(
        state.capabilities.get("activate"),
        Some(&serde_json::json!(false))
    );

    let mut removed = delta("network", "network", "g1", "src1", 9, "online", "c9");
    removed.insert(
        "removed".into(),
        owned(Value::from(vec![vec![
            "device".to_string(),
            "dev1".to_string(),
        ]])),
    );
    assert_eq!(state.apply_delta(&removed), ApplyOutcome::Applied);
    assert!(state.resources.is_empty());
}

#[test]
fn a_resync_drops_stale_resources_and_capabilities() {
    let mut state = state();
    state.resources.insert(
        ("device".into(), "dev1".into()),
        serde_json::json!({"id": "dev1"}),
    );
    state
        .capabilities
        .insert("activate".into(), serde_json::json!(true));
    state.on_resync();
    assert!(state.unavailable);
    assert!(state.resources.is_empty());
    assert!(state.capabilities.is_empty());
}
