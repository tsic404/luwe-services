//! Service core: health, generations, capabilities, quotas, actions, diagnostics.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use common::{
    action_request, caller, node, registry, resource, FakeAdapter, FakeError, TestAuthorization,
};
use luwe_services::actions::ActionRequest;
use luwe_services::actions_service::DenyAll;
use luwe_services::client::{ApplyOutcome, SubscriptionState};
use luwe_services::model::{delta_map, snapshot_map, Cursor, Resource};
use luwe_services::protocol::{Health, Scope, ServiceError, ValueMap};
use luwe_services::service::{
    snapshot_too_large, IoLimiter, Outbound, Prepared, ServiceCore, MAX_CONSUMERS_PER_CONTEXT,
    MAX_SUBSCRIPTIONS_PER_CONSUMER,
};
use zbus::zvariant::OwnedValue;

fn write_caps(pairs: &[(&str, bool)]) -> BTreeMap<String, serde_json::Value> {
    pairs
        .iter()
        .map(|(key, value)| (key.to_string(), serde_json::json!(value)))
        .collect()
}

async fn ready_core(
    adapters: Vec<Arc<FakeAdapter>>,
    authorization: Arc<dyn luwe_services::actions_service::Authorization>,
) -> (ServiceCore, common::Caller) {
    let mut core = ServiceCore::with_authorization(registry(adapters), authorization);
    let consumer = caller("s1", std::process::id(), 100);
    core.attach_consumer(&consumer, ":1.1").unwrap();
    core.refresh_all("s1").await.unwrap();
    (core, consumer)
}

fn generations(core: &ServiceCore, session: &str, domain: &str) -> (String, String, u64) {
    let projection = &core.bundle(session).unwrap().projections[domain];
    (
        projection.login_generation.clone(),
        projection.source_generation.clone(),
        projection.revision,
    )
}

#[tokio::test]
async fn successful_read_is_online_and_a_later_failure_is_stale() {
    let network = FakeAdapter::new("network", "network")
        .online(vec![resource("dev1", "device", Scope::System)])
        .with_capabilities(write_caps(&[("read", true), ("activate", true)]));
    let (mut core, _caller) = ready_core(vec![network.clone()], Arc::new(DenyAll)).await;
    let snapshot = core.snapshot_for("s1", "network").unwrap();
    assert_eq!(snapshot.health, Health::Online);
    assert_eq!(snapshot.revision, 1);

    network.set_read(Err(FakeError::Unavailable));
    core.refresh_all("s1").await.unwrap();
    let snapshot = core.snapshot_for("s1", "network").unwrap();
    assert_eq!(snapshot.health, Health::Stale);
    assert_eq!(
        snapshot.resources.len(),
        1,
        "stale keeps the last observation"
    );
    assert_eq!(
        snapshot.capabilities.get("read"),
        Some(&serde_json::json!(true))
    );

    network.set_probe(Health::Incompatible);
    network.set_read(Err(FakeError::Incompatible(vec!["missing".into()])));
    core.refresh_all("s1").await.unwrap();
    let snapshot = core.snapshot_for("s1", "network").unwrap();
    assert_eq!(snapshot.health, Health::Incompatible);
}

#[tokio::test]
async fn one_failed_backend_does_not_change_the_other() {
    let network = FakeAdapter::new("network", "network");
    network.set_probe(Health::Online);
    network.set_read(Err(FakeError::Unavailable));
    let audio = FakeAdapter::new("audio", "audio")
        .online(vec![node("41", true, Scope::Login)])
        .with_capabilities(write_caps(&[("read", true), ("set_stream_volume", true)]));
    let (mut core, _caller) =
        ready_core(vec![network.clone(), audio.clone()], Arc::new(DenyAll)).await;

    let network = core.snapshot_for("s1", "network").unwrap();
    let audio = core.snapshot_for("s1", "audio").unwrap();
    assert_eq!(network.health, Health::Offline);
    assert_eq!(audio.health, Health::Online);
    assert_eq!(audio.revision, 1);

    let diagnostics: BTreeMap<String, String> = core
        .diagnostics("s1")
        .into_iter()
        .map(|row| (row.backend_id, row.state))
        .collect();
    assert_eq!(
        diagnostics.get("network").map(String::as_str),
        Some("offline")
    );
    assert_eq!(diagnostics.get("audio").map(String::as_str), Some("online"));
}

#[tokio::test]
async fn shared_write_capabilities_stay_closed_without_a_proven_route() {
    let network = FakeAdapter::new("network", "network")
        .online(vec![resource("dev1", "device", Scope::System)])
        .with_capabilities(write_caps(&[
            ("read_link", true),
            ("activate", true),
            ("disconnect", true),
        ]));
    let (mut core, _caller) = ready_core(vec![network], Arc::new(DenyAll)).await;
    let snapshot = core.snapshot_for("s1", "network").unwrap();
    assert_eq!(snapshot.health, Health::Online);
    assert_eq!(
        snapshot.capabilities.get("activate"),
        Some(&serde_json::json!(false))
    );
    assert_eq!(
        snapshot.capabilities.get("read_link"),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        snapshot
            .capability_reasons
            .get("activate")
            .map(String::as_str),
        Some("authorization_unavailable")
    );
}

#[tokio::test]
async fn login_scoped_stream_writes_stay_open_on_a_healthy_audio_backend() {
    let audio = FakeAdapter::new("audio", "audio")
        .online(vec![
            node("41", true, Scope::Login),
            node("52", false, Scope::Seat),
        ])
        .with_capabilities(write_caps(&[
            ("read", true),
            ("set_stream_volume", true),
            ("set_device_volume", true),
        ]));
    let (mut core, _caller) = ready_core(vec![audio], Arc::new(DenyAll)).await;
    let snapshot = core.snapshot_for("s1", "audio").unwrap();
    assert_eq!(
        snapshot.capabilities.get("set_stream_volume"),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        snapshot.capabilities.get("set_device_volume"),
        Some(&serde_json::json!(false))
    );
}

#[tokio::test]
async fn reconnect_starts_a_new_source_generation_and_drops_removed_resources() {
    let network = FakeAdapter::new("network", "network").online(vec![
        resource("dev1", "device", Scope::System),
        resource("dev2", "device", Scope::System),
    ]);
    let (mut core, _caller) = ready_core(vec![network.clone()], Arc::new(DenyAll)).await;
    let (_, first_generation, first_revision) = generations(&core, "s1", "network");
    assert_eq!(first_revision, 1);

    network.set_read(Err(FakeError::Unavailable));
    core.refresh_all("s1").await.unwrap();
    assert_eq!(
        core.snapshot_for("s1", "network").unwrap().health,
        Health::Stale
    );

    network.online(vec![
        resource("dev2", "device", Scope::System),
        resource("dev3", "device", Scope::System),
    ]);
    core.refresh_all("s1").await.unwrap();
    let (_, recovered_generation, recovered_revision) = generations(&core, "s1", "network");
    assert_ne!(first_generation, recovered_generation);
    assert_eq!(recovered_revision, 1);
    let snapshot = core.snapshot_for("s1", "network").unwrap();
    assert_eq!(snapshot.source_generation, recovered_generation);
    let ids: Vec<&str> = snapshot.resources.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, vec!["dev2", "dev3"]);
    assert!(core.snapshot_for("s1", "network").unwrap().revision == 1);
}

#[tokio::test]
async fn idle_grace_clears_the_context_and_a_reconnect_refetches_everything() {
    let network = FakeAdapter::new("network", "network").online(vec![resource(
        "dev1",
        "device",
        Scope::System,
    )]);
    let (mut core, caller) = ready_core(vec![network], Arc::new(DenyAll)).await;
    core.release_consumer("s1", ":1.1");
    core.tick(1.0);
    core.tick(2.0);
    assert_eq!(
        core.snapshot_for("s1", "network").unwrap().resources.len(),
        1
    );
    core.tick(31.0);
    let snapshot = core.snapshot_for("s1", "network").unwrap();
    assert!(snapshot.resources.is_empty());
    assert_eq!(snapshot.health, Health::Offline);

    core.attach_consumer(&caller, ":1.2").unwrap();
    core.refresh_all("s1").await.unwrap();
    let snapshot = core.snapshot_for("s1", "network").unwrap();
    assert_eq!(snapshot.resources.len(), 1);
    assert_eq!(snapshot.health, Health::Online);
    assert_eq!(snapshot.revision, 1);
}

#[tokio::test]
async fn a_login_context_holds_at_most_two_consumer_processes() {
    let network = FakeAdapter::new("network", "network").online(vec![]);
    let mut core = ServiceCore::new(registry(vec![network]));
    let first = caller("s1", std::process::id(), 100);
    core.attach_consumer(&first, ":1.1").unwrap();
    let second = caller("s1", 1, 200);
    core.attach_consumer(&second, ":1.2").unwrap();

    let mut child = std::process::Command::new("sleep")
        .arg("5")
        .spawn()
        .unwrap();
    let third = caller("s1", child.id(), 300);
    let error = core.attach_consumer(&third, ":1.3").unwrap_err();
    let _ = child.kill();
    let _ = child.wait();

    assert_eq!(error.code(), "busy");
    assert_eq!(
        luwe_services::actions::reason_detail(&error).as_deref(),
        Some("consumer_limit")
    );
    assert_eq!(MAX_CONSUMERS_PER_CONTEXT, 2);
}

#[tokio::test]
async fn one_process_with_two_bus_names_uses_one_slot_and_releases_cleanly() {
    let network = FakeAdapter::new("network", "network").online(vec![]);
    let mut core = ServiceCore::new(registry(vec![network]));
    let consumer = caller("s1", std::process::id(), 100);
    core.attach_consumer(&consumer, ":1.1").unwrap();
    core.attach_consumer(&consumer, ":1.2").unwrap();
    let cursor = core.snapshot_for("s1", "network").unwrap().cursor;
    let (_, info) = core.subscribe("s1", ":1.2", "network", &cursor).unwrap();
    assert_eq!(info.get("domain").map(String::as_str), Some("network"));
    assert_eq!(core.active_subscriptions(), 1);
    core.release_bus_name(":1.1");
    assert_eq!(
        core.active_subscriptions(),
        1,
        "the second name keeps the slot"
    );
    core.release_bus_name(":1.2");
    assert_eq!(core.active_subscriptions(), 0);
    let third = caller("s1", 1, 200);
    core.attach_consumer(&third, ":1.9").unwrap();
}

#[tokio::test]
async fn subscription_quota_is_per_consumer_and_released_with_the_bus_name() {
    let network = FakeAdapter::new("network", "network").online(vec![]);
    let mut core = ServiceCore::new(registry(vec![network]));
    let consumer = caller("s1", std::process::id(), 100);
    core.attach_consumer(&consumer, ":1.1").unwrap();
    core.refresh_all("s1").await.unwrap();
    let cursor = core.snapshot_for("s1", "network").unwrap().cursor;
    for _ in 0..MAX_SUBSCRIPTIONS_PER_CONSUMER {
        core.subscribe("s1", ":1.1", "network", &cursor).unwrap();
    }
    let error = core
        .subscribe("s1", ":1.1", "network", &cursor)
        .unwrap_err();
    assert_eq!(error.code(), "busy");
    assert_eq!(
        luwe_services::actions::reason_detail(&error).as_deref(),
        Some("subscription_limit")
    );
    core.release_bus_name(":1.1");
    assert_eq!(core.active_subscriptions(), 0);
    core.attach_consumer(&consumer, ":1.2").unwrap();
    core.subscribe("s1", ":1.2", "network", &cursor).unwrap();
    assert_eq!(core.active_subscriptions(), 1);
}

#[tokio::test]
async fn a_stale_or_future_cursor_requires_an_immediate_resync() {
    let network = FakeAdapter::new("network", "network").online(vec![resource(
        "dev1",
        "device",
        Scope::System,
    )]);
    let mut core = ServiceCore::new(registry(vec![network]));
    let consumer = caller("s1", std::process::id(), 100);
    core.attach_consumer(&consumer, ":1.1").unwrap();
    core.refresh_all("s1").await.unwrap();
    let (login_generation, source_generation, revision) = generations(&core, "s1", "network");
    let old = luwe_services::model::Cursor::new(
        login_generation.clone(),
        "network",
        source_generation.clone(),
        revision - 1,
    )
    .encode();
    let error = core.subscribe("s1", ":1.1", "network", &old).unwrap_err();
    assert_eq!(error.code(), "resync_required");
    assert_eq!(
        luwe_services::actions::reason_detail(&error).as_deref(),
        Some("cursor_expired")
    );
    let foreign =
        luwe_services::model::Cursor::new(login_generation, "network", "other", revision).encode();
    let error = core
        .subscribe("s1", ":1.1", "network", &foreign)
        .unwrap_err();
    assert_eq!(
        luwe_services::actions::reason_detail(&error).as_deref(),
        Some("source_changed")
    );
}

#[tokio::test]
async fn both_consumers_get_the_same_revision_and_value_on_a_delta() {
    let network = FakeAdapter::new("network", "network").online(vec![resource(
        "dev1",
        "device",
        Scope::System,
    )]);
    let mut core = ServiceCore::new(registry(vec![network.clone()]));
    let first = caller("s1", std::process::id(), 100);
    let second = caller("s1", 1, 200);
    core.attach_consumer(&first, ":1.1").unwrap();
    core.attach_consumer(&second, ":1.2").unwrap();
    core.refresh_all("s1").await.unwrap();
    let snapshot = core.snapshot_for("s1", "network").unwrap();
    let (_, first_info) = core
        .subscribe("s1", ":1.1", "network", &snapshot.cursor)
        .unwrap();
    let (_, second_info) = core
        .subscribe("s1", ":1.2", "network", &snapshot.cursor)
        .unwrap();
    assert_eq!(first_info.get("cursor"), second_info.get("cursor"));

    let mut changed = resource("dev1", "device", Scope::System);
    changed
        .fields
        .insert("state".into(), serde_json::json!(200));
    network.set_read(Ok(luwe_services::adapters::Observation {
        resources: vec![changed],
        capabilities: BTreeMap::new(),
        evidence: "fixture".into(),
        missing_interfaces: Vec::new(),
        version_probe: "fixture".into(),
    }));
    let outbound = core.refresh_all("s1").await.unwrap();
    let deltas: Vec<&luwe_services::model::Delta> = outbound
        .iter()
        .filter_map(|item| match item {
            Outbound::Deltas { deltas, .. } => deltas.first(),
            _ => None,
        })
        .collect();
    assert_eq!(deltas.len(), 2);
    assert_eq!(deltas[0].revision, deltas[1].revision);
    assert_eq!(
        deltas[0].resources[0].fields.get("state"),
        Some(&serde_json::json!(200))
    );
}

#[tokio::test]
async fn system_write_is_closed_without_a_proven_subject_binding() {
    let network = FakeAdapter::new("network", "network")
        .online(vec![
            resource("dev1", "device", Scope::System),
            resource("prof1", "profile", Scope::System),
        ])
        .with_capabilities(write_caps(&[("activate", true)]));
    let (mut core, caller) = ready_core(vec![network.clone()], Arc::new(DenyAll)).await;
    let (login_generation, source_generation, revision) = generations(&core, "s1", "network");
    let request = action_request(
        &"c".repeat(32),
        "network.activate_saved",
        "settings_change",
        Scope::System,
        &login_generation,
        &source_generation,
        revision,
        vec![
            ("device", "dev1", "dev1-1"),
            ("profile", "prof1", "prof1-1"),
        ],
        BTreeMap::new(),
    );
    let error = core
        .submit_action("s1", request.clone(), &caller)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "authorization_unavailable");
    let record = core
        .bundle("s1")
        .unwrap()
        .actions
        .ledger
        .get(&request.request_id)
        .expect("rejected record");
    assert_eq!(record.state, "rejected");
    assert_eq!(
        record.reason_code.as_deref(),
        Some("authorization_unavailable")
    );
    assert_eq!(network.execute_count(), 0);
}

#[tokio::test]
async fn proven_network_write_is_dispatched_once_and_retries_read_the_record() {
    let network = FakeAdapter::new("network", "network")
        .online(vec![
            resource("dev1", "device", Scope::System),
            resource("prof1", "profile", Scope::System),
        ])
        .with_capabilities(write_caps(&[("activate", true)]));
    network.accept("active_connection read-back");
    let (mut core, caller) = ready_core(
        vec![network.clone()],
        Arc::new(TestAuthorization::new(&["network"])),
    )
    .await;
    let (login_generation, source_generation, revision) = generations(&core, "s1", "network");
    let request = action_request(
        &"c".repeat(32),
        "network.activate_saved",
        "settings_change",
        Scope::System,
        &login_generation,
        &source_generation,
        revision,
        vec![
            ("device", "dev1", "dev1-1"),
            ("profile", "prof1", "prof1-1"),
        ],
        BTreeMap::new(),
    );
    let first = core
        .submit_action("s1", request.clone(), &caller)
        .await
        .unwrap();
    assert_eq!(first.state, "applied");
    assert_eq!(network.execute_count(), 1);
    assert_eq!(network.permits_seen(), 1);
    let retry = core.submit_action("s1", request, &caller).await.unwrap();
    assert_eq!(retry.state, "applied");
    assert_eq!(network.execute_count(), 1, "retry is a query, not a write");
}

#[tokio::test]
async fn stale_backend_rejects_an_action_without_calling_the_adapter() {
    let network = FakeAdapter::new("network", "network").online(vec![
        resource("dev1", "device", Scope::System),
        resource("prof1", "profile", Scope::System),
    ]);
    let (mut core, caller) = ready_core(
        vec![network.clone()],
        Arc::new(TestAuthorization::new(&["network"])),
    )
    .await;
    network.set_read(Err(FakeError::Unavailable));
    core.refresh_all("s1").await.unwrap();
    let (login_generation, source_generation, revision) = generations(&core, "s1", "network");
    let request = action_request(
        &"d".repeat(32),
        "network.activate_saved",
        "settings_change",
        Scope::System,
        &login_generation,
        &source_generation,
        revision,
        vec![
            ("device", "dev1", "dev1-1"),
            ("profile", "prof1", "prof1-1"),
        ],
        BTreeMap::new(),
    );
    let error = core
        .submit_action("s1", request, &caller)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "backend_unavailable");
    assert_eq!(network.execute_count(), 0);
}

#[tokio::test]
async fn validation_precedes_health_and_capability_gates() {
    let network = FakeAdapter::new("network", "network");
    network.set_read(Err(FakeError::Unavailable));
    let (mut core, caller) = ready_core(vec![network.clone()], Arc::new(DenyAll)).await;
    let (login_generation, source_generation, revision) = generations(&core, "s1", "network");
    let mut bad_purpose = action_request(
        &"1".repeat(32),
        "network.activate_saved",
        "system_action",
        Scope::System,
        &login_generation,
        &source_generation,
        revision,
        vec![],
        BTreeMap::new(),
    );
    let error = core
        .submit_action("s1", bad_purpose.clone(), &caller)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "invalid_purpose");
    bad_purpose.source_generation = "old".into();
    bad_purpose.purpose = "settings_change".into();
    bad_purpose.request_id = "2".repeat(32);
    let error = core
        .submit_action("s1", bad_purpose, &caller)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "stale_revision");
    assert_eq!(network.execute_count(), 0);
}

#[tokio::test]
async fn an_exhausted_io_slot_returns_busy_without_calling_the_adapter() {
    let audio = FakeAdapter::new("audio", "audio")
        .online(vec![node("41", true, Scope::Login)])
        .with_capabilities(write_caps(&[("set_stream_volume", true)]));
    audio.accept("pw:volume");
    let mut core = ServiceCore::with_io(
        registry(vec![audio.clone()]),
        Arc::new(DenyAll),
        Arc::new(IoLimiter::with_limits(0, 0)),
    );
    let caller = caller("s1", std::process::id(), 100);
    core.attach_consumer(&caller, ":1.1").unwrap();
    // A zero-slot limiter prevents any refresh, so seed the projection directly.
    let mut projection = luwe_services::projection::Projection::new("audio", "s1.g", "g", "src");
    projection.commit(
        vec![node("41", true, Scope::Login)],
        vec![],
        Some(write_caps(&[("set_stream_volume", true)])),
        Some(Health::Online),
        1,
    );
    {
        let bundle = core.bundle_for(&caller);
        bundle.projections.insert("audio".to_string(), projection);
        bundle.backends.get_mut("audio").unwrap().health = Health::Online;
    }
    let (login_generation, source_generation, revision) = generations(&core, "s1", "audio");
    let mut values = BTreeMap::new();
    values.insert("volume".into(), serde_json::json!(55));
    let request = action_request(
        &"f".repeat(32),
        "audio.set_stream_volume",
        "shell_control",
        Scope::Login,
        &login_generation,
        &source_generation,
        revision,
        vec![("node", "41", "41-1")],
        values,
    );
    let record = core.submit_action("s1", request, &caller).await.unwrap();
    assert_eq!(record.state, "rejected");
    assert_eq!(record.reason_code.as_deref(), Some("busy"));
    assert_eq!(audio.execute_count(), 0);
}

#[tokio::test]
async fn one_oversized_snapshot_is_refused_by_the_encoded_size() {
    let mut fields = BTreeMap::new();
    fields.insert(
        "blob".into(),
        serde_json::json!("x".repeat(4 * 1024 * 1024)),
    );
    let resource = Resource::new("big", "big-1", "device", Scope::System, fields);
    let mut projection = luwe_services::projection::Projection::new("network", "s1.g", "g", "src");
    projection.commit(vec![resource], vec![], None, Some(Health::Online), 1);
    let map = snapshot_map(&projection.snapshot());
    assert!(snapshot_too_large(&map));
}

#[tokio::test]
async fn diagnostics_and_metrics_are_redacted_and_locate_the_backend() {
    let network = FakeAdapter::new("network", "network").online(vec![]);
    network.set_read(Err(FakeError::Incompatible(vec![
        "org.freedesktop.NetworkManager.Settings".into(),
    ])));
    let (core, _caller) = ready_core(vec![network.clone()], Arc::new(DenyAll)).await;
    let diagnostics = core.diagnostics("s1");
    let row = diagnostics
        .iter()
        .find(|row| row.domain == "network")
        .expect("network diagnostic");
    assert_eq!(row.state, "incompatible");
    assert_eq!(
        row.missing_interfaces,
        vec!["org.freedesktop.NetworkManager.Settings"]
    );
    let metrics = core.render_metrics();
    assert!(metrics
        .iter()
        .any(|line| line.starts_with("backend_state{")));
    assert!(metrics
        .iter()
        .any(|line| line.starts_with("active_subscriptions{")));
    let joined = format!("{diagnostics:?}{metrics:?}");
    for forbidden in ["SSID", "password", "avatar_path", "Firefox"] {
        assert!(!joined.contains(forbidden), "leaked {forbidden}");
    }
}

#[tokio::test]
async fn unknown_domain_is_unsupported_not_an_empty_snapshot() {
    let network = FakeAdapter::new("network", "network").online(vec![]);
    let (mut core, _caller) = ready_core(vec![network], Arc::new(DenyAll)).await;
    let error: ServiceError = core.snapshot_for("s1", "thermometer").unwrap_err();
    assert_eq!(error.code(), "unsupported");
}

#[tokio::test]
async fn prepare_returns_existing_for_a_duplicate_id_with_different_parameters() {
    let network = FakeAdapter::new("network", "network")
        .online(vec![
            resource("dev1", "device", Scope::System),
            resource("prof1", "profile", Scope::System),
        ])
        .with_capabilities(write_caps(&[("activate", true)]));
    network.accept("ok");
    let (mut core, caller) = ready_core(
        vec![network.clone()],
        Arc::new(TestAuthorization::new(&["network"])),
    )
    .await;
    let (login_generation, source_generation, revision) = generations(&core, "s1", "network");
    let request = action_request(
        &"a".repeat(32),
        "network.activate_saved",
        "settings_change",
        Scope::System,
        &login_generation,
        &source_generation,
        revision,
        vec![
            ("device", "dev1", "dev1-1"),
            ("profile", "prof1", "prof1-1"),
        ],
        BTreeMap::new(),
    );
    let first = core
        .submit_action("s1", request.clone(), &caller)
        .await
        .unwrap();
    assert_eq!(first.state, "applied");
    let mut changed = request.clone();
    changed
        .values
        .insert("unexpected".into(), serde_json::json!(true));
    let error = core.prepare_action("s1", changed, &caller).unwrap_err();
    assert_eq!(error.code(), "not_authorized");
    assert_eq!(
        luwe_services::actions::reason_detail(&error).as_deref(),
        Some("duplicate_request")
    );
    assert_eq!(network.execute_count(), 1);
}

#[tokio::test]
async fn a_prepared_action_exposes_the_adapter_and_permit_to_the_caller() {
    let network = FakeAdapter::new("network", "network")
        .online(vec![
            resource("dev1", "device", Scope::System),
            resource("prof1", "profile", Scope::System),
        ])
        .with_capabilities(write_caps(&[("activate", true)]));
    let (mut core, caller) = ready_core(
        vec![network],
        Arc::new(TestAuthorization::new(&["network"])),
    )
    .await;
    let (login_generation, source_generation, revision) = generations(&core, "s1", "network");
    let request = action_request(
        &"b".repeat(32),
        "network.activate_saved",
        "settings_change",
        Scope::System,
        &login_generation,
        &source_generation,
        revision,
        vec![
            ("device", "dev1", "dev1-1"),
            ("profile", "prof1", "prof1-1"),
        ],
        BTreeMap::new(),
    );
    match core.prepare_action("s1", request, &caller).unwrap() {
        Prepared::Dispatch(prepared) => {
            assert!(prepared.permit.is_some());
            assert_eq!(prepared.backend_id, "network");
        }
        Prepared::Existing(_) => panic!("unexpected existing action"),
    }
}

#[tokio::test]
async fn ten_megabyte_looking_resource_is_still_encoded_without_panicking() {
    let mut fields = BTreeMap::new();
    fields.insert(
        "blob".into(),
        serde_json::json!("y".repeat(2 * 1024 * 1024)),
    );
    let resource = Resource::new("big", "big-1", "device", Scope::System, fields);
    let mut projection = luwe_services::projection::Projection::new("network", "s1.g", "g", "src");
    projection.commit(vec![resource], vec![], None, Some(Health::Online), 1);
    let map = snapshot_map(&projection.snapshot());
    assert!(!map.is_empty());
    let _ = luwe_services::model::encoded_len(&map);
}

#[allow(dead_code)]
fn _action_shapes(request: &ActionRequest) -> usize {
    request.targets.len()
}

#[allow(dead_code)]
fn _hash_helper() -> HashMap<String, usize> {
    HashMap::new()
}

#[tokio::test]
async fn an_applied_action_retry_survives_backend_loss_and_parameter_change_is_refused() {
    let network = FakeAdapter::new("network", "network")
        .online(vec![
            resource("dev1", "device", Scope::System),
            resource("prof1", "profile", Scope::System),
        ])
        .with_capabilities(write_caps(&[("activate", true)]));
    network.accept("ok");
    let (mut core, caller) = ready_core(
        vec![network.clone()],
        Arc::new(TestAuthorization::new(&["network"])),
    )
    .await;
    let (login_generation, source_generation, revision) = generations(&core, "s1", "network");
    let request = action_request(
        &"e".repeat(32),
        "network.activate_saved",
        "settings_change",
        Scope::System,
        &login_generation,
        &source_generation,
        revision,
        vec![
            ("device", "dev1", "dev1-1"),
            ("profile", "prof1", "prof1-1"),
        ],
        BTreeMap::new(),
    );
    let first = core
        .submit_action("s1", request.clone(), &caller)
        .await
        .unwrap();
    assert_eq!(first.state, "applied");
    network.set_read(Err(FakeError::Unavailable));
    core.refresh_all("s1").await.unwrap();
    assert_eq!(
        core.snapshot_for("s1", "network").unwrap().health,
        Health::Stale
    );
    let retry = core
        .submit_action("s1", request.clone(), &caller)
        .await
        .unwrap();
    assert_eq!(retry.state, "applied");
    assert_eq!(network.execute_count(), 1);
    let mut changed = request;
    changed.purpose = "shell_control".into();
    let error = core
        .submit_action("s1", changed, &caller)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "not_authorized");
    assert_eq!(
        luwe_services::actions::reason_detail(&error).as_deref(),
        Some("duplicate_request")
    );
}

#[tokio::test]
async fn shutdown_cancels_a_prepared_action_that_never_reached_its_adapter() {
    let network = FakeAdapter::new("network", "network")
        .online(vec![
            resource("dev1", "device", Scope::System),
            resource("prof1", "profile", Scope::System),
        ])
        .with_capabilities(write_caps(&[("activate", true)]));
    let (mut core, caller) = ready_core(
        vec![network.clone()],
        Arc::new(TestAuthorization::new(&["network"])),
    )
    .await;
    let (login_generation, source_generation, revision) = generations(&core, "s1", "network");
    let request = action_request(
        &"9".repeat(32),
        "network.activate_saved",
        "settings_change",
        Scope::System,
        &login_generation,
        &source_generation,
        revision,
        vec![
            ("device", "dev1", "dev1-1"),
            ("profile", "prof1", "prof1-1"),
        ],
        BTreeMap::new(),
    );
    let Prepared::Dispatch(prepared) = core.prepare_action("s1", request, &caller).unwrap() else {
        panic!("expected a new dispatch");
    };
    assert!(!prepared.record.dispatched);
    let bundle = core.bundle("s1").unwrap();
    assert!(
        !bundle
            .actions
            .ledger
            .get(&prepared.request_id)
            .unwrap()
            .dispatched
    );
    core.shutdown();
    let record = core
        .bundle("s1")
        .unwrap()
        .actions
        .ledger
        .get(&prepared.request_id)
        .unwrap();
    assert_eq!(record.state, "rejected");
    assert_eq!(record.reason_detail.as_deref(), Some("user_cancelled"));
    assert_eq!(network.execute_count(), 0);
}

#[tokio::test]
async fn a_source_generation_change_resyncs_existing_subscribers() {
    let network = FakeAdapter::new("network", "network").online(vec![resource(
        "dev1",
        "device",
        Scope::System,
    )]);
    let (mut core, _caller) = ready_core(vec![network.clone()], Arc::new(DenyAll)).await;
    let cursor = core.snapshot_for("s1", "network").unwrap().cursor;
    core.subscribe("s1", ":1.1", "network", &cursor).unwrap();
    assert_eq!(core.active_subscriptions(), 1);

    network.set_read(Err(FakeError::Unavailable));
    core.refresh_all("s1").await.unwrap();
    network.online(vec![resource("dev2", "device", Scope::System)]);
    let outbound = core.refresh_all("s1").await.unwrap();
    let resync = outbound
        .iter()
        .find_map(|item| match item {
            Outbound::Resync {
                reason_detail,
                bus_name,
                ..
            } => Some((reason_detail.clone(), bus_name.clone())),
            _ => None,
        })
        .expect("generation change must notify the old subscriber");
    assert_eq!(resync.0, "source_changed");
    assert_eq!(resync.1, ":1.1");
    assert_eq!(core.active_subscriptions(), 0);
}

#[tokio::test]
async fn an_idle_context_is_not_in_the_refresh_set() {
    let network = FakeAdapter::new("network", "network").online(vec![resource(
        "dev1",
        "device",
        Scope::System,
    )]);
    let (mut core, _caller) = ready_core(vec![network.clone()], Arc::new(DenyAll)).await;
    assert_eq!(core.refreshable_session_ids(), vec!["s1".to_string()]);
    core.release_consumer("s1", ":1.1");
    core.tick(1.0);
    core.tick(31.0);
    assert!(core.refreshable_session_ids().is_empty());
    let reads = network.read_count();
    core.tick(32.0);
    assert_eq!(
        network.read_count(),
        reads,
        "idle grace must not read backends"
    );
}

#[tokio::test]
async fn an_online_backend_with_denied_writes_reports_a_stable_reason() {
    let network = FakeAdapter::new("network", "network")
        .online(vec![resource("dev1", "device", Scope::System)])
        .with_capabilities(write_caps(&[("read_link", true), ("activate", true)]));
    let (core, _caller) = ready_core(vec![network], Arc::new(DenyAll)).await;
    let row = core
        .diagnostics("s1")
        .into_iter()
        .find(|row| row.domain == "network")
        .unwrap();
    assert_eq!(row.state, "online");
    assert_eq!(
        row.capability_off_reason.as_deref(),
        Some("authorization_unavailable")
    );
}

#[tokio::test]
async fn sensitive_backend_text_never_reaches_diagnostics_or_metrics() {
    const MARKER: &str = "SECRET-ACCOUNT-42";
    let network = FakeAdapter::new("network", "network");
    network.set_read(Err(FakeError::Other(MARKER.to_string())));
    let (core, _caller) = ready_core(vec![network], Arc::new(DenyAll)).await;
    let joined = format!("{:?}{:?}", core.diagnostics("s1"), core.render_metrics());
    assert!(!joined.contains(MARKER), "leaked backend message: {joined}");
}

#[tokio::test]
async fn metrics_carry_numeric_samples_and_exact_label_sets() {
    let network = FakeAdapter::new("network", "network")
        .online(vec![resource("dev1", "device", Scope::System)])
        .with_capabilities(write_caps(&[("activate", true)]));
    let (mut core, _caller) = ready_core(vec![network], Arc::new(DenyAll)).await;
    core.metrics
        .actions
        .insert(("network".into(), "applied".into(), "none".into()), 2);
    core.metrics
        .resyncs
        .insert(("network".into(), "source_changed".into()), 1);
    let lines = core.render_metrics();
    let latency = lines
        .iter()
        .find(|line| line.starts_with("snapshot_latency_ms{"))
        .unwrap();
    assert!(
        latency.starts_with("snapshot_latency_ms{backend=\"network\"} "),
        "{latency}"
    );
    assert!(!latency.contains("value="), "{latency}");
    let action = lines
        .iter()
        .find(|line| line.starts_with("action_total{"))
        .unwrap();
    assert_eq!(
        action,
        "action_total{backend=\"network\",outcome=\"applied\",reason=\"none\"} 2"
    );
    let resync = lines
        .iter()
        .find(|line| line.starts_with("resync_total{"))
        .unwrap();
    assert_eq!(
        resync,
        "resync_total{backend=\"network\",reason=\"source_changed\"} 1"
    );
    let active = lines
        .iter()
        .find(|line| line.starts_with("active_subscriptions"))
        .unwrap();
    assert_eq!(active, "active_subscriptions{} 0");
}

#[tokio::test]
async fn a_full_io_limiter_makes_refresh_busy_and_leaves_it_unrefreshed() {
    let network = FakeAdapter::new("network", "network").online(vec![]);
    let mut core = ServiceCore::with_io(
        registry(vec![network]),
        Arc::new(DenyAll),
        Arc::new(IoLimiter::with_limits(0, 0)),
    );
    let consumer = caller("s1", std::process::id(), 100);
    core.attach_consumer(&consumer, ":1.1").unwrap();
    let error = core.refresh_all("s1").await.unwrap_err();
    assert_eq!(error.code(), "busy");
    assert_eq!(
        luwe_services::actions::reason_detail(&error).as_deref(),
        Some("io_slot")
    );
    assert!(!core.bundle("s1").unwrap().refreshed);
}

#[tokio::test]
async fn unsubscribe_returns_a_private_unsubscribed_notice() {
    let network = FakeAdapter::new("network", "network").online(vec![]);
    let (mut core, _caller) = ready_core(vec![network], Arc::new(DenyAll)).await;
    let cursor = core.snapshot_for("s1", "network").unwrap().cursor;
    let (id, _) = core.subscribe("s1", ":1.1", "network", &cursor).unwrap();
    match core.unsubscribe("s1", id) {
        Some(Outbound::Unsubscribed {
            bus_name,
            subscription_id,
        }) => {
            assert_eq!(bus_name, ":1.1");
            assert_eq!(subscription_id, format!("s1|{id}"));
        }
        other => panic!("expected Unsubscribed, got {other:?}"),
    }
}

#[tokio::test]
async fn probe_incompatible_keeps_the_read_missing_interfaces() {
    let network = FakeAdapter::new("network", "network");
    network.set_probe(Health::Incompatible);
    network.set_read(Ok(luwe_services::adapters::Observation {
        resources: vec![],
        capabilities: BTreeMap::new(),
        evidence: "fixture".into(),
        missing_interfaces: vec!["org.freedesktop.NetworkManager.Settings".into()],
        version_probe: "fixture".into(),
    }));
    let (core, _caller) = ready_core(vec![network], Arc::new(DenyAll)).await;
    let row = core
        .diagnostics("s1")
        .into_iter()
        .find(|row| row.domain == "network")
        .unwrap();
    assert_eq!(row.state, "incompatible");
    assert_eq!(
        row.missing_interfaces,
        vec!["org.freedesktop.NetworkManager.Settings"]
    );
}

#[tokio::test]
async fn the_background_session_selector_stops_reading_an_idle_context() {
    let network = FakeAdapter::new("network", "network").online(vec![resource(
        "dev1",
        "device",
        Scope::System,
    )]);
    let (mut core, caller) = ready_core(vec![network.clone()], Arc::new(DenyAll)).await;
    core.release_consumer("s1", ":1.1");
    assert!(core.collect_refresh_sessions(1.0).is_empty());
    assert!(core.bundle("s1").is_some(), "grace keeps the context");
    assert!(core.collect_refresh_sessions(31.0).is_empty());
    let reads = network.read_count();
    assert!(core.collect_refresh_sessions(32.0).is_empty());
    assert_eq!(network.read_count(), reads);
    core.attach_consumer(&caller, ":1.2").unwrap();
    assert_eq!(core.collect_refresh_sessions(33.0), vec!["s1".to_string()]);
    core.refresh_all("s1").await.unwrap();
    assert!(network.read_count() > reads);
}

#[tokio::test]
async fn a_pair_cancelled_during_execution_stays_user_cancelled() {
    let bluez = FakeAdapter::new("bluetooth", "bluez")
        .online(vec![resource("dev1", "device", Scope::Seat)])
        .with_capabilities(write_caps(&[("pair", true)]));
    bluez.refuse("failed");
    bluez.cancel_own_request_on_execute();
    let (mut core, caller) = ready_core(
        vec![bluez.clone()],
        Arc::new(TestAuthorization::new(&["bluez"])),
    )
    .await;
    let (login_generation, source_generation, revision) = generations(&core, "s1", "bluetooth");
    let request = action_request(
        &"d".repeat(32),
        "bluetooth.pair",
        "settings_change",
        Scope::System,
        &login_generation,
        &source_generation,
        revision,
        vec![("device", "dev1", "dev1-1")],
        BTreeMap::new(),
    );
    let record = core
        .submit_action("s1", request.clone(), &caller)
        .await
        .unwrap();
    assert_eq!(record.state, "rejected");
    assert_eq!(record.reason_detail.as_deref(), Some("user_cancelled"));
    let terminal_at = record.terminal_at;

    // A repeated writeback with duplicate ids must not move the terminal.
    bluez.queue_cancelled(&request.request_id);
    bluez.queue_cancelled(&request.request_id);
    core.refresh_all("s1").await.unwrap();
    let after = core
        .bundle("s1")
        .unwrap()
        .actions
        .ledger
        .get(&request.request_id)
        .unwrap();
    assert_eq!(after.state, "rejected");
    assert_eq!(after.reason_detail.as_deref(), Some("user_cancelled"));
    assert_eq!(after.terminal_at, terminal_at);
}

#[tokio::test]
async fn a_cancellation_after_a_failed_pair_result_still_wins() {
    let bluez = FakeAdapter::new("bluetooth", "bluez")
        .online(vec![resource("dev1", "device", Scope::Seat)])
        .with_capabilities(write_caps(&[("pair", true)]));
    bluez.refuse("failed");
    let (mut core, caller) = ready_core(
        vec![bluez.clone()],
        Arc::new(TestAuthorization::new(&["bluez"])),
    )
    .await;
    let (login_generation, source_generation, revision) = generations(&core, "s1", "bluetooth");
    let request = action_request(
        &"e".repeat(32),
        "bluetooth.pair",
        "settings_change",
        Scope::System,
        &login_generation,
        &source_generation,
        revision,
        vec![("device", "dev1", "dev1-1")],
        BTreeMap::new(),
    );
    let record = core
        .submit_action("s1", request.clone(), &caller)
        .await
        .unwrap();
    assert_eq!(record.state, "failed");

    bluez.queue_cancelled(&request.request_id);
    core.refresh_all("s1").await.unwrap();
    let after = core
        .bundle("s1")
        .unwrap()
        .actions
        .ledger
        .get(&request.request_id)
        .unwrap();
    assert_eq!(after.state, "rejected");
    assert_eq!(after.reason_detail.as_deref(), Some("user_cancelled"));
}

#[tokio::test]
async fn every_contract_domain_pair_gives_two_consumers_the_same_revision() {
    let adapters = vec![
        FakeAdapter::new("network", "network").online(vec![resource(
            "net1",
            "device",
            Scope::System,
        )]),
        FakeAdapter::new("audio", "audio").online(vec![node("41", true, Scope::Login)]),
        FakeAdapter::new("upower", "upower").online(vec![resource(
            "battery",
            "battery",
            Scope::System,
        )]),
        FakeAdapter::new("power_profile", "power_profiles").online(vec![resource(
            "profile",
            "profile",
            Scope::System,
        )]),
        FakeAdapter::new("power_action", "logind").online(vec![resource(
            "power",
            "capability",
            Scope::System,
        )]),
    ];
    let network = adapters[0].clone();
    let mut core = ServiceCore::new(registry(adapters));
    let first = caller("s1", std::process::id(), 100);
    let second = caller("s1", 1, 200);
    core.attach_consumer(&first, ":1.1").unwrap();
    core.attach_consumer(&second, ":1.2").unwrap();
    core.refresh_all("s1").await.unwrap();

    let mut before = HashMap::new();
    for (domain, backend, resource_id, kind) in [
        ("network", "network", "net1", "device"),
        ("audio", "audio", "41", "node"),
        ("upower", "upower", "battery", "battery"),
        ("power_profile", "power_profiles", "profile", "profile"),
        ("power_action", "logind", "power", "capability"),
    ] {
        let snapshot = core.snapshot_for("s1", domain).unwrap();
        assert_eq!(snapshot.domain, domain);
        assert_eq!(snapshot.backend_id, backend);
        assert!(!snapshot.login_generation.is_empty(), "{domain}");
        assert!(!snapshot.source_generation.is_empty(), "{domain}");
        assert!(snapshot.revision > 0, "{domain}");
        assert_eq!(snapshot.resources.len(), 1, "{domain}");
        assert_eq!(snapshot.resources[0].id, resource_id, "{domain}");
        assert_eq!(snapshot.resources[0].kind, kind, "{domain}");
        assert_eq!(
            snapshot.resources[0].generation,
            format!("{resource_id}-1"),
            "{domain}"
        );

        let expected_initial = Cursor::new(
            snapshot.login_generation.clone(),
            backend,
            snapshot.source_generation.clone(),
            snapshot.revision,
        )
        .encode();
        assert_eq!(snapshot.cursor, expected_initial, "{domain} initial cursor");

        let (first_id, first_info) = core
            .subscribe("s1", ":1.1", domain, &snapshot.cursor)
            .unwrap();
        let (second_id, second_info) = core
            .subscribe("s1", ":1.2", domain, &snapshot.cursor)
            .unwrap();
        assert_ne!(first_id, second_id, "{domain}");
        for info in [&first_info, &second_info] {
            assert_eq!(info.get("domain").map(String::as_str), Some(domain));
            assert_eq!(info.get("backend_id").map(String::as_str), Some(backend));
            assert_eq!(
                info.get("login_generation"),
                Some(&snapshot.login_generation),
                "{domain}"
            );
            assert_eq!(
                info.get("source_generation"),
                Some(&snapshot.source_generation),
                "{domain}"
            );
            assert_eq!(info.get("cursor"), Some(&snapshot.cursor), "{domain}");
        }
        before.insert(domain.to_string(), snapshot);
    }

    let network_before = before.get("network").unwrap();
    let mut alice = SubscriptionState::from_snapshot(&owned(snapshot_map(network_before))).unwrap();
    let mut bob = SubscriptionState::from_snapshot(&owned(snapshot_map(network_before))).unwrap();
    assert_eq!(alice.revision, bob.revision);

    let mut changed = resource("net1", "device", Scope::System);
    changed.generation = "net1-2".into();
    network.online(vec![changed]);
    let outbound = core.refresh_all("s1").await.unwrap();

    let network_after = core.snapshot_for("s1", "network").unwrap();
    let expected_cursor = Cursor::new(
        network_after.login_generation.clone(),
        "network",
        network_after.source_generation.clone(),
        network_after.revision,
    )
    .encode();
    assert_eq!(network_after.cursor, expected_cursor);
    assert_ne!(expected_cursor, network_before.cursor);

    let mut deltas_by_bus: BTreeMap<String, Vec<luwe_services::model::Delta>> = BTreeMap::new();
    for item in outbound {
        match item {
            Outbound::Deltas {
                bus_name,
                domain,
                deltas,
                ..
            } => {
                assert_eq!(domain, "network", "unexpected delta domain {domain}");
                assert_eq!(deltas.len(), 1, "{bus_name} must receive one delta");
                assert_eq!(deltas[0].domain, "network");
                assert_eq!(deltas[0].backend_id, "network");
                assert_eq!(deltas[0].revision, network_before.revision + 1);
                assert_eq!(deltas[0].cursor, expected_cursor, "{bus_name} cursor");
                assert_eq!(deltas[0].resources.len(), 1);
                assert_eq!(deltas[0].resources[0].id, "net1");
                assert_eq!(deltas[0].resources[0].generation, "net1-2");
                assert!(deltas[0].removed.is_empty());
                deltas_by_bus.entry(bus_name).or_default().extend(deltas);
            }
            Outbound::Resync { domain, .. } => panic!("unexpected resync for {domain}"),
            Outbound::Unsubscribed { .. } => panic!("unexpected unsubscribe"),
        }
    }
    assert_eq!(
        deltas_by_bus.keys().cloned().collect::<Vec<_>>(),
        vec![":1.1".to_string(), ":1.2".to_string()]
    );

    for (bus, state) in [(":1.1", &mut alice), (":1.2", &mut bob)] {
        for delta in deltas_by_bus.get(bus).unwrap() {
            assert_eq!(
                state.apply_delta(&owned(delta_map(delta))),
                ApplyOutcome::Applied,
                "{bus}"
            );
        }
    }
    assert_eq!(alice.revision, bob.revision);
    assert_eq!(alice.resources, bob.resources);
    assert_eq!(alice.capabilities, bob.capabilities);
    assert_eq!(alice.cursor, expected_cursor);
    assert_eq!(bob.cursor, expected_cursor);
    assert_ne!(alice.cursor, network_before.cursor);
    assert_ne!(bob.cursor, network_before.cursor);
    assert_eq!(
        alice.resources[&("device".into(), "net1".into())]["generation"],
        serde_json::json!("net1-2")
    );
    assert_eq!(
        alice.resources.len(),
        1,
        "the network snapshot has one resource"
    );

    for (domain, snapshot) in &before {
        let after = core.snapshot_for("s1", domain).unwrap();
        if domain == "network" {
            assert_eq!(after.revision, snapshot.revision + 1);
            assert_eq!(after.cursor, expected_cursor);
            assert_eq!(after.resources[0].generation, "net1-2");
        } else {
            assert_eq!(snapshot_map(&after), snapshot_map(snapshot), "{domain}");
        }
    }
}

fn owned(map: ValueMap) -> HashMap<String, OwnedValue> {
    map.into_iter()
        .map(|(key, value)| {
            (
                key,
                OwnedValue::try_from(value).expect("snapshot values are owned"),
            )
        })
        .collect()
}
