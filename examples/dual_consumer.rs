//! Two consumers on one login: same snapshot, same delta, and an action
//! rejection that leaves both projections unchanged.
//!
//! Run with `cargo run --example dual_consumer --locked`; the example is
//! self-contained and does not need a session bus or real backends.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use luwe_services::actions::{ActionRequest, Permit, TargetRef};
use luwe_services::actions_service::DenyAll;
use luwe_services::adapters::{Adapter, AdapterContext, AdapterError, DispatchResult, Observation};
use luwe_services::client::{ApplyOutcome, SubscriptionState};
use luwe_services::identity::Caller;
use luwe_services::model::{delta_map, snapshot_map, Resource};
use luwe_services::protocol::{Health, Scope, ValueMap};
use luwe_services::service::{Outbound, ServiceCore};
use serde_json::json;
use zbus::zvariant::OwnedValue;

struct DemoNetwork {
    state: Mutex<String>,
    executions: AtomicUsize,
}

impl DemoNetwork {
    fn new() -> Self {
        Self {
            state: Mutex::new("registered".into()),
            executions: AtomicUsize::new(0),
        }
    }

    fn set_state(&self, state: &str) {
        *self.state.lock().expect("state lock") = state.to_string();
    }

    fn executions(&self) -> usize {
        self.executions.load(Ordering::SeqCst)
    }

    fn observation(&self) -> Observation {
        let state = self.state.lock().expect("state lock").clone();
        let mut device_fields = BTreeMap::new();
        device_fields.insert("name".into(), json!("eth0"));
        device_fields.insert("state".into(), json!(state));
        let mut profile_fields = BTreeMap::new();
        profile_fields.insert("name".into(), json!("work"));
        Observation {
            resources: vec![
                Resource::new("dev1", "dev1-1", "device", Scope::System, device_fields),
                Resource::new("prof1", "prof1-1", "profile", Scope::System, profile_fields),
            ],
            capabilities: BTreeMap::from([("activate".into(), json!(true))]),
            evidence: "demo fixture".into(),
            missing_interfaces: Vec::new(),
            version_probe: "demo fixture".into(),
        }
    }
}

#[async_trait]
impl Adapter for DemoNetwork {
    fn domain(&self) -> &'static str {
        "network"
    }

    fn backend_id(&self) -> &'static str {
        "network"
    }

    async fn probe(&self) -> Health {
        Health::Online
    }

    async fn read(&self, _context: &AdapterContext) -> Result<Observation, AdapterError> {
        Ok(self.observation())
    }

    async fn execute(
        &self,
        _context: &AdapterContext,
        _request: &ActionRequest,
        _permit: Option<&Permit>,
    ) -> DispatchResult {
        self.executions.fetch_add(1, Ordering::SeqCst);
        DispatchResult::default()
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

fn assert_state_equal(left: &SubscriptionState, right: &SubscriptionState, context: &str) {
    assert_eq!(left.revision, right.revision, "{context}: revision");
    assert_eq!(left.cursor, right.cursor, "{context}: cursor");
    assert_eq!(left.resources, right.resources, "{context}: resources");
    assert_eq!(
        left.capabilities, right.capabilities,
        "{context}: capabilities"
    );
    assert_eq!(
        left.source_generation, right.source_generation,
        "{context}: source generation"
    );
    assert_eq!(
        left.login_generation, right.login_generation,
        "{context}: login generation"
    );
    assert_eq!(left.health, right.health, "{context}: health");
    assert_eq!(
        left.subscription_id, right.subscription_id,
        "{context}: subscription id"
    );
}

async fn run() {
    let network = Arc::new(DemoNetwork::new());
    let mut adapters: HashMap<String, Arc<dyn Adapter>> = HashMap::new();
    adapters.insert("network".into(), network.clone());
    let mut core = ServiceCore::with_authorization(adapters, Arc::new(DenyAll));

    let alice = Caller {
        pid: 4100,
        uid: 1000,
        session_id: "s1".into(),
        seat: None,
        start_time: 1,
    };
    let bob = Caller {
        pid: 4200,
        uid: 1000,
        session_id: "s1".into(),
        seat: None,
        start_time: 2,
    };
    core.attach_consumer(&alice, ":1.1").expect("attach alice");
    core.attach_consumer(&bob, ":1.2").expect("attach bob");
    core.refresh_all("s1").await.expect("first refresh");

    // Both consumers read the shared per-login snapshot and subscribe on their
    // own bus names; the subscription response is the per-consumer entry point.
    let alice_snapshot = core.snapshot_for("s1", "network").expect("alice snapshot");
    let bob_snapshot = core.snapshot_for("s1", "network").expect("bob snapshot");
    assert_eq!(snapshot_map(&alice_snapshot), snapshot_map(&bob_snapshot));

    let (alice_sub_id, alice_info) = core
        .subscribe("s1", ":1.1", "network", &alice_snapshot.cursor)
        .expect("alice subscription");
    let (bob_sub_id, bob_info) = core
        .subscribe("s1", ":1.2", "network", &bob_snapshot.cursor)
        .expect("bob subscription");
    assert_ne!(alice_sub_id, bob_sub_id);
    for info in [&alice_info, &bob_info] {
        assert_eq!(info.get("domain").map(String::as_str), Some("network"));
        assert_eq!(info.get("backend_id").map(String::as_str), Some("network"));
        assert_eq!(info.get("cursor"), Some(&alice_snapshot.cursor));
    }

    let mut alice_state =
        SubscriptionState::from_snapshot(&owned(snapshot_map(&alice_snapshot))).expect("alice");
    let mut bob_state =
        SubscriptionState::from_snapshot(&owned(snapshot_map(&bob_snapshot))).expect("bob");
    assert_state_equal(&alice_state, &bob_state, "initial snapshot");

    network.set_state("activated");
    let outbound = core.refresh_all("s1").await.expect("second refresh");
    let mut deltas_by_bus: BTreeMap<String, Vec<luwe_services::model::Delta>> = BTreeMap::new();
    for item in outbound {
        match item {
            Outbound::Deltas {
                bus_name,
                domain,
                deltas,
                ..
            } => {
                assert_eq!(domain, "network", "unexpected domain {domain}");
                assert_eq!(deltas.len(), 1, "{bus_name} must receive one delta");
                assert!(
                    deltas[0].removed.is_empty(),
                    "{bus_name} unexpected removal"
                );
                deltas_by_bus.entry(bus_name).or_default().extend(deltas);
            }
            Outbound::Resync { .. } | Outbound::Unsubscribed { .. } => {
                panic!("unexpected non-delta notification")
            }
        }
    }
    assert_eq!(
        deltas_by_bus.keys().cloned().collect::<Vec<_>>(),
        vec![":1.1".to_string(), ":1.2".to_string()]
    );
    for (bus, state) in [(":1.1", &mut alice_state), (":1.2", &mut bob_state)] {
        for delta in deltas_by_bus.get(bus).expect("per-consumer delta") {
            assert_eq!(
                state.apply_delta(&owned(delta_map(delta))),
                ApplyOutcome::Applied,
                "{bus}"
            );
        }
    }
    assert_state_equal(&alice_state, &bob_state, "after delta");
    assert_eq!(alice_state.resources.len(), 2);
    assert_eq!(
        alice_state.resources[&("device".to_string(), "dev1".to_string())]["fields"]["state"],
        json!("activated")
    );
    assert_eq!(
        alice_state.resources[&("profile".to_string(), "prof1".to_string())]["fields"]["name"],
        json!("work")
    );

    let alice_key = format!("{}:{}", alice.pid, alice.start_time);
    let bob_key = format!("{}:{}", bob.pid, bob.start_time);
    let (alice_sub_cursor, bob_sub_cursor) = {
        let subscriptions = &core.bundle("s1").expect("bundle").fanout.subscriptions;
        assert_eq!(subscriptions.len(), 2);
        let alice_sub = subscriptions
            .get(&alice_sub_id)
            .expect("alice subscription id");
        assert_eq!(alice_sub.consumer_id, alice_key);
        assert_eq!(alice_sub.bus_name, ":1.1");
        assert_eq!(alice_sub.domain, "network");
        assert_eq!(alice_sub.backend_id, "network");
        let bob_sub = subscriptions.get(&bob_sub_id).expect("bob subscription id");
        assert_eq!(bob_sub.consumer_id, bob_key);
        assert_eq!(bob_sub.bus_name, ":1.2");
        assert_eq!(bob_sub.domain, "network");
        assert_eq!(bob_sub.backend_id, "network");
        (alice_sub.cursor.encode(), bob_sub.cursor.encode())
    };
    assert_eq!(alice_sub_cursor, alice_state.cursor);
    assert_eq!(bob_sub_cursor, bob_state.cursor);

    let before_action = core.snapshot_for("s1", "network").expect("snapshot");
    let before_action_map = snapshot_map(&before_action);
    let before_alice = alice_state.clone();
    let before_bob = bob_state.clone();
    let active_before = core.active_subscriptions();

    let request = ActionRequest {
        request_id: "a".repeat(32),
        kind: "network.activate_saved".into(),
        purpose: "settings_change".into(),
        scope: Scope::System,
        login_id: before_action.login_id.clone(),
        login_generation: before_action.login_generation.clone(),
        source_generation: before_action.source_generation.clone(),
        expected_revision: before_action.revision,
        targets: vec![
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
        ],
        values: BTreeMap::new(),
    };
    let result = core.submit_action("s1", request, &alice).await;
    assert_eq!(network.executions(), 0, "rejected action must not dispatch");
    let error = result.expect_err("shared write is closed without a proven permit");
    assert_eq!(error.code(), "authorization_unavailable");

    let after_action = core.snapshot_for("s1", "network").expect("snapshot");
    assert_eq!(snapshot_map(&after_action), before_action_map);
    assert_state_equal(&alice_state, &before_alice, "alice after rejection");
    assert_state_equal(&bob_state, &before_bob, "bob after rejection");
    assert_eq!(
        core.active_subscriptions(),
        active_before,
        "rejection must not change subscriptions"
    );
    {
        let subscriptions = &core.bundle("s1").expect("bundle").fanout.subscriptions;
        assert_eq!(subscriptions.len(), 2);
        let alice_sub = subscriptions
            .get(&alice_sub_id)
            .expect("original alice subscription must remain");
        assert_eq!(alice_sub.consumer_id, alice_key);
        assert_eq!(alice_sub.bus_name, ":1.1");
        assert_eq!(alice_sub.domain, "network");
        assert_eq!(alice_sub.backend_id, "network");
        assert_eq!(alice_sub.cursor.encode(), alice_sub_cursor);
        let bob_sub = subscriptions
            .get(&bob_sub_id)
            .expect("original bob subscription must remain");
        assert_eq!(bob_sub.consumer_id, bob_key);
        assert_eq!(bob_sub.bus_name, ":1.2");
        assert_eq!(bob_sub.domain, "network");
        assert_eq!(bob_sub.backend_id, "network");
        assert_eq!(bob_sub.cursor.encode(), bob_sub_cursor);
    }
    let no_notifications = core.refresh_all("s1").await.expect("no-op refresh");
    assert!(
        no_notifications.is_empty(),
        "rejection must not produce a delta"
    );

    println!(
        "two consumers share revision {}; action rejected as {}; projections unchanged",
        bob_state.revision,
        error.code()
    );
}

#[tokio::main]
async fn main() {
    run().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn two_consumers_share_snapshot_delta_and_rejection() {
        run().await;
    }
}
