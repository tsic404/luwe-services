//! Consumer client library for Shell and Settings (C-94, AC-94).
//!
//! The client keeps one state per domain: the current source generation, the
//! last applied revision, the cursor, resources, capabilities and the last
//! heartbeat time. It applies a delta only when the generation matches and the
//! revision is the next one; gaps, stale/foreign generations and duplicates
//! make it ask for a full snapshot again, and 30 seconds without a heartbeat
//! marks the domain unavailable instead of silently keeping stale values.

use std::collections::{BTreeMap, HashMap};

use serde_json::Value as Json;
use tokio::sync::Mutex;
use zbus::zvariant::{OwnedValue, Value};
use zbus::{Connection, MessageStream};

use crate::adapters::bus::{map_text, map_unsigned, value_to_json};
use crate::daemon::{
    BOOTSTRAP_BUS_NAME, BOOTSTRAP_INTERFACE, BOOTSTRAP_PATH, BUS_NAME, INTERFACE, OBJECT_PATH,
};
use crate::util::monotonic_ns;
use crate::PROTOCOL_MAJOR;

pub type OwnedMap = HashMap<String, OwnedValue>;

/// C-94: 30 seconds without a heartbeat means unavailable.
pub const HEARTBEAT_TIMEOUT_NS: u64 = 30 * 1_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyOutcome {
    Applied,
    /// Same revision as already applied: ignored, no state change.
    Duplicate,
    /// The stream cannot continue; the caller must fetch a fresh snapshot.
    Resync(&'static str),
}

#[derive(Debug, Clone)]
pub struct SubscriptionState {
    pub domain: String,
    pub backend_id: String,
    pub login_generation: String,
    pub source_generation: String,
    pub revision: u64,
    pub health: String,
    pub cursor: String,
    pub last_heartbeat_ns: u64,
    pub unavailable: bool,
    pub subscription_id: Option<String>,
    /// Current resources keyed by `(kind, id)`.
    pub resources: BTreeMap<(String, String), Json>,
    pub capabilities: BTreeMap<String, Json>,
}

impl SubscriptionState {
    pub fn from_snapshot(map: &OwnedMap) -> Option<Self> {
        let mut resources = BTreeMap::new();
        if let Some(value) = map.get("resources") {
            if let Some(items) = value_to_json(value).as_array() {
                for item in items {
                    insert_resource(&mut resources, item);
                }
            }
        }
        let mut capabilities = BTreeMap::new();
        if let Some(value) = map.get("capabilities") {
            if let Some(entries) = value_to_json(value).as_object() {
                for (key, item) in entries {
                    capabilities.insert(key.clone(), item.clone());
                }
            }
        }
        Some(Self {
            domain: map_text(map, "domain")?,
            backend_id: map_text(map, "backend_id")?,
            login_generation: map_text(map, "login_generation")?,
            source_generation: map_text(map, "source_generation")?,
            revision: map_unsigned(map, "revision")?,
            health: map_text(map, "health").unwrap_or_default(),
            cursor: map_text(map, "cursor")?,
            // The initial snapshot starts the 30 s heartbeat clock too.
            last_heartbeat_ns: monotonic_ns(),
            unavailable: false,
            subscription_id: None,
            resources,
            capabilities,
        })
    }

    /// Apply one delta map; returns `Resync` for anything not strictly
    /// consecutive inside the same generation.
    pub fn apply_delta(&mut self, delta: &OwnedMap) -> ApplyOutcome {
        let domain = map_text(delta, "domain").unwrap_or_default();
        let backend_id = map_text(delta, "backend_id").unwrap_or_default();
        let login_generation = map_text(delta, "login_generation").unwrap_or_default();
        let source_generation = map_text(delta, "source_generation").unwrap_or_default();
        if domain != self.domain
            || backend_id != self.backend_id
            || login_generation != self.login_generation
            || source_generation != self.source_generation
        {
            return ApplyOutcome::Resync("source_changed");
        }
        let revision = map_unsigned(delta, "revision").unwrap_or_default();
        if revision == self.revision {
            return ApplyOutcome::Duplicate;
        }
        if revision < self.revision {
            return ApplyOutcome::Resync("stale_revision");
        }
        if revision != self.revision + 1 {
            return ApplyOutcome::Resync("delta_gap");
        }
        self.apply_delta_fields(delta);
        self.revision = revision;
        self.health = map_text(delta, "health").unwrap_or_default();
        self.cursor = map_text(delta, "cursor").unwrap_or_default();
        self.unavailable = false;
        ApplyOutcome::Applied
    }

    fn apply_delta_fields(&mut self, delta: &OwnedMap) {
        if let Some(value) = delta.get("resources") {
            if let Some(items) = value_to_json(value).as_array() {
                for item in items {
                    insert_resource(&mut self.resources, item);
                }
            }
        }
        if let Some(value) = delta.get("removed") {
            if let Some(items) = value_to_json(value).as_array() {
                for item in items {
                    let Some(pair) = item.as_array() else {
                        continue;
                    };
                    let (Some(kind), Some(id)) = (
                        pair.first().and_then(Json::as_str),
                        pair.get(1).and_then(Json::as_str),
                    ) else {
                        continue;
                    };
                    self.resources.remove(&(kind.to_string(), id.to_string()));
                }
            }
        }
        if let Some(value) = delta.get("capabilities") {
            if let Some(entries) = value_to_json(value).as_object() {
                for (key, item) in entries {
                    self.capabilities.insert(key.clone(), item.clone());
                }
            }
        }
    }

    pub fn on_resync(&mut self) {
        self.unavailable = true;
        self.resources.clear();
        self.capabilities.clear();
    }

    pub fn on_heartbeat(&mut self, now_ns: u64) {
        self.last_heartbeat_ns = now_ns;
        self.unavailable = false;
    }

    /// Mark unavailable when no heartbeat arrived within 30 seconds.
    pub fn check_heartbeat(&mut self, now_ns: u64) -> bool {
        if now_ns.saturating_sub(self.last_heartbeat_ns) > HEARTBEAT_TIMEOUT_NS {
            self.unavailable = true;
        }
        self.unavailable
    }
}

fn insert_resource(resources: &mut BTreeMap<(String, String), Json>, item: &Json) {
    let (Some(kind), Some(id)) = (
        item.get("kind").and_then(Json::as_str),
        item.get("id").and_then(Json::as_str),
    ) else {
        return;
    };
    resources.insert((kind.to_string(), id.to_string()), item.clone());
}

pub struct ServicesClient {
    conn: Connection,
    states: Mutex<HashMap<String, SubscriptionState>>,
}

impl ServicesClient {
    pub async fn connect() -> Result<Self, zbus::Error> {
        let conn = Connection::session().await?;
        let reply = conn
            .call_method(
                Some(BOOTSTRAP_BUS_NAME),
                BOOTSTRAP_PATH,
                Some(BOOTSTRAP_INTERFACE),
                "Negotiate",
                &(PROTOCOL_MAJOR,),
            )
            .await?;
        let negotiated: OwnedMap = reply.body().deserialize()?;
        if map_text(&negotiated, "endpoint_name").as_deref() != Some(BUS_NAME) {
            return Err(zbus::Error::Failure(
                "negotiation returned another endpoint".into(),
            ));
        }
        Ok(Self {
            conn,
            states: Mutex::new(HashMap::new()),
        })
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    pub fn signal_stream(&self) -> MessageStream {
        MessageStream::from(self.conn.clone())
    }

    pub async fn get_snapshot(&self, domain: &str) -> Result<OwnedMap, zbus::Error> {
        let reply = self
            .conn
            .call_method(
                Some(BUS_NAME),
                OBJECT_PATH,
                Some(INTERFACE),
                "GetSnapshot",
                &(domain,),
            )
            .await?;
        reply.body().deserialize()
    }

    pub async fn subscribe(&self, domain: &str, cursor: &str) -> Result<OwnedMap, zbus::Error> {
        let reply = self
            .conn
            .call_method(
                Some(BUS_NAME),
                OBJECT_PATH,
                Some(INTERFACE),
                "Subscribe",
                &(domain, cursor),
            )
            .await?;
        reply.body().deserialize()
    }

    /// Read a full snapshot, subscribe from its cursor and record the state.
    pub async fn subscribe_domain(&self, domain: &str) -> Result<SubscriptionState, zbus::Error> {
        let snapshot = self.get_snapshot(domain).await?;
        let cursor = map_text(&snapshot, "cursor").unwrap_or_default();
        let reply = self.subscribe(domain, &cursor).await?;
        let mut state = SubscriptionState::from_snapshot(&snapshot)
            .ok_or_else(|| zbus::Error::Failure("snapshot lacks contract fields".into()))?;
        state.subscription_id = map_text(&reply, "subscription_id");
        self.states
            .lock()
            .await
            .insert(domain.to_string(), state.clone());
        Ok(state)
    }

    pub async fn unsubscribe(&self, subscription_id: &str) -> Result<(), zbus::Error> {
        self.conn
            .call_method(
                Some(BUS_NAME),
                OBJECT_PATH,
                Some(INTERFACE),
                "Unsubscribe",
                &(subscription_id,),
            )
            .await?;
        Ok(())
    }

    /// Cancel the subscription recorded for `domain`, if any.
    pub async fn unsubscribe_domain(&self, domain: &str) -> Result<bool, zbus::Error> {
        let id = {
            let mut states = self.states.lock().await;
            states
                .get_mut(domain)
                .and_then(|state| state.subscription_id.take())
        };
        let Some(id) = id else {
            return Ok(false);
        };
        self.unsubscribe(&id).await?;
        Ok(true)
    }

    pub async fn submit_action(&self, request: OwnedMap) -> Result<OwnedMap, zbus::Error> {
        let reply = self
            .conn
            .call_method(
                Some(BUS_NAME),
                OBJECT_PATH,
                Some(INTERFACE),
                "SubmitAction",
                &(request,),
            )
            .await?;
        reply.body().deserialize()
    }

    pub async fn get_action(&self, request_id: &str) -> Result<OwnedMap, zbus::Error> {
        let reply = self
            .conn
            .call_method(
                Some(BUS_NAME),
                OBJECT_PATH,
                Some(INTERFACE),
                "GetAction",
                &(request_id,),
            )
            .await?;
        reply.body().deserialize()
    }

    pub async fn diagnostics(&self) -> Result<OwnedMap, zbus::Error> {
        let reply = self
            .conn
            .call_method(
                Some(BUS_NAME),
                OBJECT_PATH,
                Some(INTERFACE),
                "GetDiagnostics",
                &(),
            )
            .await?;
        reply.body().deserialize()
    }

    /// Feed one `Delta` signal body into the matching domain state.
    pub async fn apply_delta_map(&self, delta: &OwnedMap) -> Option<ApplyOutcome> {
        let domain = map_text(delta, "domain")?;
        let mut states = self.states.lock().await;
        let state = states.get_mut(&domain)?;
        let outcome = state.apply_delta(delta);
        if let ApplyOutcome::Resync(_) = outcome {
            state.on_resync();
        }
        Some(outcome)
    }

    /// Feed a `ResyncRequired` signal: mark unavailable and reload a fresh
    /// snapshot plus subscription, returning the reason detail.
    pub async fn apply_resync_map(&self, resync: &OwnedMap) -> Option<String> {
        let domain = map_text(resync, "domain")?;
        let reason = map_text(resync, "reason_detail").unwrap_or_default();
        {
            let mut states = self.states.lock().await;
            if let Some(state) = states.get_mut(&domain) {
                state.on_resync();
            }
        }
        let _ = self.subscribe_domain(&domain).await;
        Some(reason)
    }

    pub async fn on_heartbeat(&self, now_ns: u64) {
        for state in self.states.lock().await.values_mut() {
            state.on_heartbeat(now_ns);
        }
    }

    pub async fn check_heartbeats(&self, now_ns: u64) -> Vec<String> {
        let mut unavailable = Vec::new();
        for (domain, state) in self.states.lock().await.iter_mut() {
            if state.check_heartbeat(now_ns) {
                unavailable.push(domain.clone());
            }
        }
        unavailable
    }

    pub async fn state(&self, domain: &str) -> Option<SubscriptionState> {
        self.states.lock().await.get(domain).cloned()
    }
}

/// Build a D-Bus action request map from plain values.
#[allow(clippy::too_many_arguments)]
pub fn action_request_map(
    request_id: &str,
    action: &str,
    purpose: &str,
    scope: &str,
    login_id: &str,
    login_generation: &str,
    source_generation: &str,
    expected_revision: u64,
    targets: &[(String, String, String)],
    values: HashMap<String, Value<'static>>,
) -> OwnedMap {
    let mut map: OwnedMap = HashMap::new();
    map.insert(
        "request_id".into(),
        OwnedValue::try_from(Value::from(request_id)).unwrap(),
    );
    map.insert(
        "action".into(),
        OwnedValue::try_from(Value::from(action)).unwrap(),
    );
    map.insert(
        "purpose".into(),
        OwnedValue::try_from(Value::from(purpose)).unwrap(),
    );
    map.insert(
        "scope".into(),
        OwnedValue::try_from(Value::from(scope)).unwrap(),
    );
    map.insert(
        "login_id".into(),
        OwnedValue::try_from(Value::from(login_id)).unwrap(),
    );
    map.insert(
        "login_generation".into(),
        OwnedValue::try_from(Value::from(login_generation)).unwrap(),
    );
    map.insert(
        "source_generation".into(),
        OwnedValue::try_from(Value::from(source_generation)).unwrap(),
    );
    map.insert(
        "expected_revision".into(),
        OwnedValue::try_from(Value::from(expected_revision)).unwrap(),
    );
    map.insert(
        "targets".into(),
        OwnedValue::try_from(Value::from(targets.to_vec())).unwrap(),
    );
    map.insert(
        "values".into(),
        OwnedValue::try_from(Value::from(values)).unwrap(),
    );
    map
}
