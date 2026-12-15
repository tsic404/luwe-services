//! BlueZ adapter (C-95, C-100).
//!
//! Pairing challenges are owned by this adapter: BlueZ's agent callbacks register
//! a challenge, the snapshot carries it on the target device, and a response
//! only becomes `applied` after BlueZ's callback reply has been delivered.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value as Json};
use tokio::sync::{oneshot, Mutex, Notify};
use zbus::zvariant::OwnedValue;

use super::bus::{call_all, map_bool, map_text, name_has_owner, system_connection};
use super::{Adapter, AdapterContext, AdapterError, DispatchResult, Observation};
use crate::actions::{ActionRequest, Permit};
use crate::model::Resource;
use crate::protocol::{Health, Scope};
use crate::util::{monotonic_secs, new_request_id};

const BLUEZ: &str = "org.bluez";
const ADAPTER: &str = "org.bluez.Adapter1";
const DEVICE: &str = "org.bluez.Device1";
const AGENT_MANAGER: &str = "org.bluez.AgentManager1";
const AGENT_PATH: &str = "/org/luwe/Services1/agent";

/// How long one pairing challenge stays valid before it expires.
pub const CHALLENGE_TTL_S: f64 = 120.0;
/// C-100: expired challenge tombstones are kept for 10 minutes.
pub const TOMBSTONE_TTL_S: f64 = 600.0;

fn opaque(path: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in path.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

type ManagedObjects = HashMap<String, HashMap<String, HashMap<String, OwnedValue>>>;

async fn managed(conn: &zbus::Connection) -> Option<ManagedObjects> {
    let reply = conn
        .call_method(
            Some(BLUEZ),
            "/",
            Some("org.freedesktop.DBus.ObjectManager"),
            "GetManagedObjects",
            &(),
        )
        .await
        .ok()?;
    let raw: HashMap<
        zbus::zvariant::OwnedObjectPath,
        HashMap<String, HashMap<String, OwnedValue>>,
    > = reply.body().deserialize().ok()?;
    Some(
        raw.into_iter()
            .map(|(path, interfaces)| (path.as_str().to_string(), interfaces))
            .collect(),
    )
}

#[derive(Default)]
struct Consumed {
    done: AtomicBool,
    aborted: AtomicBool,
    notify: Notify,
    /// Test hook: parks the reply after its outcome is selected but before
    /// zbus actually delivers it.
    #[cfg(test)]
    send_gate: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
    #[cfg(test)]
    send_entered: Arc<Notify>,
}

impl Consumed {
    fn complete(&self) {
        self.done.store(true, Ordering::SeqCst);
        self.notify.notify_one();
    }

    /// The answer waiter gave up; a success reply must not be sent later.
    fn abort(&self) {
        self.aborted.store(true, Ordering::SeqCst);
    }

    fn is_done(&self) -> bool {
        self.done.load(Ordering::SeqCst)
    }

    fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::SeqCst)
    }

    async fn wait(&self, timeout: Duration) -> bool {
        if !self.is_done() {
            let _ = tokio::time::timeout(timeout, self.notify.notified()).await;
        }
        self.is_done()
    }

    #[cfg(test)]
    async fn await_send_gate(&self) {
        let gate = self.send_gate.lock().await.take();
        if let Some(gate) = gate {
            self.send_entered.notify_one();
            let _ = gate.await;
        }
    }
}

struct Challenge {
    challenge_id: String,
    pair_request_id: String,
    prompt_kind: &'static str,
    comparison_code: Option<String>,
    expires_at: f64,
    device_id: String,
    decision_tx: Option<oneshot::Sender<bool>>,
    /// Completed only after the agent callback reply has been handed to the bus.
    consumed: Arc<Consumed>,
}

impl Challenge {
    fn to_json(&self) -> Json {
        let mut map = serde_json::Map::new();
        map.insert("challenge_id".into(), json!(self.challenge_id));
        map.insert("pair_request_id".into(), json!(self.pair_request_id));
        map.insert("prompt_kind".into(), json!(self.prompt_kind));
        if let Some(code) = &self.comparison_code {
            map.insert("comparison_code".into(), json!(code));
        }
        map.insert(
            "expires_at_monotonic_ns".into(),
            json!((self.expires_at * 1_000_000_000.0) as u64),
        );
        Json::Object(map)
    }
}

/// BlueZ agent errors; the names are what BlueZ expects back from an agent.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.bluez.Error")]
enum AgentError {
    #[zbus(error)]
    ZBus(zbus::Error),
    #[zbus(name = "Rejected")]
    Rejected(String),
    #[zbus(name = "Unsupported")]
    Unsupported(String),
}

/// Shared challenge state; the agent object and the adapter both hold clones.
#[derive(Clone, Default)]
struct ChallengeStore {
    challenges: Arc<Mutex<HashMap<String, Challenge>>>,
    tombstones: Arc<Mutex<HashMap<String, f64>>>,
    pair_requests: Arc<Mutex<HashMap<String, String>>>,
    /// Pair request ids whose challenge was cancelled, expired or replaced.
    cancelled: Arc<std::sync::Mutex<Vec<String>>>,
    /// Lets a test park the callback between the decision and the reply so the
    /// answer can be observed before the response is delivered.
    #[cfg(test)]
    reply_gate: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
    #[cfg(test)]
    gate_entered: Arc<Notify>,
    #[cfg(test)]
    send_gate: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
    #[cfg(test)]
    send_entered: Arc<Notify>,
}

pub struct BluezAdapter {
    store: ChallengeStore,
    agent_registered: Arc<Mutex<bool>>,
}

impl Default for BluezAdapter {
    fn default() -> Self {
        Self {
            store: ChallengeStore::default(),
            agent_registered: Arc::new(Mutex::new(false)),
        }
    }
}

struct Agent {
    store: ChallengeStore,
}

impl Agent {
    async fn request_confirmation(
        &self,
        device: &str,
        passkey: u32,
    ) -> (Result<(), AgentError>, Arc<Consumed>) {
        let code = format!("{passkey:06}");
        self.store
            .run_challenge(device, "confirm_numeric_code", Some(code))
            .await
    }

    async fn request_authorization(&self, device: &str) -> (Result<(), AgentError>, Arc<Consumed>) {
        self.store
            .run_challenge(device, "authorize_device", None)
            .await
    }
}

async fn reply_agent(
    connection: &zbus::Connection,
    header: zbus::message::Header<'_>,
    outcome: Result<(), AgentError>,
    consumed: Option<&Consumed>,
) -> zbus::fdo::Result<()> {
    // The reply outcome is not final until any pending send path is released.
    // Re-read the shared terminal decision immediately before delivery so a
    // timeout that happened while the reply was selected cannot be overwritten
    // by a late success.
    #[cfg(test)]
    if let Some(consumed) = consumed {
        consumed.await_send_gate().await;
    }
    let aborted = consumed.is_some_and(Consumed::is_aborted);
    let outcome = match outcome {
        Ok(()) if aborted => Err(AgentError::Rejected(String::new())),
        outcome => outcome,
    };
    let sent = match outcome {
        Ok(()) => connection.reply(&header, &()).await,
        Err(error) => connection.reply_dbus_error(&header, error).await,
    };
    if sent.is_ok() && !aborted {
        if let Some(consumed) = consumed {
            consumed.complete();
        }
    }
    sent.map(|_| ())
        .map_err(|error| zbus::fdo::Error::Failed(error.to_string()))
}

async fn reply_invalid_args(
    connection: &zbus::Connection,
    header: zbus::message::Header<'_>,
    error: zbus::Error,
) -> zbus::fdo::Result<()> {
    connection
        .reply_dbus_error(&header, zbus::fdo::Error::InvalidArgs(error.to_string()))
        .await
        .map(|_| ())
        .map_err(|error| zbus::fdo::Error::Failed(error.to_string()))
}

// The interface is implemented by hand because the generated dispatch replies
// after the handler returns; only `Connection::reply` marks the real boundary
// after which the answer is consumed and the response action may complete.
#[async_trait]
impl zbus::object_server::Interface for Agent {
    fn name() -> zbus::names::InterfaceName<'static> {
        zbus::names::InterfaceName::from_static_str_unchecked("org.bluez.Agent1")
    }

    async fn get(
        &self,
        _property_name: &str,
        _server: &zbus::ObjectServer,
        _connection: &zbus::Connection,
        _header: Option<&zbus::message::Header<'_>>,
        _emitter: &zbus::object_server::SignalEmitter<'_>,
    ) -> Option<zbus::fdo::Result<OwnedValue>> {
        None
    }

    async fn get_all(
        &self,
        _server: &zbus::ObjectServer,
        _connection: &zbus::Connection,
        _header: Option<&zbus::message::Header<'_>>,
        _emitter: &zbus::object_server::SignalEmitter<'_>,
    ) -> zbus::fdo::Result<HashMap<String, OwnedValue>> {
        Ok(HashMap::new())
    }

    async fn set_mut(
        &mut self,
        _property_name: &str,
        _value: &zbus::zvariant::Value<'_>,
        _server: &zbus::ObjectServer,
        _connection: &zbus::Connection,
        _header: Option<&zbus::message::Header<'_>>,
        _emitter: &zbus::object_server::SignalEmitter<'_>,
    ) -> Option<zbus::fdo::Result<()>> {
        None
    }

    fn call<'call>(
        &'call self,
        _server: &'call zbus::ObjectServer,
        connection: &'call zbus::Connection,
        msg: &'call zbus::Message,
        name: zbus::names::MemberName<'call>,
    ) -> zbus::object_server::DispatchResult2<'call> {
        use zbus::object_server::DispatchResult2;
        match name.as_str() {
            "RequestConfirmation" => DispatchResult2::Async(Box::pin(async move {
                let (device, passkey): (zbus::zvariant::OwnedObjectPath, u32) =
                    match msg.body().deserialize() {
                        Ok(args) => args,
                        Err(error) => {
                            return reply_invalid_args(connection, msg.header(), error).await;
                        }
                    };
                let (outcome, consumed) = self.request_confirmation(device.as_str(), passkey).await;
                #[cfg(test)]
                self.store.await_reply_gate().await;
                reply_agent(connection, msg.header(), outcome, Some(&consumed)).await
            })),
            "RequestAuthorization" => DispatchResult2::Async(Box::pin(async move {
                let (device,): (zbus::zvariant::OwnedObjectPath,) = match msg.body().deserialize() {
                    Ok(args) => args,
                    Err(error) => {
                        return reply_invalid_args(connection, msg.header(), error).await;
                    }
                };
                let (outcome, consumed) = self.request_authorization(device.as_str()).await;
                #[cfg(test)]
                self.store.await_reply_gate().await;
                reply_agent(connection, msg.header(), outcome, Some(&consumed)).await
            })),
            "RequestPinCode" => DispatchResult2::Async(Box::pin(async move {
                if let Err(error) = msg
                    .body()
                    .deserialize::<(zbus::zvariant::OwnedObjectPath,)>()
                {
                    return reply_invalid_args(connection, msg.header(), error).await;
                }
                reply_agent(
                    connection,
                    msg.header(),
                    Err(AgentError::Unsupported("pairing_input_required".into())),
                    None,
                )
                .await
            })),
            "DisplayPinCode" => DispatchResult2::Async(Box::pin(async move {
                if let Err(error) = msg
                    .body()
                    .deserialize::<(zbus::zvariant::OwnedObjectPath, String)>()
                {
                    return reply_invalid_args(connection, msg.header(), error).await;
                }
                reply_agent(
                    connection,
                    msg.header(),
                    Err(AgentError::Unsupported("pairing_input_required".into())),
                    None,
                )
                .await
            })),
            "RequestPasskey" => DispatchResult2::Async(Box::pin(async move {
                if let Err(error) = msg
                    .body()
                    .deserialize::<(zbus::zvariant::OwnedObjectPath,)>()
                {
                    return reply_invalid_args(connection, msg.header(), error).await;
                }
                reply_agent(
                    connection,
                    msg.header(),
                    Err(AgentError::Unsupported("pairing_input_required".into())),
                    None,
                )
                .await
            })),
            "DisplayPasskey" => DispatchResult2::Async(Box::pin(async move {
                if let Err(error) = msg
                    .body()
                    .deserialize::<(zbus::zvariant::OwnedObjectPath, u32, u16)>()
                {
                    return reply_invalid_args(connection, msg.header(), error).await;
                }
                reply_agent(
                    connection,
                    msg.header(),
                    Err(AgentError::Unsupported("pairing_input_required".into())),
                    None,
                )
                .await
            })),
            "AuthorizeService" => DispatchResult2::Async(Box::pin(async move {
                if let Err(error) = msg
                    .body()
                    .deserialize::<(zbus::zvariant::OwnedObjectPath, String)>()
                {
                    return reply_invalid_args(connection, msg.header(), error).await;
                }
                reply_agent(
                    connection,
                    msg.header(),
                    Err(AgentError::Unsupported("pairing_input_required".into())),
                    None,
                )
                .await
            })),
            "Cancel" | "Release" => DispatchResult2::Async(Box::pin(async move {
                self.store.expire_all().await;
                reply_agent(connection, msg.header(), Ok(()), None).await
            })),
            _ => DispatchResult2::NotFound,
        }
    }

    fn call_mut<'call>(
        &'call mut self,
        _server: &'call zbus::ObjectServer,
        _connection: &'call zbus::Connection,
        _msg: &'call zbus::Message,
        _name: zbus::names::MemberName<'call>,
    ) -> zbus::object_server::DispatchResult2<'call> {
        zbus::object_server::DispatchResult2::NotFound
    }

    fn introspect_to_writer(&self, writer: &mut dyn std::fmt::Write, level: usize) {
        let indent = " ".repeat(level);
        let xml = concat!(
            "<interface name=\"org.bluez.Agent1\">\n",
            "  <method name=\"RequestConfirmation\"><arg name=\"device\" type=\"o\" direction=\"in\"/><arg name=\"passkey\" type=\"u\" direction=\"in\"/></method>\n",
            "  <method name=\"RequestAuthorization\"><arg name=\"device\" type=\"o\" direction=\"in\"/></method>\n",
            "  <method name=\"RequestPinCode\"><arg name=\"device\" type=\"o\" direction=\"in\"/><arg name=\"pincode\" type=\"s\" direction=\"out\"/></method>\n",
            "  <method name=\"DisplayPinCode\"><arg name=\"device\" type=\"o\" direction=\"in\"/><arg name=\"pincode\" type=\"s\" direction=\"in\"/></method>\n",
            "  <method name=\"RequestPasskey\"><arg name=\"device\" type=\"o\" direction=\"in\"/><arg name=\"passkey\" type=\"u\" direction=\"out\"/></method>\n",
            "  <method name=\"DisplayPasskey\"><arg name=\"device\" type=\"o\" direction=\"in\"/><arg name=\"passkey\" type=\"u\" direction=\"in\"/><arg name=\"entered\" type=\"q\" direction=\"in\"/></method>\n",
            "  <method name=\"AuthorizeService\"><arg name=\"device\" type=\"o\" direction=\"in\"/><arg name=\"uuid\" type=\"s\" direction=\"in\"/></method>\n",
            "  <method name=\"Cancel\"/>\n",
            "  <method name=\"Release\"/>\n",
            "</interface>"
        );
        for line in xml.lines() {
            let _ = writeln!(writer, "{indent}{line}");
        }
    }
}

impl ChallengeStore {
    /// Test hook: park the reply path before its outcome is decided.
    #[cfg(test)]
    async fn await_reply_gate(&self) {
        let gate = self.reply_gate.lock().await.take();
        if let Some(gate) = gate {
            self.gate_entered.notify_one();
            let _ = gate.await;
        }
    }

    fn new_consumed(&self) -> Arc<Consumed> {
        Arc::new(Consumed {
            #[cfg(test)]
            send_gate: self.send_gate.clone(),
            #[cfg(test)]
            send_entered: self.send_entered.clone(),
            ..Default::default()
        })
    }
    async fn expire_all(&self) {
        let now = monotonic_secs();
        let mut challenges = self.challenges.lock().await;
        let mut tombstones = self.tombstones.lock().await;
        let mut cancelled = self.cancelled.lock().unwrap();
        for (id, challenge) in challenges.drain() {
            tombstones.insert(id, now);
            cancelled.push(challenge.pair_request_id);
            if let Some(tx) = challenge.decision_tx {
                let _ = tx.send(false);
            }
        }
    }

    async fn sweep(&self) {
        let now = monotonic_secs();
        let mut challenges = self.challenges.lock().await;
        let expired: Vec<String> = challenges
            .iter()
            .filter(|(_, challenge)| now >= challenge.expires_at)
            .map(|(id, _)| id.clone())
            .collect();
        let mut tombstones = self.tombstones.lock().await;
        let mut cancelled = self.cancelled.lock().unwrap();
        for id in expired {
            if let Some(challenge) = challenges.remove(&id) {
                tombstones.insert(id, now);
                cancelled.push(challenge.pair_request_id);
                if let Some(tx) = challenge.decision_tx {
                    let _ = tx.send(false);
                }
            }
        }
        tombstones.retain(|_, at| now - *at < TOMBSTONE_TTL_S);
    }

    async fn run_challenge(
        &self,
        device_path: &str,
        prompt_kind: &'static str,
        comparison_code: Option<String>,
    ) -> (Result<(), AgentError>, Arc<Consumed>) {
        let now = monotonic_secs();
        let device_id = opaque(device_path);
        let pair_request_id = self
            .pair_requests
            .lock()
            .await
            .get(&device_id)
            .cloned()
            .unwrap_or_else(new_request_id);
        let challenge_id = new_request_id();
        let (decision_tx, decision_rx) = oneshot::channel();
        let consumed = self.new_consumed();
        let expires_at = now + CHALLENGE_TTL_S;
        {
            let mut challenges = self.challenges.lock().await;
            // At most one active challenge at a time; a new one replaces the old.
            let replaced: Vec<String> = challenges
                .iter()
                .filter(|(_, existing)| existing.device_id == device_id)
                .map(|(id, _)| id.clone())
                .collect();
            let mut tombstones = self.tombstones.lock().await;
            let mut cancelled = self.cancelled.lock().unwrap();
            for id in replaced {
                if let Some(old) = challenges.remove(&id) {
                    tombstones.insert(id, now);
                    cancelled.push(old.pair_request_id);
                    if let Some(tx) = old.decision_tx {
                        let _ = tx.send(false);
                    }
                }
            }
            challenges.insert(
                challenge_id.clone(),
                Challenge {
                    challenge_id: challenge_id.clone(),
                    pair_request_id: pair_request_id.clone(),
                    prompt_kind,
                    comparison_code,
                    expires_at,
                    device_id: device_id.clone(),
                    decision_tx: Some(decision_tx),
                    consumed: consumed.clone(),
                },
            );
        }
        let wait = Duration::from_secs_f64(CHALLENGE_TTL_S.max(0.1));
        let decision = tokio::time::timeout(wait, decision_rx)
            .await
            .ok()
            .and_then(|result| result.ok());
        // A cancel or expiry rejects BlueZ's callback and makes the original
        // pair a user cancellation; queue it before the reply is delivered so
        // the Pair failure cannot commit first.
        if decision != Some(true) {
            self.cancelled.lock().unwrap().push(pair_request_id.clone());
        }
        {
            let mut challenges = self.challenges.lock().await;
            let mut tombstones = self.tombstones.lock().await;
            if challenges.remove(&challenge_id).is_some() {
                tombstones.insert(challenge_id.clone(), monotonic_secs());
            }
        }
        self.pair_requests.lock().await.remove(&device_id);
        // The reply is sent by the caller of this function; consumption is
        // completed only after that reply has been handed to the bus.
        let outcome = match decision {
            Some(true) => Ok(()),
            _ => Err(AgentError::Rejected(String::new())),
        };
        (outcome, consumed)
    }

    /// Answer one challenge; `true` only after BlueZ's callback consumed it.
    pub async fn answer_challenge(
        &self,
        device_id: &str,
        challenge_id: &str,
        confirm: bool,
    ) -> Result<bool, String> {
        self.sweep().await;
        let now = monotonic_secs();
        {
            let tombstones = self.tombstones.lock().await;
            if tombstones.contains_key(challenge_id) {
                return Err("challenge_expired".into());
            }
        }
        let mut challenges = self.challenges.lock().await;
        let Some(challenge) = challenges.get(challenge_id) else {
            return Err("target_gone".into());
        };
        if challenge.device_id != device_id {
            return Err("target_gone".into());
        }
        if now >= challenge.expires_at {
            let expired = challenges.remove(challenge_id);
            if let Some(challenge) = expired {
                self.tombstones
                    .lock()
                    .await
                    .insert(challenge_id.to_string(), now);
                self.cancelled
                    .lock()
                    .unwrap()
                    .push(challenge.pair_request_id);
                if let Some(tx) = challenge.decision_tx {
                    let _ = tx.send(false);
                }
            }
            return Err("challenge_expired".into());
        }
        let mut challenge = challenges.remove(challenge_id).expect("checked above");
        self.tombstones
            .lock()
            .await
            .insert(challenge_id.to_string(), now);
        drop(challenges);
        if let Some(tx) = challenge.decision_tx.take() {
            let _ = tx.send(confirm);
        }
        if !challenge.consumed.wait(Duration::from_secs(2)).await {
            challenge.consumed.abort();
            self.cancelled
                .lock()
                .unwrap()
                .push(challenge.pair_request_id.clone());
            return Err("backend_timeout".into());
        }
        Ok(confirm)
    }

    /// Synchronous drain used by the service's action path.
    pub fn take_cancelled_now(&self) -> Vec<String> {
        let mut cancelled = self.cancelled.lock().unwrap();
        std::mem::take(&mut *cancelled)
    }

    /// Register a challenge without an agent callback; tests that never answer
    /// it use this for replacement and device checks.
    #[cfg(test)]
    pub async fn register_test_challenge(
        &self,
        device_path: &str,
        pair_request_id: &str,
        prompt_kind: &'static str,
    ) -> (String, Arc<Consumed>) {
        let now = monotonic_secs();
        let challenge_id = new_request_id();
        let (decision_tx, _decision_rx) = oneshot::channel();
        // The fixture never completes `consumed`; these tests do not answer.
        let consumed = self.new_consumed();
        let device_id = opaque(device_path);
        {
            let mut challenges = self.challenges.lock().await;
            let mut tombstones = self.tombstones.lock().await;
            let mut cancelled = self.cancelled.lock().unwrap();
            let replaced: Vec<String> = challenges
                .iter()
                .filter(|(_, existing)| existing.device_id == device_id)
                .map(|(id, _)| id.clone())
                .collect();
            for id in replaced {
                if let Some(old) = challenges.remove(&id) {
                    tombstones.insert(id, now);
                    cancelled.push(old.pair_request_id);
                    if let Some(tx) = old.decision_tx {
                        let _ = tx.send(false);
                    }
                }
            }
        }
        self.challenges.lock().await.insert(
            challenge_id.clone(),
            Challenge {
                challenge_id: challenge_id.clone(),
                pair_request_id: pair_request_id.to_string(),
                prompt_kind,
                comparison_code: None,
                expires_at: now + CHALLENGE_TTL_S,
                device_id,
                decision_tx: Some(decision_tx),
                consumed: consumed.clone(),
            },
        );
        (challenge_id, consumed)
    }
}

impl BluezAdapter {
    /// Register this adapter as BlueZ's keyboard-display agent once.
    async fn ensure_agent(&self, conn: &zbus::Connection) {
        let mut registered = self.agent_registered.lock().await;
        if *registered {
            return;
        }
        let agent = Agent {
            store: self.store.clone(),
        };
        if conn.object_server().at(AGENT_PATH, agent).await.is_err() {
            return;
        }
        let register = conn
            .call_method(
                Some(BLUEZ),
                "/org/bluez",
                Some(AGENT_MANAGER),
                "RegisterAgent",
                &(
                    zbus::zvariant::ObjectPath::try_from(AGENT_PATH).unwrap(),
                    "KeyboardDisplay",
                ),
            )
            .await;
        let already = register
            .as_ref()
            .err()
            .map(|error| {
                error
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("alreadyexists")
            })
            .unwrap_or(false);
        if register.is_ok() {
            let _ = conn
                .call_method(
                    Some(BLUEZ),
                    "/org/bluez",
                    Some(AGENT_MANAGER),
                    "RequestDefaultAgent",
                    &(zbus::zvariant::ObjectPath::try_from(AGENT_PATH).unwrap(),),
                )
                .await;
        }
        if register.is_ok() || already {
            *registered = true;
        }
    }
}

/// Adapter fields; missing properties stay `null`.
pub fn adapter_fields(
    props: &std::collections::HashMap<String, OwnedValue>,
) -> BTreeMap<String, Json> {
    BTreeMap::from([
        (
            "name".to_string(),
            json!(map_text(props, "Name").or_else(|| map_text(props, "Alias"))),
        ),
        ("address".to_string(), json!(map_text(props, "Address"))),
        ("powered".to_string(), json!(map_bool(props, "Powered"))),
    ])
}

/// Device fields; missing properties stay `null`.
pub fn device_fields(
    props: &std::collections::HashMap<String, OwnedValue>,
) -> BTreeMap<String, Json> {
    BTreeMap::from([
        (
            "name".to_string(),
            json!(map_text(props, "Name").or_else(|| map_text(props, "Alias"))),
        ),
        ("address".to_string(), json!(map_text(props, "Address"))),
        ("paired".to_string(), json!(map_bool(props, "Paired"))),
        ("connected".to_string(), json!(map_bool(props, "Connected"))),
    ])
}

#[async_trait]
impl Adapter for BluezAdapter {
    fn domain(&self) -> &'static str {
        "bluetooth"
    }

    fn backend_id(&self) -> &'static str {
        "bluez"
    }

    async fn probe(&self) -> Health {
        let Some(conn) = system_connection().await else {
            return Health::Offline;
        };
        if !name_has_owner(&conn, BLUEZ).await {
            return Health::Offline;
        }
        match managed(&conn).await {
            Some(_) => Health::Online,
            None => Health::Incompatible,
        }
    }

    async fn read(&self, _context: &AdapterContext) -> Result<Observation, AdapterError> {
        let conn = system_connection().await.ok_or(AdapterError::Unavailable)?;
        let objects = match managed(&conn).await {
            Some(objects) => objects,
            None => {
                // BlueZ restarted: its agent list is gone with it.
                *self.agent_registered.lock().await = false;
                return Err(AdapterError::Incompatible(vec![DEVICE.to_string()]));
            }
        };
        self.ensure_agent(&conn).await;
        self.store.sweep().await;
        let mut resources = Vec::new();
        let challenges = self.store.challenges.lock().await;
        for (path, interfaces) in &objects {
            if let Some(props) = interfaces.get(ADAPTER) {
                let fields = adapter_fields(props);
                resources.push(Resource::new(
                    opaque(path),
                    format!("{}-1", opaque(path)),
                    "adapter",
                    Scope::System,
                    fields,
                ));
            } else if let Some(props) = interfaces.get(DEVICE) {
                let id = opaque(path);
                let mut fields = device_fields(props);
                if let Some(challenge) = challenges.values().find(|c| c.device_id == id) {
                    fields.insert("pairing_challenge".into(), challenge.to_json());
                }
                resources.push(Resource::new(
                    id.clone(),
                    format!("{id}-1"),
                    "device",
                    Scope::Seat,
                    fields,
                ));
            }
        }
        let mut capabilities = BTreeMap::new();
        for key in [
            "read_devices",
            "set_adapter_powered",
            "pair",
            "unpair",
            "respond_pairing_challenge",
        ] {
            capabilities.insert(key.to_string(), json!(true));
        }
        Ok(Observation {
            resources,
            capabilities,
            evidence: "BlueZ GetManagedObjects".into(),
            missing_interfaces: Vec::new(),
            version_probe: "BlueZ ObjectManager".into(),
        })
    }

    fn take_cancelled_requests(&self) -> Vec<String> {
        self.store.take_cancelled_now()
    }

    async fn execute(
        &self,
        _context: &AdapterContext,
        request: &ActionRequest,
        permit: Option<&Permit>,
    ) -> DispatchResult {
        if permit.is_none() {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("authorization_unavailable".into()),
            };
        }
        let Some(conn) = system_connection().await else {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("backend_unavailable".into()),
            };
        };
        let target = &request.targets[0].id;
        match request.kind.as_str() {
            "bluetooth.respond_pairing_challenge" => {
                let Some(challenge_id) = request.values.get("challenge_id").and_then(Json::as_str)
                else {
                    return DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some("invalid_field".into()),
                    };
                };
                let Some(decision) = request.values.get("decision").and_then(Json::as_str) else {
                    return DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some("invalid_field".into()),
                    };
                };
                if !matches!(decision, "confirm" | "cancel") {
                    return DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some("invalid_field".into()),
                    };
                }
                match self
                    .store
                    .answer_challenge(target, challenge_id, decision == "confirm")
                    .await
                {
                    Ok(true) => DispatchResult {
                        accepted: true,
                        evidence: format!("bluez:agent:consumed:{challenge_id}"),
                        failure: None,
                    },
                    Ok(false) => DispatchResult {
                        accepted: true,
                        evidence: format!("bluez:agent:cancelled:{challenge_id}"),
                        failure: None,
                    },
                    Err(reason) => DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some(reason),
                    },
                }
            }
            "bluetooth.set_adapter_powered" => {
                let Some(objects) = managed(&conn).await else {
                    return DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some("backend_unavailable".into()),
                    };
                };
                let Some((path, _)) = objects
                    .iter()
                    .find(|(path, ifaces)| ifaces.contains_key(ADAPTER) && opaque(path) == *target)
                else {
                    return DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some("target_gone".into()),
                    };
                };
                let powered = request
                    .values
                    .get("powered")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let value = zbus::zvariant::Value::from(powered);
                let result = conn
                    .call_method(
                        Some(BLUEZ),
                        path.as_str(),
                        Some("org.freedesktop.DBus.Properties"),
                        "Set",
                        &(ADAPTER, "Powered", value),
                    )
                    .await;
                if result.is_err() {
                    return DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some("failed".into()),
                    };
                }
                match call_all(&conn, BLUEZ, path, ADAPTER).await {
                    Ok(props) if map_bool(&props, "Powered") == Some(powered) => DispatchResult {
                        accepted: true,
                        evidence: "Adapter1.Powered read-back".into(),
                        failure: None,
                    },
                    _ => DispatchResult {
                        accepted: true,
                        evidence: String::new(),
                        failure: None,
                    },
                }
            }
            "bluetooth.pair" | "bluetooth.unpair" => {
                let Some(objects) = managed(&conn).await else {
                    return DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some("backend_unavailable".into()),
                    };
                };
                let Some((path, _)) = objects
                    .iter()
                    .find(|(path, ifaces)| ifaces.contains_key(DEVICE) && opaque(path) == *target)
                else {
                    return DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some("target_gone".into()),
                    };
                };
                if request.kind == "bluetooth.pair" {
                    self.store
                        .pair_requests
                        .lock()
                        .await
                        .insert(target.clone(), request.request_id.clone());
                    let result = conn
                        .call_method(Some(BLUEZ), path.as_str(), Some(DEVICE), "Pair", &())
                        .await;
                    if result.is_err() {
                        return DispatchResult {
                            accepted: false,
                            evidence: String::new(),
                            failure: Some("failed".into()),
                        };
                    }
                    match call_all(&conn, BLUEZ, path, DEVICE).await {
                        Ok(props) if map_bool(&props, "Paired") == Some(true) => DispatchResult {
                            accepted: true,
                            evidence: "Device1.Paired read-back".into(),
                            failure: None,
                        },
                        _ => DispatchResult {
                            accepted: true,
                            evidence: String::new(),
                            failure: None,
                        },
                    }
                } else {
                    let adapter = objects
                        .get(path)
                        .and_then(|ifaces| ifaces.get(DEVICE))
                        .and_then(|props| super::bus::map_path(props, "Adapter"));
                    let Some(adapter) = adapter else {
                        return DispatchResult {
                            accepted: false,
                            evidence: String::new(),
                            failure: Some("target_gone".into()),
                        };
                    };
                    let result = conn
                        .call_method(
                            Some(BLUEZ),
                            adapter.as_str(),
                            Some(ADAPTER),
                            "RemoveDevice",
                            &(path.as_str(),),
                        )
                        .await;
                    if result.is_err() {
                        return DispatchResult {
                            accepted: false,
                            evidence: String::new(),
                            failure: Some("failed".into()),
                        };
                    }
                    let remaining = managed(&conn)
                        .await
                        .map(|objects| {
                            objects.iter().any(|(p, ifaces)| {
                                ifaces.contains_key(DEVICE) && opaque(p) == *target
                            })
                        })
                        .unwrap_or(false);
                    if !remaining {
                        DispatchResult {
                            accepted: true,
                            evidence: "Device1 removed read-back".into(),
                            failure: None,
                        }
                    } else {
                        DispatchResult {
                            accepted: true,
                            evidence: String::new(),
                            failure: None,
                        }
                    }
                }
            }
            _ => DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("unsupported".into()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};

    struct PrivateBus {
        child: Child,
    }

    impl Drop for PrivateBus {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn private_bus() -> (PrivateBus, String) {
        let mut child = Command::new("dbus-daemon")
            .args(["--session", "--print-address", "--nofork"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start dbus-daemon");
        let stdout = child.stdout.take().expect("dbus-daemon address");
        let mut address = String::new();
        BufReader::new(stdout)
            .read_line(&mut address)
            .expect("read dbus-daemon address");
        (PrivateBus { child }, address.trim().to_string())
    }

    async fn agent_connection() -> (
        PrivateBus,
        zbus::Connection,
        zbus::Connection,
        ChallengeStore,
        String,
    ) {
        let (bus, address) = private_bus();
        let server = zbus::connection::Builder::address(address.as_str())
            .expect("bus address")
            .build()
            .await
            .expect("server connection");
        let client = zbus::connection::Builder::address(address.as_str())
            .expect("bus address")
            .build()
            .await
            .expect("client connection");
        let store = ChallengeStore::default();
        server
            .object_server()
            .at(
                AGENT_PATH,
                Agent {
                    store: store.clone(),
                },
            )
            .await
            .expect("agent object");
        let destination = server.unique_name().expect("unique name").to_string();
        (bus, server, client, store, destination)
    }

    fn spawn_confirmation(
        client: zbus::Connection,
        destination: String,
        device: String,
    ) -> tokio::task::JoinHandle<zbus::Result<zbus::Message>> {
        tokio::spawn(async move {
            let path =
                zbus::zvariant::ObjectPath::try_from(device.as_str()).expect("device object path");
            client
                .call_method(
                    Some(destination.as_str()),
                    AGENT_PATH,
                    Some("org.bluez.Agent1"),
                    "RequestConfirmation",
                    &(path, 123456u32),
                )
                .await
        })
    }

    fn spawn_authorization(
        client: zbus::Connection,
        destination: String,
        device: String,
    ) -> tokio::task::JoinHandle<zbus::Result<zbus::Message>> {
        tokio::spawn(async move {
            let path =
                zbus::zvariant::ObjectPath::try_from(device.as_str()).expect("device object path");
            client
                .call_method(
                    Some(destination.as_str()),
                    AGENT_PATH,
                    Some("org.bluez.Agent1"),
                    "RequestAuthorization",
                    &(path,),
                )
                .await
        })
    }

    async fn wait_for_challenge(store: &ChallengeStore) -> (String, String) {
        for _ in 0..200 {
            let challenges = store.challenges.lock().await;
            if let Some(challenge) = challenges.values().next() {
                return (challenge.challenge_id.clone(), challenge.device_id.clone());
            }
            drop(challenges);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("agent callback never registered a challenge");
    }

    fn rejected_error_name(result: zbus::Result<zbus::Message>) -> String {
        match result {
            Err(zbus::Error::MethodError(name, _, _)) => name.to_string(),
            Ok(_) => panic!("expected a D-Bus rejection, got a successful reply"),
            Err(error) => panic!("expected a D-Bus method error, got {error:?}"),
        }
    }

    #[tokio::test]
    async fn confirmation_completes_only_after_the_agent_reply_is_delivered() {
        let (_bus, _server, client, store, destination) = agent_connection().await;
        let device = "/org/bluez/hci0/dev_AA";
        store
            .pair_requests
            .lock()
            .await
            .insert(opaque(device), "pair-1".into());
        let (gate_tx, gate_rx) = oneshot::channel();
        *store.reply_gate.lock().await = Some(gate_rx);
        let entered = store.gate_entered.notified();
        let call = spawn_confirmation(client, destination, device.to_string());
        let (challenge_id, device_id) = wait_for_challenge(&store).await;
        let answer = tokio::spawn({
            let store = store.clone();
            async move {
                store
                    .answer_challenge(&device_id, &challenge_id, true)
                    .await
            }
        });
        entered.await;
        assert!(
            !answer.is_finished(),
            "confirmation must stay pending until the callback reply is sent"
        );
        assert!(
            !call.is_finished(),
            "the callback reply must still be parked before delivery"
        );
        gate_tx.send(()).expect("release the reply gate");
        let reply = call.await.expect("join callback").expect("agent reply");
        assert!(reply.body().deserialize::<()>().is_ok());
        assert_eq!(answer.await.expect("join answer"), Ok(true));
        assert!(store.take_cancelled_now().is_empty());
    }

    #[tokio::test]
    async fn timed_out_confirmation_never_delivers_a_late_success() {
        let (_bus, _server, client, store, destination) = agent_connection().await;
        let device = "/org/bluez/hci0/dev_BB";
        store
            .pair_requests
            .lock()
            .await
            .insert(opaque(device), "pair-2".into());
        let (gate_tx, gate_rx) = oneshot::channel();
        *store.reply_gate.lock().await = Some(gate_rx);
        let entered = store.gate_entered.notified();
        let call = spawn_confirmation(client, destination, device.to_string());
        let (challenge_id, device_id) = wait_for_challenge(&store).await;
        let answer = tokio::spawn({
            let store = store.clone();
            async move {
                store
                    .answer_challenge(&device_id, &challenge_id, true)
                    .await
            }
        });
        entered.await;
        let outcome = answer.await.expect("join answer");
        assert_eq!(outcome, Err("backend_timeout".into()));
        assert_eq!(store.take_cancelled_now(), vec!["pair-2".to_string()]);
        assert!(
            !call.is_finished(),
            "no reply may be delivered while the gate still holds it"
        );
        gate_tx.send(()).expect("release the abandoned reply");
        let reply = call.await.expect("join callback");
        assert_eq!(rejected_error_name(reply), "org.bluez.Error.Rejected");
    }

    #[tokio::test]
    async fn selected_success_then_timeout_never_reaches_bluez() {
        let (_bus, _server, client, store, destination) = agent_connection().await;
        let device = "/org/bluez/hci0/dev_JJ";
        store
            .pair_requests
            .lock()
            .await
            .insert(opaque(device), "pair-4".into());
        let (send_tx, send_rx) = oneshot::channel();
        *store.send_gate.lock().await = Some(send_rx);
        let entered = store.send_entered.notified();
        let call = spawn_confirmation(client, destination, device.to_string());
        let (challenge_id, device_id) = wait_for_challenge(&store).await;
        let answer = tokio::spawn({
            let store = store.clone();
            async move {
                store
                    .answer_challenge(&device_id, &challenge_id, true)
                    .await
            }
        });
        entered.await;
        assert!(
            !answer.is_finished(),
            "the answer must stay pending while the selected reply is parked"
        );
        let outcome = answer.await.expect("join answer");
        assert_eq!(outcome, Err("backend_timeout".into()));
        assert_eq!(store.take_cancelled_now(), vec!["pair-4".to_string()]);
        assert!(
            !call.is_finished(),
            "no reply may be delivered while the send gate holds it"
        );
        send_tx.send(()).expect("release the selected reply");
        let reply = call.await.expect("join callback");
        assert_eq!(rejected_error_name(reply), "org.bluez.Error.Rejected");
    }

    #[tokio::test]
    async fn authorization_cancel_queues_the_original_pair_while_the_reply_is_pending() {
        let (_bus, _server, client, store, destination) = agent_connection().await;
        let device = "/org/bluez/hci0/dev_CC";
        store
            .pair_requests
            .lock()
            .await
            .insert(opaque(device), "pair-3".into());
        let (gate_tx, gate_rx) = oneshot::channel();
        *store.reply_gate.lock().await = Some(gate_rx);
        let entered = store.gate_entered.notified();
        let call = spawn_authorization(client, destination, device.to_string());
        let (challenge_id, device_id) = wait_for_challenge(&store).await;
        let answer = tokio::spawn({
            let store = store.clone();
            let device_id = device_id.clone();
            let challenge_id = challenge_id.clone();
            async move {
                store
                    .answer_challenge(&device_id, &challenge_id, false)
                    .await
            }
        });
        entered.await;
        assert!(
            !answer.is_finished(),
            "the answer must stay pending until the rejection reply is sent"
        );
        assert!(
            !call.is_finished(),
            "the rejection reply must still be parked before delivery"
        );
        assert_eq!(store.take_cancelled_now(), vec!["pair-3".to_string()]);
        gate_tx.send(()).expect("release the rejection reply");
        let reply = call.await.expect("join callback");
        assert_eq!(rejected_error_name(reply), "org.bluez.Error.Rejected");
        assert_eq!(answer.await.expect("join answer"), Ok(false));
        assert_eq!(
            store
                .answer_challenge(&device_id, &challenge_id, true)
                .await,
            Err("challenge_expired".into())
        );
    }

    #[tokio::test]
    async fn unknown_or_foreign_device_is_target_gone() {
        let adapter = BluezAdapter::default();
        let (id, _consumed) = adapter
            .store
            .register_test_challenge("/org/bluez/hci0/dev_DD", "req-3", "confirm_numeric_code")
            .await;
        let wrong_device = opaque("/org/bluez/hci0/dev_EE");
        assert_eq!(
            adapter
                .store
                .answer_challenge(&wrong_device, &id, true)
                .await,
            Err("target_gone".into())
        );
        assert_eq!(
            adapter
                .store
                .answer_challenge(&wrong_device, "missing", true)
                .await,
            Err("target_gone".into())
        );
    }

    #[tokio::test]
    async fn a_new_challenge_replaces_the_previous_one_for_the_device() {
        let adapter = BluezAdapter::default();
        let (first, _first_consumed) = adapter
            .store
            .register_test_challenge("/org/bluez/hci0/dev_FF", "req-4", "confirm_numeric_code")
            .await;
        adapter
            .store
            .register_test_challenge("/org/bluez/hci0/dev_FF", "req-5", "confirm_numeric_code")
            .await;
        let device_id = opaque("/org/bluez/hci0/dev_FF");
        assert_eq!(
            adapter
                .store
                .answer_challenge(&device_id, &first, true)
                .await,
            Err("challenge_expired".into())
        );
        assert_eq!(
            adapter.store.take_cancelled_now(),
            vec!["req-4".to_string()]
        );
    }

    #[tokio::test]
    async fn agent_cancel_and_release_queue_the_original_pair() {
        let adapter = BluezAdapter::default();
        let (id, _consumed) = adapter
            .store
            .register_test_challenge("/org/bluez/hci0/dev_GG", "req-6", "authorize_device")
            .await;
        adapter.store.expire_all().await;
        assert_eq!(
            adapter.store.take_cancelled_now(),
            vec!["req-6".to_string()]
        );
        assert_eq!(
            adapter
                .store
                .answer_challenge(&opaque("/org/bluez/hci0/dev_GG"), &id, true)
                .await,
            Err("challenge_expired".into())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn challenge_ttl_queues_the_original_pair() {
        let adapter = BluezAdapter::default();
        let device = "/org/bluez/hci0/dev_HH";
        adapter
            .store
            .pair_requests
            .lock()
            .await
            .insert(opaque(device), "req-8".to_string());
        let (outcome, _consumed) = adapter
            .store
            .run_challenge(device, "confirm_numeric_code", None)
            .await;
        assert!(outcome.is_err());
        assert_eq!(
            adapter.store.take_cancelled_now(),
            vec!["req-8".to_string()]
        );
    }

    #[test]
    fn challenge_json_has_the_contract_fields() {
        let challenge = Challenge {
            challenge_id: "c".into(),
            pair_request_id: "p".into(),
            prompt_kind: "confirm_numeric_code",
            comparison_code: Some("123456".into()),
            expires_at: 10.0,
            device_id: "d".into(),
            decision_tx: None,
            consumed: Arc::new(Consumed::default()),
        };
        let json = challenge.to_json();
        assert_eq!(json["challenge_id"], "c");
        assert_eq!(json["pair_request_id"], "p");
        assert_eq!(json["prompt_kind"], "confirm_numeric_code");
        assert_eq!(json["comparison_code"], "123456");
        assert_eq!(json["expires_at_monotonic_ns"], 10_000_000_000u64);
    }
}
