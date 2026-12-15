//! The service: one process, per-login contexts, per-domain projections (M-5).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value as Json;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

use crate::actions::{ActionContext, ActionRecord, ActionRequest, Permit};
use crate::actions_service::{
    health_gate, outcome_from_result, ActionService, ActionStart, Authorization, DenyAll,
    DispatchOutcome,
};
use crate::adapters::{Adapter, AdapterContext, AdapterError, Observation};
use crate::identity::Caller;
use crate::model::{Cursor, Delta, Snapshot};
use crate::projection::Projection;
use crate::protocol::{
    action_domain, capability_for_action, is_service_owned_capability, is_write_capability, resync,
    Health, ServiceError,
};
use crate::subscriptions::{Fanout, Subscription};
use crate::util::{digest_hex, monotonic_ns, new_generation};

/// C-97 quotas.
pub const MAX_CONSUMERS_PER_CONTEXT: usize = 2;
pub const MAX_SUBSCRIPTIONS_PER_CONSUMER: usize = 16;
/// M-5 retention window for a context with no consumer.
pub const CONSUMER_GRACE_S: f64 = 30.0;
/// C-97 per-domain snapshot ceiling.
pub const SNAPSHOT_LIMIT_BYTES: usize = 4 * 1024 * 1024;
/// M-5 shared I/O slots and per-backend cap.
pub const IO_SLOTS: usize = 8;
pub const IO_SLOTS_PER_BACKEND: usize = 4;
/// C-96 adapter acceptance deadline.
pub const ACCEPT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct LoginContext {
    pub session_id: String,
    pub uid: u32,
    pub login_generation: String,
    pub seat: Option<String>,
    /// Keyed by `pid:start_time`; several bus names of one process share a slot.
    pub consumers: HashMap<String, ConsumerHandle>,
}

impl LoginContext {
    pub fn new(session_id: &str, uid: u32, seat: Option<String>) -> Self {
        Self {
            session_id: session_id.to_string(),
            uid,
            login_generation: new_generation(),
            seat,
            consumers: HashMap::new(),
        }
    }

    pub fn login_id(&self) -> String {
        format!("{}.{}", self.session_id, self.login_generation)
    }
}

#[derive(Debug, Clone)]
pub struct ConsumerHandle {
    pub pid: u32,
    pub start_time: u64,
    pub bus_names: HashSet<String>,
    pub subscriptions: usize,
}

impl ConsumerHandle {
    pub fn key(&self) -> String {
        format!("{}:{}", self.pid, self.start_time)
    }
}

pub struct BackendState {
    pub domain: String,
    pub adapter: Arc<dyn Adapter>,
    pub health: Health,
    pub last_snapshot_at: Option<u64>,
    pub capability_off_reason: Option<String>,
    pub missing_interfaces: Vec<String>,
    pub version_probe: String,
}

pub struct ContextBundle {
    pub context: LoginContext,
    pub projections: HashMap<String, Projection>,
    pub actions: ActionService,
    pub fanout: Fanout,
    pub backends: HashMap<String, BackendState>,
    pub idle_since: Option<f64>,
    pub refreshed: bool,
}

impl ContextBundle {
    pub fn login_id(&self) -> String {
        self.context.login_id()
    }
}

#[derive(Debug)]
pub enum Outbound {
    Deltas {
        bus_name: String,
        domain: String,
        backend_id: String,
        source_generation: String,
        deltas: Vec<Delta>,
    },
    Resync {
        bus_name: String,
        domain: String,
        backend_id: String,
        source_generation: String,
        reason_code: String,
        reason_detail: String,
    },
    Unsubscribed {
        bus_name: String,
        subscription_id: String,
    },
}

// -- bounded backend I/O -------------------------------------------------

pub struct IoGuard {
    _global: OwnedSemaphorePermit,
    _backend: OwnedSemaphorePermit,
}

#[derive(Debug)]
pub struct IoLimiter {
    global: Arc<Semaphore>,
    per_backend: Mutex<HashMap<String, Arc<Semaphore>>>,
    per_backend_slots: usize,
}

impl IoLimiter {
    pub fn new() -> Self {
        Self::with_limits(IO_SLOTS, IO_SLOTS_PER_BACKEND)
    }

    pub fn with_limits(slots: usize, per_backend: usize) -> Self {
        Self {
            global: Arc::new(Semaphore::new(slots)),
            per_backend: Mutex::new(HashMap::new()),
            per_backend_slots: per_backend,
        }
    }

    async fn backend_sem(&self, backend: &str) -> Arc<Semaphore> {
        let mut map = self.per_backend.lock().await;
        map.entry(backend.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(self.per_backend_slots)))
            .clone()
    }

    /// Take one shared slot and one backend slot, or fail immediately.
    pub async fn try_begin(self: &Arc<Self>, backend: &str) -> Option<IoGuard> {
        let global = self.global.clone().try_acquire_owned().ok()?;
        let backend_sem = self.backend_sem(backend).await;
        let backend_permit = backend_sem.try_acquire_owned().ok()?;
        Some(IoGuard {
            _global: global,
            _backend: backend_permit,
        })
    }
}

impl Default for IoLimiter {
    fn default() -> Self {
        Self::new()
    }
}

// -- metrics -------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct Metric {
    pub name: String,
    pub labels: BTreeMap<String, String>,
    /// The numeric sample. A metric name and its labels never carry the value.
    pub value: f64,
}

impl Metric {
    pub fn render(&self) -> String {
        let labels: Vec<String> = self
            .labels
            .iter()
            .map(|(key, value)| format!("{key}=\"{value}\""))
            .collect();
        format!(
            "{}{{{}}} {}",
            self.name,
            labels.join(","),
            sample(self.value)
        )
    }
}

fn sample(value: f64) -> String {
    if value.fract() == 0.0 {
        format!("{}", value as u64)
    } else {
        format!("{value:.1}")
    }
}

#[derive(Debug, Default)]
pub struct Metrics {
    pub actions: HashMap<(String, String, String), u64>,
    pub resyncs: HashMap<(String, String), u64>,
    pub snapshot_latency_ms: HashMap<String, f64>,
}

#[derive(Debug, Clone)]
pub struct BackendDiagnostic {
    pub backend_id: String,
    pub domain: String,
    pub state: String,
    pub missing_interfaces: Vec<String>,
    pub version_probe: String,
    pub last_snapshot_at: Option<u64>,
    pub capability_off_reason: Option<String>,
    pub source_generation: String,
    pub revision: u64,
}

pub struct RefreshJob {
    pub session_id: String,
    pub domain: String,
    pub backend_id: String,
    pub adapter: Arc<dyn Adapter>,
    pub adapter_context: AdapterContext,
    pub source_generation: String,
    pub previous_keys: HashSet<(String, String)>,
    pub health_before: Health,
    pub started_at: u64,
    /// Health from `Adapter::probe`, sampled when the context has no trusted
    /// current snapshot; `None` keeps the read's own health.
    pub probe: Option<Health>,
    _io: IoGuard,
}

pub struct PreparedAction {
    pub request_id: String,
    pub backend_id: String,
    pub adapter: Arc<dyn Adapter>,
    pub adapter_context: AdapterContext,
    pub permit: Option<Permit>,
    pub record: ActionRecord,
}

#[allow(clippy::large_enum_variant)]
pub enum Prepared {
    Existing(ActionRecord),
    Dispatch(PreparedAction),
}

impl std::fmt::Debug for PreparedAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedAction")
            .field("request_id", &self.request_id)
            .field("backend_id", &self.backend_id)
            .finish()
    }
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Prepared::Existing(record) => f.debug_tuple("Existing").field(record).finish(),
            Prepared::Dispatch(prepared) => f.debug_tuple("Dispatch").field(prepared).finish(),
        }
    }
}

pub struct ServiceCore {
    adapters: HashMap<String, Arc<dyn Adapter>>,
    authorization: Arc<dyn Authorization>,
    pub io: Arc<IoLimiter>,
    bundles: HashMap<String, ContextBundle>,
    pub now: f64,
    pub metrics: Metrics,
}

impl ServiceCore {
    pub fn new(adapters: HashMap<String, Arc<dyn Adapter>>) -> Self {
        Self::with_authorization(adapters, Arc::new(DenyAll))
    }

    /// Inject the ADR-004 permit source. The default closes every shared write.
    pub fn with_authorization(
        adapters: HashMap<String, Arc<dyn Adapter>>,
        authorization: Arc<dyn Authorization>,
    ) -> Self {
        Self::with_io(adapters, authorization, Arc::new(IoLimiter::new()))
    }

    pub fn with_io(
        adapters: HashMap<String, Arc<dyn Adapter>>,
        authorization: Arc<dyn Authorization>,
        io: Arc<IoLimiter>,
    ) -> Self {
        Self {
            adapters,
            authorization,
            io,
            bundles: HashMap::new(),
            now: 0.0,
            metrics: Metrics::default(),
        }
    }

    pub fn adapters(&self) -> &HashMap<String, Arc<dyn Adapter>> {
        &self.adapters
    }

    pub fn session_ids(&self) -> Vec<String> {
        self.bundles.keys().cloned().collect()
    }

    /// Sessions with at least one live consumer. Idle contexts get no backend
    /// reads at all between grace expiry and the next connection.
    pub fn refreshable_session_ids(&self) -> Vec<String> {
        self.bundles
            .iter()
            .filter(|(_, bundle)| !bundle.context.consumers.is_empty())
            .map(|(session_id, _)| session_id.clone())
            .collect()
    }

    /// One background iteration: advance lifecycle timers and return exactly
    /// the sessions an active consumer still holds.
    pub fn collect_refresh_sessions(&mut self, now: f64) -> Vec<String> {
        self.tick(now);
        self.refreshable_session_ids()
    }

    // -- contexts ---------------------------------------------------------

    pub fn bundle_for(&mut self, caller: &Caller) -> &mut ContextBundle {
        let adapters = self.adapters.clone();
        self.bundles
            .entry(caller.session_id.clone())
            .or_insert_with(|| {
                let context =
                    LoginContext::new(&caller.session_id, caller.uid, caller.seat.clone());
                let login_id = context.login_id();
                let generation = context.login_generation.clone();
                let mut projections = HashMap::new();
                let mut backends = HashMap::new();
                for (domain, adapter) in adapters.iter() {
                    projections.insert(
                        domain.clone(),
                        Projection::new(
                            domain.clone(),
                            login_id.clone(),
                            generation.clone(),
                            new_generation(),
                        ),
                    );
                    backends.insert(
                        domain.clone(),
                        BackendState {
                            domain: domain.clone(),
                            adapter: adapter.clone(),
                            health: Health::Connecting,
                            last_snapshot_at: None,
                            capability_off_reason: None,
                            missing_interfaces: Vec::new(),
                            version_probe: String::new(),
                        },
                    );
                }
                ContextBundle {
                    context,
                    projections,
                    actions: ActionService::new(),
                    fanout: Fanout::default(),
                    backends,
                    idle_since: None,
                    refreshed: false,
                }
            })
    }

    pub fn drop_context(&mut self, session_id: &str) {
        self.bundles.remove(session_id);
    }

    pub fn bundle(&self, session_id: &str) -> Option<&ContextBundle> {
        self.bundles.get(session_id)
    }

    // -- consumers --------------------------------------------------------

    pub fn attach_consumer(&mut self, caller: &Caller, bus_name: &str) -> Result<(), ServiceError> {
        let bundle = self.bundle_for(caller);
        let key = format!("{}:{}", caller.pid, caller.start_time);
        if let Some(handle) = bundle.context.consumers.get_mut(&key) {
            handle.bus_names.insert(bus_name.to_string());
            bundle.idle_since = None;
            return Ok(());
        }
        if bundle.context.consumers.len() >= MAX_CONSUMERS_PER_CONTEXT {
            return Err(ServiceError::with_fields(
                "busy",
                Some("consumer_limit"),
                "luwe.services.error.consumer_limit",
                serde_json::json!({"limit": MAX_CONSUMERS_PER_CONTEXT}),
            ));
        }
        bundle.context.consumers.insert(
            key,
            ConsumerHandle {
                pid: caller.pid,
                start_time: caller.start_time,
                bus_names: HashSet::from([bus_name.to_string()]),
                subscriptions: 0,
            },
        );
        bundle.idle_since = None;
        Ok(())
    }

    fn consumer_by_bus<'a>(
        bundle: &'a ContextBundle,
        bus_name: &str,
    ) -> Option<&'a ConsumerHandle> {
        bundle
            .context
            .consumers
            .values()
            .find(|handle| handle.bus_names.contains(bus_name))
    }

    /// Release one bus name; a process keeps its slot while another name lives.
    pub fn release_bus_name(&mut self, bus_name: &str) {
        let mut emptied: Vec<(String, String)> = Vec::new();
        for (session_id, bundle) in self.bundles.iter_mut() {
            let key = bundle
                .context
                .consumers
                .iter()
                .find(|(_, handle)| handle.bus_names.contains(bus_name))
                .map(|(key, _)| key.clone());
            let Some(key) = key else { continue };
            if let Some(handle) = bundle.context.consumers.get_mut(&key) {
                handle.bus_names.remove(bus_name);
                if handle.bus_names.is_empty() {
                    emptied.push((session_id.clone(), key));
                }
            }
        }
        for (session_id, key) in emptied {
            self.remove_consumer(&session_id, &key);
        }
    }

    pub fn release_consumer(&mut self, session_id: &str, bus_name: &str) {
        let key = self.bundles.get(session_id).and_then(|bundle| {
            bundle
                .context
                .consumers
                .iter()
                .find(|(_, handle)| handle.bus_names.contains(bus_name))
                .map(|(key, _)| key.clone())
        });
        if let Some(key) = key {
            self.remove_consumer(session_id, &key);
        }
    }

    fn remove_consumer(&mut self, session_id: &str, key: &str) {
        let Some(bundle) = self.bundles.get_mut(session_id) else {
            return;
        };
        bundle.context.consumers.remove(key);
        for id in bundle.fanout.ids_for(key) {
            bundle.fanout.unsubscribe(id);
        }
        if bundle.context.consumers.is_empty() {
            bundle.idle_since = Some(self.now);
        }
    }

    pub fn release_subscription(&mut self, session_id: &str, consumer_key: &str) {
        if let Some(bundle) = self.bundles.get_mut(session_id) {
            for handle in bundle.context.consumers.values_mut() {
                if handle.key() == consumer_key {
                    handle.subscriptions = handle.subscriptions.saturating_sub(1);
                    return;
                }
            }
        }
    }

    // -- reads ------------------------------------------------------------

    pub fn snapshot_for(
        &mut self,
        session_id: &str,
        domain: &str,
    ) -> Result<Snapshot, ServiceError> {
        let Some(bundle) = self.bundles.get_mut(session_id) else {
            return Err(ServiceError::new(
                "unauthenticated",
                None,
                "luwe.services.error.no_login_context",
            ));
        };
        let Some(projection) = bundle.projections.get_mut(domain) else {
            return Err(ServiceError::with_fields(
                "unsupported",
                None,
                "luwe.services.error.unknown_domain",
                serde_json::json!({"domain": domain}),
            ));
        };
        Ok(projection.snapshot())
    }

    // -- refresh ----------------------------------------------------------

    /// Reserve one I/O slot and capture the projection version to commit
    /// against. No free slot is an immediate `busy`, never a queued wait.
    pub async fn begin_refresh(
        &mut self,
        session_id: &str,
        domain: &str,
    ) -> Result<Option<RefreshJob>, ServiceError> {
        let Some(bundle) = self.bundles.get(session_id) else {
            return Ok(None);
        };
        let Some(backend) = bundle.backends.get(domain) else {
            return Ok(None);
        };
        let Some(projection) = bundle.projections.get(domain) else {
            return Ok(None);
        };
        let previous_keys: HashSet<(String, String)> =
            projection.resources.keys().cloned().collect();
        let adapter = backend.adapter.clone();
        let backend_id = adapter.backend_id().to_string();
        let Some(io) = self.io.try_begin(&backend_id).await else {
            return Err(ServiceError::with_fields(
                "busy",
                Some("io_slot"),
                "luwe.services.error.busy",
                serde_json::json!({"limit": IO_SLOTS}),
            ));
        };
        Ok(Some(RefreshJob {
            session_id: session_id.to_string(),
            domain: domain.to_string(),
            backend_id,
            adapter,
            adapter_context: AdapterContext {
                session_id: bundle.context.session_id.clone(),
                uid: bundle.context.uid,
                login_id: bundle.login_id(),
            },
            source_generation: projection.source_generation.clone(),
            previous_keys,
            health_before: backend.health,
            started_at: monotonic_ns(),
            probe: None,
            _io: io,
        }))
    }

    pub fn commit_refresh(
        &mut self,
        job: RefreshJob,
        result: Result<Observation, AdapterError>,
    ) -> Vec<Outbound> {
        let observed_at = monotonic_ns();
        let Some(bundle) = self.bundles.get_mut(&job.session_id) else {
            return Vec::new();
        };
        let Some(projection) = bundle.projections.get_mut(&job.domain) else {
            return Vec::new();
        };
        if projection.source_generation != job.source_generation {
            return Vec::new();
        }
        let authorization_open = self.authorization.can_authorize(&job.backend_id);
        let delta: Option<Delta>;
        let missing_interfaces: Vec<String>;
        let mut version_probe = String::new();
        let capability_reason: Option<String>;
        let mut generation_changed = false;
        let result = match job.probe {
            Some(Health::Online) | None => result,
            // Keep the missing-interface names the adapter already read:
            // diagnostics must still name them when the probe disagrees.
            Some(Health::Incompatible) => match result {
                Ok(observation) => Err(AdapterError::Incompatible(observation.missing_interfaces)),
                Err(error) => Err(error),
            },
            Some(_) => Err(AdapterError::Unavailable),
        };
        match result {
            Ok(observation) => {
                generation_changed =
                    projection.revision == 0 || job.health_before != Health::Online;
                if generation_changed {
                    projection.begin_source(&new_generation(), Health::Online);
                }
                let capabilities = gated_capabilities(
                    &job.domain,
                    &observation.capabilities,
                    Health::Online,
                    authorization_open,
                );
                for (key, value) in &capabilities {
                    if !is_write_capability(&job.domain, key) {
                        continue;
                    }
                    if value.as_bool().unwrap_or(false) {
                        projection.capability_reasons.remove(key);
                    } else if !projection.capability_reasons.contains_key(key) {
                        let reason = if is_service_owned_capability(&job.domain, key)
                            || authorization_open
                        {
                            "backend_closed"
                        } else {
                            "authorization_unavailable"
                        };
                        projection
                            .capability_reasons
                            .insert(key.clone(), reason.to_string());
                    }
                }
                let new_keys: HashSet<(String, String)> = observation
                    .resources
                    .iter()
                    .map(|resource| (resource.kind.clone(), resource.id.clone()))
                    .collect();
                let removed: Vec<(String, String)> = if generation_changed {
                    // A new source generation is a full reload; carrying old
                    // removals into revision 1 would mix generations.
                    Vec::new()
                } else {
                    job.previous_keys.difference(&new_keys).cloned().collect()
                };
                delta = projection.commit(
                    observation.resources,
                    removed,
                    Some(capabilities),
                    Some(Health::Online),
                    observed_at,
                );
                missing_interfaces = observation.missing_interfaces;
                version_probe = observation.version_probe;
                capability_reason = closed_write_reason(projection);
            }
            Err(error) => {
                let (next_health, missing) = match error {
                    AdapterError::Incompatible(missing) => (Health::Incompatible, missing),
                    AdapterError::Unavailable => (
                        if projection.revision > 0 {
                            Health::Stale
                        } else {
                            Health::Offline
                        },
                        Vec::new(),
                    ),
                    AdapterError::Other(_message) => {
                        // Backend prose may carry account, network or resource
                        // names; diagnostics only get a stable probe value.
                        version_probe = "adapter_error".to_string();
                        (
                            if projection.revision > 0 {
                                Health::Stale
                            } else {
                                Health::Offline
                            },
                            Vec::new(),
                        )
                    }
                };
                capability_reason = Some(next_health.as_str().to_string());
                projection.close_write_capabilities(next_health.as_str());
                let closed = projection.capabilities.clone();
                delta = projection.commit(
                    Vec::new(),
                    Vec::new(),
                    Some(closed),
                    Some(next_health),
                    observed_at,
                );
                missing_interfaces = missing;
            }
        }
        let health_now = projection.health;
        let source_generation = projection.source_generation.clone();
        if let Some(state) = bundle.backends.get_mut(&job.domain) {
            state.health = health_now;
            state.missing_interfaces = missing_interfaces;
            if !version_probe.is_empty() {
                state.version_probe = version_probe;
            }
            if health_now == Health::Online {
                state.last_snapshot_at = Some(observed_at);
            }
            state.capability_off_reason = capability_reason;
        }
        for id in job.adapter.take_cancelled_requests() {
            if let Some(bundle) = self.bundles.get_mut(&job.session_id) {
                bundle.actions.ledger.cancel_request(
                    &id,
                    "user_cancelled",
                    monotonic_ns() as f64 / 1e9,
                );
            }
        }
        let latency_ms = (observed_at.saturating_sub(job.started_at)) as f64 / 1_000_000.0;
        self.metrics
            .snapshot_latency_ms
            .insert(job.backend_id.clone(), latency_ms);
        log_backend(&job.backend_id, health_now);
        let mut outbound = Vec::new();
        if generation_changed {
            outbound.extend(self.resync_stale_subscriptions(
                &job.session_id,
                &job.domain,
                &job.backend_id,
            ));
        }
        let Some(delta) = delta else {
            return outbound;
        };
        outbound.extend(self.fanout_delta(
            &job.session_id,
            &job.domain,
            &job.backend_id,
            &source_generation,
            delta,
        ));
        outbound
    }

    fn fanout_delta(
        &mut self,
        session_id: &str,
        domain: &str,
        backend_id: &str,
        source_generation: &str,
        delta: Delta,
    ) -> Vec<Outbound> {
        let Some(bundle) = self.bundles.get_mut(session_id) else {
            return Vec::new();
        };
        let touched = bundle.fanout.publish(&delta);
        let mut outbound = Vec::new();
        for id in touched {
            let Some(sub) = bundle.fanout.subscriptions.get_mut(&id) else {
                continue;
            };
            match sub.drain() {
                Ok(deltas) if !deltas.is_empty() => outbound.push(Outbound::Deltas {
                    bus_name: sub.bus_name.clone(),
                    domain: sub.domain.clone(),
                    backend_id: sub.backend_id.clone(),
                    source_generation: sub.source_generation.clone(),
                    deltas,
                }),
                Ok(_) => {}
                Err(error) => {
                    let detail = crate::actions::reason_detail(&error).unwrap_or_default();
                    *self
                        .metrics
                        .resyncs
                        .entry((backend_id.to_string(), detail.clone()))
                        .or_insert(0) += 1;
                    outbound.push(Outbound::Resync {
                        bus_name: sub.bus_name.clone(),
                        domain: sub.domain.clone(),
                        backend_id: sub.backend_id.clone(),
                        source_generation: sub.source_generation.clone(),
                        reason_code: error.code().to_string(),
                        reason_detail: detail,
                    });
                }
            }
        }
        if !outbound.is_empty() {
            eprintln!(
                "luwe-services domain={domain} outbound_signals={}",
                outbound.len()
            );
        }
        let _ = source_generation;
        outbound
    }

    /// Drop subscriptions whose source generation just changed. They cannot
    /// continue on a new generation; each owner receives `source_changed`.
    fn resync_stale_subscriptions(
        &mut self,
        session_id: &str,
        domain: &str,
        backend_id: &str,
    ) -> Vec<Outbound> {
        let Some(bundle) = self.bundles.get_mut(session_id) else {
            return Vec::new();
        };
        let stale: Vec<(u64, String, String, String, String)> = bundle
            .fanout
            .subscriptions
            .iter()
            .filter(|(_, sub)| sub.domain == domain && sub.backend_id == backend_id)
            .map(|(id, sub)| {
                (
                    *id,
                    sub.consumer_id.clone(),
                    sub.bus_name.clone(),
                    sub.domain.clone(),
                    sub.source_generation.clone(),
                )
            })
            .collect();
        let mut outbound = Vec::new();
        for (id, consumer_id, bus_name, sub_domain, source_generation) in stale {
            bundle.fanout.unsubscribe(id);
            if let Some(handle) = bundle.context.consumers.get_mut(&consumer_id) {
                handle.subscriptions = handle.subscriptions.saturating_sub(1);
            }
            *self
                .metrics
                .resyncs
                .entry((backend_id.to_string(), "source_changed".to_string()))
                .or_insert(0) += 1;
            outbound.push(Outbound::Resync {
                bus_name,
                domain: sub_domain,
                backend_id: backend_id.to_string(),
                source_generation,
                reason_code: "resync_required".to_string(),
                reason_detail: "source_changed".to_string(),
            });
        }
        outbound
    }

    pub async fn refresh_domain(
        &mut self,
        session_id: &str,
        domain: &str,
    ) -> Result<Vec<Outbound>, ServiceError> {
        let Some(mut job) = self.begin_refresh(session_id, domain).await? else {
            return Ok(Vec::new());
        };
        job.probe = Some(job.adapter.probe().await);
        let result = job.adapter.read(&job.adapter_context).await;
        Ok(self.commit_refresh(job, result))
    }

    pub async fn refresh_all(&mut self, session_id: &str) -> Result<Vec<Outbound>, ServiceError> {
        let mut outbound = Vec::new();
        for domain in crate::protocol::domains() {
            outbound.extend(self.refresh_domain(session_id, domain).await?);
        }
        self.mark_refreshed(session_id);
        Ok(outbound)
    }

    pub fn mark_refreshed(&mut self, session_id: &str) {
        if let Some(bundle) = self.bundles.get_mut(session_id) {
            bundle.refreshed = true;
        }
    }

    // -- subscriptions ----------------------------------------------------

    pub fn subscribe(
        &mut self,
        session_id: &str,
        bus_name: &str,
        domain: &str,
        cursor_token: &str,
    ) -> Result<(u64, BTreeMap<String, String>), ServiceError> {
        let Some(bundle) = self.bundles.get_mut(session_id) else {
            return Err(ServiceError::new(
                "unauthenticated",
                None,
                "luwe.services.error.no_login_context",
            ));
        };
        let Some(projection) = bundle.projections.get(domain) else {
            return Err(ServiceError::with_fields(
                "unsupported",
                None,
                "luwe.services.error.unknown_domain",
                serde_json::json!({"domain": domain}),
            ));
        };
        let consumer_key = Self::consumer_by_bus(bundle, bus_name)
            .map(|handle| handle.key())
            .ok_or_else(|| {
                ServiceError::new(
                    "unauthenticated",
                    None,
                    "luwe.services.error.no_login_context",
                )
            })?;
        if bundle.fanout.count_for(&consumer_key) >= MAX_SUBSCRIPTIONS_PER_CONSUMER {
            return Err(ServiceError::with_fields(
                "busy",
                Some("subscription_limit"),
                "luwe.services.error.subscription_limit",
                serde_json::json!({"limit": MAX_SUBSCRIPTIONS_PER_CONSUMER}),
            ));
        }
        let cursor = Cursor::decode(cursor_token).ok_or_else(|| resync("invalid_field"))?;
        if !projection.cursor_matches(&cursor) {
            let detail = crate::projection::cursor_gap_detail(projection, &cursor);
            *self
                .metrics
                .resyncs
                .entry((projection.backend_id().to_string(), detail.to_string()))
                .or_insert(0) += 1;
            return Err(resync(detail));
        }
        let subscription = Subscription::new(
            consumer_key.clone(),
            domain.to_string(),
            projection.backend_id().to_string(),
            projection.login_generation.clone(),
            projection.source_generation.clone(),
            cursor.clone(),
            bus_name.to_string(),
        );
        let info = BTreeMap::from([
            ("domain".to_string(), domain.to_string()),
            (
                "backend_id".to_string(),
                projection.backend_id().to_string(),
            ),
            (
                "login_generation".to_string(),
                projection.login_generation.clone(),
            ),
            (
                "source_generation".to_string(),
                projection.source_generation.clone(),
            ),
            ("cursor".to_string(), cursor.encode()),
        ]);
        let id = bundle.fanout.subscribe(subscription);
        if let Some(handle) = bundle.context.consumers.get_mut(&consumer_key) {
            handle.subscriptions += 1;
        }
        Ok((id, info))
    }

    pub fn unsubscribe(&mut self, session_id: &str, id: u64) -> Option<Outbound> {
        let bundle = self.bundles.get_mut(session_id)?;
        let consumer = bundle
            .fanout
            .subscriptions
            .get(&id)
            .map(|sub| (sub.consumer_id.clone(), sub.bus_name.clone()));
        bundle.fanout.unsubscribe(id);
        let (key, bus_name) = consumer?;
        self.release_subscription(session_id, &key);
        Some(Outbound::Unsubscribed {
            bus_name,
            subscription_id: format!("{session_id}|{id}"),
        })
    }

    pub fn active_subscriptions(&self) -> usize {
        self.bundles
            .values()
            .map(|bundle| bundle.fanout.subscriptions.len())
            .sum()
    }

    /// Mark an action as actually handed to its adapter. Called only after the
    /// I/O slot is held and immediately before the adapter call.
    pub fn note_dispatch(&mut self, session_id: &str, request_id: &str) {
        if let Some(bundle) = self.bundles.get_mut(session_id) {
            bundle.actions.now = self.now;
            bundle.actions.ledger.note_dispatch(request_id, self.now);
        }
    }

    /// Answer an idempotent retry without refreshing any backend. The caller
    /// uses this before its refresh so a terminal record never turns `busy`.
    pub fn lookup_action(
        &self,
        session_id: &str,
        request: &ActionRequest,
    ) -> Result<Option<ActionRecord>, ServiceError> {
        let Some(bundle) = self.bundles.get(session_id) else {
            return Ok(None);
        };
        bundle
            .actions
            .ledger
            .lookup(request)
            .map(|record| record.cloned())
    }

    // -- actions ----------------------------------------------------------

    pub fn prepare_action(
        &mut self,
        session_id: &str,
        request: ActionRequest,
        caller: &Caller,
    ) -> Result<Prepared, ServiceError> {
        let Some(domain) = action_domain(&request.kind) else {
            return Err(ServiceError::with_fields(
                "unsupported",
                None,
                "luwe.services.error.unsupported_action",
                serde_json::json!({"action": request.kind}),
            ));
        };
        let authorization = self.authorization.clone();
        let now = self.now;
        let Some(bundle) = self.bundles.get_mut(session_id) else {
            return Err(ServiceError::new(
                "unauthenticated",
                None,
                "luwe.services.error.no_login_context",
            ));
        };
        // Idempotent retries are answered before health or capability gates:
        // an applied action stays applied even if its backend later goes away.
        match bundle.actions.ledger.lookup(&request) {
            Ok(Some(record)) => return Ok(Prepared::Existing(record.clone())),
            Ok(None) => {}
            Err(error) => return Err(error),
        }
        let Some(projection) = bundle.projections.get(domain).cloned() else {
            return Err(ServiceError::new(
                "unsupported",
                None,
                "luwe.services.error.unknown_domain",
            ));
        };
        let context = ActionContext {
            domain: domain.to_string(),
            backend_id: projection.backend_id().to_string(),
            login_id: projection.login_id.clone(),
            login_generation: projection.login_generation.clone(),
            source_generation: projection.source_generation.clone(),
            revision: projection.revision,
            observed_at: projection.observed_at,
            health: projection.health,
        };
        // Input, generation, target and revision validation precedes health and
        // capability gates so an offline backend cannot rewrite those codes.
        if let Err(error) = bundle.actions.validate(&request, &projection) {
            bundle.actions.now = now;
            let record = bundle.actions.ledger.reject(request, &context, &error, now);
            log_action(
                &context.backend_id,
                &record.request.request_id,
                &record.state,
                error.code(),
            );
            return Err(error);
        }
        let Some(backend) = bundle.backends.get(domain) else {
            return Err(ServiceError::new(
                "backend_unavailable",
                None,
                "luwe.services.error.backend_unavailable",
            ));
        };
        if let Err(error) = health_gate(projection.health) {
            bundle.actions.now = now;
            let record = bundle.actions.ledger.reject(request, &context, &error, now);
            log_action(
                &context.backend_id,
                &record.request.request_id,
                &record.state,
                error.code(),
            );
            return Err(error);
        }
        if let Some(capability) = capability_for_action(&request.kind) {
            let open = projection
                .capabilities
                .get(capability)
                .and_then(Json::as_bool)
                .unwrap_or(false);
            if !open {
                let error = ServiceError::new(
                    "authorization_unavailable",
                    None,
                    "luwe.services.error.capability_closed",
                );
                bundle.actions.now = now;
                let record = bundle.actions.ledger.reject(request, &context, &error, now);
                log_action(
                    &context.backend_id,
                    &record.request.request_id,
                    &record.state,
                    error.code(),
                );
                return Err(error);
            }
        }
        let authorization_ref: &dyn Authorization = authorization.as_ref();
        bundle.actions.now = now;
        match bundle
            .actions
            .begin(request, &projection, &context, caller, authorization_ref)?
        {
            ActionStart::Existing(record) => Ok(Prepared::Existing(record)),
            ActionStart::Dispatch { record, permit } => Ok(Prepared::Dispatch(PreparedAction {
                request_id: record.request.request_id.clone(),
                backend_id: context.backend_id.clone(),
                adapter: backend.adapter.clone(),
                adapter_context: AdapterContext {
                    session_id: bundle.context.session_id.clone(),
                    uid: bundle.context.uid,
                    login_id: bundle.login_id(),
                },
                permit,
                record,
            })),
        }
    }

    pub fn finish_action(
        &mut self,
        session_id: &str,
        prepared: &PreparedAction,
        outcome: DispatchOutcome,
    ) -> ActionRecord {
        let now = self.now;
        let Some(bundle) = self.bundles.get_mut(session_id) else {
            let mut record = prepared.record.clone();
            record.state = "unknown".into();
            record.reason_code = Some("unknown".into());
            record.reason_detail = Some("source_changed".into());
            return record;
        };
        bundle.actions.now = now;
        // A queued cancellation is the authoritative terminal for the original
        // pair. Apply it before the Pair result so a failed backend outcome
        // cannot win the race and lock out `user_cancelled`.
        for id in prepared.adapter.take_cancelled_requests() {
            bundle
                .actions
                .ledger
                .cancel_request(&id, "user_cancelled", now);
        }
        let record = bundle
            .actions
            .complete(&prepared.request_id, outcome, now)
            .unwrap_or_else(|| prepared.record.clone());
        let (outcome_label, reason) = match record.state.as_str() {
            "applied" => ("applied", "none".to_string()),
            "accepted" => ("accepted", "none".to_string()),
            "failed" => ("failed", record.reason_detail.clone().unwrap_or_default()),
            "rejected" => ("rejected", record.reason_code.clone().unwrap_or_default()),
            other => (other, "none".to_string()),
        };
        *self
            .metrics
            .actions
            .entry((
                prepared.backend_id.clone(),
                outcome_label.to_string(),
                reason,
            ))
            .or_insert(0) += 1;
        log_action(
            &prepared.backend_id,
            &prepared.request_id,
            &record.state,
            record.reason_code.as_deref().unwrap_or("none"),
        );
        record
    }

    pub async fn submit_action(
        &mut self,
        session_id: &str,
        request: ActionRequest,
        caller: &Caller,
    ) -> Result<ActionRecord, ServiceError> {
        let prepared = match self.prepare_action(session_id, request, caller)? {
            Prepared::Existing(record) => return Ok(record),
            Prepared::Dispatch(prepared) => prepared,
        };
        let Some(_guard) = self.io.try_begin(&prepared.backend_id).await else {
            return Ok(self.finish_action(
                session_id,
                &prepared,
                DispatchOutcome::Rejected {
                    code: "busy".into(),
                    detail: Some("io_slot".into()),
                },
            ));
        };
        {
            let Some(bundle) = self.bundles.get_mut(session_id) else {
                return Ok(self.finish_action(
                    session_id,
                    &prepared,
                    DispatchOutcome::Failed {
                        detail: Some("source_changed".into()),
                    },
                ));
            };
            bundle.actions.now = self.now;
            bundle
                .actions
                .ledger
                .note_dispatch(&prepared.request_id, self.now);
        }
        let result = match tokio::time::timeout(
            ACCEPT_TIMEOUT,
            prepared.adapter.execute(
                &prepared.adapter_context,
                &prepared.record.request,
                prepared.permit.as_ref(),
            ),
        )
        .await
        {
            Ok(result) => outcome_from_result(&result),
            Err(_) => DispatchOutcome::Failed {
                detail: Some("backend_timeout".into()),
            },
        };
        Ok(self.finish_action(session_id, &prepared, result))
    }

    // -- lifecycle --------------------------------------------------------

    pub fn tick(&mut self, now: f64) {
        self.now = now;
        let mut cleared = Vec::new();
        for (session_id, bundle) in self.bundles.iter_mut() {
            bundle.actions.now = now;
            bundle.actions.ledger.advance_clock(now);
            bundle.actions.ledger.prune(now);
            if bundle.context.consumers.is_empty() {
                match bundle.idle_since {
                    None => bundle.idle_since = Some(now),
                    Some(since) if now - since >= CONSUMER_GRACE_S => {
                        cleared.push(session_id.clone())
                    }
                    Some(_) => {}
                }
            } else {
                bundle.idle_since = None;
            }
        }
        for session_id in cleared {
            if let Some(bundle) = self.bundles.get_mut(&session_id) {
                for projection in bundle.projections.values_mut() {
                    projection.begin_source(&new_generation(), Health::Offline);
                }
                for state in bundle.backends.values_mut() {
                    state.health = Health::Offline;
                    state.capability_off_reason = Some("idle".into());
                }
                bundle.fanout.clear();
                bundle.refreshed = false;
                bundle.idle_since = None;
                eprintln!(
                    "luwe-services session={} state=idle_cleared",
                    digest_hex(&session_id)
                );
            }
        }
    }

    pub fn shutdown(&mut self) {
        let now = self.now;
        for bundle in self.bundles.values_mut() {
            bundle.actions.ledger.cancel_unsubmitted(now);
            bundle
                .actions
                .ledger
                .orphan_dispatched("source_changed", now);
            bundle.fanout.clear();
        }
    }

    // -- diagnostics ------------------------------------------------------

    pub fn diagnostics(&self, session_id: &str) -> Vec<BackendDiagnostic> {
        let Some(bundle) = self.bundles.get(session_id) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (domain, state) in &bundle.backends {
            let projection = bundle.projections.get(domain);
            out.push(BackendDiagnostic {
                backend_id: state.adapter.backend_id().to_string(),
                domain: domain.clone(),
                state: state.health.as_str().to_string(),
                missing_interfaces: state.missing_interfaces.clone(),
                version_probe: state.version_probe.clone(),
                last_snapshot_at: state.last_snapshot_at,
                capability_off_reason: state.capability_off_reason.clone(),
                source_generation: projection
                    .map(|p| p.source_generation.clone())
                    .unwrap_or_default(),
                revision: projection.map(|p| p.revision).unwrap_or(0),
            });
        }
        out
    }

    pub fn metrics(&self) -> Vec<Metric> {
        let mut out = Vec::new();
        let mut states: BTreeMap<String, String> = BTreeMap::new();
        for bundle in self.bundles.values() {
            for state in bundle.backends.values() {
                let entry = states
                    .entry(state.adapter.backend_id().to_string())
                    .or_insert_with(|| state.health.as_str().to_string());
                if severity(state.health) > severity_str(entry) {
                    *entry = state.health.as_str().to_string();
                }
            }
        }
        for (backend, state) in states {
            out.push(Metric {
                name: "backend_state".into(),
                labels: BTreeMap::from([
                    ("backend".to_string(), backend),
                    ("state".to_string(), state),
                ]),
                value: 1.0,
            });
        }
        for (backend, latency) in &self.metrics.snapshot_latency_ms {
            out.push(Metric {
                name: "snapshot_latency_ms".into(),
                labels: BTreeMap::from([("backend".to_string(), backend.clone())]),
                value: *latency,
            });
        }
        for ((backend, outcome, reason), count) in &self.metrics.actions {
            out.push(Metric {
                name: "action_total".into(),
                labels: BTreeMap::from([
                    ("backend".to_string(), backend.clone()),
                    ("outcome".to_string(), outcome.clone()),
                    ("reason".to_string(), reason.clone()),
                ]),
                value: *count as f64,
            });
        }
        for ((backend, reason), count) in &self.metrics.resyncs {
            out.push(Metric {
                name: "resync_total".into(),
                labels: BTreeMap::from([
                    ("backend".to_string(), backend.clone()),
                    ("reason".to_string(), reason.clone()),
                ]),
                value: *count as f64,
            });
        }
        out.push(Metric {
            name: "active_subscriptions".into(),
            labels: BTreeMap::new(),
            value: self.active_subscriptions() as f64,
        });
        out
    }

    pub fn render_metrics(&self) -> Vec<String> {
        self.metrics().iter().map(Metric::render).collect()
    }
}

fn severity(health: Health) -> u8 {
    match health {
        Health::Online => 0,
        Health::Connecting => 1,
        Health::Stale => 2,
        Health::Offline => 3,
        Health::Incompatible => 4,
    }
}

fn severity_str(state: &str) -> u8 {
    match state {
        "online" => 0,
        "connecting" => 1,
        "stale" => 2,
        "offline" => 3,
        _ => 4,
    }
}

/// Stable reason a healthy backend still keeps some write capability closed.
fn closed_write_reason(projection: &Projection) -> Option<String> {
    projection
        .capabilities
        .iter()
        .filter(|(key, value)| {
            is_write_capability(&projection.domain, key) && !value.as_bool().unwrap_or(false)
        })
        .find_map(|(key, _)| projection.capability_reasons.get(key).cloned())
}

fn gated_capabilities(
    domain: &str,
    capabilities: &BTreeMap<String, Json>,
    health: Health,
    authorization_open: bool,
) -> BTreeMap<String, Json> {
    let mut out = BTreeMap::new();
    for (key, value) in capabilities {
        let write = is_write_capability(domain, key);
        if !write {
            out.insert(key.clone(), value.clone());
            continue;
        }
        let open = health == Health::Online
            && (is_service_owned_capability(domain, key) || authorization_open);
        out.insert(
            key.clone(),
            Json::Bool(open && value.as_bool().unwrap_or(false)),
        );
    }
    out
}

fn log_backend(backend: &str, health: Health) {
    eprintln!("luwe-services backend={backend} state={}", health.as_str());
}

fn log_action(backend: &str, request_id: &str, state: &str, reason: &str) {
    eprintln!(
        "luwe-services backend={backend} action={} state={state} reason={reason}",
        digest_hex(request_id)
    );
}

/// C-97: the only places allowed to echo a snapshot/delta size limit.
pub fn snapshot_too_large(map: &crate::protocol::ValueMap) -> bool {
    crate::model::encoded_len(map) > SNAPSHOT_LIMIT_BYTES
}

pub fn action_domain_of(kind: &str) -> Option<&'static str> {
    action_domain(kind)
}

/// Keep the compiler honest about unused helpers in tests.
pub fn dead_code_marker() -> usize {
    IO_SLOTS + MAX_CONSUMERS_PER_CONTEXT + BTreeSet::<u8>::new().len()
}
