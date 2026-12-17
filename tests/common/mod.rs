#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use luwe_services::actions::{ActionRequest, Permit, TargetRef};
use luwe_services::actions_service::{Authorization, DispatchOutcome};
use luwe_services::adapters::{Adapter, AdapterContext, AdapterError, DispatchResult, Observation};
pub use luwe_services::identity::Caller;
use luwe_services::model::Resource;
use luwe_services::protocol::{action_domain, backend_for_domain, Health, Scope, ServiceError};
use zbus::zvariant::{OwnedValue, Value};

#[derive(Default)]
pub struct FakeAdapter {
    pub domain: &'static str,
    pub backend_id: &'static str,
    pub probe: Mutex<Option<Health>>,
    pub read: Mutex<Option<Result<Observation, FakeError>>>,
    pub execute_result: Mutex<Option<DispatchResult>>,
    pub executes: AtomicUsize,
    pub reads: AtomicUsize,
    pub permits_seen: AtomicUsize,
    pub cancelled: Mutex<Vec<String>>,
    pub cancel_own_request: AtomicBool,
}

#[derive(Debug, Clone)]
pub enum FakeError {
    Incompatible(Vec<String>),
    Unavailable,
    Other(String),
}

impl FakeAdapter {
    pub fn new(domain: &'static str, backend_id: &'static str) -> Arc<Self> {
        Arc::new(Self {
            domain,
            backend_id,
            ..Default::default()
        })
    }

    pub fn online(self: &Arc<Self>, resources: Vec<Resource>) -> Arc<Self> {
        *self.probe.lock().unwrap() = Some(Health::Online);
        *self.read.lock().unwrap() = Some(Ok(Observation {
            resources,
            capabilities: BTreeMap::new(),
            evidence: "fixture".into(),
            missing_interfaces: Vec::new(),
            version_probe: "fixture".into(),
        }));
        self.clone()
    }

    pub fn with_capabilities(
        self: &Arc<Self>,
        capabilities: BTreeMap<String, serde_json::Value>,
    ) -> Arc<Self> {
        if let Some(Ok(observation)) = self.read.lock().unwrap().as_mut() {
            observation.capabilities = capabilities;
        }
        self.clone()
    }

    pub fn set_read(self: &Arc<Self>, result: Result<Observation, FakeError>) {
        *self.read.lock().unwrap() = Some(result);
    }

    pub fn set_probe(self: &Arc<Self>, health: Health) {
        *self.probe.lock().unwrap() = Some(health);
    }

    pub fn accept(self: &Arc<Self>, evidence: &str) {
        *self.execute_result.lock().unwrap() = Some(DispatchResult {
            accepted: true,
            evidence: evidence.into(),
            failure: None,
        });
    }

    pub fn refuse(self: &Arc<Self>, failure: &str) {
        *self.execute_result.lock().unwrap() = Some(DispatchResult {
            accepted: false,
            evidence: String::new(),
            failure: Some(failure.into()),
        });
    }

    pub fn execute_count(&self) -> usize {
        self.executes.load(Ordering::SeqCst)
    }

    pub fn permits_seen(&self) -> usize {
        self.permits_seen.load(Ordering::SeqCst)
    }

    pub fn read_count(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    pub fn queue_cancelled(&self, request_id: &str) {
        self.cancelled.lock().unwrap().push(request_id.to_string());
    }

    pub fn cancel_own_request_on_execute(self: &Arc<Self>) {
        self.cancel_own_request.store(true, Ordering::SeqCst);
    }
}

#[async_trait]
impl Adapter for FakeAdapter {
    fn domain(&self) -> &'static str {
        self.domain
    }

    fn backend_id(&self) -> &'static str {
        self.backend_id
    }

    async fn probe(&self) -> Health {
        self.probe.lock().unwrap().unwrap_or(Health::Offline)
    }

    async fn read(&self, _context: &AdapterContext) -> Result<Observation, AdapterError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        match self.read.lock().unwrap().clone() {
            Some(Ok(observation)) => Ok(observation),
            Some(Err(FakeError::Incompatible(missing))) => Err(AdapterError::Incompatible(missing)),
            Some(Err(FakeError::Unavailable)) => Err(AdapterError::Unavailable),
            Some(Err(FakeError::Other(message))) => Err(AdapterError::Other(message)),
            None => Err(AdapterError::Unavailable),
        }
    }

    async fn execute(
        &self,
        _context: &AdapterContext,
        _request: &ActionRequest,
        permit: Option<&Permit>,
    ) -> DispatchResult {
        self.executes.fetch_add(1, Ordering::SeqCst);
        if permit.is_some() {
            self.permits_seen.fetch_add(1, Ordering::SeqCst);
        }
        if self.cancel_own_request.load(Ordering::SeqCst) {
            self.queue_cancelled(&_request.request_id);
        }
        self.execute_result
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("authorization_unavailable".into()),
            })
    }

    fn take_cancelled_requests(&self) -> Vec<String> {
        std::mem::take(&mut *self.cancelled.lock().unwrap())
    }
}

/// Test permit source: only backends listed here can issue a bound permit.
#[derive(Default)]
pub struct TestAuthorization {
    pub proven: Vec<&'static str>,
}

impl TestAuthorization {
    pub fn new(proven: &[&'static str]) -> Self {
        Self {
            proven: proven.to_vec(),
        }
    }
}

impl Authorization for TestAuthorization {
    fn authorize(&self, caller: &Caller, request: &ActionRequest) -> Result<Permit, ServiceError> {
        let backend = action_domain(&request.kind)
            .and_then(backend_for_domain)
            .unwrap_or("unknown");
        if !self.proven.contains(&backend) {
            return Err(ServiceError::new(
                "authorization_unavailable",
                None,
                "luwe.services.error.subject_binding_unproven",
            ));
        }
        Ok(Permit {
            token: format!("permit:{}:{}", caller.pid, request.request_id),
            backend_id: backend.to_string(),
            request_id: request.request_id.clone(),
            subject: format!("{}:{}", caller.pid, caller.session_id),
            login_id: request.login_id.clone(),
            login_generation: request.login_generation.clone(),
            target: request
                .targets
                .first()
                .map(|t| format!("{}:{}", t.kind, t.id))
                .unwrap_or_default(),
        })
    }

    fn can_authorize(&self, backend_id: &str) -> bool {
        self.proven.contains(&backend_id)
    }
}

pub fn registry(adapters: Vec<Arc<FakeAdapter>>) -> HashMap<String, Arc<dyn Adapter>> {
    adapters
        .into_iter()
        .map(|adapter| (adapter.domain.to_string(), adapter as Arc<dyn Adapter>))
        .collect()
}

pub fn caller(session: &str, pid: u32, start_time: u64) -> Caller {
    Caller {
        pid,
        uid: 1000,
        session_id: session.into(),
        seat: None,
        start_time,
    }
}

pub fn resource(id: &str, kind: &str, scope: Scope) -> Resource {
    Resource::new(id, format!("{id}-1"), kind, scope, BTreeMap::new())
}

pub fn node(id: &str, is_stream: bool, scope: Scope) -> Resource {
    let mut fields = BTreeMap::new();
    fields.insert("is_stream".into(), serde_json::json!(is_stream));
    fields.insert("direction".into(), serde_json::json!("output"));
    fields.insert("volume_percent".into(), serde_json::json!(40));
    fields.insert("mute".into(), serde_json::json!(false));
    fields.insert("write_capable".into(), serde_json::json!(is_stream));
    Resource::new(id, format!("{id}-1"), "node", scope, fields)
}

#[allow(clippy::too_many_arguments)]
pub fn action_request(
    request_id: &str,
    kind: &str,
    purpose: &str,
    scope: Scope,
    login_generation: &str,
    source_generation: &str,
    revision: u64,
    targets: Vec<(&str, &str, &str)>,
    values: BTreeMap<String, serde_json::Value>,
) -> ActionRequest {
    ActionRequest {
        request_id: request_id.to_string(),
        kind: kind.into(),
        purpose: purpose.into(),
        scope,
        login_id: "s1.g".into(),
        login_generation: login_generation.into(),
        source_generation: source_generation.into(),
        expected_revision: revision,
        targets: targets
            .into_iter()
            .map(|(kind, id, generation)| TargetRef {
                kind: kind.into(),
                id: id.into(),
                generation: generation.into(),
            })
            .collect(),
        values,
    }
}

pub fn outcome_applied(evidence: &str) -> DispatchOutcome {
    DispatchOutcome::Accepted {
        evidence: evidence.into(),
    }
}

pub fn owned(value: Value<'static>) -> OwnedValue {
    OwnedValue::try_from(value).unwrap()
}

pub fn props(pairs: &[(&str, Value<'static>)]) -> HashMap<String, OwnedValue> {
    pairs
        .iter()
        .map(|(key, value)| (key.to_string(), owned(value.clone())))
        .collect()
}
