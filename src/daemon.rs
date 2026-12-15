//! D-Bus surface: bootstrap negotiation and the version-1 endpoint (C-94).

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use futures_util::StreamExt;
use serde_json::json;
use tokio::sync::Mutex;
use zbus::message::Header;
use zbus::zvariant::{OwnedValue, Value};
use zbus::{interface, Connection};

use crate::actions::{ActionRequest, TargetRef};
use crate::actions_service::DispatchOutcome;
use crate::adapters::bus::{map_bool, map_text, map_unsigned, system_connection, text, unsigned};
use crate::adapters::registry;
use crate::identity::Caller;
use crate::model::{delta_map, snapshot_map};
use crate::protocol::{Health, ServiceError, ValueMap};
use crate::service::{
    snapshot_too_large, Outbound, Prepared, ServiceCore, ACCEPT_TIMEOUT, IO_SLOTS,
};
use crate::util::{monotonic_ns, monotonic_secs, process_start_time};
use crate::{PROTOCOL_MAJOR, PROTOCOL_MINOR};

pub const BOOTSTRAP_BUS_NAME: &str = "org.luwe.Services";
pub const BOOTSTRAP_PATH: &str = "/org/luwe/Services";
pub const BOOTSTRAP_INTERFACE: &str = "org.luwe.Services.Bootstrap1";
pub const BUS_NAME: &str = "org.luwe.Services1";
pub const OBJECT_PATH: &str = "/org/luwe/Services1";
pub const INTERFACE: &str = "org.luwe.Services1";
pub const SUPPORTED_MAJORS: &[u16] = &[PROTOCOL_MAJOR];
/// C-94: the service sends a heartbeat every 10 seconds.
pub const HEARTBEAT_INTERVAL_S: u64 = 10;

type InMap = HashMap<String, OwnedValue>;

#[async_trait]
pub trait SessionResolver: Send + Sync {
    async fn resolve(&self, conn: &Connection, sender: &str) -> Option<Caller>;
}

/// Production resolver: D-Bus credentials → PID → logind graphical session (M-5).
///
/// A caller is accepted only when its PID maps to one active user session of the
/// graphical type whose logind UID equals the D-Bus credential UID.
pub struct LogindResolver;

#[async_trait]
impl SessionResolver for LogindResolver {
    async fn resolve(&self, conn: &Connection, sender: &str) -> Option<Caller> {
        let reply = conn
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "GetConnectionCredentials",
                &(sender,),
            )
            .await
            .ok()?;
        let credentials: HashMap<String, OwnedValue> = reply.body().deserialize().ok()?;
        let pid = map_unsigned(&credentials, "ProcessID")? as u32;
        let uid = map_unsigned(&credentials, "UnixUserID")? as u32;
        let system = system_connection().await?;
        let reply = system
            .call_method(
                Some("org.freedesktop.login1"),
                "/org/freedesktop/login1",
                Some("org.freedesktop.login1.Manager"),
                "GetSessionByPID",
                &(pid,),
            )
            .await
            .ok()?;
        let path: zbus::zvariant::OwnedObjectPath = reply.body().deserialize().ok()?;
        let props = crate::adapters::bus::call_all(
            &system,
            "org.freedesktop.login1",
            path.as_str(),
            "org.freedesktop.login1.Session",
        )
        .await
        .ok()?;
        let start_time = process_start_time(pid)?;
        caller_from_session(&props, uid, pid, start_time)
    }
}

/// Pure session-property check for the production resolver. Split out so every
/// rejection branch is directly testable without a live logind session.
pub fn caller_from_session(
    props: &HashMap<String, OwnedValue>,
    credential_uid: u32,
    pid: u32,
    start_time: u64,
) -> Option<Caller> {
    if !map_bool(props, "Active").unwrap_or(false) {
        return None;
    }
    if map_text(props, "Class").as_deref() != Some("user") {
        return None;
    }
    let session_type = map_text(props, "Type").unwrap_or_default();
    if !matches!(session_type.as_str(), "x11" | "wayland" | "mir") {
        return None;
    }
    let session_uid = session_uid(props)?;
    if session_uid != credential_uid {
        return None;
    }
    let session_id = map_text(props, "Id").unwrap_or_default();
    if session_id.is_empty() {
        return None;
    }
    Some(Caller {
        pid,
        uid: credential_uid,
        session_id,
        seat: map_text(props, "Seat"),
        start_time,
    })
}

fn session_uid(props: &HashMap<String, OwnedValue>) -> Option<u32> {
    // logind types the session `User` property as `(uo)`. Both fields are
    // required: a wider uid or a non-path field leaves the property
    // unverifiable, so admission is refused instead of truncating or
    // ignoring it.
    match props.get("User").map(|value| &**value) {
        Some(Value::Structure(structure)) => match structure.fields() {
            [Value::U32(uid), Value::ObjectPath(_)] => Some(*uid),
            _ => None,
        },
        _ => None,
    }
}

pub struct Harness {
    pub core: Arc<Mutex<ServiceCore>>,
    pub resolver: Arc<dyn SessionResolver>,
    pub conn: Connection,
}

#[derive(Default)]
pub struct Bootstrap;

/// C-94: a major either matches exactly or is refused; minors are compatible.
pub fn negotiate_response(requested_major: u16) -> Result<ValueMap, ServiceError> {
    if !SUPPORTED_MAJORS.contains(&requested_major) {
        return Err(ServiceError::with_fields(
            "protocol_mismatch",
            None,
            "luwe.services.error.protocol_mismatch",
            json!({"requested_major": requested_major, "supported_majors": SUPPORTED_MAJORS}),
        ));
    }
    let mut map = ValueMap::new();
    map.insert("outcome".into(), Value::from("supported"));
    map.insert("endpoint_name".into(), Value::from(BUS_NAME));
    map.insert("interface_name".into(), Value::from(INTERFACE));
    map.insert("protocol_major".into(), Value::from(PROTOCOL_MAJOR));
    map.insert("protocol_minor".into(), Value::from(PROTOCOL_MINOR));
    map.insert(
        "supported_majors".into(),
        Value::from(SUPPORTED_MAJORS.to_vec()),
    );
    Ok(map)
}

#[interface(name = "org.luwe.Services.Bootstrap1")]
impl Bootstrap {
    async fn negotiate(&self, requested_major: u16) -> Result<ValueMap, ServiceError> {
        negotiate_response(requested_major)
    }
}

pub struct Services1 {
    pub harness: Arc<Harness>,
}

#[interface(name = "org.luwe.Services1")]
impl Services1 {
    async fn get_snapshot(
        &self,
        #[zbus(header)] header: Header<'_>,
        domain: String,
    ) -> Result<ValueMap, ServiceError> {
        let sender = sender_of(&header)?;
        let caller = self.resolve(&sender).await?;
        self.refresh_session(&caller.session_id).await?;
        let mut core = self.harness.core.lock().await;
        let snapshot = core.snapshot_for(&caller.session_id, &domain)?;
        let map = snapshot_map(&snapshot);
        if snapshot_too_large(&map) {
            return Err(ServiceError::new(
                "resource_limit",
                Some("snapshot_too_large"),
                "luwe.services.error.snapshot_too_large",
            ));
        }
        Ok(map)
    }

    async fn subscribe(
        &self,
        #[zbus(header)] header: Header<'_>,
        domain: String,
        cursor: String,
    ) -> Result<ValueMap, ServiceError> {
        let sender = sender_of(&header)?;
        let caller = self.resolve(&sender).await?;
        self.refresh_session(&caller.session_id).await?;
        let mut core = self.harness.core.lock().await;
        let (id, info) = core.subscribe(&caller.session_id, &sender, &domain, &cursor)?;
        let mut map = ValueMap::new();
        map.insert(
            "subscription_id".into(),
            Value::from(format!("{}|{}", caller.session_id, id)),
        );
        for (key, value) in info {
            map.insert(key, Value::from(value));
        }
        if let Some(projection) = core
            .bundle(&caller.session_id)
            .and_then(|bundle| bundle.projections.get(&domain))
        {
            map.insert("revision".into(), Value::from(projection.revision));
        }
        Ok(map)
    }

    async fn unsubscribe(
        &self,
        #[zbus(header)] header: Header<'_>,
        subscription_id: String,
    ) -> Result<(), ServiceError> {
        let sender = sender_of(&header)?;
        let caller = self.resolve(&sender).await?;
        let mut outbound = None;
        if let Some((session, id)) = subscription_id.split_once('|') {
            if let Ok(id) = id.parse::<u64>() {
                let mut core = self.harness.core.lock().await;
                if session == caller.session_id {
                    outbound = core.unsubscribe(session, id);
                }
            }
        }
        if let Some(item) = outbound {
            emit_outbound(&self.harness.conn, item).await;
        }
        Ok(())
    }

    async fn submit_action(
        &self,
        #[zbus(header)] header: Header<'_>,
        request: InMap,
    ) -> Result<ValueMap, ServiceError> {
        let sender = sender_of(&header)?;
        let caller = self.resolve(&sender).await?;
        let parsed = parse_action(&request)?;
        // A retry of an existing request id only reads the record; it must
        // not refresh a backend or fail with `busy` when the I/O slots are full.
        {
            let core = self.harness.core.lock().await;
            if let Some(record) = core.lookup_action(&caller.session_id, &parsed)? {
                return Ok(record.as_value_map());
            }
        }
        self.refresh_session(&caller.session_id).await?;
        let prepared = {
            let mut core = self.harness.core.lock().await;
            core.prepare_action(&caller.session_id, parsed, &caller)?
        };
        let prepared = match prepared {
            Prepared::Existing(record) => return Ok(record.as_value_map()),
            Prepared::Dispatch(prepared) => prepared,
        };
        let guard = {
            let core = self.harness.core.lock().await;
            core.io.try_begin(&prepared.backend_id).await
        };
        let outcome = if guard.is_none() {
            DispatchOutcome::Rejected {
                code: "busy".into(),
                detail: Some("io_slot".into()),
            }
        } else {
            {
                let mut core = self.harness.core.lock().await;
                core.note_dispatch(&caller.session_id, &prepared.request_id);
            }
            match tokio::time::timeout(
                ACCEPT_TIMEOUT,
                prepared.adapter.execute(
                    &prepared.adapter_context,
                    &prepared.record.request,
                    prepared.permit.as_ref(),
                ),
            )
            .await
            {
                Ok(result) => crate::actions_service::outcome_from_result(&result),
                Err(_) => DispatchOutcome::Failed {
                    detail: Some("backend_timeout".into()),
                },
            }
        };
        drop(guard);
        let mut core = self.harness.core.lock().await;
        let record = core.finish_action(&caller.session_id, &prepared, outcome);
        Ok(record.as_value_map())
    }

    async fn get_action(
        &self,
        #[zbus(header)] header: Header<'_>,
        request_id: String,
    ) -> Result<ValueMap, ServiceError> {
        let sender = sender_of(&header)?;
        let caller = self.resolve(&sender).await?;
        let core = self.harness.core.lock().await;
        let record = core
            .bundle(&caller.session_id)
            .and_then(|bundle| bundle.actions.ledger.get(&request_id))
            .ok_or_else(|| {
                ServiceError::new(
                    "request_expired",
                    None,
                    "luwe.services.error.request_expired",
                )
            })?;
        Ok(record.as_value_map())
    }

    async fn get_diagnostics(
        &self,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<ValueMap, ServiceError> {
        let sender = sender_of(&header)?;
        let caller = self.resolve(&sender).await?;
        let core = self.harness.core.lock().await;
        let rows: Vec<ValueMap> = core
            .diagnostics(&caller.session_id)
            .into_iter()
            .map(|row| {
                let mut map = ValueMap::new();
                map.insert("backend_id".into(), Value::from(row.backend_id));
                map.insert("domain".into(), Value::from(row.domain));
                map.insert("state".into(), Value::from(row.state));
                map.insert(
                    "missing_interfaces".into(),
                    Value::from(row.missing_interfaces),
                );
                map.insert("version_probe".into(), Value::from(row.version_probe));
                if let Some(at) = row.last_snapshot_at {
                    map.insert("last_snapshot_at".into(), Value::from(at));
                }
                if let Some(reason) = row.capability_off_reason {
                    map.insert("capability_off_reason".into(), Value::from(reason));
                }
                map.insert(
                    "source_generation".into(),
                    Value::from(row.source_generation),
                );
                map.insert("revision".into(), Value::from(row.revision));
                map
            })
            .collect();
        let mut map = ValueMap::new();
        map.insert("service_ready".into(), Value::from(true));
        map.insert("backends".into(), Value::from(rows));
        map.insert("metrics".into(), Value::from(core.render_metrics()));
        Ok(map)
    }
}

impl Services1 {
    async fn resolve(&self, sender: &str) -> Result<Caller, ServiceError> {
        let caller = self
            .harness
            .resolver
            .resolve(&self.harness.conn, sender)
            .await
            .ok_or_else(|| {
                ServiceError::new(
                    "unauthenticated",
                    None,
                    "luwe.services.error.no_login_context",
                )
            })?;
        {
            let mut core = self.harness.core.lock().await;
            core.attach_consumer(&caller, sender)?;
        }
        Ok(caller)
    }

    /// M-5 initialization order: complete first snapshots before the context
    /// publishes values or write capabilities.
    async fn refresh_session(&self, session_id: &str) -> Result<(), ServiceError> {
        refresh_session(&self.harness, session_id).await
    }
}

/// Read every domain outside the core lock, then commit under the lock. One
/// wave holds at most the shared I/O slots; a full limiter is `busy`.
pub async fn refresh_session(harness: &Arc<Harness>, session_id: &str) -> Result<(), ServiceError> {
    let domains: Vec<&'static str> = crate::protocol::domains();
    for chunk in domains.chunks(IO_SLOTS) {
        let mut jobs = Vec::new();
        {
            let mut core = harness.core.lock().await;
            for domain in chunk {
                let needs_probe = core
                    .bundle(session_id)
                    .map(|bundle| {
                        !bundle.refreshed
                            || bundle
                                .backends
                                .get(*domain)
                                .map(|state| state.health != Health::Online)
                                .unwrap_or(true)
                    })
                    .unwrap_or(true);
                if let Some(job) = core.begin_refresh(session_id, domain).await? {
                    jobs.push((job, needs_probe));
                }
            }
        }
        let reads = jobs.into_iter().map(|(mut job, needs_probe)| async move {
            if needs_probe {
                job.probe = Some(job.adapter.probe().await);
            }
            let result = job.adapter.read(&job.adapter_context).await;
            (job, result)
        });
        let done = futures_util::future::join_all(reads).await;
        let mut outbound = Vec::new();
        {
            let mut core = harness.core.lock().await;
            for (job, result) in done {
                outbound.extend(core.commit_refresh(job, result));
            }
        }
        emit_all(harness, outbound).await;
    }
    let mut core = harness.core.lock().await;
    core.mark_refreshed(session_id);
    Ok(())
}

async fn emit_all(harness: &Arc<Harness>, outbound: Vec<Outbound>) {
    for item in outbound {
        emit_outbound(&harness.conn, item).await;
    }
}

fn sender_of(header: &Header<'_>) -> Result<String, ServiceError> {
    header.sender().map(|name| name.to_string()).ok_or_else(|| {
        ServiceError::new(
            "unauthenticated",
            None,
            "luwe.services.error.no_login_context",
        )
    })
}

pub async fn emit_outbound(conn: &Connection, outbound: Outbound) {
    match outbound {
        Outbound::Deltas {
            bus_name, deltas, ..
        } => {
            for delta in deltas {
                let body = delta_map(&delta);
                let _ = conn
                    .emit_signal(
                        Some(bus_name.as_str()),
                        OBJECT_PATH,
                        INTERFACE,
                        "Delta",
                        &body,
                    )
                    .await;
            }
        }
        Outbound::Resync {
            bus_name,
            domain,
            backend_id,
            source_generation,
            reason_code,
            reason_detail,
        } => {
            let mut body = ValueMap::new();
            body.insert("domain".into(), Value::from(domain));
            body.insert("backend_id".into(), Value::from(backend_id));
            body.insert("source_generation".into(), Value::from(source_generation));
            body.insert("reason_code".into(), Value::from(reason_code));
            body.insert("reason_detail".into(), Value::from(reason_detail));
            let _ = conn
                .emit_signal(
                    Some(bus_name.as_str()),
                    OBJECT_PATH,
                    INTERFACE,
                    "ResyncRequired",
                    &body,
                )
                .await;
        }
        Outbound::Unsubscribed {
            bus_name,
            subscription_id,
        } => {
            let mut body = ValueMap::new();
            body.insert("subscription_id".into(), Value::from(subscription_id));
            let _ = conn
                .emit_signal(
                    Some(bus_name.as_str()),
                    OBJECT_PATH,
                    INTERFACE,
                    "Unsubscribed",
                    &body,
                )
                .await;
        }
    }
}

pub fn parse_action(map: &InMap) -> Result<ActionRequest, ServiceError> {
    let text_field = |key: &str| -> Result<String, ServiceError> {
        map.get(key).and_then(|value| text(value)).ok_or_else(|| {
            ServiceError::new(
                "failed",
                Some("invalid_field"),
                "luwe.services.error.invalid_action",
            )
        })
    };
    let request_id = text_field("request_id")?;
    if request_id.len() != 32 || !request_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ServiceError::new(
            "failed",
            Some("invalid_field"),
            "luwe.services.error.request_id_format",
        ));
    }
    let kind = text_field("action")?;
    let purpose = text_field("purpose")?;
    let scope_text = text_field("scope")?;
    let scope = crate::protocol::Scope::parse(&scope_text).ok_or_else(|| {
        ServiceError::new(
            "failed",
            Some("invalid_field"),
            "luwe.services.error.invalid_action",
        )
    })?;
    let expected_revision = map
        .get("expected_revision")
        .and_then(|value| unsigned(value))
        .ok_or_else(|| {
            ServiceError::new(
                "failed",
                Some("invalid_field"),
                "luwe.services.error.invalid_action",
            )
        })?;
    let mut targets = Vec::new();
    if let Some(value) = map.get("targets") {
        let json = crate::adapters::bus::value_to_json(value);
        if let Some(items) = json.as_array() {
            for item in items {
                let Some(fields) = item.as_array() else {
                    continue;
                };
                if fields.len() != 3 {
                    continue;
                }
                let part = |index: usize| fields[index].as_str().unwrap_or_default().to_string();
                targets.push(TargetRef {
                    kind: part(0),
                    id: part(1),
                    generation: part(2),
                });
            }
        }
    }
    let mut values = std::collections::BTreeMap::new();
    if let Some(value) = map.get("values") {
        if let Some(entries) = crate::adapters::bus::value_to_json(value).as_object() {
            for (key, item) in entries {
                values.insert(key.clone(), item.clone());
            }
        }
    }
    Ok(ActionRequest {
        request_id,
        kind,
        purpose,
        scope,
        login_id: text_field("login_id")?,
        login_generation: text_field("login_generation")?,
        source_generation: text_field("source_generation")?,
        expected_revision,
        targets,
        values,
    })
}

/// Register the bootstrap and version-1 endpoints on `conn`.
pub async fn serve(
    conn: Connection,
    core: ServiceCore,
    resolver: Arc<dyn SessionResolver>,
) -> Result<Arc<Harness>, Box<dyn std::error::Error>> {
    let harness = Arc::new(Harness {
        core: Arc::new(Mutex::new(core)),
        resolver,
        conn: conn.clone(),
    });
    conn.object_server().at(BOOTSTRAP_PATH, Bootstrap).await?;
    conn.object_server()
        .at(
            OBJECT_PATH,
            Services1 {
                harness: harness.clone(),
            },
        )
        .await?;
    conn.request_name(BOOTSTRAP_BUS_NAME).await?;
    conn.request_name(BUS_NAME).await?;
    Ok(harness)
}

/// Spawn the periodic refresh, heartbeat and lifecycle listeners.
pub fn spawn_background(harness: &Arc<Harness>) -> tokio::task::JoinHandle<()> {
    let harness = harness.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(1));
        let mut ticks: u64 = 0;
        loop {
            ticker.tick().await;
            ticks += 1;
            let sessions: Vec<String> = {
                let mut core = harness.core.lock().await;
                core.collect_refresh_sessions(monotonic_secs())
            };
            for session in sessions {
                if let Err(error) = refresh_session(&harness, &session).await {
                    eprintln!(
                        "luwe-services session={} refresh={} detail={}",
                        crate::util::digest_hex(&session),
                        error.code(),
                        crate::actions::reason_detail(&error).unwrap_or_default()
                    );
                }
            }
            if ticks % HEARTBEAT_INTERVAL_S == 0 {
                let mut body = ValueMap::new();
                body.insert("observed_at".into(), Value::from(monotonic_ns()));
                body.insert(
                    "interval_s".into(),
                    Value::from(HEARTBEAT_INTERVAL_S as u32),
                );
                let _ = harness
                    .conn
                    .emit_signal(None::<&str>, OBJECT_PATH, INTERFACE, "Heartbeat", &body)
                    .await;
            }
        }
    })
}

/// Release consumer slots when a unique bus name disappears.
pub async fn watch_name_owner_changes(conn: &Connection, harness: Arc<Harness>) {
    let proxy = match zbus::proxy::Builder::<zbus::Proxy<'_>>::new(conn)
        .destination("org.freedesktop.DBus")
        .and_then(|builder| builder.path("/org/freedesktop/DBus"))
        .and_then(|builder| builder.interface("org.freedesktop.DBus"))
    {
        Ok(builder) => match builder.build().await {
            Ok(proxy) => proxy,
            Err(_) => return,
        },
        Err(_) => return,
    };
    let mut stream = match proxy.receive_signal("NameOwnerChanged").await {
        Ok(stream) => stream,
        Err(_) => return,
    };
    while let Some(message) = stream.next().await {
        let Ok((name, _old, new_owner)) = message.body().deserialize::<(String, String, String)>()
        else {
            continue;
        };
        if new_owner.is_empty() {
            let mut core = harness.core.lock().await;
            core.release_bus_name(&name);
        }
    }
}

/// Drop the login context when its logind session ends.
pub async fn watch_session_removed(harness: Arc<Harness>) {
    let Some(conn) = system_connection().await else {
        return;
    };
    let proxy = match zbus::proxy::Builder::<zbus::Proxy<'_>>::new(&conn)
        .destination("org.freedesktop.login1")
        .and_then(|builder| builder.path("/org/freedesktop/login1"))
        .and_then(|builder| builder.interface("org.freedesktop.login1.Manager"))
    {
        Ok(builder) => match builder.build().await {
            Ok(proxy) => proxy,
            Err(_) => return,
        },
        Err(_) => return,
    };
    let mut stream = match proxy.receive_signal("SessionRemoved").await {
        Ok(stream) => stream,
        Err(_) => return,
    };
    while let Some(message) = stream.next().await {
        let Ok((session_id, _path)) = message
            .body()
            .deserialize::<(String, zbus::zvariant::OwnedObjectPath)>()
        else {
            continue;
        };
        let mut core = harness.core.lock().await;
        core.drop_context(&session_id);
    }
}

async fn wait_for_shutdown() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let conn = Connection::session().await?;
    let core = ServiceCore::new(registry());
    let harness = serve(conn.clone(), core, Arc::new(LogindResolver)).await?;
    eprintln!("luwe-services ready on {BUS_NAME}");
    let background = spawn_background(&harness);
    let name_watch = {
        let harness = harness.clone();
        let conn = conn.clone();
        tokio::spawn(async move { watch_name_owner_changes(&conn, harness).await })
    };
    let session_watch = {
        let harness = harness.clone();
        tokio::spawn(async move { watch_session_removed(harness).await })
    };
    wait_for_shutdown().await;
    background.abort();
    name_watch.abort();
    session_watch.abort();
    {
        let mut core = harness.core.lock().await;
        core.shutdown();
    }
    Ok(())
}
