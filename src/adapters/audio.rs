//! PipeWire/WirePlumber audio adapter (C-95, C-98).
//!
//! Stream ownership is decided by the trusted login context, never by the
//! process id alone: a stream is projected only when its process maps to the
//! caller's logind session. Streams of other logins (even the same UID) never
//! appear, and shared sinks/sources are marked `seat` with writes closed unless
//! the service holds a permit.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use serde_json::{json, Value as Json};
use tokio::process::Command;

use super::bus::{call_all, map_text, system_connection};
use super::{Adapter, AdapterContext, AdapterError, DispatchResult, Observation};
use crate::actions::{ActionRequest, Permit};
use crate::model::Resource;
use crate::protocol::{Health, Scope};

#[async_trait]
pub trait StreamOwner: Send + Sync {
    async fn session_for_pid(&self, pid: u32) -> Option<String>;
}

/// Production ownership source: logind's PID → session mapping.
#[derive(Default)]
pub struct LogindOwner;

#[async_trait]
impl StreamOwner for LogindOwner {
    async fn session_for_pid(&self, pid: u32) -> Option<String> {
        let conn = system_connection().await?;
        let reply = conn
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
        let props = call_all(
            &conn,
            "org.freedesktop.login1",
            path.as_str(),
            "org.freedesktop.login1.Session",
        )
        .await
        .ok()?;
        map_text(&props, "Id")
    }
}

/// Runs one PipeWire/WirePlumber command. A test can observe and mutate state.
#[async_trait]
pub trait AudioTool: Send + Sync {
    async fn run(&self, args: &[&str]) -> bool;
}

pub struct SystemAudioTool;

#[async_trait]
impl AudioTool for SystemAudioTool {
    async fn run(&self, args: &[&str]) -> bool {
        run_tool(args).await
    }
}

pub struct AudioAdapter {
    fixture: Option<Arc<StdMutex<String>>>,
    tool: Arc<dyn AudioTool>,
    owner: Arc<dyn StreamOwner>,
}

impl Default for AudioAdapter {
    fn default() -> Self {
        Self {
            fixture: None,
            tool: Arc::new(SystemAudioTool),
            owner: Arc::new(LogindOwner),
        }
    }
}

impl AudioAdapter {
    pub fn with_fixture(dump: String, owner: Arc<dyn StreamOwner>) -> Self {
        Self {
            fixture: Some(Arc::new(StdMutex::new(dump))),
            tool: Arc::new(SystemAudioTool),
            owner,
        }
    }

    /// Test constructor: the tool and the dump are shared so a command can
    /// change the authoritative default that the read-back sees.
    pub fn with_fixture_tool(
        dump: Arc<StdMutex<String>>,
        tool: Arc<dyn AudioTool>,
        owner: Arc<dyn StreamOwner>,
    ) -> Self {
        Self {
            fixture: Some(dump),
            tool,
            owner,
        }
    }

    async fn load_dump(&self) -> Option<Json> {
        if let Some(text) = &self.fixture {
            let text = text.lock().ok()?.clone();
            return serde_json::from_str(&text).ok();
        }
        let output = Command::new("pw-dump")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .await
            .ok()?;
        if !output.status.success() {
            return None;
        }
        serde_json::from_slice(&output.stdout).ok()
    }
}

fn linear_to_percent(linear: f64) -> i64 {
    if linear <= 0.0 {
        return 0;
    }
    let cubic = linear.abs().powf(1.0 / 3.0).copysign(linear);
    (cubic * 100.0).round().clamp(0.0, 100.0) as i64
}

fn node_state(entry: &Json) -> (Option<i64>, Option<bool>) {
    let props = entry
        .get("info")
        .and_then(|info| info.get("params"))
        .and_then(|params| params.get("Props"))
        .and_then(|props| props.get(0));
    let volume = props
        .and_then(|p| p.get("channelVolumes"))
        .and_then(|v| v.as_array())
        .and_then(|v| v.first())
        .and_then(Json::as_f64)
        .map(linear_to_percent);
    let mute = props.and_then(|p| p.get("mute")).and_then(Json::as_bool);
    (volume, mute)
}

fn node_prop<'a>(entry: &'a Json, key: &str) -> Option<&'a Json> {
    entry
        .get("info")
        .and_then(|info| info.get("props"))
        .and_then(|props| props.get(key))
}

struct AudioNode {
    id: String,
    is_stream: bool,
    direction: String,
    volume_percent: Option<i64>,
    mute: Option<bool>,
    name: Option<String>,
    owner_pid: Option<u64>,
    owner_application: Option<String>,
}

fn parse_nodes(dump: &Json) -> Vec<AudioNode> {
    let Some(entries) = dump.as_array() else {
        return Vec::new();
    };
    let mut clients: BTreeMap<u64, String> = BTreeMap::new();
    for entry in entries {
        if entry.get("type").and_then(Json::as_str) == Some("PipeWire:Interface:Client") {
            if let (Some(id), Some(name)) = (
                entry.get("id").and_then(Json::as_u64),
                node_prop(entry, "application.name").and_then(Json::as_str),
            ) {
                clients.insert(id, name.to_string());
            }
        }
    }
    let mut out = Vec::new();
    for entry in entries {
        if entry.get("type").and_then(Json::as_str) != Some("PipeWire:Interface:Node") {
            continue;
        }
        let Some(media_class) = node_prop(entry, "media.class").and_then(Json::as_str) else {
            continue;
        };
        let id = entry.get("id").and_then(Json::as_u64).unwrap_or_default();
        let (is_stream, direction) = if media_class.starts_with("Stream/") {
            if media_class.contains("Output") {
                (true, "output".to_string())
            } else if media_class.contains("Input") {
                (true, "input".to_string())
            } else {
                continue;
            }
        } else if media_class == "Audio/Sink" {
            (false, "output".to_string())
        } else if media_class == "Audio/Source" {
            (false, "input".to_string())
        } else {
            continue;
        };
        let (volume, mute) = node_state(entry);
        let owner_pid = node_prop(entry, "application.process.id").and_then(Json::as_u64);
        let owner_application = node_prop(entry, "application.name")
            .and_then(Json::as_str)
            .map(str::to_string)
            .or_else(|| {
                node_prop(entry, "client.id")
                    .and_then(Json::as_u64)
                    .and_then(|client| clients.get(&client).cloned())
            });
        out.push(AudioNode {
            id: id.to_string(),
            is_stream,
            direction,
            volume_percent: volume,
            mute,
            name: node_prop(entry, "node.name")
                .and_then(Json::as_str)
                .map(str::to_string),
            owner_pid,
            owner_application,
        });
    }
    out
}

#[async_trait]
impl Adapter for AudioAdapter {
    fn domain(&self) -> &'static str {
        "audio"
    }

    fn backend_id(&self) -> &'static str {
        "audio"
    }

    async fn probe(&self) -> Health {
        if self.fixture.is_some() {
            return Health::Online;
        }
        match self.load_dump().await {
            Some(_) => Health::Online,
            None => Health::Offline,
        }
    }

    async fn read(&self, context: &AdapterContext) -> Result<Observation, AdapterError> {
        let dump = self.load_dump().await.ok_or(AdapterError::Unavailable)?;
        let mut resources = Vec::new();
        for node in parse_nodes(&dump) {
            if node.is_stream {
                let Some(pid) = node.owner_pid else { continue };
                match self.owner.session_for_pid(pid as u32).await {
                    Some(session) if session == context.session_id => {}
                    _ => continue,
                }
            }
            let scope = if node.is_stream {
                Scope::Login
            } else {
                Scope::Seat
            };
            let mut fields = BTreeMap::new();
            fields.insert("is_stream".into(), json!(node.is_stream));
            fields.insert("direction".into(), json!(node.direction));
            fields.insert("volume_percent".into(), json!(node.volume_percent));
            fields.insert("mute".into(), json!(node.mute));
            fields.insert("write_capable".into(), json!(node.is_stream));
            fields.insert("owner_pid".into(), json!(node.owner_pid));
            fields.insert("owner_application".into(), json!(node.owner_application));
            resources.push(Resource::new(
                node.id.clone(),
                format!("{}-1", node.id),
                "node",
                scope,
                fields,
            ));
        }
        Ok(Observation {
            resources,
            capabilities: BTreeMap::from([
                ("read".to_string(), json!(true)),
                ("set_stream_volume".to_string(), json!(true)),
                ("set_stream_mute".to_string(), json!(true)),
                ("set_route".to_string(), json!(true)),
                ("set_device_volume".to_string(), json!(true)),
            ]),
            evidence: "pw-dump + logind session ownership".into(),
            missing_interfaces: Vec::new(),
            version_probe: "PipeWire pw-dump".into(),
        })
    }

    async fn execute(
        &self,
        _context: &AdapterContext,
        request: &ActionRequest,
        permit: Option<&Permit>,
    ) -> DispatchResult {
        let Some(target) = request.targets.first() else {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("invalid_field".into()),
            };
        };
        let stream_action = matches!(
            request.kind.as_str(),
            "audio.set_stream_volume" | "audio.set_stream_mute"
        );
        if stream_action && request.scope != Scope::Login {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("not_authorized".into()),
            };
        }
        if !stream_action && (request.scope != Scope::System || permit.is_none()) {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("authorization_unavailable".into()),
            };
        }
        let id = target.id.as_str();
        match request.kind.as_str() {
            "audio.set_stream_volume" | "audio.set_device_volume" => {
                let Some(volume) = request.values.get("volume").and_then(Json::as_i64) else {
                    return DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some("invalid_field".into()),
                    };
                };
                if !(0..=100).contains(&volume) {
                    return DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some("invalid_field".into()),
                    };
                }
                if !self
                    .tool
                    .run(&["wpctl", "set-volume", id, &format!("{volume}%")])
                    .await
                {
                    return DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some("failed".into()),
                    };
                }
                match self.read_node(id).await {
                    Some((Some(actual), _, _)) if actual == volume => DispatchResult {
                        accepted: true,
                        evidence: format!("pw:node:{id}:volume={actual}"),
                        failure: None,
                    },
                    _ => DispatchResult {
                        accepted: true,
                        evidence: String::new(),
                        failure: None,
                    },
                }
            }
            "audio.set_stream_mute" => {
                let Some(mute) = request.values.get("mute").and_then(Json::as_bool) else {
                    return DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some("invalid_field".into()),
                    };
                };
                if !self
                    .tool
                    .run(&["wpctl", "set-mute", id, if mute { "1" } else { "0" }])
                    .await
                {
                    return DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some("failed".into()),
                    };
                }
                match self.read_node(id).await {
                    Some((_, Some(actual), _)) if actual == mute => DispatchResult {
                        accepted: true,
                        evidence: format!("pw:node:{id}:mute={actual}"),
                        failure: None,
                    },
                    _ => DispatchResult {
                        accepted: true,
                        evidence: String::new(),
                        failure: None,
                    },
                }
            }
            "audio.set_route" => {
                let Some(direction) = request.values.get("direction").and_then(Json::as_str) else {
                    return DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some("invalid_field".into()),
                    };
                };
                if !self.tool.run(&["wpctl", "set-default", id]).await {
                    return DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some("failed".into()),
                    };
                }
                match self.read_node(id).await {
                    Some((_, _, Some(name))) => {
                        let defaults = match self.load_dump().await {
                            Some(dump) => parse_defaults(&dump),
                            None => (None, None),
                        };
                        if route_consumed(Some(&name), direction, &defaults) {
                            DispatchResult {
                                accepted: true,
                                evidence: format!("pw:default:{id}:{direction}={name}"),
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
                    _ => DispatchResult {
                        accepted: true,
                        evidence: String::new(),
                        failure: None,
                    },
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

impl AudioAdapter {
    async fn read_node(&self, id: &str) -> Option<(Option<i64>, Option<bool>, Option<String>)> {
        let dump = self.load_dump().await?;
        let node = parse_nodes(&dump).into_iter().find(|node| node.id == id)?;
        Some((node.volume_percent, node.mute, node.name))
    }
}

/// Authoritative WirePlumber default sink/source names from a `pw-dump`.
pub fn parse_defaults(dump: &Json) -> (Option<String>, Option<String>) {
    (
        find_named_value(dump, "default.audio.sink"),
        find_named_value(dump, "default.audio.source"),
    )
}

fn find_named_value(value: &Json, key: &str) -> Option<String> {
    match value {
        Json::Object(map) => {
            if let Some(found) = map.get(key) {
                if let Some(name) = found.get("name").and_then(Json::as_str) {
                    return Some(name.to_string());
                }
            }
            map.values().find_map(|item| find_named_value(item, key))
        }
        Json::Array(items) => items.iter().find_map(|item| find_named_value(item, key)),
        _ => None,
    }
}

/// Whether the authoritative default for `direction` is the written node.
pub fn route_consumed(
    target_name: Option<&str>,
    direction: &str,
    defaults: &(Option<String>, Option<String>),
) -> bool {
    let Some(target_name) = target_name else {
        return false;
    };
    let authoritative = if direction == "input" {
        &defaults.1
    } else {
        &defaults.0
    };
    authoritative.as_deref() == Some(target_name)
}

async fn run_tool(args: &[&str]) -> bool {
    let Some((program, rest)) = args.split_first() else {
        return false;
    };
    Command::new(program)
        .args(rest)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|status| status.success())
        .unwrap_or(false)
}
