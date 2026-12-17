//! Adapter `execute` paths against controllable backends (C-98/C-99/C-100).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use luwe_services::actions::{ActionRequest, Permit, TargetRef};
use luwe_services::adapters::audio::{AudioAdapter, AudioTool, StreamOwner};
use luwe_services::adapters::network::{
    disconnect_confirmed, opaque as network_opaque, NetworkBackend, NetworkManagerAdapter,
};
use luwe_services::adapters::udisks::{BlockFacts, UDisksAdapter, UdisksBackend};
use luwe_services::adapters::Adapter;
use luwe_services::protocol::Scope;

fn permit() -> Permit {
    Permit {
        token: "t".into(),
        backend_id: "backend".into(),
        request_id: "r".into(),
        subject: "s".into(),
        login_id: "l".into(),
        login_generation: "lg".into(),
        target: "t".into(),
    }
}

fn request(
    kind: &str,
    scope: Scope,
    targets: Vec<(&str, &str, &str)>,
    values: BTreeMap<String, serde_json::Value>,
) -> ActionRequest {
    ActionRequest {
        request_id: "a".repeat(32),
        kind: kind.into(),
        purpose: "settings_change".into(),
        scope,
        login_id: "l".into(),
        login_generation: "lg".into(),
        source_generation: "sg".into(),
        expected_revision: 1,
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

struct FakeNetwork {
    active: Mutex<Vec<String>>,
    list_calls: AtomicUsize,
    fail_on: Option<usize>,
    deactivate_noop: bool,
    remove_others: bool,
}

impl FakeNetwork {
    fn new(active: &[&str]) -> Self {
        Self {
            active: Mutex::new(active.iter().map(|path| path.to_string()).collect()),
            list_calls: AtomicUsize::new(0),
            fail_on: None,
            deactivate_noop: false,
            remove_others: false,
        }
    }
}

#[async_trait]
impl NetworkBackend for FakeNetwork {
    async fn list_devices(&self) -> Result<Vec<String>, ()> {
        Ok(vec!["/dev/1".into()])
    }
    async fn list_profiles(&self) -> Result<Vec<String>, ()> {
        Ok(vec!["/profile/1".into()])
    }
    async fn list_active(&self) -> Result<Vec<String>, ()> {
        let call = self.list_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if self.fail_on == Some(call) {
            return Err(());
        }
        Ok(self.active.lock().unwrap().clone())
    }
    async fn activate(&self, _profile: &str, _device: &str) -> Result<String, ()> {
        Ok("/active/1".into())
    }
    async fn deactivate(&self, active: &str) -> Result<(), ()> {
        if !self.deactivate_noop {
            let mut current = self.active.lock().unwrap();
            if self.remove_others {
                current.clear();
            } else {
                current.retain(|path| path != active);
            }
        }
        Ok(())
    }
    async fn active_devices(&self, _active: &str) -> Result<Option<Vec<String>>, ()> {
        Ok(Some(vec!["/dev/1".into()]))
    }
}

#[tokio::test]
async fn network_disconnect_execute_needs_only_the_target_to_leave() {
    let backend = FakeNetwork::new(&["/active/1", "/active/2"]);
    let adapter = NetworkManagerAdapter;
    let request = request(
        "network.disconnect",
        Scope::System,
        vec![("active_connection", &network_opaque("/active/1"), "g")],
        BTreeMap::new(),
    );
    let result = adapter
        .execute_with(&backend, &request, Some(&permit()))
        .await;
    assert!(result.accepted);
    assert!(result.evidence.contains("only the target left"));
    let before = vec!["/active/1".to_string(), "/active/2".to_string()];
    assert!(disconnect_confirmed(
        &before,
        "/active/1",
        &["/active/2".to_string()]
    ));
    assert!(!disconnect_confirmed(
        &before,
        "/active/1",
        &["/active/1".to_string(), "/active/2".to_string()]
    ));
}

#[tokio::test]
async fn network_disconnect_execute_never_claims_an_unread_back_result() {
    let mut backend = FakeNetwork::new(&["/active/1", "/active/2"]);
    backend.deactivate_noop = true;
    let adapter = NetworkManagerAdapter;
    let request = request(
        "network.disconnect",
        Scope::System,
        vec![("active_connection", &network_opaque("/active/1"), "g")],
        BTreeMap::new(),
    );
    let result = adapter
        .execute_with(&backend, &request, Some(&permit()))
        .await;
    assert!(result.accepted);
    assert!(result.evidence.is_empty(), "{:?}", result.evidence);

    let mut backend = FakeNetwork::new(&["/active/1", "/active/2"]);
    backend.remove_others = true;
    let result = adapter
        .execute_with(&backend, &request, Some(&permit()))
        .await;
    assert!(result.accepted);
    assert!(result.evidence.is_empty());

    let mut backend = FakeNetwork::new(&["/active/1", "/active/2"]);
    backend.fail_on = Some(2);
    let result = adapter
        .execute_with(&backend, &request, Some(&permit()))
        .await;
    assert!(!result.accepted);
    assert_eq!(result.failure.as_deref(), Some("backend_error"));
}

struct FakeUdisks {
    facts: Option<BlockFacts>,
    unmount_error: Option<&'static str>,
    readback: Result<Option<Vec<String>>, ()>,
}

#[async_trait]
impl UdisksBackend for FakeUdisks {
    async fn find(&self, _id: &str) -> Result<Option<BlockFacts>, ()> {
        Ok(self.facts.clone())
    }
    async fn mount(&self, _id: &str) -> Result<(), String> {
        Ok(())
    }
    async fn unmount(&self, _id: &str) -> Result<(), String> {
        self.unmount_error.map_or(Ok(()), |error| Err(error.into()))
    }
    async fn mount_points(&self, _id: &str) -> Result<Option<Vec<String>>, ()> {
        self.readback.clone()
    }
}

fn mounted_read_only() -> BlockFacts {
    BlockFacts {
        encrypted: false,
        mount_points: Some(vec!["/media/ro".into()]),
        fs_type: Some("iso9660".into()),
        read_only: Some(true),
    }
}

#[tokio::test]
async fn udisks_unmount_execute_uses_the_mount_readback() {
    let adapter = UDisksAdapter;
    let request = request(
        "volume.unmount",
        Scope::System,
        vec![("block", "x", "x-1")],
        BTreeMap::new(),
    );
    let ok = FakeUdisks {
        facts: Some(mounted_read_only()),
        unmount_error: None,
        readback: Ok(Some(Vec::new())),
    };
    let result = adapter.execute_with(&ok, &request, Some(&permit())).await;
    assert!(result.accepted);
    assert!(result.evidence.contains("MountPoints read-back"));

    let busy = FakeUdisks {
        facts: Some(mounted_read_only()),
        unmount_error: Some("busy: mounted"),
        readback: Ok(Some(Vec::new())),
    };
    let result = adapter.execute_with(&busy, &request, Some(&permit())).await;
    assert!(!result.accepted);
    assert_eq!(result.failure.as_deref(), Some("busy"));

    let missing = FakeUdisks {
        facts: None,
        unmount_error: None,
        readback: Ok(None),
    };
    let result = adapter
        .execute_with(&missing, &request, Some(&permit()))
        .await;
    assert_eq!(result.failure.as_deref(), Some("target_gone"));

    let no_readback = FakeUdisks {
        facts: Some(mounted_read_only()),
        unmount_error: None,
        readback: Ok(None),
    };
    let result = adapter
        .execute_with(&no_readback, &request, Some(&permit()))
        .await;
    assert!(result.accepted);
    assert!(result.evidence.is_empty());

    let unmounted = BlockFacts {
        mount_points: Some(Vec::new()),
        ..mounted_read_only()
    };
    let cannot_unmount = FakeUdisks {
        facts: Some(unmounted),
        unmount_error: None,
        readback: Ok(Some(Vec::new())),
    };
    let result = adapter
        .execute_with(&cannot_unmount, &request, Some(&permit()))
        .await;
    assert_eq!(result.failure.as_deref(), Some("unsupported"));
}

#[derive(Default)]
struct AudioState {
    default_sink: Option<String>,
    volume: i64,
    mute: bool,
}

struct FakeAudioTool {
    dump: Arc<Mutex<String>>,
    state: Arc<Mutex<AudioState>>,
}

fn render_dump(state: &AudioState) -> String {
    serde_json::json!([
        {"id": 1, "type": "PipeWire:Interface:Metadata", "props": {"metadata": [
            {"key": "default", "value": {
                "default.audio.sink": state.default_sink.clone().map(|name| serde_json::json!({"name": name})).unwrap_or(serde_json::Value::Null)
            }}
        ]}},
        {"id": 61, "type": "PipeWire:Interface:Node", "info": {
            "props": {"media.class": "Audio/Sink", "node.name": "speakers"},
            "params": {"Props": [{"channelVolumes": [0.125], "mute": state.mute}]}
        }},
        {"id": 62, "type": "PipeWire:Interface:Node", "info": {
            "props": {"media.class": "Audio/Sink", "node.name": "hdmi"},
            "params": {"Props": [{"channelVolumes": [1.0], "mute": false}]}
        }}
    ])
    .to_string()
}

#[async_trait]
impl AudioTool for FakeAudioTool {
    async fn run(&self, args: &[&str]) -> bool {
        let mut state = self.state.lock().unwrap();
        match args {
            ["wpctl", "set-default", id] => {
                let name = match *id {
                    "61" => "speakers",
                    "62" => "hdmi",
                    _ => return false,
                };
                state.default_sink = Some(name.to_string());
            }
            ["wpctl", "set-volume", id, value] => {
                if *id != "61" {
                    return false;
                }
                state.volume = value.trim_end_matches('%').parse().unwrap_or(-1);
            }
            ["wpctl", "set-mute", id, flag] => {
                if *id != "61" {
                    return false;
                }
                state.mute = *flag == "1";
            }
            _ => return false,
        }
        *self.dump.lock().unwrap() = render_dump(&state);
        true
    }
}

struct NoOwner;
#[async_trait]
impl StreamOwner for NoOwner {
    async fn session_for_pid(&self, _pid: u32) -> Option<String> {
        None
    }
}

fn audio_adapter(state: AudioState) -> (AudioAdapter, Arc<Mutex<String>>) {
    let dump = Arc::new(Mutex::new(render_dump(&state)));
    let tool = Arc::new(FakeAudioTool {
        dump: dump.clone(),
        state: Arc::new(Mutex::new(state)),
    });
    (
        AudioAdapter::with_fixture_tool(dump.clone(), tool, Arc::new(NoOwner)),
        dump,
    )
}

#[tokio::test]
async fn audio_route_execute_needs_the_authoritative_default() {
    let state = AudioState {
        default_sink: Some("speakers".into()),
        volume: 40,
        mute: false,
    };
    let (adapter, _dump) = audio_adapter(state);
    let mut values = BTreeMap::new();
    values.insert("direction".into(), serde_json::json!("output"));
    let request = request(
        "audio.set_route",
        Scope::System,
        vec![("node", "62", "62-1")],
        values,
    );
    let result = adapter.execute(&context(), &request, Some(&permit())).await;
    assert!(result.accepted);
    assert!(result.evidence.contains("pw:default:62:output=hdmi"));

    let other = request.clone();
    let mut input = request;
    input
        .values
        .insert("direction".into(), serde_json::json!("input"));
    let result = adapter.execute(&context(), &input, Some(&permit())).await;
    assert!(result.accepted);
    assert!(result.evidence.is_empty());
    let _ = other;
}

#[tokio::test]
async fn audio_command_failure_is_not_applied() {
    let state = AudioState {
        default_sink: Some("speakers".into()),
        volume: 40,
        mute: false,
    };
    let (adapter, _dump) = audio_adapter(state);
    let mut values = BTreeMap::new();
    values.insert("volume".into(), serde_json::json!(55));
    let request = request(
        "audio.set_stream_volume",
        Scope::Login,
        vec![("node", "99", "99-1")],
        values,
    );
    let result = adapter.execute(&context(), &request, None).await;
    assert!(!result.accepted);
    assert_eq!(result.failure.as_deref(), Some("failed"));
}

fn context() -> luwe_services::adapters::AdapterContext {
    luwe_services::adapters::AdapterContext {
        session_id: "s1".into(),
        uid: 1000,
        login_id: "s1.g".into(),
    }
}

#[allow(dead_code)]
fn _shapes(_: HashMap<String, String>) {}
