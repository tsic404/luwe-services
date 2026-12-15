//! Adapter registry, real property shapes and closed capabilities.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use common::{props, resource};
use luwe_services::actions::ActionRequest;
use luwe_services::adapters::accounts::account_fields;
use luwe_services::adapters::audio::{parse_defaults, route_consumed, AudioAdapter, StreamOwner};
use luwe_services::adapters::bluez::{adapter_fields, device_fields};
use luwe_services::adapters::network::{active_device_paths, disconnect_confirmed};
use luwe_services::adapters::properties::{ppd_fields, ppd_profiles, upower_resource};
use luwe_services::adapters::udisks::{filesystem_resource, mount_points};
use luwe_services::adapters::{registry, Adapter, AdapterContext};
use luwe_services::daemon::negotiate_response;
use luwe_services::protocol::{
    action_domain, domains, purpose_allowed, Health, Scope, ACTION_KINDS, DOMAIN_BACKENDS,
    PROMPT_KINDS, REASON_CODES, REASON_DETAILS,
};
use zbus::zvariant::Value;

#[test]
fn registry_covers_every_domain_with_the_designed_backend() {
    let registry = registry();
    assert_eq!(registry.len(), DOMAIN_BACKENDS.len());
    for (domain, backend) in DOMAIN_BACKENDS {
        let adapter = registry
            .get(*domain)
            .unwrap_or_else(|| panic!("missing {domain}"));
        assert_eq!(adapter.backend_id(), *backend, "{domain}");
    }
    assert_eq!(domains().len(), DOMAIN_BACKENDS.len());
}

#[tokio::test]
async fn delegated_brightness_stays_closed() {
    let registry = registry();
    let adapter = registry.get("display_brightness").unwrap();
    assert_eq!(adapter.probe().await, Health::Offline);
    let context = AdapterContext {
        session_id: "s1".into(),
        uid: 1000,
        login_id: "s1.g".into(),
    };
    let observation = adapter.read(&context).await.unwrap();
    assert_eq!(
        observation.capabilities.get("set_brightness"),
        Some(&serde_json::json!(false))
    );
    let request = ActionRequest {
        request_id: "e".repeat(32),
        kind: "display.propose_brightness".into(),
        purpose: "shell_control".into(),
        scope: Scope::System,
        login_id: "s1.g".into(),
        login_generation: "g".into(),
        source_generation: "s".into(),
        expected_revision: 1,
        targets: Vec::new(),
        values: BTreeMap::new(),
    };
    let result = adapter.execute(&context, &request, None).await;
    assert!(!result.accepted);
    assert_eq!(result.failure.as_deref(), Some("authorization_unavailable"));
}

#[tokio::test]
async fn delegated_keyboard_backlight_stays_closed() {
    let registry = registry();
    let adapter = registry.get("keyboard_backlight").unwrap();
    let context = AdapterContext {
        session_id: "s1".into(),
        uid: 1000,
        login_id: "s1.g".into(),
    };
    let observation = adapter.read(&context).await.unwrap();
    assert_eq!(
        observation.capabilities.get("set_backlight"),
        Some(&serde_json::json!(false))
    );
}

#[tokio::test]
async fn bootstrap_negotiates_version_one_and_refuses_other_majors() {
    let map = negotiate_response(1).unwrap();
    assert_eq!(map.get("outcome"), Some(&Value::from("supported")));
    assert_eq!(
        map.get("endpoint_name"),
        Some(&Value::from("org.luwe.Services1"))
    );
    let error = negotiate_response(2).unwrap_err();
    assert_eq!(error.code(), "protocol_mismatch");
}

#[test]
fn power_profiles_reads_the_current_and_available_profiles() {
    let profiles = vec![
        props(&[
            ("profile", Value::from("power-saver")),
            ("driver", Value::from("x")),
        ]),
        props(&[
            ("profile", Value::from("balanced")),
            ("driver", Value::from("x")),
        ]),
    ];
    let props = props(&[
        ("ActiveProfile", Value::from("balanced")),
        ("Profiles", Value::from(profiles)),
    ]);
    assert_eq!(ppd_profiles(&props), vec!["power-saver", "balanced"]);
}

#[test]
fn upower_battery_and_line_power_facts_are_projected() {
    let battery = props(&[
        ("Type", Value::from(2u32)),
        ("PowerSupply", Value::from(true)),
        ("IsPresent", Value::from(true)),
        ("Percentage", Value::from(73.5f64)),
        ("State", Value::from(2u32)),
        ("TimeToEmpty", Value::from(3600i64)),
    ]);
    let resource =
        upower_resource("/org/freedesktop/UPower/devices/battery_BAT0", &battery).expect("battery");
    assert_eq!(resource.kind, "battery");
    assert_eq!(resource.field_str("state"), Some("discharging"));
    assert_eq!(resource.field_bool("present"), Some(true));

    let line = props(&[
        ("Type", Value::from(1u32)),
        ("Online", Value::from(true)),
        ("PowerSupply", Value::from(true)),
    ]);
    let resource = upower_resource("/org/freedesktop/UPower/devices/line_power_AC", &line)
        .expect("line power");
    assert_eq!(resource.kind, "line_power");
    assert_eq!(resource.field_bool("online"), Some(true));
}

#[test]
fn upower_percentage_is_a_number_not_a_string() {
    let battery = props(&[
        ("Type", Value::from(2u32)),
        ("Percentage", Value::from(42.0f64)),
    ]);
    let resource = upower_resource("/battery", &battery).unwrap();
    assert_eq!(
        resource.fields.get("percentage"),
        Some(&serde_json::json!(42.0))
    );
}

#[test]
fn udisks_reads_labels_and_types_from_block_and_mounts_from_mount_points() {
    let block = props(&[
        ("IdLabel", Value::from("DATA")),
        ("IdType", Value::from("ext4")),
        ("ReadOnly", Value::from(false)),
        ("Size", Value::from(1024u64)),
    ]);
    let filesystem = props(&[("MountPoints", Value::from(vec![b"/mnt".to_vec()]))]);
    let mut interfaces = HashMap::new();
    interfaces.insert("org.freedesktop.UDisks2.Block".to_string(), block);
    interfaces.insert("org.freedesktop.UDisks2.Filesystem".to_string(), filesystem);
    let resource = filesystem_resource("/org/freedesktop/UDisks2/block_devices/sda1", &interfaces)
        .expect("filesystem");
    assert_eq!(resource.field_str("label"), Some("DATA"));
    assert_eq!(resource.field_str("fs_type"), Some("ext4"));
    assert_eq!(resource.field_bool("mounted"), Some(true));
    assert_eq!(resource.field_bool("encrypted"), Some(false));
    assert_eq!(resource.field_bool("write_capable"), Some(false));
    assert_eq!(resource.field_bool("unmount_capable"), Some(true));
}

#[test]
fn an_encrypted_volume_is_not_mountable() {
    let block = props(&[
        ("IdLabel", Value::from("SECRET")),
        ("IdType", Value::from("crypto_LUKS")),
    ]);
    let filesystem = props(&[("MountPoints", Value::from(Vec::<Vec<u8>>::new()))]);
    let encrypted = props(&[]);
    let mut interfaces = HashMap::new();
    interfaces.insert("org.freedesktop.UDisks2.Block".to_string(), block);
    interfaces.insert("org.freedesktop.UDisks2.Filesystem".to_string(), filesystem);
    interfaces.insert("org.freedesktop.UDisks2.Encrypted".to_string(), encrypted);
    let resource = filesystem_resource("/dev/sdb1", &interfaces).unwrap();
    assert_eq!(resource.field_bool("write_capable"), Some(false));
    assert_eq!(resource.field_bool("unmount_capable"), Some(false));
    assert_eq!(resource.field_bool("encrypted"), Some(true));
}

#[test]
fn a_mounted_read_only_volume_can_still_be_unmounted() {
    let block = props(&[
        ("IdLabel", Value::from("RO")),
        ("IdType", Value::from("iso9660")),
        ("ReadOnly", Value::from(true)),
        ("Size", Value::from(2048u64)),
    ]);
    let filesystem = props(&[("MountPoints", Value::from(vec![b"/media/ro".to_vec()]))]);
    let mut interfaces = HashMap::new();
    interfaces.insert("org.freedesktop.UDisks2.Block".to_string(), block);
    interfaces.insert("org.freedesktop.UDisks2.Filesystem".to_string(), filesystem);
    let resource = filesystem_resource("/dev/sr0", &interfaces).unwrap();
    assert_eq!(resource.field_bool("read_only"), Some(true));
    assert_eq!(resource.field_bool("write_capable"), Some(false));
    assert_eq!(resource.field_bool("unmount_capable"), Some(true));
}

#[test]
fn missing_upower_fields_are_null_not_zero_or_false() {
    let battery = props(&[("Type", Value::from(2u32))]);
    let resource = upower_resource("/battery", &battery).unwrap();
    assert_eq!(
        resource.fields.get("percentage"),
        Some(&serde_json::Value::Null)
    );
    assert_eq!(
        resource.fields.get("present"),
        Some(&serde_json::Value::Null)
    );
    assert_eq!(resource.fields.get("state"), Some(&serde_json::Value::Null));
    assert_eq!(
        resource.fields.get("time_to_empty_s"),
        Some(&serde_json::Value::Null)
    );
}

#[test]
fn audio_route_needs_the_authoritative_default_for_its_direction() {
    let dump: serde_json::Value = serde_json::json!([
        {"id": 1, "type": "PipeWire:Interface:Metadata", "props": {"metadata": [
            {"key": "default", "value": {
                "default.audio.sink": {"name": "speakers"},
                "default.audio.source": {"name": "mic"}
            }}
        ]}}
    ]);
    let defaults = parse_defaults(&dump);
    assert_eq!(defaults, (Some("speakers".into()), Some("mic".into())));
    assert!(route_consumed(Some("speakers"), "output", &defaults));
    assert!(!route_consumed(Some("hdmi"), "output", &defaults));
    assert!(!route_consumed(Some("speakers"), "input", &defaults));
    assert!(!route_consumed(None, "output", &defaults));
    assert!(!route_consumed(Some("speakers"), "output", &(None, None)));
}

#[test]
fn network_publishes_the_disconnect_capability() {
    let caps = luwe_services::adapters::network::network_capabilities();
    assert_eq!(caps.get("disconnect"), Some(&serde_json::json!(true)));
}

#[test]
fn only_an_explicit_yes_grants_a_logind_power_capability() {
    assert!(luwe_services::adapters::logind::logind_capability("yes"));
    assert!(!luwe_services::adapters::logind::logind_capability("no"));
    assert!(!luwe_services::adapters::logind::logind_capability(
        "challenge"
    ));
    assert!(!luwe_services::adapters::logind::logind_capability("na"));
}

#[test]
fn a_volume_without_mount_state_does_not_claim_unmount() {
    let block = props(&[
        ("IdType", Value::from("ext4")),
        ("ReadOnly", Value::from(false)),
    ]);
    let filesystem = props(&[("MountPoints", Value::from(Vec::<Vec<u8>>::new()))]);
    let mut interfaces = HashMap::new();
    interfaces.insert("org.freedesktop.UDisks2.Block".to_string(), block);
    interfaces.insert("org.freedesktop.UDisks2.Filesystem".to_string(), filesystem);
    let resource = filesystem_resource("/dev/sda2", &interfaces).unwrap();
    assert_eq!(resource.field_bool("write_capable"), Some(true));
    assert_eq!(resource.field_bool("unmount_capable"), Some(false));
}

#[test]
fn mount_points_decode_byte_arrays() {
    let filesystem = props(&[("MountPoints", Value::from(vec![b"/run".to_vec()]))]);
    assert_eq!(mount_points(&filesystem), Some(vec!["/run".to_string()]));
}

#[test]
fn missing_mount_points_are_not_an_empty_mount() {
    let filesystem = props(&[("Size", Value::from(512u64))]);
    assert_eq!(mount_points(&filesystem), None);
    let mut interfaces = HashMap::new();
    interfaces.insert(
        "org.freedesktop.UDisks2.Block".to_string(),
        props(&[
            ("IdType", Value::from("ext4")),
            ("ReadOnly", Value::from(false)),
        ]),
    );
    interfaces.insert("org.freedesktop.UDisks2.Filesystem".to_string(), filesystem);
    let resource = filesystem_resource("/dev/sda3", &interfaces).unwrap();
    assert_eq!(
        resource.fields.get("mounted"),
        Some(&serde_json::Value::Null)
    );
    assert_eq!(
        resource.fields.get("mount_points"),
        Some(&serde_json::Value::Null)
    );
    assert_eq!(resource.field_bool("write_capable"), Some(false));
    assert_eq!(resource.field_bool("unmount_capable"), Some(false));
}

#[test]
fn network_active_connection_decodes_the_device_array() {
    let path = "/org/freedesktop/NetworkManager/Devices/1";
    let active = props(&[("Devices", Value::from(vec![path.to_string()]))]);
    assert_eq!(active_device_paths(&active), Some(vec![path.to_string()]));
    let empty = props(&[("Devices", Value::from(Vec::<String>::new()))]);
    assert_eq!(active_device_paths(&empty), Some(vec![]));
    let absent = props(&[("State", Value::from(2u32))]);
    assert_eq!(active_device_paths(&absent), None);
}

#[test]
fn a_network_disconnect_needs_the_target_to_leave_and_others_to_stay() {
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
    assert!(!disconnect_confirmed(
        &before,
        "/active/1",
        &["/active/2".to_string(), "/active/3".to_string()]
    ));
}

struct OwnerMap(HashMap<u32, String>);

#[async_trait::async_trait]
impl StreamOwner for OwnerMap {
    async fn session_for_pid(&self, pid: u32) -> Option<String> {
        self.0.get(&pid).cloned()
    }
}

fn audio_dump() -> String {
    serde_json::json!([
        {"id": 0, "type": "PipeWire:Interface:Core", "info": {"props": {"core.name": "pipewire-0"}}},
        {"id": 41, "type": "PipeWire:Interface:Node", "info": {
            "props": {"media.class": "Stream/Output/Audio", "application.process.id": 4242, "application.name": "Firefox"},
            "params": {"Props": [{"channelVolumes": [0.125], "mute": false}]}
        }},
        {"id": 52, "type": "PipeWire:Interface:Node", "info": {
            "props": {"media.class": "Stream/Output/Audio", "application.process.id": 7777, "application.name": "OtherLogin"},
            "params": {"Props": [{"channelVolumes": [1.0], "mute": false}]}
        }},
        {"id": 61, "type": "PipeWire:Interface:Node", "info": {
            "props": {"media.class": "Audio/Sink", "node.name": "speakers"},
            "params": {"Props": [{"channelVolumes": [1.0], "mute": true}]}
        }}
    ])
    .to_string()
}

#[tokio::test]
async fn audio_projects_only_streams_owned_by_the_calling_login() {
    let mut owners = HashMap::new();
    owners.insert(4242, "s1".to_string());
    owners.insert(7777, "s2".to_string());
    let adapter = AudioAdapter::with_fixture(audio_dump(), Arc::new(OwnerMap(owners)));
    let context = AdapterContext {
        session_id: "s1".into(),
        uid: 1000,
        login_id: "s1.g".into(),
    };
    let observation = adapter.read(&context).await.unwrap();
    let ids: Vec<&str> = observation
        .resources
        .iter()
        .map(|resource| resource.id.as_str())
        .collect();
    assert!(ids.contains(&"41"), "own stream is visible");
    assert!(!ids.contains(&"52"), "other login's stream is hidden");
    assert!(ids.contains(&"61"), "shared sink stays visible read-only");
    let own = observation
        .resources
        .iter()
        .find(|resource| resource.id == "41")
        .unwrap();
    assert_eq!(own.scope, Scope::Login);
    assert_eq!(own.field_bool("write_capable"), Some(true));
    let sink = observation
        .resources
        .iter()
        .find(|resource| resource.id == "61")
        .unwrap();
    assert_eq!(sink.scope, Scope::Seat);
    assert_eq!(sink.field_bool("write_capable"), Some(false));
}

#[test]
fn purpose_table_matches_the_contract() {
    assert!(!purpose_allowed("power.suspend", "shell_control"));
    assert!(purpose_allowed("power.suspend", "system_action"));
    assert!(purpose_allowed("network.activate_saved", "settings_change"));
    assert!(purpose_allowed("network.activate_saved", "shell_control"));
    assert!(purpose_allowed("bluetooth.pair", "settings_change"));
    assert!(!purpose_allowed("bluetooth.pair", "shell_control"));
    assert!(!purpose_allowed("unknown.action", "settings_change"));
}

#[test]
fn every_action_kind_has_a_domain_and_the_domain_has_a_backend() {
    for kind in ACTION_KINDS {
        let domain = action_domain(kind).unwrap_or_else(|| panic!("no domain for {kind}"));
        assert!(
            DOMAIN_BACKENDS.iter().any(|(name, _)| *name == domain),
            "{kind} -> {domain} is not a designed domain"
        );
    }
}

#[test]
fn vocabulary_tables_are_unique() {
    let mut kinds = ACTION_KINDS.to_vec();
    kinds.sort_unstable();
    kinds.dedup();
    assert_eq!(kinds.len(), ACTION_KINDS.len());
    let mut codes = REASON_CODES.to_vec();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), REASON_CODES.len());
    let mut details = REASON_DETAILS.to_vec();
    details.sort_unstable();
    details.dedup();
    assert_eq!(details.len(), REASON_DETAILS.len());
    assert_eq!(PROMPT_KINDS, &["confirm_numeric_code", "authorize_device"]);
}

#[test]
fn cursor_round_trips_and_rejects_foreign_tokens() {
    let cursor = luwe_services::model::Cursor::new("g1", "network", "src1", 7);
    let token = cursor.encode();
    assert!(token.starts_with("v1:"));
    assert_eq!(luwe_services::model::Cursor::decode(&token), Some(cursor));
    assert_eq!(luwe_services::model::Cursor::decode("garbage"), None);
    assert_eq!(
        luwe_services::model::Cursor::decode("v2:g1:network:src1:7"),
        None
    );
    assert_eq!(
        luwe_services::model::Cursor::decode("v1:g1:network:src1"),
        None
    );
}

#[test]
fn a_null_field_is_encoded_as_missing_fields_not_an_empty_string() {
    let mut fields = BTreeMap::new();
    fields.insert("name".into(), serde_json::json!("eth0"));
    fields.insert("state".into(), serde_json::Value::Null);
    let resource = luwe_services::model::Resource::new("d", "d-1", "device", Scope::System, fields);
    let map = luwe_services::model::resource_map(&resource);
    let missing = map.get("missing_fields").expect("missing_fields");
    let json = luwe_services::adapters::bus::value_to_json(missing);
    assert_eq!(json, serde_json::json!(["state"]));
}

#[test]
fn delta_map_carries_protocol_health_and_every_changed_resource() {
    let delta = luwe_services::model::Delta {
        domain: "network".into(),
        backend_id: "network".into(),
        login_id: "s1.g".into(),
        login_generation: "g".into(),
        source_generation: "s".into(),
        revision: 2,
        observed_at: 3,
        health: Health::Stale,
        resources: vec![resource("dev1", "device", Scope::System)],
        removed: vec![("device".into(), "dev2".into())],
        changed_fields: vec!["dev1:state".into()],
        capabilities: none_caps(),
        cursor: "c".into(),
    };
    let map = luwe_services::model::delta_map(&delta);
    for key in [
        "protocol_major",
        "protocol_minor",
        "health",
        "resources",
        "removed",
        "cursor",
        "revision",
    ] {
        assert!(map.contains_key(key), "missing {key}");
    }
}

fn none_caps() -> Option<BTreeMap<String, serde_json::Value>> {
    None
}

#[test]
fn ppd_missing_required_properties_are_not_a_snapshot() {
    assert!(ppd_fields(&props(&[])).is_none());
    assert!(ppd_fields(&props(&[("ActiveProfile", Value::from("balanced"))])).is_none());
    let fields = ppd_fields(&props(&[
        ("ActiveProfile", Value::from("balanced")),
        (
            "Profiles",
            Value::from(Vec::<std::collections::HashMap<String, Value>>::new()),
        ),
    ]))
    .expect("observed profile");
    assert_eq!(fields.get("current"), Some(&serde_json::json!("balanced")));
}

#[test]
fn account_missing_fields_are_null() {
    let fields = account_fields(&props(&[]));
    assert_eq!(fields.get("user_name"), Some(&serde_json::Value::Null));
    assert_eq!(fields.get("real_name"), Some(&serde_json::Value::Null));
    assert_eq!(fields.get("avatar_path"), Some(&serde_json::Value::Null));
}

#[test]
fn bluez_missing_fields_are_null() {
    let adapter = adapter_fields(&props(&[]));
    assert_eq!(adapter.get("name"), Some(&serde_json::Value::Null));
    assert_eq!(adapter.get("address"), Some(&serde_json::Value::Null));
    assert_eq!(adapter.get("powered"), Some(&serde_json::Value::Null));
    let device = device_fields(&props(&[]));
    assert_eq!(device.get("paired"), Some(&serde_json::Value::Null));
    assert_eq!(device.get("connected"), Some(&serde_json::Value::Null));
}

#[tokio::test]
async fn audio_missing_volume_and_mute_are_null() {
    let dump = serde_json::json!([
        {"id": 41, "type": "PipeWire:Interface:Node", "info": {
            "props": {
                "media.class": "Stream/Output/Audio",
                "application.process.id": 4242,
                "application.name": "Firefox"
            }
        }}
    ])
    .to_string();
    let mut owners = HashMap::new();
    owners.insert(4242, "s1".to_string());
    let adapter = AudioAdapter::with_fixture(dump, Arc::new(OwnerMap(owners)));
    let observation = adapter
        .read(&AdapterContext {
            session_id: "s1".into(),
            uid: 1000,
            login_id: "s1.g".into(),
        })
        .await
        .unwrap();
    let node = observation
        .resources
        .iter()
        .find(|resource| resource.id == "41")
        .unwrap();
    assert_eq!(
        node.fields.get("volume_percent"),
        Some(&serde_json::Value::Null)
    );
    assert_eq!(node.fields.get("mute"), Some(&serde_json::Value::Null));
}
