//! NetworkManager adapter (C-95, C-98).

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde_json::json;
use zbus::zvariant::{OwnedObjectPath, OwnedValue};
use zbus::Connection;

use super::bus::{
    call_all, map_bool, map_signed, map_text, name_has_owner, system_connection, value_to_json,
};
use super::{Adapter, AdapterContext, AdapterError, DispatchResult, Observation};
use crate::actions::{ActionRequest, Permit};
use crate::model::Resource;
use crate::protocol::Health;

const NM: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const NM_DEVICE: &str = "org.freedesktop.NetworkManager.Device";
const NM_SETTINGS: &str = "org.freedesktop.NetworkManager.Settings";
const NM_CONNECTION: &str = "org.freedesktop.NetworkManager.Settings.Connection";
const NM_ACTIVE: &str = "org.freedesktop.NetworkManager.Connection.Active";

pub fn opaque(path: &str) -> String {
    // Names are display-only (C-94); the id is a digest so consumers cannot
    // address a device by guessing a path suffix.
    // Stable, dependency-free digest: FNV-1a 64.
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in path.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

fn generation_for(path: &str) -> String {
    format!("{}-1", opaque(path))
}

/// The D-Bus operations a NetworkManager action needs. A production backend
/// talks to the system bus; tests inject a controllable one.
#[async_trait]
pub trait NetworkBackend: Send + Sync {
    async fn list_devices(&self) -> Result<Vec<String>, ()>;
    async fn list_profiles(&self) -> Result<Vec<String>, ()>;
    async fn list_active(&self) -> Result<Vec<String>, ()>;
    async fn activate(&self, profile: &str, device: &str) -> Result<String, ()>;
    async fn deactivate(&self, active: &str) -> Result<(), ()>;
    async fn active_devices(&self, active: &str) -> Result<Option<Vec<String>>, ()>;
}

struct SystemNetwork {
    conn: Connection,
}

#[async_trait]
impl NetworkBackend for SystemNetwork {
    async fn list_devices(&self) -> Result<Vec<String>, ()> {
        self.conn
            .call_method(Some(NM), NM_PATH, Some(NM), "GetAllDevices", &())
            .await
            .ok()
            .and_then(|reply| reply.body().deserialize::<Vec<OwnedObjectPath>>().ok())
            .map(|paths| {
                paths
                    .into_iter()
                    .map(|path| path.as_str().to_string())
                    .collect()
            })
            .ok_or(())
    }

    async fn list_profiles(&self) -> Result<Vec<String>, ()> {
        self.conn
            .call_method(
                Some(NM),
                format!("{NM_PATH}/Settings").as_str(),
                Some(NM_SETTINGS),
                "ListConnections",
                &(),
            )
            .await
            .ok()
            .and_then(|reply| reply.body().deserialize::<Vec<OwnedObjectPath>>().ok())
            .map(|paths| {
                paths
                    .into_iter()
                    .map(|path| path.as_str().to_string())
                    .collect()
            })
            .ok_or(())
    }

    async fn list_active(&self) -> Result<Vec<String>, ()> {
        self.conn
            .call_method(
                Some(NM),
                NM_PATH,
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &(NM, "ActiveConnections"),
            )
            .await
            .ok()
            .and_then(|reply| reply.body().deserialize::<OwnedValue>().ok())
            .and_then(|value| {
                value_to_json(&value).as_array().map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str().map(str::to_string))
                        .collect::<Vec<String>>()
                })
            })
            .ok_or(())
    }

    async fn activate(&self, profile: &str, device: &str) -> Result<String, ()> {
        let reply = self
            .conn
            .call_method(
                Some(NM),
                NM_PATH,
                Some(NM),
                "ActivateConnection",
                &(profile, device, "/"),
            )
            .await
            .ok();
        let path = reply
            .and_then(|reply| reply.body().deserialize::<OwnedObjectPath>().ok())
            .ok_or(())?;
        Ok(path.as_str().to_string())
    }

    async fn deactivate(&self, active: &str) -> Result<(), ()> {
        self.conn
            .call_method(
                Some(NM),
                NM_PATH,
                Some(NM),
                "DeactivateConnection",
                &(active,),
            )
            .await
            .map(|_| ())
            .map_err(|_| ())
    }

    async fn active_devices(&self, active: &str) -> Result<Option<Vec<String>>, ()> {
        let props = call_all(&self.conn, NM, active, NM_ACTIVE)
            .await
            .map_err(|_| ())?;
        Ok(active_device_paths(&props))
    }
}

#[derive(Default)]
pub struct NetworkManagerAdapter;

impl NetworkManagerAdapter {
    async fn list_object_paths(
        &self,
        conn: &Connection,
        member: &str,
    ) -> Result<Vec<String>, AdapterError> {
        conn.call_method(Some(NM), NM_PATH, Some(NM), member, &())
            .await
            .ok()
            .and_then(|reply| reply.body().deserialize::<Vec<OwnedObjectPath>>().ok())
            .map(|paths| {
                paths
                    .into_iter()
                    .map(|path| path.as_str().to_string())
                    .collect()
            })
            .ok_or_else(|| AdapterError::Incompatible(vec![NM_DEVICE.to_string()]))
    }

    async fn list_settings_paths(&self, conn: &Connection) -> Result<Vec<String>, AdapterError> {
        let settings_path = format!("{NM_PATH}/Settings");
        conn.call_method(
            Some(NM),
            settings_path.as_str(),
            Some(NM_SETTINGS),
            "ListConnections",
            &(),
        )
        .await
        .ok()
        .and_then(|reply| reply.body().deserialize::<Vec<OwnedObjectPath>>().ok())
        .map(|paths| {
            paths
                .into_iter()
                .map(|path| path.as_str().to_string())
                .collect()
        })
        .ok_or_else(|| AdapterError::Incompatible(vec![NM_CONNECTION.to_string()]))
    }

    async fn active_paths(&self, conn: &Connection) -> Result<Vec<String>, AdapterError> {
        conn.call_method(
            Some(NM),
            NM_PATH,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(NM, "ActiveConnections"),
        )
        .await
        .ok()
        .and_then(|reply| reply.body().deserialize::<OwnedValue>().ok())
        .and_then(|value| {
            crate::adapters::bus::value_to_json(&value)
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str().map(str::to_string))
                        .collect::<Vec<String>>()
                })
        })
        .ok_or_else(|| AdapterError::Incompatible(vec![NM_ACTIVE.to_string()]))
    }
}

#[async_trait]
impl Adapter for NetworkManagerAdapter {
    fn domain(&self) -> &'static str {
        "network"
    }

    fn backend_id(&self) -> &'static str {
        "network"
    }

    async fn probe(&self) -> Health {
        let Some(conn) = system_connection().await else {
            return Health::Offline;
        };
        if !name_has_owner(&conn, NM).await {
            return Health::Offline;
        }
        match conn
            .call_method(
                Some(NM),
                NM_PATH,
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &(NM, "Version"),
            )
            .await
        {
            Ok(_) => Health::Online,
            Err(_) => Health::Incompatible,
        }
    }

    async fn read(&self, _context: &AdapterContext) -> Result<Observation, AdapterError> {
        let conn = system_connection().await.ok_or(AdapterError::Unavailable)?;
        let devices = self.list_object_paths(&conn, "GetAllDevices").await?;
        let profiles = self.list_settings_paths(&conn).await?;
        let active = self.active_paths(&conn).await?;
        let mut resources = Vec::new();

        for path in devices {
            let props = call_all(&conn, NM, &path, NM_DEVICE)
                .await
                .map_err(|_| AdapterError::Incompatible(vec![NM_DEVICE.to_string()]))?;
            let name = map_text(&props, "Interface")
                .ok_or_else(|| AdapterError::Incompatible(vec![NM_DEVICE.to_string()]))?;
            let device_type = map_signed(&props, "DeviceType")
                .ok_or_else(|| AdapterError::Incompatible(vec![NM_DEVICE.to_string()]))?;
            let state = map_signed(&props, "State")
                .ok_or_else(|| AdapterError::Incompatible(vec![NM_DEVICE.to_string()]))?;
            let managed = map_bool(&props, "Managed")
                .ok_or_else(|| AdapterError::Incompatible(vec![NM_DEVICE.to_string()]))?;
            let mut fields = BTreeMap::new();
            fields.insert("name".into(), json!(name));
            fields.insert("device_type".into(), json!(device_type));
            fields.insert("state".into(), json!(state));
            fields.insert("managed".into(), json!(managed));
            resources.push(Resource::new(
                opaque(&path),
                generation_for(&path),
                "device",
                crate::protocol::Scope::System,
                fields,
            ));
        }

        for path in profiles {
            let reply = conn
                .call_method(
                    Some(NM),
                    path.as_str(),
                    Some(NM_CONNECTION),
                    "GetSettings",
                    &(),
                )
                .await
                .map_err(|_| AdapterError::Incompatible(vec![NM_CONNECTION.to_string()]))?;
            let settings: std::collections::HashMap<
                String,
                std::collections::HashMap<String, OwnedValue>,
            > = reply
                .body()
                .deserialize()
                .map_err(|_| AdapterError::Incompatible(vec![NM_CONNECTION.to_string()]))?;
            let connection = settings
                .get("connection")
                .ok_or_else(|| AdapterError::Incompatible(vec![NM_CONNECTION.to_string()]))?;
            let name = map_text(connection, "id")
                .ok_or_else(|| AdapterError::Incompatible(vec![NM_CONNECTION.to_string()]))?;
            let type_name = map_text(connection, "type")
                .ok_or_else(|| AdapterError::Incompatible(vec![NM_CONNECTION.to_string()]))?;
            let mut fields = BTreeMap::new();
            fields.insert("name".into(), json!(name));
            fields.insert("type".into(), json!(type_name));
            // Credentials never enter the projection (C-95).
            resources.push(Resource::new(
                opaque(&path),
                generation_for(&path),
                "profile",
                crate::protocol::Scope::System,
                fields,
            ));
        }

        for path in active {
            let props = call_all(&conn, NM, &path, NM_ACTIVE)
                .await
                .map_err(|_| AdapterError::Incompatible(vec![NM_ACTIVE.to_string()]))?;
            let state = map_signed(&props, "State")
                .ok_or_else(|| AdapterError::Incompatible(vec![NM_ACTIVE.to_string()]))?;
            let devices = active_device_paths(&props);
            let mut fields = BTreeMap::new();
            fields.insert("state".into(), json!(state));
            fields.insert(
                "devices".into(),
                match &devices {
                    Some(items) => {
                        json!(items.iter().map(|path| opaque(path)).collect::<Vec<_>>())
                    }
                    None => serde_json::Value::Null,
                },
            );
            if let Some(first) = devices.as_ref().and_then(|items| items.first()) {
                fields.insert("device".into(), json!(opaque(first)));
            }
            resources.push(Resource::new(
                opaque(&path),
                generation_for(&path),
                "active_connection",
                crate::protocol::Scope::System,
                fields,
            ));
        }

        let capabilities = network_capabilities();
        Ok(Observation {
            resources,
            capabilities,
            evidence: "NetworkManager.GetAllDevices + Settings.ListConnections".into(),
            missing_interfaces: Vec::new(),
            version_probe: "NetworkManager".into(),
        })
    }

    async fn execute(
        &self,
        _context: &AdapterContext,
        request: &ActionRequest,
        permit: Option<&Permit>,
    ) -> DispatchResult {
        let Some(conn) = system_connection().await else {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("backend_unavailable".into()),
            };
        };
        self.execute_with(&SystemNetwork { conn }, request, permit)
            .await
    }
}

impl NetworkManagerAdapter {
    /// Action path with an injected backend, so every read-back and failure
    /// branch is testable without a live NetworkManager.
    pub async fn execute_with(
        &self,
        backend: &dyn NetworkBackend,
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
        match request.kind.as_str() {
            "network.activate_saved" => {
                let devices = match backend.list_devices().await {
                    Ok(paths) => paths,
                    Err(_) => return backend_error(),
                };
                let profiles = match backend.list_profiles().await {
                    Ok(paths) => paths,
                    Err(_) => return backend_error(),
                };
                let device = devices
                    .into_iter()
                    .find(|path| opaque(path) == request.targets[0].id);
                let profile = profiles
                    .into_iter()
                    .find(|path| opaque(path) == request.targets[1].id);
                let (Some(device), Some(profile)) = (device, profile) else {
                    return DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some("target_gone".into()),
                    };
                };
                let active = match backend.activate(&profile, &device).await {
                    Ok(path) => path,
                    Err(_) => return backend_error(),
                };
                let observed = match backend.active_devices(&active).await {
                    Ok(paths) => paths,
                    Err(_) => return backend_error(),
                };
                if observed
                    .map(|paths| paths.iter().any(|path| path == &device))
                    .unwrap_or(false)
                {
                    DispatchResult {
                        accepted: true,
                        evidence: "ActiveConnection.Devices read-back".into(),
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
            "network.disconnect" => {
                let before = match backend.list_active().await {
                    Ok(paths) => paths,
                    Err(_) => return backend_error(),
                };
                let Some(active) = before
                    .iter()
                    .find(|path| opaque(path) == request.targets[0].id)
                    .cloned()
                else {
                    return DispatchResult {
                        accepted: false,
                        evidence: String::new(),
                        failure: Some("target_gone".into()),
                    };
                };
                if backend.deactivate(&active).await.is_err() {
                    return backend_error();
                }
                let remaining = match backend.list_active().await {
                    Ok(paths) => paths,
                    Err(_) => return backend_error(),
                };
                if disconnect_confirmed(&before, &active, &remaining) {
                    DispatchResult {
                        accepted: true,
                        evidence: "ActiveConnections read-back confirms only the target left"
                            .into(),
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
                accepted: false,
                evidence: String::new(),
                failure: Some("unsupported".into()),
            },
        }
    }
}

fn backend_error() -> DispatchResult {
    DispatchResult {
        accepted: false,
        evidence: String::new(),
        failure: Some("backend_error".into()),
    }
}

/// C-98: a disconnect is confirmed only when the target is gone and every
/// other active connection is unchanged.
pub fn disconnect_confirmed(before: &[String], target: &str, after: &[String]) -> bool {
    use std::collections::BTreeSet;
    let expected: BTreeSet<&str> = before
        .iter()
        .map(String::as_str)
        .filter(|path| *path != target)
        .collect();
    let actual: BTreeSet<&str> = after.iter().map(String::as_str).collect();
    !actual.contains(target) && actual == expected
}

/// `Connection.Active.Devices` is `ao`; `None` means the property was absent.
pub fn active_device_paths(
    props: &std::collections::HashMap<String, OwnedValue>,
) -> Option<Vec<String>> {
    props.get("Devices").and_then(|value| {
        value_to_json(value).as_array().map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect::<Vec<String>>()
        })
    })
}

/// Read and write capabilities the NetworkManager adapter publishes.
pub fn network_capabilities() -> BTreeMap<String, serde_json::Value> {
    BTreeMap::from([
        ("read_link".to_string(), json!(true)),
        ("activate".to_string(), json!(true)),
        ("disconnect".to_string(), json!(true)),
    ])
}
