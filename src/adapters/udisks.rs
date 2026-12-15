//! UDisks2 volume adapter (C-95, C-99).
//!
//! A visible volume is not file-access permission. Mount/unmount is offered
//! only for unencrypted filesystems the backend lists, and success is the same
//! object's `MountPoints` read-back.

use std::collections::{BTreeMap, HashMap};

use async_trait::async_trait;
use serde_json::json;
use zbus::zvariant::{OwnedObjectPath, OwnedValue};
use zbus::Connection;

use super::bus::{
    call_all, map_bool, map_text, map_unsigned, name_has_owner, system_connection, value_to_json,
};
use super::{Adapter, AdapterContext, AdapterError, DispatchResult, Observation};
use crate::actions::{ActionRequest, Permit};
use crate::model::Resource;
use crate::protocol::{Health, Scope};

const UDISKS: &str = "org.freedesktop.UDisks2";
const BLOCK: &str = "org.freedesktop.UDisks2.Block";
const FILESYSTEM: &str = "org.freedesktop.UDisks2.Filesystem";
const ENCRYPTED: &str = "org.freedesktop.UDisks2.Encrypted";

fn opaque(path: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in path.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

type ManagedObjects = HashMap<String, HashMap<String, HashMap<String, OwnedValue>>>;

#[derive(Default)]
pub struct UDisksAdapter;

async fn managed(conn: &zbus::Connection) -> Option<ManagedObjects> {
    let reply = conn
        .call_method(
            Some(UDISKS),
            "/org/freedesktop/UDisks2",
            Some("org.freedesktop.DBus.ObjectManager"),
            "GetManagedObjects",
            &(),
        )
        .await
        .ok()?;
    let raw: HashMap<OwnedObjectPath, HashMap<String, HashMap<String, OwnedValue>>> =
        reply.body().deserialize().ok()?;
    Some(
        raw.into_iter()
            .map(|(path, ifaces)| (path.as_str().to_string(), ifaces))
            .collect(),
    )
}

/// Decode `Filesystem.MountPoints` (`aay`); `None` means no observation.
pub fn mount_points(props: &HashMap<String, OwnedValue>) -> Option<Vec<String>> {
    props.get("MountPoints").and_then(|value| {
        value_to_json(value).as_array().map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let bytes: Vec<u8> = item
                        .as_array()?
                        .iter()
                        .filter_map(|byte| byte.as_u64().map(|value| value as u8))
                        .collect();
                    String::from_utf8(bytes).ok()
                })
                .collect::<Vec<String>>()
        })
    })
}

/// Build one `block` resource from UDisks2 interfaces.
pub fn filesystem_resource(
    path: &str,
    interfaces: &HashMap<String, HashMap<String, OwnedValue>>,
) -> Option<Resource> {
    let filesystem = interfaces.get(FILESYSTEM)?;
    let block = interfaces.get(BLOCK);
    let encrypted = interfaces.contains_key(ENCRYPTED);
    let mount_points = mount_points(filesystem);
    let label = block.and_then(|props| map_text(props, "IdLabel"));
    let fs_type = block.and_then(|props| map_text(props, "IdType"));
    let read_only = block.and_then(|props| map_bool(props, "ReadOnly"));
    let size = block.and_then(|props| map_unsigned(props, "Size"));
    let mounted = mount_points.as_ref().map(|points| !points.is_empty());
    // Mounting needs a writable, unencrypted, observed-unmounted filesystem;
    // unmounting only needs an observed existing mount, so read-only is valid.
    let mountable = !encrypted
        && fs_type
            .as_deref()
            .map(|kind| !kind.is_empty())
            .unwrap_or(false)
        && read_only == Some(false)
        && mounted == Some(false);
    let unmountable = !encrypted && mounted == Some(true);
    let id = opaque(path);
    let mut fields = BTreeMap::new();
    fields.insert("label".into(), json!(label));
    fields.insert("fs_type".into(), json!(fs_type));
    fields.insert("size".into(), json!(size));
    fields.insert("mounted".into(), json!(mounted));
    fields.insert("mount_points".into(), json!(mount_points));
    fields.insert("read_only".into(), json!(read_only));
    fields.insert("encrypted".into(), json!(encrypted));
    fields.insert("write_capable".into(), json!(mountable));
    fields.insert("unmount_capable".into(), json!(unmountable));
    // C-99: a visible volume is not file access permission.
    fields.insert("file_access_granted".into(), json!(false));
    Some(Resource::new(
        id.clone(),
        format!("{id}-1"),
        "block",
        Scope::System,
        fields,
    ))
}

/// The facts an action needs for one block device.
#[derive(Clone, Debug)]
pub struct BlockFacts {
    pub encrypted: bool,
    pub mount_points: Option<Vec<String>>,
    pub fs_type: Option<String>,
    pub read_only: Option<bool>,
}

/// The UDisks2 operations an action needs. The production backend talks to the
/// system bus; tests inject a controllable one.
#[async_trait]
pub trait UdisksBackend: Send + Sync {
    async fn find(&self, id: &str) -> Result<Option<BlockFacts>, ()>;
    async fn mount(&self, id: &str) -> Result<(), String>;
    async fn unmount(&self, id: &str) -> Result<(), String>;
    async fn mount_points(&self, id: &str) -> Result<Option<Vec<String>>, ()>;
}

struct SystemUdisks {
    conn: Connection,
}

#[async_trait]
impl UdisksBackend for SystemUdisks {
    async fn find(&self, id: &str) -> Result<Option<BlockFacts>, ()> {
        let Some(objects) = managed(&self.conn).await else {
            return Ok(None);
        };
        let Some((_path, interfaces)) = objects
            .iter()
            .find(|(path, ifaces)| ifaces.contains_key(FILESYSTEM) && opaque(path) == id)
        else {
            return Ok(None);
        };
        Ok(Some(BlockFacts {
            encrypted: interfaces.contains_key(ENCRYPTED),
            mount_points: mount_points(interfaces.get(FILESYSTEM).expect("checked above")),
            fs_type: interfaces
                .get(BLOCK)
                .and_then(|props| map_text(props, "IdType")),
            read_only: interfaces
                .get(BLOCK)
                .and_then(|props| map_bool(props, "ReadOnly")),
        }))
    }

    async fn mount(&self, id: &str) -> Result<(), String> {
        let path = self.resolve_path(id).await?;
        self.call("Mount", &path).await
    }

    async fn unmount(&self, id: &str) -> Result<(), String> {
        let path = self.resolve_path(id).await?;
        self.call("Unmount", &path).await
    }

    async fn mount_points(&self, id: &str) -> Result<Option<Vec<String>>, ()> {
        let path = self.resolve_path(id).await.map_err(|_| ())?;
        let props = call_all(&self.conn, UDISKS, &path, FILESYSTEM)
            .await
            .map_err(|_| ())?;
        Ok(mount_points(&props))
    }
}

impl SystemUdisks {
    async fn resolve_path(&self, id: &str) -> Result<String, String> {
        let Some(objects) = managed(&self.conn).await else {
            return Err("backend_unavailable".into());
        };
        objects
            .iter()
            .find(|(path, ifaces)| ifaces.contains_key(FILESYSTEM) && opaque(path) == id)
            .map(|(path, _)| path.clone())
            .ok_or_else(|| "target_gone".into())
    }

    async fn call(&self, member: &str, path: &str) -> Result<(), String> {
        let options: std::collections::HashMap<String, zbus::zvariant::Value> =
            std::collections::HashMap::new();
        self.conn
            .call_method(Some(UDISKS), path, Some(FILESYSTEM), member, &(options,))
            .await
            .map(|_| ())
            .map_err(|error| error.to_string().to_ascii_lowercase())
    }
}

#[async_trait]
impl Adapter for UDisksAdapter {
    fn domain(&self) -> &'static str {
        "volume"
    }

    fn backend_id(&self) -> &'static str {
        "udisks"
    }

    async fn probe(&self) -> Health {
        let Some(conn) = system_connection().await else {
            return Health::Offline;
        };
        if !name_has_owner(&conn, UDISKS).await {
            return Health::Offline;
        }
        if managed(&conn).await.is_some() {
            Health::Online
        } else {
            Health::Incompatible
        }
    }

    async fn read(&self, _context: &AdapterContext) -> Result<Observation, AdapterError> {
        let conn = system_connection().await.ok_or(AdapterError::Unavailable)?;
        let objects = managed(&conn)
            .await
            .ok_or_else(|| AdapterError::Incompatible(vec![FILESYSTEM.to_string()]))?;
        let mut resources = Vec::new();
        let mut mountable = false;
        let mut unmountable = false;
        for (path, interfaces) in &objects {
            if let Some(resource) = filesystem_resource(path, interfaces) {
                mountable |= resource.field_bool("write_capable").unwrap_or(false);
                unmountable |= resource.field_bool("unmount_capable").unwrap_or(false);
                resources.push(resource);
            }
        }
        Ok(Observation {
            resources,
            capabilities: BTreeMap::from([
                ("read_volumes".to_string(), json!(true)),
                ("mount".to_string(), json!(mountable)),
                ("unmount".to_string(), json!(unmountable)),
            ]),
            evidence: "UDisks2 GetManagedObjects".into(),
            missing_interfaces: Vec::new(),
            version_probe: "UDisks2 ObjectManager".into(),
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
        self.execute_with(&SystemUdisks { conn }, request, permit)
            .await
    }
}

impl UDisksAdapter {
    /// Action path with an injected backend, so mount/unmount read-back and
    /// failure branches are testable without a live UDisks2.
    pub async fn execute_with(
        &self,
        backend: &dyn UdisksBackend,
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
        let target = request.targets[0].id.as_str();
        let facts = match backend.find(target).await {
            Ok(Some(facts)) => facts,
            Ok(None) => {
                return DispatchResult {
                    accepted: false,
                    evidence: String::new(),
                    failure: Some("target_gone".into()),
                }
            }
            Err(_) => {
                return DispatchResult {
                    accepted: false,
                    evidence: String::new(),
                    failure: Some("backend_error".into()),
                }
            }
        };
        if facts.encrypted {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("not_authorized".into()),
            };
        }
        let mountable = facts
            .fs_type
            .as_deref()
            .map(|kind| !kind.is_empty())
            .unwrap_or(false)
            && facts.read_only == Some(false)
            && matches!(facts.mount_points.as_ref(), Some(points) if points.is_empty());
        let unmountable = matches!(
            facts.mount_points.as_ref(),
            Some(points) if !points.is_empty()
        );
        let member = match request.kind.as_str() {
            "volume.mount" if mountable => "Mount",
            "volume.unmount" if unmountable => "Unmount",
            "volume.mount" | "volume.unmount" => {
                return DispatchResult {
                    accepted: false,
                    evidence: String::new(),
                    failure: Some("unsupported".into()),
                }
            }
            _ => {
                return DispatchResult {
                    accepted: false,
                    evidence: String::new(),
                    failure: Some("unsupported".into()),
                }
            }
        };
        let result = if member == "Mount" {
            backend.mount(target).await
        } else {
            backend.unmount(target).await
        };
        if let Err(text) = result {
            let failure = if text.contains("busy") {
                "busy"
            } else {
                "failed"
            };
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some(failure.into()),
            };
        }
        let Some(points) = backend.mount_points(target).await.ok().flatten() else {
            return DispatchResult {
                accepted: true,
                evidence: String::new(),
                failure: None,
            };
        };
        let mounted = !points.is_empty();
        let expected = member == "Mount";
        if mounted == expected {
            DispatchResult {
                accepted: true,
                evidence: "Filesystem.MountPoints read-back".into(),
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
