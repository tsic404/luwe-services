//! logind power actions (C-81) and inhibition facts.

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde_json::json;

use super::bus::{name_has_owner, system_connection};
use super::{Adapter, AdapterContext, AdapterError, DispatchResult, Observation};
use crate::actions::{ActionRequest, Permit};
use crate::model::Resource;
use crate::protocol::{Health, Scope};

const LOGIND: &str = "org.freedesktop.login1";
const LOGIND_PATH: &str = "/org/freedesktop/login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";

#[derive(Default)]
pub struct LogindAdapter;

async fn can(conn: &zbus::Connection, member: &str) -> Option<String> {
    conn.call_method(Some(LOGIND), LOGIND_PATH, Some(MANAGER), member, &())
        .await
        .ok()
        .and_then(|reply| reply.body().deserialize::<String>().ok())
}

#[async_trait]
impl Adapter for LogindAdapter {
    fn domain(&self) -> &'static str {
        "power_action"
    }

    fn backend_id(&self) -> &'static str {
        "logind"
    }

    async fn probe(&self) -> Health {
        let Some(conn) = system_connection().await else {
            return Health::Offline;
        };
        if !name_has_owner(&conn, LOGIND).await {
            return Health::Offline;
        }
        if can(&conn, "CanPowerOff").await.is_some() {
            Health::Online
        } else {
            Health::Incompatible
        }
    }

    async fn read(&self, _context: &AdapterContext) -> Result<Observation, AdapterError> {
        let conn = system_connection().await.ok_or(AdapterError::Unavailable)?;
        let mut availability = serde_json::Map::new();
        let mut capabilities = BTreeMap::new();
        for (kind, member, capability) in [
            ("power.suspend", "CanSuspend", "suspend"),
            ("power.hibernate", "CanHibernate", "hibernate"),
            ("power.reboot", "CanReboot", "reboot"),
            ("power.poweroff", "CanPowerOff", "poweroff"),
        ] {
            // A missing answer is an incompatible interface, never a capability.
            let value = can(&conn, member)
                .await
                .ok_or_else(|| AdapterError::Incompatible(vec![MANAGER.to_string()]))?;
            capabilities.insert(capability.to_string(), json!(logind_capability(&value)));
            availability.insert(kind.to_string(), json!(value));
        }
        let reply = conn
            .call_method(
                Some(LOGIND),
                LOGIND_PATH,
                Some(MANAGER),
                "ListInhibitors",
                &(),
            )
            .await
            .map_err(|_| AdapterError::Incompatible(vec![MANAGER.to_string()]))?;
        let rows: Vec<(String, String, String, String, u32, u32)> = reply
            .body()
            .deserialize()
            .map_err(|_| AdapterError::Incompatible(vec![MANAGER.to_string()]))?;
        let inhibitors = rows
            .into_iter()
            .map(|(what, who, why, mode, uid, pid)| {
                json!({"what": what, "who": who, "why": why, "mode": mode, "uid": uid, "pid": pid})
            })
            .collect::<Vec<_>>();
        let mut fields = BTreeMap::new();
        fields.insert(
            "availability".into(),
            serde_json::Value::Object(availability),
        );
        fields.insert("inhibitors".into(), json!(inhibitors));
        Ok(Observation {
            resources: vec![Resource::new(
                "logind",
                "logind-1",
                "power_actions",
                Scope::System,
                fields,
            )],
            capabilities,
            evidence: "logind Can* + ListInhibitors".into(),
            missing_interfaces: Vec::new(),
            version_probe: "logind Manager".into(),
        })
    }

    async fn execute(
        &self,
        _context: &AdapterContext,
        request: &ActionRequest,
        _permit: Option<&Permit>,
    ) -> DispatchResult {
        let member = match request.kind.as_str() {
            "power.suspend" => "Suspend",
            "power.hibernate" => "Hibernate",
            "power.reboot" => "Reboot",
            "power.poweroff" => "PowerOff",
            _ => {
                return DispatchResult {
                    accepted: false,
                    evidence: String::new(),
                    failure: Some("unsupported".into()),
                }
            }
        };
        let Some(conn) = system_connection().await else {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("backend_unavailable".into()),
            };
        };
        let result = conn
            .call_method(Some(LOGIND), LOGIND_PATH, Some(MANAGER), member, &(false,))
            .await;
        if result.is_err() {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("backend_error".into()),
            };
        }
        // C-81: the method return means "submitted" only; no independent observer
        // has confirmed the machine state, so no evidence is claimed.
        DispatchResult {
            accepted: true,
            evidence: String::new(),
            failure: None,
        }
    }
}

/// Only an explicit `yes` is a granted power capability; `challenge`, `na`
/// and the absence of an answer are not.
pub fn logind_capability(value: &str) -> bool {
    value == "yes"
}
