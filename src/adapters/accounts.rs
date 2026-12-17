//! AccountsService adapter (C-85, C-86).

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde_json::json;
use zbus::zvariant::OwnedObjectPath;

use super::bus::{call_all, map_text, name_has_owner, system_connection};
use super::{Adapter, AdapterContext, AdapterError, DispatchResult, Observation};
use crate::actions::{ActionRequest, Permit};
use crate::model::Resource;
use crate::protocol::{Health, Scope};

const ACCOUNTS: &str = "org.freedesktop.Accounts";
const ACCOUNT: &str = "org.freedesktop.Accounts.User";
const MANAGER_PATH: &str = "/org/freedesktop/Accounts";

fn opaque(path: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in path.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

#[derive(Default)]
pub struct AccountsAdapter;

async fn own_path(conn: &zbus::Connection, uid: u32) -> Option<OwnedObjectPath> {
    let reply = conn
        .call_method(
            Some(ACCOUNTS),
            MANAGER_PATH,
            Some(ACCOUNTS),
            "FindUserById",
            &(uid as i64,),
        )
        .await
        .ok()?;
    reply.body().deserialize().ok()
}

/// Account fields; a missing property stays `null`.
pub fn account_fields(
    props: &std::collections::HashMap<String, zbus::zvariant::OwnedValue>,
) -> BTreeMap<String, serde_json::Value> {
    let avatar = map_text(props, "IconFile").filter(|value| !value.is_empty());
    let mut fields = BTreeMap::new();
    fields.insert("user_name".into(), json!(map_text(props, "UserName")));
    fields.insert("real_name".into(), json!(map_text(props, "RealName")));
    fields.insert("avatar_path".into(), json!(avatar));
    fields.insert("avatar_is_default".into(), json!(avatar.is_none()));
    fields
}

#[async_trait]
impl Adapter for AccountsAdapter {
    fn domain(&self) -> &'static str {
        "account_profile"
    }

    fn backend_id(&self) -> &'static str {
        "accounts"
    }

    async fn probe(&self) -> Health {
        let Some(conn) = system_connection().await else {
            return Health::Offline;
        };
        if !name_has_owner(&conn, ACCOUNTS).await {
            return Health::Offline;
        }
        let uid = current_uid();
        match own_path(&conn, uid).await {
            Some(_) => Health::Online,
            None => Health::Incompatible,
        }
    }

    async fn read(&self, context: &AdapterContext) -> Result<Observation, AdapterError> {
        let conn = system_connection().await.ok_or(AdapterError::Unavailable)?;
        let path = own_path(&conn, context.uid)
            .await
            .ok_or(AdapterError::Unavailable)?;
        let props = call_all(&conn, ACCOUNTS, path.as_str(), ACCOUNT)
            .await
            .map_err(|_| AdapterError::Unavailable)?;
        let fields = account_fields(&props);
        let id = opaque(path.as_str());
        Ok(Observation {
            resources: vec![Resource::new(
                id.clone(),
                format!("{id}-1"),
                "account",
                Scope::Login,
                fields,
            )],
            capabilities: BTreeMap::from([("set_avatar".to_string(), json!(true))]),
            evidence: "Accounts.FindUserById + User.GetAll".into(),
            missing_interfaces: Vec::new(),
            version_probe: "org.freedesktop.Accounts".into(),
        })
    }

    async fn execute(
        &self,
        context: &AdapterContext,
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
        if request.kind != "account.set_avatar" {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("unsupported".into()),
            };
        }
        let Some(avatar) = request.values.get("avatar_path").and_then(|v| v.as_str()) else {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("invalid_field".into()),
            };
        };
        let Some(conn) = system_connection().await else {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("backend_unavailable".into()),
            };
        };
        let Some(path) = own_path(&conn, context.uid).await else {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("target_gone".into()),
            };
        };
        let result = conn
            .call_method(
                Some(ACCOUNTS),
                path.as_str(),
                Some(ACCOUNT),
                "SetIconFile",
                &(avatar,),
            )
            .await;
        if result.is_err() {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("failed".into()),
            };
        }
        match call_all(&conn, ACCOUNTS, path.as_str(), ACCOUNT).await {
            Ok(props) if map_text(&props, "IconFile").as_deref() == Some(avatar) => {
                DispatchResult {
                    accepted: true,
                    evidence: "Accounts.User.IconFile read-back".into(),
                    failure: None,
                }
            }
            _ => DispatchResult {
                accepted: true,
                evidence: String::new(),
                failure: None,
            },
        }
    }
}

fn current_uid() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| {
            text.lines()
                .find(|line| line.starts_with("Uid:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|value| value.parse().ok())
        })
        .unwrap_or(0)
}
