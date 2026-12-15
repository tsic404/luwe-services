//! System-bus helpers shared by the adapters.

use std::collections::HashMap;

use zbus::zvariant::{OwnedValue, Value};
use zbus::Connection;

use crate::protocol::Health;

pub fn opaque(path: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in path.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

pub async fn system_connection() -> Option<Connection> {
    Connection::system().await.ok()
}

pub async fn name_has_owner(conn: &Connection, name: &str) -> bool {
    conn.call_method(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        Some("org.freedesktop.DBus"),
        "NameHasOwner",
        &(name,),
    )
    .await
    .ok()
    .and_then(|reply| reply.body().deserialize::<bool>().ok())
    .unwrap_or(false)
}

pub async fn call_all(
    conn: &Connection,
    destination: &str,
    path: &str,
    interface: &str,
) -> Result<HashMap<String, OwnedValue>, zbus::Error> {
    let reply = conn
        .call_method(
            Some(destination),
            path,
            Some("org.freedesktop.DBus.Properties"),
            "GetAll",
            &(interface,),
        )
        .await?;
    reply.body().deserialize()
}

pub async fn get_property(
    conn: &Connection,
    destination: &str,
    path: &str,
    interface: &str,
    property: &str,
) -> Option<OwnedValue> {
    let reply = conn
        .call_method(
            Some(destination),
            path,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(interface, property),
        )
        .await
        .ok()?;
    reply.body().deserialize().ok()
}

pub fn value_to_json(value: &Value<'_>) -> serde_json::Value {
    use serde_json::json;
    match value {
        Value::Bool(flag) => json!(*flag),
        Value::U8(v) => json!(*v),
        Value::U16(v) => json!(*v),
        Value::U32(v) => json!(*v),
        Value::U64(v) => json!(*v),
        Value::I16(v) => json!(*v),
        Value::I32(v) => json!(*v),
        Value::I64(v) => json!(*v),
        Value::F64(v) => json!(*v),
        Value::Str(text) => json!(text.as_str()),
        Value::ObjectPath(path) => json!(path.as_str()),
        Value::Signature(signature) => json!(signature.to_string()),
        Value::Value(inner) => value_to_json(inner),
        Value::Array(array) => serde_json::Value::Array(array.iter().map(value_to_json).collect()),
        Value::Dict(dict) => {
            let mut map = serde_json::Map::new();
            for (key, item) in dict.iter() {
                if let Value::Str(name) = key {
                    map.insert(name.as_str().to_string(), value_to_json(item));
                }
            }
            serde_json::Value::Object(map)
        }
        Value::Structure(structure) => {
            serde_json::Value::Array(structure.fields().iter().map(value_to_json).collect())
        }
        _ => serde_json::Value::Null,
    }
}

pub fn text(value: &Value<'_>) -> Option<String> {
    match value {
        Value::Str(text) => Some(text.as_str().to_string()),
        Value::ObjectPath(path) => Some(path.as_str().to_string()),
        Value::Value(inner) => text(inner),
        _ => None,
    }
}

pub fn unsigned(value: &Value<'_>) -> Option<u64> {
    match value {
        Value::U8(v) => Some(*v as u64),
        Value::U16(v) => Some(*v as u64),
        Value::U32(v) => Some(*v as u64),
        Value::U64(v) => Some(*v),
        Value::I16(v) => Some(*v as u64),
        Value::I32(v) => Some(*v as u64),
        Value::I64(v) => Some(*v as u64),
        Value::Value(inner) => unsigned(inner),
        _ => None,
    }
}

pub fn signed(value: &Value<'_>) -> Option<i64> {
    match value {
        Value::U8(v) => Some(*v as i64),
        Value::U16(v) => Some(*v as i64),
        Value::U32(v) => Some(*v as i64),
        Value::U64(v) => Some(*v as i64),
        Value::I16(v) => Some(*v as i64),
        Value::I32(v) => Some(*v as i64),
        Value::I64(v) => Some(*v),
        Value::Value(inner) => signed(inner),
        _ => None,
    }
}

pub fn boolean(value: &Value<'_>) -> Option<bool> {
    match value {
        Value::Bool(flag) => Some(*flag),
        Value::Value(inner) => boolean(inner),
        _ => None,
    }
}

pub fn float(value: &Value<'_>) -> Option<f64> {
    match value {
        Value::F64(v) => Some(*v),
        Value::Value(inner) => float(inner),
        other => signed(other).map(|v| v as f64),
    }
}

pub fn text_list(value: &Value<'_>) -> Option<Vec<String>> {
    let Value::Array(array) = value else {
        return None;
    };
    let mut items = Vec::new();
    for item in array.iter() {
        items.push(text(item)?);
    }
    Some(items)
}

pub fn map_text(map: &HashMap<String, OwnedValue>, key: &str) -> Option<String> {
    map.get(key).and_then(|value| text(value))
}

pub fn map_unsigned(map: &HashMap<String, OwnedValue>, key: &str) -> Option<u64> {
    map.get(key).and_then(|value| unsigned(value))
}

pub fn map_signed(map: &HashMap<String, OwnedValue>, key: &str) -> Option<i64> {
    map.get(key).and_then(|value| signed(value))
}

pub fn map_bool(map: &HashMap<String, OwnedValue>, key: &str) -> Option<bool> {
    map.get(key).and_then(|value| boolean(value))
}

pub fn map_float(map: &HashMap<String, OwnedValue>, key: &str) -> Option<f64> {
    map.get(key).and_then(|value| float(value))
}

pub fn map_path(map: &HashMap<String, OwnedValue>, key: &str) -> Option<String> {
    map.get(key).and_then(|value| match &**value {
        Value::ObjectPath(path) => Some(path.as_str().to_string()),
        _ => None,
    })
}

pub fn map_text_list(map: &HashMap<String, OwnedValue>, key: &str) -> Vec<String> {
    map.get(key)
        .and_then(|value| text_list(value))
        .unwrap_or_default()
}

pub fn health_for(available: bool) -> Health {
    if available {
        Health::Online
    } else {
        Health::Offline
    }
}
