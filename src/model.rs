//! Snapshot, delta, resource and cursor types (C-94).

use std::collections::BTreeMap;

use serde_json::Value as Json;
use zbus::zvariant::{serialized::Context, to_bytes, Endian, Value};

use crate::protocol::{Health, Scope, ValueMap};
use crate::{PROTOCOL_MAJOR, PROTOCOL_MINOR};

pub const CURSOR_VERSION: &str = "v1";

#[derive(Debug, Clone)]
pub struct Resource {
    pub id: String,
    pub generation: String,
    pub kind: String,
    pub scope: Scope,
    /// Field values as JSON.
    ///
    /// `null` means "no observation for this field". D-Bus variants cannot carry
    /// null, so the encoder omits the field from `fields` and names it in
    /// `missing_fields`; that pair is the documented explicit representation.
    pub fields: BTreeMap<String, Json>,
}

impl Resource {
    pub fn new(
        id: impl Into<String>,
        generation: impl Into<String>,
        kind: impl Into<String>,
        scope: Scope,
        fields: BTreeMap<String, Json>,
    ) -> Self {
        Self {
            id: id.into(),
            generation: generation.into(),
            kind: kind.into(),
            scope,
            fields,
        }
    }

    pub fn field_str(&self, name: &str) -> Option<&str> {
        self.fields.get(name).and_then(Json::as_str)
    }

    pub fn field_bool(&self, name: &str) -> Option<bool> {
        self.fields.get(name).and_then(Json::as_bool)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    pub login_generation: String,
    pub backend_id: String,
    pub source_generation: String,
    pub revision: u64,
}

impl Cursor {
    pub fn new(
        login_generation: impl Into<String>,
        backend_id: impl Into<String>,
        source_generation: impl Into<String>,
        revision: u64,
    ) -> Self {
        Self {
            login_generation: login_generation.into(),
            backend_id: backend_id.into(),
            source_generation: source_generation.into(),
            revision,
        }
    }

    pub fn encode(&self) -> String {
        format!(
            "{}:{}:{}:{}:{}",
            CURSOR_VERSION,
            self.login_generation,
            self.backend_id,
            self.source_generation,
            self.revision
        )
    }

    pub fn decode(token: &str) -> Option<Self> {
        let mut parts = token.splitn(5, ':');
        if parts.next()? != CURSOR_VERSION {
            return None;
        }
        Some(Self {
            login_generation: parts.next()?.to_string(),
            backend_id: parts.next()?.to_string(),
            source_generation: parts.next()?.to_string(),
            revision: parts.next()?.parse().ok()?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub domain: String,
    pub backend_id: String,
    pub login_id: String,
    pub login_generation: String,
    pub source_generation: String,
    pub revision: u64,
    pub observed_at: u64,
    pub health: Health,
    pub capabilities: BTreeMap<String, Json>,
    /// Why a write capability is closed; diagnostics only, never wire.
    pub capability_reasons: BTreeMap<String, String>,
    pub resources: Vec<Resource>,
    pub cursor: String,
}

#[derive(Debug, Clone)]
pub struct Delta {
    pub domain: String,
    pub backend_id: String,
    pub login_id: String,
    pub login_generation: String,
    pub source_generation: String,
    pub revision: u64,
    pub observed_at: u64,
    pub health: Health,
    /// Every resource whose fields or generation changed, with its current value.
    pub resources: Vec<Resource>,
    /// Resources that disappeared in this commit, as `(kind, id)`.
    pub removed: Vec<(String, String)>,
    pub changed_fields: Vec<String>,
    pub capabilities: Option<BTreeMap<String, Json>>,
    pub cursor: String,
}

/// Encode one JSON value, or `None` for an explicit "no observation" null.
pub fn json_to_value(value: &Json) -> Option<Value<'static>> {
    match value {
        Json::Bool(flag) => Some(Value::from(*flag)),
        Json::Number(number) => {
            if let Some(unsigned) = number.as_u64() {
                Some(Value::from(unsigned))
            } else if let Some(signed) = number.as_i64() {
                Some(Value::from(signed))
            } else {
                Some(Value::from(number.as_f64().unwrap_or_default()))
            }
        }
        Json::String(text) => Some(Value::from(text.clone())),
        Json::Array(items) => {
            if items.iter().all(|item| item.is_string()) {
                Some(Value::from(
                    items
                        .iter()
                        .map(|item| item.as_str().unwrap_or_default().to_string())
                        .collect::<Vec<_>>(),
                ))
            } else {
                Some(Value::from(
                    items.iter().filter_map(json_to_value).collect::<Vec<_>>(),
                ))
            }
        }
        Json::Object(map) => Some(Value::from(
            map.iter()
                .filter_map(|(key, item)| json_to_value(item).map(|value| (key.clone(), value)))
                .collect::<ValueMap>(),
        )),
        Json::Null => None,
    }
}

fn fields_value(resource: &Resource) -> (Value<'static>, Vec<String>) {
    let mut values = ValueMap::new();
    let mut missing = Vec::new();
    for (key, item) in &resource.fields {
        match json_to_value(item) {
            Some(value) => {
                values.insert(key.clone(), value);
            }
            None => missing.push(key.clone()),
        }
    }
    (Value::from(values), missing)
}

pub fn resource_map(resource: &Resource) -> ValueMap {
    let mut map = ValueMap::new();
    map.insert("id".into(), Value::from(resource.id.clone()));
    map.insert(
        "generation".into(),
        Value::from(resource.generation.clone()),
    );
    map.insert("kind".into(), Value::from(resource.kind.clone()));
    map.insert("scope".into(), Value::from(resource.scope.as_str()));
    let (fields, missing) = fields_value(resource);
    map.insert("fields".into(), fields);
    map.insert("missing_fields".into(), Value::from(missing));
    map
}

fn capabilities_value(capabilities: &BTreeMap<String, Json>) -> Value<'static> {
    Value::from(
        capabilities
            .iter()
            .filter_map(|(key, item)| json_to_value(item).map(|value| (key.clone(), value)))
            .collect::<ValueMap>(),
    )
}

pub fn snapshot_map(snapshot: &Snapshot) -> ValueMap {
    let mut map = ValueMap::new();
    map.insert("protocol_major".into(), Value::from(PROTOCOL_MAJOR));
    map.insert("protocol_minor".into(), Value::from(PROTOCOL_MINOR));
    map.insert("login_id".into(), Value::from(snapshot.login_id.clone()));
    map.insert(
        "login_generation".into(),
        Value::from(snapshot.login_generation.clone()),
    );
    map.insert("domain".into(), Value::from(snapshot.domain.clone()));
    map.insert(
        "backend_id".into(),
        Value::from(snapshot.backend_id.clone()),
    );
    map.insert(
        "source_generation".into(),
        Value::from(snapshot.source_generation.clone()),
    );
    map.insert("revision".into(), Value::from(snapshot.revision));
    map.insert("observed_at".into(), Value::from(snapshot.observed_at));
    map.insert("health".into(), Value::from(snapshot.health.as_str()));
    map.insert(
        "capabilities".into(),
        capabilities_value(&snapshot.capabilities),
    );
    map.insert(
        "resources".into(),
        Value::from(
            snapshot
                .resources
                .iter()
                .map(resource_map)
                .collect::<Vec<ValueMap>>(),
        ),
    );
    map.insert("cursor".into(), Value::from(snapshot.cursor.clone()));
    map
}

pub fn delta_map(delta: &Delta) -> ValueMap {
    let mut map = ValueMap::new();
    map.insert("protocol_major".into(), Value::from(PROTOCOL_MAJOR));
    map.insert("protocol_minor".into(), Value::from(PROTOCOL_MINOR));
    map.insert("domain".into(), Value::from(delta.domain.clone()));
    map.insert("backend_id".into(), Value::from(delta.backend_id.clone()));
    map.insert("login_id".into(), Value::from(delta.login_id.clone()));
    map.insert(
        "login_generation".into(),
        Value::from(delta.login_generation.clone()),
    );
    map.insert(
        "source_generation".into(),
        Value::from(delta.source_generation.clone()),
    );
    map.insert("revision".into(), Value::from(delta.revision));
    map.insert("observed_at".into(), Value::from(delta.observed_at));
    map.insert("health".into(), Value::from(delta.health.as_str()));
    map.insert(
        "changed_fields".into(),
        Value::from(delta.changed_fields.clone()),
    );
    map.insert("cursor".into(), Value::from(delta.cursor.clone()));
    map.insert(
        "resources".into(),
        Value::from(
            delta
                .resources
                .iter()
                .map(resource_map)
                .collect::<Vec<ValueMap>>(),
        ),
    );
    map.insert(
        "removed".into(),
        Value::from(
            delta
                .removed
                .iter()
                .map(|(kind, id)| (kind.clone(), id.clone()))
                .collect::<Vec<(String, String)>>(),
        ),
    );
    if let Some(capabilities) = &delta.capabilities {
        map.insert("capabilities".into(), capabilities_value(capabilities));
    }
    map
}

/// Wire size of one encoded value, used for the C-97 ceilings.
pub fn encoded_len(map: &ValueMap) -> usize {
    to_bytes(Context::new_dbus(Endian::Little, 0), map)
        .map(|data| data.len())
        .unwrap_or(usize::MAX)
}
