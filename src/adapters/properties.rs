//! UPower, power-profiles-daemon, timedated and localed adapters.
//!
//! These four are property-shaped: one main object, a handful of properties and
//! at most one setter. Power facts are read-only by design (C-81/C-82).

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde_json::{json, Value as Json};
use zbus::zvariant::OwnedValue;

use super::bus::{
    call_all, get_property, map_bool, map_signed, map_text, name_has_owner, system_connection,
    text, value_to_json,
};
use super::{Adapter, AdapterContext, AdapterError, DispatchResult, Observation};
use crate::actions::{ActionRequest, Permit};
use crate::model::Resource;
use crate::protocol::{Health, Scope};

const UPOWER: &str = "org.freedesktop.UPower";
const UPOWER_PATH: &str = "/org/freedesktop/UPower";
const PPD: &str = "net.hadess.PowerProfiles";
const PPD_PATH: &str = "/net/hadess/PowerProfiles";

// -- UPower --------------------------------------------------------------

#[derive(Default)]
pub struct UPowerAdapter;

fn device_state_name(state: i64) -> &'static str {
    match state {
        1 => "charging",
        2 => "discharging",
        3 => "empty",
        4 => "fully_charged",
        5 => "pending_charge",
        6 => "pending_discharge",
        _ => "unknown",
    }
}

/// Convert one UPower battery or line-power device into a resource.
///
/// A missing property stays `null`; it is never reported as zero or `false`.
pub fn upower_resource(
    path: &str,
    props: &std::collections::HashMap<String, OwnedValue>,
) -> Option<Resource> {
    let device_type = map_signed(props, "Type")?;
    let power_supply = map_bool(props, "PowerSupply");
    let id = super::bus::opaque(path);
    match device_type {
        2 => {
            let mut fields = BTreeMap::new();
            fields.insert(
                "percentage".into(),
                json!(props
                    .get("Percentage")
                    .and_then(|value| super::bus::float(value))),
            );
            fields.insert("present".into(), json!(map_bool(props, "IsPresent")));
            fields.insert(
                "state".into(),
                json!(map_signed(props, "State").map(device_state_name)),
            );
            fields.insert(
                "time_to_empty_s".into(),
                json!(map_signed(props, "TimeToEmpty")),
            );
            fields.insert(
                "time_to_full_s".into(),
                json!(map_signed(props, "TimeToFull")),
            );
            fields.insert("energy_full".into(), json!(map_signed(props, "EnergyFull")));
            fields.insert("power_supply".into(), json!(power_supply));
            fields.insert("write_capable".into(), json!(false));
            Some(Resource::new(
                id.clone(),
                format!("{id}-1"),
                "battery",
                Scope::System,
                fields,
            ))
        }
        1 => {
            let mut fields = BTreeMap::new();
            fields.insert("online".into(), json!(map_bool(props, "Online")));
            fields.insert("power_supply".into(), json!(power_supply));
            fields.insert("write_capable".into(), json!(false));
            Some(Resource::new(
                id.clone(),
                format!("{id}-1"),
                "line_power",
                Scope::System,
                fields,
            ))
        }
        _ => None,
    }
}

#[async_trait]
impl Adapter for UPowerAdapter {
    fn domain(&self) -> &'static str {
        "upower"
    }

    fn backend_id(&self) -> &'static str {
        "upower"
    }

    async fn probe(&self) -> Health {
        let Some(conn) = system_connection().await else {
            return Health::Offline;
        };
        if !name_has_owner(&conn, UPOWER).await {
            return Health::Offline;
        }
        if call_all(&conn, UPOWER, UPOWER_PATH, UPOWER)
            .await
            .map(|props| props.contains_key("OnBattery"))
            .unwrap_or(false)
        {
            Health::Online
        } else {
            Health::Incompatible
        }
    }

    async fn read(&self, _context: &AdapterContext) -> Result<Observation, AdapterError> {
        let conn = system_connection().await.ok_or(AdapterError::Unavailable)?;
        let props = call_all(&conn, UPOWER, UPOWER_PATH, UPOWER)
            .await
            .map_err(|_| AdapterError::Unavailable)?;
        let mut resources = Vec::new();
        let mut fields = BTreeMap::new();
        fields.insert("on_battery".into(), json!(map_bool(&props, "OnBattery")));
        fields.insert("lid_closed".into(), json!(map_bool(&props, "LidIsClosed")));
        fields.insert(
            "lid_present".into(),
            json!(map_bool(&props, "LidIsPresent")),
        );
        resources.push(Resource::new(
            "power_summary",
            "power_summary-1",
            "power_summary",
            Scope::System,
            fields,
        ));
        let reply = conn
            .call_method(
                Some(UPOWER),
                UPOWER_PATH,
                Some(UPOWER),
                "EnumerateDevices",
                &(),
            )
            .await
            .map_err(|_| AdapterError::Incompatible(vec![UPOWER.to_string()]))?;
        let paths: Vec<zbus::zvariant::OwnedObjectPath> = reply
            .body()
            .deserialize()
            .map_err(|_| AdapterError::Incompatible(vec![UPOWER.to_string()]))?;
        for path in paths {
            let device = call_all(
                &conn,
                UPOWER,
                path.as_str(),
                "org.freedesktop.UPower.Device",
            )
            .await
            .map_err(|_| {
                AdapterError::Incompatible(vec!["org.freedesktop.UPower.Device".to_string()])
            })?;
            let resource = upower_resource(path.as_str(), &device).ok_or_else(|| {
                AdapterError::Incompatible(vec!["org.freedesktop.UPower.Device".to_string()])
            })?;
            resources.push(resource);
        }
        Ok(Observation {
            resources,
            capabilities: BTreeMap::from([("read_power".to_string(), json!(true))]),
            evidence: "UPower.GetAll + EnumerateDevices".into(),
            missing_interfaces: Vec::new(),
            version_probe: "UPower".into(),
        })
    }

    async fn execute(
        &self,
        _context: &AdapterContext,
        _request: &ActionRequest,
        _permit: Option<&Permit>,
    ) -> DispatchResult {
        DispatchResult {
            accepted: false,
            evidence: String::new(),
            failure: Some("unsupported".into()),
        }
    }
}

// -- power-profiles-daemon ----------------------------------------------

#[derive(Default)]
pub struct PowerProfilesAdapter;

/// Extract the available profile names from `Profiles` (`aa{sv}`).
pub fn ppd_profiles(props: &std::collections::HashMap<String, OwnedValue>) -> Vec<String> {
    props
        .get("Profiles")
        .map(|value| value_to_json(value))
        .and_then(|value| {
            value.as_array().map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.get("profile").and_then(Json::as_str))
                    .map(str::to_string)
                    .collect()
            })
        })
        .unwrap_or_default()
}

/// Snapshot fields for the profile domain; `None` means a required property
/// was not observed.
pub fn ppd_fields(
    props: &std::collections::HashMap<String, OwnedValue>,
) -> Option<BTreeMap<String, Json>> {
    let current = map_text(props, "ActiveProfile")?;
    if !props.contains_key("Profiles") {
        return None;
    }
    let mut fields = BTreeMap::new();
    fields.insert("current".into(), json!(current));
    fields.insert("available".into(), json!(ppd_profiles(props)));
    fields.insert("write_capable".into(), json!(false));
    Some(fields)
}

#[async_trait]
impl Adapter for PowerProfilesAdapter {
    fn domain(&self) -> &'static str {
        "power_profile"
    }

    fn backend_id(&self) -> &'static str {
        "power_profiles"
    }

    async fn probe(&self) -> Health {
        let Some(conn) = system_connection().await else {
            return Health::Offline;
        };
        if !name_has_owner(&conn, PPD).await {
            return Health::Offline;
        }
        if call_all(&conn, PPD, PPD_PATH, PPD)
            .await
            .map(|props| props.contains_key("ActiveProfile"))
            .unwrap_or(false)
        {
            Health::Online
        } else {
            Health::Incompatible
        }
    }

    async fn read(&self, _context: &AdapterContext) -> Result<Observation, AdapterError> {
        let conn = system_connection().await.ok_or(AdapterError::Unavailable)?;
        let props = call_all(&conn, PPD, PPD_PATH, PPD)
            .await
            .map_err(|_| AdapterError::Incompatible(vec![PPD.to_string()]))?;
        let fields =
            ppd_fields(&props).ok_or_else(|| AdapterError::Incompatible(vec![PPD.to_string()]))?;
        Ok(Observation {
            resources: vec![Resource::new(
                "power_profile",
                "power_profile-1",
                "profile",
                Scope::System,
                fields,
            )],
            capabilities: BTreeMap::from([("read_profile".to_string(), json!(true))]),
            evidence: "PowerProfiles.GetAll".into(),
            missing_interfaces: Vec::new(),
            version_probe: "power-profiles-daemon".into(),
        })
    }

    async fn execute(
        &self,
        _context: &AdapterContext,
        _request: &ActionRequest,
        _permit: Option<&Permit>,
    ) -> DispatchResult {
        DispatchResult {
            accepted: false,
            evidence: String::new(),
            failure: Some("unsupported".into()),
        }
    }
}

// -- systemd-timedated ---------------------------------------------------

#[derive(Default)]
pub struct TimezoneAdapter;

#[async_trait]
impl Adapter for TimezoneAdapter {
    fn domain(&self) -> &'static str {
        "time_zone"
    }

    fn backend_id(&self) -> &'static str {
        "timedated"
    }

    async fn probe(&self) -> Health {
        let Some(conn) = system_connection().await else {
            return Health::Offline;
        };
        if !name_has_owner(&conn, "org.freedesktop.timedate1").await {
            return Health::Offline;
        }
        if call_all(
            &conn,
            "org.freedesktop.timedate1",
            "/org/freedesktop/timedate1",
            "org.freedesktop.timedate1",
        )
        .await
        .map(|props| props.contains_key("Timezone"))
        .unwrap_or(false)
        {
            Health::Online
        } else {
            Health::Incompatible
        }
    }

    async fn read(&self, _context: &AdapterContext) -> Result<Observation, AdapterError> {
        let conn = system_connection().await.ok_or(AdapterError::Unavailable)?;
        let props = call_all(
            &conn,
            "org.freedesktop.timedate1",
            "/org/freedesktop/timedate1",
            "org.freedesktop.timedate1",
        )
        .await
        .map_err(|_| AdapterError::Incompatible(vec!["org.freedesktop.timedate1".into()]))?;
        let zone = map_text(&props, "Timezone")
            .ok_or_else(|| AdapterError::Incompatible(vec!["org.freedesktop.timedate1".into()]))?;
        let mut fields = BTreeMap::new();
        fields.insert("timezone".into(), json!(zone));
        fields.insert("ntp".into(), json!(map_bool(&props, "NTP")));
        Ok(Observation {
            resources: vec![Resource::new(
                "time_zone",
                "time_zone-1",
                "system_timezone",
                Scope::System,
                fields,
            )],
            capabilities: BTreeMap::from([
                ("read_timezone".to_string(), json!(true)),
                ("set_timezone".to_string(), json!(true)),
            ]),
            evidence: "timedate1 GetAll".into(),
            missing_interfaces: Vec::new(),
            version_probe: "systemd-timedated".into(),
        })
    }

    async fn execute(
        &self,
        _context: &AdapterContext,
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
        if request.kind != "system.set_timezone" {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("unsupported".into()),
            };
        }
        let Some(target) = request.values.get("timezone").and_then(|v| v.as_str()) else {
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
        let result = conn
            .call_method(
                Some("org.freedesktop.timedate1"),
                "/org/freedesktop/timedate1",
                Some("org.freedesktop.timedate1"),
                "SetTimezone",
                &(target, false, true),
            )
            .await;
        if result.is_err() {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("failed".into()),
            };
        }
        match get_property(
            &conn,
            "org.freedesktop.timedate1",
            "/org/freedesktop/timedate1",
            "org.freedesktop.timedate1",
            "Timezone",
        )
        .await
        .and_then(|value| text(&value))
        {
            Some(current) if current == target => DispatchResult {
                accepted: true,
                evidence: "timedate1.Timezone read-back".into(),
                failure: None,
            },
            _ => DispatchResult {
                accepted: true,
                evidence: String::new(),
                failure: None,
            },
        }
    }
}

// -- systemd-localed -----------------------------------------------------

#[derive(Default)]
pub struct LayoutAdapter;

#[async_trait]
impl Adapter for LayoutAdapter {
    fn domain(&self) -> &'static str {
        "keyboard_layout"
    }

    fn backend_id(&self) -> &'static str {
        "localed"
    }

    async fn probe(&self) -> Health {
        let Some(conn) = system_connection().await else {
            return Health::Offline;
        };
        if !name_has_owner(&conn, "org.freedesktop.locale1").await {
            return Health::Offline;
        }
        if call_all(
            &conn,
            "org.freedesktop.locale1",
            "/org/freedesktop/locale1",
            "org.freedesktop.locale1",
        )
        .await
        .map(|props| props.contains_key("X11Layout"))
        .unwrap_or(false)
        {
            Health::Online
        } else {
            Health::Incompatible
        }
    }

    async fn read(&self, _context: &AdapterContext) -> Result<Observation, AdapterError> {
        let conn = system_connection().await.ok_or(AdapterError::Unavailable)?;
        let props = call_all(
            &conn,
            "org.freedesktop.locale1",
            "/org/freedesktop/locale1",
            "org.freedesktop.locale1",
        )
        .await
        .map_err(|_| AdapterError::Incompatible(vec!["org.freedesktop.locale1".into()]))?;
        let layout = map_text(&props, "X11Layout")
            .ok_or_else(|| AdapterError::Incompatible(vec!["org.freedesktop.locale1".into()]))?;
        let mut fields = BTreeMap::new();
        fields.insert("layout".into(), json!(layout));
        fields.insert("variant".into(), json!(map_text(&props, "X11Variant")));
        fields.insert("model".into(), json!(map_text(&props, "X11Model")));
        Ok(Observation {
            resources: vec![Resource::new(
                "keyboard_layout",
                "keyboard_layout-1",
                "system_layout",
                Scope::System,
                fields,
            )],
            capabilities: BTreeMap::from([
                ("read_layout".to_string(), json!(true)),
                ("set_layout".to_string(), json!(true)),
            ]),
            evidence: "locale1 GetAll".into(),
            missing_interfaces: Vec::new(),
            version_probe: "systemd-localed".into(),
        })
    }

    async fn execute(
        &self,
        _context: &AdapterContext,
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
        if request.kind != "system.set_default_layout" {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("unsupported".into()),
            };
        }
        let Some(layout) = request.values.get("layout").and_then(|v| v.as_str()) else {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("invalid_field".into()),
            };
        };
        let variant = request
            .values
            .get("variant")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let Some(conn) = system_connection().await else {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("backend_unavailable".into()),
            };
        };
        let result = conn
            .call_method(
                Some("org.freedesktop.locale1"),
                "/org/freedesktop/locale1",
                Some("org.freedesktop.locale1"),
                "SetX11Keyboard",
                &(layout, "", variant, "", false, true),
            )
            .await;
        if result.is_err() {
            return DispatchResult {
                accepted: false,
                evidence: String::new(),
                failure: Some("failed".into()),
            };
        }
        let props = call_all(
            &conn,
            "org.freedesktop.locale1",
            "/org/freedesktop/locale1",
            "org.freedesktop.locale1",
        )
        .await;
        match props {
            Ok(props)
                if map_text(&props, "X11Layout").as_deref() == Some(layout)
                    && map_text(&props, "X11Variant").as_deref().unwrap_or("") == variant =>
            {
                DispatchResult {
                    accepted: true,
                    evidence: "locale1 X11Layout/X11Variant read-back".into(),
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
