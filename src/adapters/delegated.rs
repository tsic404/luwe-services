//! Delegated display-brightness and keyboard-backlight adapters (C-83, C-84).
//!
//! Both are "no confirmed channel, no write" capabilities. The design requires a
//! Seatloom-confirmed output reference plus an authoritative read-back before
//! display brightness can be written, and a device backend that can prove the
//! keyboard's login/seat ownership before backlight can be written. Neither
//! channel exists yet, so these adapters publish read-only facts and refuse
//! writes with `authorization_unavailable` rather than falling back to DRM, sysfs
//! or a colour transform, which the design forbids outright.

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde_json::json;

use super::{Adapter, AdapterContext, AdapterError, DispatchResult, Observation};
use crate::actions::{ActionRequest, Permit};
use crate::protocol::Health;

#[derive(Default)]
pub struct DisplayBrightnessAdapter;

#[async_trait]
impl Adapter for DisplayBrightnessAdapter {
    fn domain(&self) -> &'static str {
        "display_brightness"
    }

    fn backend_id(&self) -> &'static str {
        "display_brightness"
    }

    async fn probe(&self) -> Health {
        // No confirmed Seatloom delegation: the capability is off, not broken.
        Health::Offline
    }

    async fn read(&self, _context: &AdapterContext) -> Result<Observation, AdapterError> {
        Ok(Observation {
            resources: Vec::new(),
            capabilities: BTreeMap::from([
                ("read_brightness".to_string(), json!(false)),
                ("set_brightness".to_string(), json!(false)),
            ]),
            evidence: "no Seatloom delegation".into(),
            missing_interfaces: vec!["org.seatloom.DisplayDelegation1".into()],
            version_probe: "no delegation".into(),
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
            failure: Some("authorization_unavailable".into()),
        }
    }
}

#[derive(Default)]
pub struct KeyboardBacklightAdapter;

#[async_trait]
impl Adapter for KeyboardBacklightAdapter {
    fn domain(&self) -> &'static str {
        "keyboard_backlight"
    }

    fn backend_id(&self) -> &'static str {
        "keyboard_backlight"
    }

    async fn probe(&self) -> Health {
        // No approved device backend can prove login/seat ownership.
        Health::Offline
    }

    async fn read(&self, _context: &AdapterContext) -> Result<Observation, AdapterError> {
        Ok(Observation {
            resources: Vec::new(),
            capabilities: BTreeMap::from([
                ("read_backlight".to_string(), json!(true)),
                ("set_backlight".to_string(), json!(false)),
            ]),
            evidence: "read-only discovery; no ownership proof".into(),
            missing_interfaces: vec!["org.seatloom.KeyboardBacklight1".into()],
            version_probe: "no device backend".into(),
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
            failure: Some("authorization_unavailable".into()),
        }
    }
}
