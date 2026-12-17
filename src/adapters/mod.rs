//! Adapter contract shared by every backend (C-95).

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde_json::Value as Json;

use crate::actions::{ActionRequest, Permit};
use crate::model::Resource;
use crate::protocol::Health;

/// Facts about the login context an adapter call runs for (M-4/M-5).
#[derive(Debug, Clone)]
pub struct AdapterContext {
    pub session_id: String,
    pub uid: u32,
    pub login_id: String,
}

#[derive(Debug)]
pub enum AdapterError {
    /// A required interface or object is missing.
    Incompatible(Vec<String>),
    /// The backend is not reachable.
    Unavailable,
    Other(String),
}

#[derive(Debug, Default, Clone)]
pub struct Observation {
    pub resources: Vec<Resource>,
    pub capabilities: BTreeMap<String, Json>,
    /// Human-checkable name of the authoritative evidence for the read.
    pub evidence: String,
    /// Required interfaces that were missing during this read.
    pub missing_interfaces: Vec<String>,
    /// What the backend reported for its version/feature probe.
    pub version_probe: String,
}

#[derive(Debug, Clone, Default)]
pub struct DispatchResult {
    pub accepted: bool,
    /// What proved the terminal state; empty means "accepted, not confirmed".
    pub evidence: String,
    /// A stable reason code for a refusal, or a free-form execution failure.
    pub failure: Option<String>,
}

#[async_trait]
pub trait Adapter: Send + Sync {
    fn domain(&self) -> &'static str;
    fn backend_id(&self) -> &'static str;
    async fn probe(&self) -> Health;
    async fn read(&self, context: &AdapterContext) -> Result<Observation, AdapterError>;
    /// Execute a validated action. The permit is `None` only for login-owned
    /// writes this service enforces itself; a shared write must present one.
    async fn execute(
        &self,
        context: &AdapterContext,
        request: &ActionRequest,
        permit: Option<&Permit>,
    ) -> DispatchResult;
    /// Pair request ids that became rejected by an adapter-side cancellation
    /// (challenge cancel, expiry or replacement); drained by the service.
    fn take_cancelled_requests(&self) -> Vec<String> {
        Vec::new()
    }
}

pub mod accounts;
pub mod audio;
pub mod bluez;
pub mod bus;
pub mod delegated;
pub mod logind;
pub mod network;
pub mod properties;
pub mod udisks;

pub use accounts::AccountsAdapter;
pub use audio::AudioAdapter;
pub use bluez::BluezAdapter;
pub use delegated::{DisplayBrightnessAdapter, KeyboardBacklightAdapter};
pub use logind::LogindAdapter;
pub use network::NetworkManagerAdapter;
pub use properties::{LayoutAdapter, PowerProfilesAdapter, TimezoneAdapter, UPowerAdapter};
pub use udisks::UDisksAdapter;

use std::collections::HashMap;
use std::sync::Arc;

/// Build the production adapter set, one instance per domain.
pub fn registry() -> HashMap<String, Arc<dyn Adapter>> {
    let mut map: HashMap<String, Arc<dyn Adapter>> = HashMap::new();
    map.insert("network".into(), Arc::new(NetworkManagerAdapter));
    map.insert("audio".into(), Arc::new(AudioAdapter::default()));
    map.insert("upower".into(), Arc::new(UPowerAdapter));
    map.insert("power_profile".into(), Arc::new(PowerProfilesAdapter));
    map.insert("power_action".into(), Arc::new(LogindAdapter));
    map.insert("bluetooth".into(), Arc::new(BluezAdapter::default()));
    map.insert("volume".into(), Arc::new(UDisksAdapter));
    map.insert(
        "display_brightness".into(),
        Arc::new(DisplayBrightnessAdapter),
    );
    map.insert(
        "keyboard_backlight".into(),
        Arc::new(KeyboardBacklightAdapter),
    );
    map.insert("account_profile".into(), Arc::new(AccountsAdapter));
    map.insert("time_zone".into(), Arc::new(TimezoneAdapter));
    map.insert("keyboard_layout".into(), Arc::new(LayoutAdapter));
    map
}
