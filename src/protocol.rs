//! Closed vocabularies and stable errors from the frozen luwe-services design.
//!
//! Every value here traces to a clause in `tsic/lume-design`
//! (`luwe-services/`). Keeping them in one module makes a drift between design
//! and code a single-file diff instead of a hunt.

use std::collections::HashMap;

use serde_json::json;
use zbus::zvariant::Value;

/// C-94: one snapshot and one subscription per (domain, backend) pair.
pub const DOMAIN_BACKENDS: &[(&str, &str)] = &[
    ("network", "network"),
    ("audio", "audio"),
    ("upower", "upower"),
    ("power_profile", "power_profiles"),
    ("power_action", "logind"),
    ("bluetooth", "bluez"),
    ("volume", "udisks"),
    ("display_brightness", "display_brightness"),
    ("keyboard_backlight", "keyboard_backlight"),
    ("account_profile", "accounts"),
    ("time_zone", "timedated"),
    ("keyboard_layout", "localed"),
];

pub fn backend_for_domain(domain: &str) -> Option<&'static str> {
    DOMAIN_BACKENDS
        .iter()
        .find(|(name, _)| *name == domain)
        .map(|(_, backend)| *backend)
}

pub fn domains() -> Vec<&'static str> {
    DOMAIN_BACKENDS.iter().map(|(domain, _)| *domain).collect()
}

/// C-94 health vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Connecting,
    Online,
    Stale,
    Offline,
    Incompatible,
}

impl Health {
    pub fn as_str(self) -> &'static str {
        match self {
            Health::Connecting => "connecting",
            Health::Online => "online",
            Health::Stale => "stale",
            Health::Offline => "offline",
            Health::Incompatible => "incompatible",
        }
    }
}

/// C-94 scope vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Login,
    Seat,
    System,
}

impl Scope {
    pub fn parse(text: &str) -> Option<Scope> {
        match text {
            "login" => Some(Scope::Login),
            "seat" => Some(Scope::Seat),
            "system" => Some(Scope::System),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Login => "login",
            Scope::Seat => "seat",
            Scope::System => "system",
        }
    }
}

/// C-96 action vocabulary (closed list).
pub const ACTION_KINDS: &[&str] = &[
    "network.activate_saved",
    "network.disconnect",
    "audio.set_stream_volume",
    "audio.set_stream_mute",
    "audio.set_route",
    "audio.set_device_volume",
    "power.suspend",
    "power.hibernate",
    "power.reboot",
    "power.poweroff",
    "bluetooth.set_adapter_powered",
    "bluetooth.pair",
    "bluetooth.unpair",
    "bluetooth.respond_pairing_challenge",
    "volume.mount",
    "volume.unmount",
    "display.propose_brightness",
    "keyboard.set_backlight",
    "account.set_avatar",
    "system.set_timezone",
    "system.set_default_layout",
];

/// C-96 purpose allow table, verbatim.
pub fn purpose_allowed(action: &str, purpose: &str) -> bool {
    let shell_or_settings = matches!(purpose, "shell_control" | "settings_change");
    match action {
        "network.activate_saved" | "network.disconnect" => shell_or_settings,
        "audio.set_stream_volume"
        | "audio.set_stream_mute"
        | "audio.set_route"
        | "audio.set_device_volume" => shell_or_settings,
        "power.suspend" | "power.hibernate" | "power.reboot" | "power.poweroff" => {
            purpose == "system_action"
        }
        "bluetooth.set_adapter_powered"
        | "bluetooth.pair"
        | "bluetooth.unpair"
        | "bluetooth.respond_pairing_challenge"
        | "volume.mount"
        | "volume.unmount"
        | "keyboard.set_backlight"
        | "account.set_avatar"
        | "system.set_timezone"
        | "system.set_default_layout" => purpose == "settings_change",
        "display.propose_brightness" => shell_or_settings,
        _ => false,
    }
}

/// Domain that owns each action kind.
pub fn action_domain(action: &str) -> Option<&'static str> {
    const PAIRS: &[(&str, &str)] = &[
        ("network.activate_saved", "network"),
        ("network.disconnect", "network"),
        ("audio.set_stream_volume", "audio"),
        ("audio.set_stream_mute", "audio"),
        ("audio.set_route", "audio"),
        ("audio.set_device_volume", "audio"),
        ("power.suspend", "power_action"),
        ("power.hibernate", "power_action"),
        ("power.reboot", "power_action"),
        ("power.poweroff", "power_action"),
        ("bluetooth.set_adapter_powered", "bluetooth"),
        ("bluetooth.pair", "bluetooth"),
        ("bluetooth.unpair", "bluetooth"),
        ("bluetooth.respond_pairing_challenge", "bluetooth"),
        ("volume.mount", "volume"),
        ("volume.unmount", "volume"),
        ("display.propose_brightness", "display_brightness"),
        ("keyboard.set_backlight", "keyboard_backlight"),
        ("account.set_avatar", "account_profile"),
        ("system.set_timezone", "time_zone"),
        ("system.set_default_layout", "keyboard_layout"),
    ];
    PAIRS
        .iter()
        .find(|(kind, _)| *kind == action)
        .map(|(_, domain)| *domain)
}

/// Capabilities that represent a backend write, per domain (C-95).
///
/// Everything not listed here is a read capability. The service closes every
/// listed capability until the ADR-004 authorization route is proven for the
/// backend and the backend is online.
pub const WRITE_CAPABILITIES: &[(&str, &[&str])] = &[
    ("network", &["activate", "disconnect"]),
    (
        "audio",
        &[
            "set_stream_volume",
            "set_stream_mute",
            "set_route",
            "set_device_volume",
        ],
    ),
    (
        "power_action",
        &["suspend", "hibernate", "reboot", "poweroff"],
    ),
    (
        "bluetooth",
        &[
            "set_adapter_powered",
            "pair",
            "unpair",
            "respond_pairing_challenge",
        ],
    ),
    ("volume", &["mount", "unmount"]),
    ("display_brightness", &["set_brightness"]),
    ("keyboard_backlight", &["set_backlight"]),
    ("account_profile", &["set_avatar"]),
    ("time_zone", &["set_timezone"]),
    ("keyboard_layout", &["set_layout"]),
];

pub fn is_write_capability(domain: &str, key: &str) -> bool {
    WRITE_CAPABILITIES
        .iter()
        .find(|(name, _)| *name == domain)
        .map(|(_, keys)| keys.contains(&key))
        .unwrap_or_else(|| key.starts_with("set_") || key.starts_with("write_"))
}

/// The capability a write action requires before dispatch.
pub fn capability_for_action(action: &str) -> Option<&'static str> {
    match action {
        "network.activate_saved" => Some("activate"),
        "network.disconnect" => Some("disconnect"),
        "audio.set_stream_volume" => Some("set_stream_volume"),
        "audio.set_stream_mute" => Some("set_stream_mute"),
        "audio.set_route" => Some("set_route"),
        "audio.set_device_volume" => Some("set_device_volume"),
        "power.suspend" => Some("suspend"),
        "power.hibernate" => Some("hibernate"),
        "power.reboot" => Some("reboot"),
        "power.poweroff" => Some("poweroff"),
        "bluetooth.set_adapter_powered" => Some("set_adapter_powered"),
        "bluetooth.pair" => Some("pair"),
        "bluetooth.unpair" => Some("unpair"),
        "bluetooth.respond_pairing_challenge" => Some("respond_pairing_challenge"),
        "volume.mount" => Some("mount"),
        "volume.unmount" => Some("unmount"),
        "display.propose_brightness" => Some("set_brightness"),
        "keyboard.set_backlight" => Some("set_backlight"),
        "account.set_avatar" => Some("set_avatar"),
        "system.set_timezone" => Some("set_timezone"),
        "system.set_default_layout" => Some("set_layout"),
        _ => None,
    }
}

/// Login-owned audio writes are enforced by the service itself and do not need
/// a caller-bound backend permit.
pub fn is_service_owned_capability(domain: &str, key: &str) -> bool {
    domain == "audio" && matches!(key, "set_stream_volume" | "set_stream_mute")
}
/// Scope an action must carry, derived from the action kind alone (C-96).
///
/// The client's `scope` is only an input constraint; the service never uses it
/// to decide whether authorization is needed.
pub fn derived_scope(action: &str) -> Scope {
    match action {
        "audio.set_stream_volume" | "audio.set_stream_mute" | "account.set_avatar" => Scope::Login,
        "audio.set_route" | "audio.set_device_volume" => Scope::System,
        "bluetooth.set_adapter_powered"
        | "bluetooth.pair"
        | "bluetooth.unpair"
        | "bluetooth.respond_pairing_challenge"
        | "network.activate_saved"
        | "network.disconnect"
        | "power.suspend"
        | "power.hibernate"
        | "power.reboot"
        | "power.poweroff"
        | "volume.mount"
        | "volume.unmount"
        | "display.propose_brightness"
        | "keyboard.set_backlight"
        | "system.set_timezone"
        | "system.set_default_layout" => Scope::System,
        _ => Scope::System,
    }
}

/// Whether an action needs a caller-bound authorization permit (ADR-004 A).
///
/// Only login-owned audio streams are executed by the service itself; every
/// shared or machine-scoped write needs a permit the backend can consume.
pub fn needs_permit(action: &str) -> bool {
    !matches!(action, "audio.set_stream_volume" | "audio.set_stream_mute")
}

pub const ACTION_STATES: &[&str] = &[
    "received", "rejected", "accepted", "applied", "failed", "unknown",
];

pub fn is_terminal(state: &str) -> bool {
    matches!(state, "rejected" | "applied" | "failed" | "unknown")
}

/// C-96 stable reason codes ("at least these").
pub const REASON_CODES: &[&str] = &[
    "unauthenticated",
    "not_authorized",
    "authorization_unavailable",
    "credentials_required",
    "unsupported",
    "invalid_purpose",
    "backend_unavailable",
    "backend_incompatible",
    "stale_revision",
    "target_gone",
    "challenge_expired",
    "busy",
    "resource_limit",
    "protocol_mismatch",
    "resync_required",
    "request_expired",
    "failed",
    "unknown",
    "service_unavailable",
];

/// Stable sub-reasons; the contract-level code stays `reason_code`.
pub const REASON_DETAILS: &[&str] = &[
    "backend_timeout",
    "terminal_timeout",
    "source_changed",
    "login_changed",
    "user_cancelled",
    "consumer_limit",
    "subscription_limit",
    "snapshot_too_large",
    "delta_buffer_overflow",
    "delta_gap",
    "cursor_expired",
    "not_owned",
    "wrong_direction",
    "pairing_input_required",
    "unspecified",
    "invalid_field",
    "duplicate_request",
];

/// C-100 `prompt_kind` vocabulary.
pub const PROMPT_KINDS: &[&str] = &["confirm_numeric_code", "authorize_device"];

/// One structured, contract-level failure.
///
/// The D-Bus error name is `org.luwe.Services.Error.<reason_code>`; the body is a
/// JSON document with the detail, a localizable key and non-sensitive fields.
/// A consumer can branch on the name without parsing prose, and the detail
/// never widens the contract.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.luwe.Services.Error")]
pub enum ServiceError {
    #[zbus(error)]
    ZBus(zbus::Error),
    #[zbus(name = "unauthenticated")]
    Unauthenticated(String),
    #[zbus(name = "not_authorized")]
    NotAuthorized(String),
    #[zbus(name = "authorization_unavailable")]
    AuthorizationUnavailable(String),
    #[zbus(name = "credentials_required")]
    CredentialsRequired(String),
    #[zbus(name = "unsupported")]
    Unsupported(String),
    #[zbus(name = "invalid_purpose")]
    InvalidPurpose(String),
    #[zbus(name = "backend_unavailable")]
    BackendUnavailable(String),
    #[zbus(name = "backend_incompatible")]
    BackendIncompatible(String),
    #[zbus(name = "stale_revision")]
    StaleRevision(String),
    #[zbus(name = "target_gone")]
    TargetGone(String),
    #[zbus(name = "challenge_expired")]
    ChallengeExpired(String),
    #[zbus(name = "busy")]
    Busy(String),
    #[zbus(name = "resource_limit")]
    ResourceLimit(String),
    #[zbus(name = "protocol_mismatch")]
    ProtocolMismatch(String),
    #[zbus(name = "resync_required")]
    ResyncRequired(String),
    #[zbus(name = "request_expired")]
    RequestExpired(String),
    #[zbus(name = "failed")]
    Failed(String),
    #[zbus(name = "unknown")]
    Unknown(String),
    #[zbus(name = "service_unavailable")]
    ServiceUnavailable(String),
}

impl ServiceError {
    pub fn new(code: &str, detail: Option<&str>, message_key: &str) -> Self {
        Self::with_fields(code, detail, message_key, json!({}))
    }

    pub fn with_fields(
        code: &str,
        detail: Option<&str>,
        message_key: &str,
        fields: serde_json::Value,
    ) -> Self {
        let payload = json!({
            "reason_code": code,
            "reason_detail": detail,
            "message_key": message_key,
            "fields": fields,
        })
        .to_string();
        match code {
            "unauthenticated" => ServiceError::Unauthenticated(payload),
            "not_authorized" => ServiceError::NotAuthorized(payload),
            "authorization_unavailable" => ServiceError::AuthorizationUnavailable(payload),
            "credentials_required" => ServiceError::CredentialsRequired(payload),
            "unsupported" => ServiceError::Unsupported(payload),
            "invalid_purpose" => ServiceError::InvalidPurpose(payload),
            "backend_unavailable" => ServiceError::BackendUnavailable(payload),
            "backend_incompatible" => ServiceError::BackendIncompatible(payload),
            "stale_revision" => ServiceError::StaleRevision(payload),
            "target_gone" => ServiceError::TargetGone(payload),
            "challenge_expired" => ServiceError::ChallengeExpired(payload),
            "busy" => ServiceError::Busy(payload),
            "resource_limit" => ServiceError::ResourceLimit(payload),
            "protocol_mismatch" => ServiceError::ProtocolMismatch(payload),
            "resync_required" => ServiceError::ResyncRequired(payload),
            "request_expired" => ServiceError::RequestExpired(payload),
            "unknown" => ServiceError::Unknown(payload),
            "service_unavailable" => ServiceError::ServiceUnavailable(payload),
            _ => ServiceError::Failed(payload),
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            ServiceError::ZBus(_) => "failed",
            ServiceError::Unauthenticated(_) => "unauthenticated",
            ServiceError::NotAuthorized(_) => "not_authorized",
            ServiceError::AuthorizationUnavailable(_) => "authorization_unavailable",
            ServiceError::CredentialsRequired(_) => "credentials_required",
            ServiceError::Unsupported(_) => "unsupported",
            ServiceError::InvalidPurpose(_) => "invalid_purpose",
            ServiceError::BackendUnavailable(_) => "backend_unavailable",
            ServiceError::BackendIncompatible(_) => "backend_incompatible",
            ServiceError::StaleRevision(_) => "stale_revision",
            ServiceError::TargetGone(_) => "target_gone",
            ServiceError::ChallengeExpired(_) => "challenge_expired",
            ServiceError::Busy(_) => "busy",
            ServiceError::ResourceLimit(_) => "resource_limit",
            ServiceError::ProtocolMismatch(_) => "protocol_mismatch",
            ServiceError::ResyncRequired(_) => "resync_required",
            ServiceError::RequestExpired(_) => "request_expired",
            ServiceError::Failed(_) => "failed",
            ServiceError::Unknown(_) => "unknown",
            ServiceError::ServiceUnavailable(_) => "service_unavailable",
        }
    }
}

/// Convenience: `ServiceError` constructors used across the codebase.
pub fn failed_invalid_field(message_key: &str) -> ServiceError {
    ServiceError::new("failed", Some("invalid_field"), message_key)
}

pub fn resync(detail: &str) -> ServiceError {
    ServiceError::new(
        "resync_required",
        Some(detail),
        "luwe.services.error.resync_required",
    )
}

pub type ValueMap = HashMap<String, Value<'static>>;
