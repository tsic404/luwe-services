//! luwe-services: one per-login view of Linux backend facts and actions.

pub mod actions;
pub mod actions_service;
pub mod adapters;
pub mod client;
pub mod daemon;
pub mod identity;
pub mod model;
pub mod projection;
pub mod protocol;
pub mod service;
pub mod subscriptions;
pub mod util;

/// The major version is the incompatible boundary; the bus name carries it.
pub const PROTOCOL_MAJOR: u16 = 1;
pub const PROTOCOL_MINOR: u16 = 0;
