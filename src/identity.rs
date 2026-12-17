//! Trusted caller identity resolved from D-Bus credentials and logind (M-5).

#[derive(Debug, Clone)]
pub struct Caller {
    pub pid: u32,
    pub uid: u32,
    pub session_id: String,
    pub seat: Option<String>,
    /// Kernel start time of `pid`, so PID reuse cannot inherit a consumer slot.
    pub start_time: u64,
}
