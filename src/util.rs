//! Process identity and generation tokens (M-5, C-97).

use std::sync::LazyLock;

use rand::Rng;

/// Linux start time of `pid` in clock ticks, for consumer identity.
///
/// C-97 counts consumers by `(pid, process_start_time)` so a recycled PID is a
/// new consumer.
pub fn process_start_time(pid: u32) -> Option<u64> {
    let data = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = data.rfind(')')?;
    let fields: Vec<&str> = data[close + 2..].split_whitespace().collect();
    fields.get(19)?.parse().ok()
}

/// Opaque generation token; not a counter, never reused across restarts.
pub fn new_generation() -> String {
    let mut rng = rand::thread_rng();
    format!("{:016x}", rng.gen::<u64>())
}

pub fn new_request_id() -> String {
    let mut rng = rand::thread_rng();
    format!("{:016x}{:016x}", rng.gen::<u64>(), rng.gen::<u64>())
}

static EPOCH: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);

/// Monotonic-clock nanoseconds, comparable within one boot (C-94).
pub fn monotonic_ns() -> u64 {
    EPOCH.elapsed().as_nanos() as u64
}

pub fn monotonic_secs() -> f64 {
    monotonic_ns() as f64 / 1_000_000_000.0
}

/// Irreversible short digest used to correlate logs without exposing the id.
pub fn digest_hex(text: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}
