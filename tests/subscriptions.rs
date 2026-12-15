//! Subscription continuity, gap/overflow reasons and per-consumer quota.

use luwe_services::actions::reason_detail;
use luwe_services::model::{Cursor, Delta};
use luwe_services::protocol::Health;
use luwe_services::subscriptions::{Fanout, Subscription, DELTA_QUEUE_LIMIT_BYTES};

fn delta(revision: u64, payload: &str) -> Delta {
    Delta {
        domain: "network".into(),
        backend_id: "network".into(),
        login_id: "s1.g1".into(),
        login_generation: "g1".into(),
        source_generation: "src1".into(),
        revision,
        observed_at: revision,
        health: Health::Online,
        resources: Vec::new(),
        removed: Vec::new(),
        changed_fields: vec![payload.to_string()],
        capabilities: None,
        cursor: format!("cursor-{revision}"),
    }
}

fn subscription(revision: u64) -> Subscription {
    Subscription::new(
        "100:5".into(),
        "network".into(),
        "network".into(),
        "g1".into(),
        "src1".into(),
        Cursor::new("g1", "network", "src1", revision),
        ":1.7".into(),
    )
}

#[test]
fn continuous_deltas_are_queued_in_order() {
    let mut sub = subscription(3);
    sub.offer(&delta(4, "x"));
    sub.offer(&delta(5, "x"));
    let pending = sub.drain().unwrap();
    assert_eq!(
        pending.iter().map(|d| d.revision).collect::<Vec<_>>(),
        vec![4, 5]
    );
    assert_eq!(sub.cursor.revision, 5);
}

#[test]
fn a_revision_gap_reports_delta_gap_not_overflow() {
    let mut sub = subscription(3);
    sub.offer(&delta(4, "x"));
    sub.offer(&delta(6, "x"));
    let error = sub.drain().unwrap_err();
    assert_eq!(error.code(), "resync_required");
    assert_eq!(reason_detail(&error).as_deref(), Some("delta_gap"));
    assert!(sub.queue.is_empty());
}

#[test]
fn only_an_oversized_queue_reports_delta_buffer_overflow() {
    let mut sub = subscription(3);
    sub.offer(&delta(4, "x"));
    let huge = "y".repeat(DELTA_QUEUE_LIMIT_BYTES + 100);
    sub.offer(&delta(5, &huge));
    let error = sub.drain().unwrap_err();
    assert_eq!(error.code(), "resync_required");
    assert_eq!(
        reason_detail(&error).as_deref(),
        Some("delta_buffer_overflow")
    );
}

#[test]
fn a_duplicate_revision_is_ignored_without_resync() {
    let mut sub = subscription(3);
    sub.offer(&delta(4, "x"));
    sub.offer(&delta(4, "x"));
    let pending = sub.drain().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].revision, 4);
}

#[test]
fn foreign_generation_delta_reports_source_changed() {
    let sub = subscription(3);
    let mut other = delta(4, "x");
    other.source_generation = "src2".into();
    assert!(!sub.matches(&other));
    let mut fanout = Fanout::default();
    fanout.subscribe(sub);
    assert!(fanout.publish(&other).is_empty());
}

#[test]
fn fanout_only_touches_matching_subscriptions() {
    let mut fanout = Fanout::default();
    let id = fanout.subscribe(subscription(1));
    let mut other = subscription(1);
    other.consumer_id = "200:9".into();
    other.login_generation = "g2".into();
    other.cursor = Cursor::new("g2", "network", "src1", 1);
    fanout.subscribe(other);
    let touched = fanout.publish(&delta(2, "x"));
    assert_eq!(touched, vec![id]);
    assert_eq!(fanout.subscriptions.get(&id).unwrap().queue.len(), 1);
}

#[test]
fn fanout_counts_per_consumer() {
    let mut fanout = Fanout::default();
    fanout.subscribe(subscription(1));
    fanout.subscribe(subscription(2));
    assert_eq!(fanout.count_for("100:5"), 2);
    assert_eq!(fanout.count_for("other"), 0);
}
