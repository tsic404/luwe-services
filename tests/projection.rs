//! Projection rules: revisions, source generations, health, target resolution.

use std::collections::BTreeMap;

use luwe_services::model::{Cursor, Resource};
use luwe_services::projection::{check_revision, cursor_gap_detail, Projection};
use luwe_services::protocol::{Health, Scope};

fn projection() -> Projection {
    Projection::new("network", "s1.g1", "g1", "src1")
}

fn device(id: &str, generation: &str, name: &str) -> Resource {
    let mut fields = BTreeMap::new();
    fields.insert("name".into(), serde_json::json!(name));
    fields.insert("state".into(), serde_json::json!(100));
    Resource::new(id, generation, "device", Scope::System, fields)
}

#[test]
fn first_commit_starts_at_revision_one() {
    let mut projection = projection();
    let delta = projection
        .commit(
            vec![device("dev1", "dev1-1", "eth0")],
            vec![],
            None,
            Some(Health::Online),
            1,
        )
        .expect("delta");
    assert_eq!(delta.revision, 1);
    assert_eq!(projection.snapshot().revision, 1);
    assert_eq!(projection.health, Health::Online);
}

#[test]
fn repeated_identical_snapshot_does_not_advance_the_revision() {
    let mut projection = projection();
    projection.commit(
        vec![device("dev1", "dev1-1", "eth0")],
        vec![],
        None,
        Some(Health::Online),
        1,
    );
    let second = projection.commit(
        vec![device("dev1", "dev1-1", "eth0")],
        vec![],
        None,
        Some(Health::Online),
        2,
    );
    assert!(second.is_none());
    assert_eq!(projection.snapshot().revision, 1);
}

#[test]
fn revision_increases_per_real_change() {
    let mut projection = projection();
    projection.commit(
        vec![device("dev1", "dev1-1", "eth0")],
        vec![],
        None,
        None,
        1,
    );
    let second = projection
        .commit(
            vec![device("dev1", "dev1-2", "eth0")],
            vec![],
            None,
            None,
            2,
        )
        .expect("generation change");
    let third = projection
        .commit(
            vec![device("dev1", "dev1-2", "eth1")],
            vec![],
            None,
            None,
            3,
        )
        .expect("field change");
    assert_eq!((second.revision, third.revision), (2, 3));
}

#[test]
fn a_commit_with_several_changes_carries_every_changed_resource() {
    let mut projection = projection();
    projection.commit(
        vec![
            device("dev1", "dev1-1", "eth0"),
            device("dev2", "dev2-1", "eth1"),
        ],
        vec![],
        None,
        None,
        1,
    );
    let delta = projection
        .commit(
            vec![
                device("dev1", "dev1-1", "eth0"),
                device("dev2", "dev2-2", "eth1"),
            ],
            vec![],
            None,
            None,
            2,
        )
        .expect("delta");
    let ids: Vec<&str> = delta.resources.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, vec!["dev2"], "only the changed resource is carried");
    assert!(delta
        .changed_fields
        .contains(&"dev2:generation".to_string()));
}

#[test]
fn new_source_generation_restarts_at_one_and_drops_old_resources() {
    let mut projection = projection();
    projection.commit(
        vec![device("dev1", "dev1-1", "eth0")],
        vec![],
        None,
        None,
        1,
    );
    projection.begin_source("src2", Health::Connecting);
    let delta = projection
        .commit(
            vec![device("dev2", "dev2-1", "eth1")],
            vec![],
            None,
            None,
            2,
        )
        .expect("delta");
    assert_eq!(delta.revision, 1);
    assert!(projection.find("device", "dev1").is_none());
    let error = projection.require("device", "dev1", "dev1-1").unwrap_err();
    assert_eq!(error.code(), "target_gone");
}

#[test]
fn removed_resource_is_reported_in_the_delta() {
    let mut projection = projection();
    projection.commit(
        vec![device("dev1", "dev1-1", "eth0")],
        vec![],
        None,
        None,
        1,
    );
    let delta = projection
        .commit(
            vec![],
            vec![("device".into(), "dev1".into())],
            None,
            None,
            2,
        )
        .expect("delta");
    assert_eq!(
        delta.removed,
        vec![("device".to_string(), "dev1".to_string())]
    );
    assert!(delta.changed_fields.contains(&"dev1:removed".to_string()));
}

#[test]
fn target_gone_beats_stale_revision_for_a_removed_target() {
    let mut projection = projection();
    projection.commit(
        vec![device("dev1", "dev1-1", "eth0")],
        vec![],
        None,
        None,
        1,
    );
    projection.commit(
        vec![],
        vec![("device".into(), "dev1".into())],
        None,
        None,
        2,
    );
    let error = projection.require("device", "dev1", "dev1-1").unwrap_err();
    assert_eq!(error.code(), "target_gone");
}

#[test]
fn mismatched_resource_generation_is_target_gone() {
    let mut projection = projection();
    projection.commit(
        vec![device("dev1", "dev1-1", "eth0")],
        vec![],
        None,
        None,
        1,
    );
    let error = projection.require("device", "dev1", "dev1-0").unwrap_err();
    assert_eq!(error.code(), "target_gone");
}

#[test]
fn revision_mismatch_is_stale_revision() {
    let mut projection = projection();
    projection.commit(
        vec![device("dev1", "dev1-1", "eth0")],
        vec![],
        None,
        None,
        1,
    );
    check_revision(&projection, 1).unwrap();
    let error = check_revision(&projection, 0).unwrap_err();
    assert_eq!(error.code(), "stale_revision");
}

#[test]
fn health_flip_bumps_revision_and_is_deliverable() {
    let mut projection = projection();
    projection.commit(
        vec![device("dev1", "dev1-1", "eth0")],
        vec![],
        None,
        Some(Health::Online),
        1,
    );
    let delta = projection.mark_health(Health::Stale, 2).expect("delta");
    assert_eq!(delta.changed_fields, vec!["health".to_string()]);
    assert_eq!(projection.snapshot().health, Health::Stale);
    assert!(projection.mark_health(Health::Stale, 3).is_none());
}

#[test]
fn no_replay_buffer_means_any_other_revision_is_a_gap() {
    let mut projection = projection();
    projection.commit(
        vec![device("dev1", "dev1-1", "eth0")],
        vec![],
        None,
        None,
        1,
    );
    let current = projection.cursor();
    assert!(projection.cursor_matches(&current));
    assert!(!projection.cursor_matches(&Cursor::new("g1", "network", "src1", 0)));
    assert!(!projection.cursor_matches(&Cursor::new("g1", "network", "src1", 2)));
    assert_eq!(
        cursor_gap_detail(&projection, &Cursor::new("g1", "network", "src1", 0)),
        "cursor_expired"
    );
    assert_eq!(
        cursor_gap_detail(&projection, &Cursor::new("g1", "network", "src2", 1)),
        "source_changed"
    );
}

#[test]
fn closing_write_capabilities_keeps_read_capabilities() {
    let mut projection = Projection::new("audio", "s1.g1", "g1", "src1");
    let mut caps = BTreeMap::new();
    caps.insert("read".to_string(), serde_json::json!(true));
    caps.insert("set_stream_volume".to_string(), serde_json::json!(true));
    projection.commit(vec![], vec![], Some(caps), Some(Health::Online), 1);
    projection.close_write_capabilities("stale");
    let caps = &projection.capabilities;
    assert_eq!(caps.get("read"), Some(&serde_json::json!(true)));
    assert_eq!(
        caps.get("set_stream_volume"),
        Some(&serde_json::json!(false))
    );
    assert_eq!(
        projection
            .capability_reasons
            .get("set_stream_volume")
            .map(String::as_str),
        Some("stale")
    );
}
