//! Production logind caller→session acceptance and rejection branches (M-5).

mod common;

use common::props;
use luwe_services::daemon::caller_from_session;
use zbus::zvariant::{ObjectPath, Value};

fn session() -> std::collections::HashMap<String, zbus::zvariant::OwnedValue> {
    props(&[
        ("Active", Value::from(true)),
        ("Class", Value::from("user")),
        ("Type", Value::from("wayland")),
        ("Display", Value::from("wayland-0")),
        ("Id", Value::from("c2")),
        ("Seat", Value::from("seat0")),
        (
            "User",
            Value::from((
                1000u32,
                ObjectPath::try_from("/org/freedesktop/login1/user/_1000").unwrap(),
            )),
        ),
    ])
}

#[test]
fn an_active_graphical_user_session_with_matching_uid_is_accepted() {
    let caller = caller_from_session(&session(), 1000, 42, 7).expect("accepted");
    assert_eq!(caller.session_id, "c2");
    assert_eq!(caller.uid, 1000);
    assert_eq!(caller.pid, 42);
    assert_eq!(caller.start_time, 7);
    assert_eq!(caller.seat.as_deref(), Some("seat0"));
}

#[test]
fn inactive_sessions_are_refused() {
    let mut map = session();
    map.insert("Active".into(), common::owned(Value::from(false)));
    assert!(caller_from_session(&map, 1000, 42, 7).is_none());
}

#[test]
fn non_user_classes_are_refused() {
    let mut map = session();
    map.insert("Class".into(), common::owned(Value::from("greeter")));
    assert!(caller_from_session(&map, 1000, 42, 7).is_none());
}

#[test]
fn non_graphical_session_types_are_refused() {
    for kind in ["tty", "unspecified", ""] {
        let mut map = session();
        map.insert("Type".into(), common::owned(Value::from(kind)));
        assert!(
            caller_from_session(&map, 1000, 42, 7).is_none(),
            "type {kind} must be refused"
        );
    }
}

#[test]
fn a_wayland_session_without_a_display_name_is_accepted() {
    let mut map = session();
    map.insert("Display".into(), common::owned(Value::from("")));
    let caller = caller_from_session(&map, 1000, 42, 7).expect("accepted");
    assert_eq!(caller.session_id, "c2");
    assert_eq!(caller.uid, 1000);
}

#[test]
fn a_session_uid_that_differs_from_the_credentials_is_refused() {
    let mut map = session();
    map.insert(
        "User".into(),
        common::owned(Value::from((
            1001u32,
            ObjectPath::try_from("/org/freedesktop/login1/user/_1001").unwrap(),
        ))),
    );
    assert!(caller_from_session(&map, 1000, 42, 7).is_none());
}

#[test]
fn an_empty_session_id_or_missing_user_is_refused() {
    let mut map = session();
    map.insert("Id".into(), common::owned(Value::from("")));
    assert!(caller_from_session(&map, 1000, 42, 7).is_none());

    let mut map = session();
    map.remove("User");
    assert!(caller_from_session(&map, 1000, 42, 7).is_none());

    // A top-level `UID` must not stand in for the required `User` property.
    let mut map = session();
    map.remove("User");
    map.insert("UID".into(), common::owned(Value::from(1000u32)));
    assert!(caller_from_session(&map, 1000, 42, 7).is_none());

    assert!(caller_from_session(&props(&[]), 1000, 42, 7).is_none());
}

#[test]
fn a_top_level_uid_is_ignored_for_admission() {
    let mut map = session();
    map.insert("UID".into(), common::owned(Value::from(1001u32)));
    let caller = caller_from_session(&map, 1000, 42, 7).expect("accepted");
    assert_eq!(caller.uid, 1000);
}

#[test]
fn a_user_property_that_is_not_a_uid_object_path_pair_is_refused() {
    for malformed in [
        Value::from(1000u32),
        Value::from((1000u32,)),
        Value::from((1000u32, 1000u32)),
        Value::from((1000u32, "/org/freedesktop/login1/user/_1000")),
        Value::from((1000u32, 1000u32, 1000u32)),
    ] {
        let mut map = session();
        map.insert("User".into(), common::owned(malformed));
        map.insert("UID".into(), common::owned(Value::from(1000u32)));
        assert!(caller_from_session(&map, 1000, 42, 7).is_none());
    }
}

#[test]
fn a_user_uid_that_is_not_a_uint32_is_refused() {
    let path = || ObjectPath::try_from("/org/freedesktop/login1/user/_1000").unwrap();
    for malformed in [
        Value::from((1000u16, path())),
        Value::from((1000u64, path())),
        Value::from((1000i64, path())),
        Value::from(("1000", path())),
    ] {
        let mut map = session();
        map.insert("User".into(), common::owned(malformed));
        map.insert("UID".into(), common::owned(Value::from(1000u32)));
        assert!(caller_from_session(&map, 1000, 42, 7).is_none());
    }
}

#[test]
fn a_user_uid_above_u32_is_refused_without_truncation() {
    // The low 32 bits equal the credential uid; truncation would admit it.
    let mut map = session();
    map.insert(
        "User".into(),
        common::owned(Value::from((
            (1u64 << 32) + 1000,
            ObjectPath::try_from("/org/freedesktop/login1/user/_1000").unwrap(),
        ))),
    );
    assert!(caller_from_session(&map, 1000, 42, 7).is_none());
}
