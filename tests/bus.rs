//! Real dbus-daemon integration: two consumer processes, deltas, quotas, SIGTERM.

mod common;

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Arc;

use async_trait::async_trait;
use common::{registry, resource, FakeAdapter, FakeError};
use luwe_services::actions::{ActionContext, ActionRequest};
use luwe_services::actions_service::DenyAll;
use luwe_services::adapters::bus::{map_text, map_unsigned};
use luwe_services::client::action_request_map;
use luwe_services::daemon::{
    refresh_session, serve, spawn_background, watch_name_owner_changes, SessionResolver,
};
use luwe_services::identity::Caller;
use luwe_services::protocol::{Scope, ServiceError};
use luwe_services::service::{IoLimiter, ServiceCore};
use luwe_services::util::process_start_time;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use zbus::zvariant::OwnedValue;
use zbus::Connection;

struct TestResolver;

#[async_trait]
impl SessionResolver for TestResolver {
    async fn resolve(&self, conn: &Connection, sender: &str) -> Option<Caller> {
        let reply = conn
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "GetConnectionCredentials",
                &(sender,),
            )
            .await
            .ok()?;
        let credentials: HashMap<String, OwnedValue> = reply.body().deserialize().ok()?;
        let pid = map_unsigned(&credentials, "ProcessID")? as u32;
        Some(Caller {
            pid,
            uid: 1000,
            session_id: "s1".into(),
            seat: None,
            start_time: process_start_time(pid)?,
        })
    }
}

fn field(line: &str, key: &str) -> Option<String> {
    line.split_whitespace()
        .find_map(|part| part.strip_prefix(&format!("{key}=")).map(str::to_string))
}

fn probe_binary() -> &'static str {
    env!("CARGO_BIN_EXE_consumer_probe")
}

fn daemon_binary() -> &'static str {
    env!("CARGO_BIN_EXE_luwe-services")
}

async fn run_probe(args: &[&str]) -> String {
    let output = Command::new(probe_binary())
        .args(args)
        .output()
        .await
        .expect("run probe");
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

async fn spawn_probe(args: &[&str]) -> (Child, BufReader<tokio::process::ChildStdout>) {
    let mut child = Command::new(probe_binary())
        .args(args)
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn probe");
    let stdout = child.stdout.take().expect("stdout");
    (child, BufReader::new(stdout))
}

async fn next_line(reader: &mut BufReader<tokio::process::ChildStdout>) -> String {
    let mut line = String::new();
    reader.read_line(&mut line).await.expect("read line");
    line.trim().to_string()
}

#[tokio::test]
async fn two_consumer_processes_see_the_same_revision_deltas_and_quotas() {
    let mut bus = std::process::Command::new("dbus-daemon")
        .args(["--session", "--print-address", "--nofork"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("dbus-daemon");
    let mut address = String::new();
    {
        let stdout = bus.stdout.take().expect("address");
        let mut reader = std::io::BufReader::new(stdout);
        std::io::BufRead::read_line(&mut reader, &mut address).expect("address line");
    }
    std::env::set_var("DBUS_SESSION_BUS_ADDRESS", address.trim());

    // SIGTERM: the shipped binary must exit cleanly on the supervisor's signal.
    {
        let mut daemon = Command::new(daemon_binary())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn daemon");
        let conn = Connection::session().await.expect("session bus");
        let mut owned = false;
        for _ in 0..50 {
            if conn
                .call_method(
                    Some("org.freedesktop.DBus"),
                    "/org/freedesktop/DBus",
                    Some("org.freedesktop.DBus"),
                    "NameHasOwner",
                    &("org.luwe.Services1",),
                )
                .await
                .ok()
                .and_then(|reply| reply.body().deserialize::<bool>().ok())
                .unwrap_or(false)
            {
                owned = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(owned, "daemon did not own org.luwe.Services1");
        let pid = daemon.id().expect("pid").to_string();
        let status = std::process::Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .expect("kill");
        assert!(status.success());
        let exit = tokio::time::timeout(std::time::Duration::from_secs(5), daemon.wait())
            .await
            .expect("daemon exits on SIGTERM")
            .expect("wait");
        assert!(exit.success(), "SIGTERM exit status: {exit:?}");
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let network = FakeAdapter::new("network", "network").online(vec![resource(
        "dev1",
        "device",
        Scope::System,
    )]);
    let mut core =
        ServiceCore::with_authorization(registry(vec![network.clone()]), Arc::new(DenyAll));
    let conn = Connection::session().await.expect("session bus");
    let harness = serve(
        conn.clone(),
        ServiceCore::with_authorization(registry(vec![network.clone()]), Arc::new(DenyAll)),
        Arc::new(TestResolver),
    )
    .await
    .expect("serve");
    let background = spawn_background(&harness);
    let watcher = {
        let conn = conn.clone();
        let harness = harness.clone();
        tokio::spawn(async move { watch_name_owner_changes(&conn, harness).await })
    };
    let _ = &mut core;

    // Two independent consumer processes read the same revision.
    let first = run_probe(&["snapshot", "network"]).await;
    let second = run_probe(&["snapshot", "network"]).await;
    assert_eq!(field(&first, "revision").as_deref(), Some("1"), "{first}");
    assert_eq!(
        field(&first, "revision"),
        field(&second, "revision"),
        "{second}"
    );
    assert_eq!(
        field(&first, "source_generation"),
        field(&second, "source_generation")
    );

    // Two independent subscribing consumers must see the same revision delta.
    let (mut watch_a, mut reader_a) = spawn_probe(&["watch", "network", "8"]).await;
    let (mut watch_b, mut reader_b) = spawn_probe(&["watch", "network", "8"]).await;
    let subscribed_a = next_line(&mut reader_a).await;
    let subscribed_b = next_line(&mut reader_b).await;
    for line in [&subscribed_a, &subscribed_b] {
        assert!(line.starts_with("subscribed"), "{line}");
        assert_eq!(field(line, "revision").as_deref(), Some("1"), "{line}");
    }
    assert_eq!(
        field(&subscribed_a, "source_generation"),
        field(&subscribed_b, "source_generation")
    );

    let mut changed = resource("dev1", "device", Scope::System);
    changed
        .fields
        .insert("state".into(), serde_json::json!(200));
    network.set_read(Ok(luwe_services::adapters::Observation {
        resources: vec![changed],
        capabilities: Default::default(),
        evidence: "fixture".into(),
        missing_interfaces: Vec::new(),
        version_probe: "fixture".into(),
    }));
    refresh_session(&harness, "s1").await.unwrap();
    for reader in [&mut reader_a, &mut reader_b] {
        let mut saw_delta = false;
        for _ in 0..10 {
            let line = tokio::time::timeout(std::time::Duration::from_secs(3), next_line(reader))
                .await
                .unwrap_or_default();
            if line.starts_with("delta") {
                assert!(line.contains("Applied"), "{line}");
                assert_eq!(field(&line, "revision").as_deref(), Some("2"), "{line}");
                saw_delta = true;
                break;
            }
        }
        assert!(saw_delta, "a subscribing consumer missed the delta");
    }

    // A backend generation change must reach both consumers as a resync.
    network.set_read(Err(FakeError::Unavailable));
    refresh_session(&harness, "s1").await.unwrap();
    let mut recovered = resource("dev2", "device", Scope::System);
    recovered
        .fields
        .insert("state".into(), serde_json::json!(100));
    network.set_read(Ok(luwe_services::adapters::Observation {
        resources: vec![recovered],
        capabilities: Default::default(),
        evidence: "fixture".into(),
        missing_interfaces: Vec::new(),
        version_probe: "fixture".into(),
    }));
    refresh_session(&harness, "s1").await.unwrap();
    for reader in [&mut reader_a, &mut reader_b] {
        let mut saw_resync = false;
        for _ in 0..10 {
            let line = tokio::time::timeout(std::time::Duration::from_secs(3), next_line(reader))
                .await
                .unwrap_or_default();
            if line.starts_with("resync") {
                assert_eq!(
                    field(&line, "reason_detail").as_deref(),
                    Some("source_changed"),
                    "{line}"
                );
                saw_resync = true;
                break;
            }
        }
        assert!(
            saw_resync,
            "a subscribing consumer missed the generation resync"
        );
    }
    let _ = watch_a.kill().await;
    let _ = watch_b.kill().await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    // Unsubscribe is confirmed privately and stops that subscription's deltas.
    let (mut unsub, mut unsub_reader) = spawn_probe(&["unsubscribe-watch", "network"]).await;
    let subscribed = next_line(&mut unsub_reader).await;
    assert!(subscribed.starts_with("subscribed"), "{subscribed}");
    let acknowledged = next_line(&mut unsub_reader).await;
    assert_eq!(acknowledged, "unsubscribed", "{acknowledged}");
    let signal = next_line(&mut unsub_reader).await;
    assert_eq!(signal, "unsubscribed-signal", "{signal}");
    let mut after = resource("dev3", "device", Scope::System);
    after.fields.insert("state".into(), serde_json::json!(50));
    network.set_read(Ok(luwe_services::adapters::Observation {
        resources: vec![after],
        capabilities: Default::default(),
        evidence: "fixture".into(),
        missing_interfaces: Vec::new(),
        version_probe: "fixture".into(),
    }));
    refresh_session(&harness, "s1").await.unwrap();
    let mut lines = Vec::new();
    for _ in 0..8 {
        let line = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            next_line(&mut unsub_reader),
        )
        .await
        .unwrap_or_default();
        if line == "done" {
            break;
        }
        lines.push(line);
    }
    assert!(
        !lines.iter().any(|line| line == "delta-after-unsubscribe"),
        "unsubscribed consumer still received a delta: {lines:?}"
    );
    let _ = unsub.wait().await;

    // A D-Bus retry of a terminal request id answers the stored record even
    // when every I/O slot is taken.
    let request_id = "c".repeat(32);
    let saved_io = {
        let core = harness.core.lock().await;
        core.io.clone()
    };
    {
        let client = Connection::session().await.expect("client bus");
        let reply = client
            .call_method(
                Some(luwe_services::daemon::BUS_NAME),
                luwe_services::daemon::OBJECT_PATH,
                Some(luwe_services::daemon::INTERFACE),
                "GetSnapshot",
                &("network",),
            )
            .await
            .expect("snapshot");
        let snapshot: HashMap<String, OwnedValue> = reply.body().deserialize().expect("snapshot");
        let login_id = map_text(&snapshot, "login_id").unwrap();
        let login_generation = map_text(&snapshot, "login_generation").unwrap();
        let source_generation = map_text(&snapshot, "source_generation").unwrap();
        let revision = map_unsigned(&snapshot, "revision").unwrap();
        let request = ActionRequest {
            request_id: request_id.clone(),
            kind: "power.suspend".into(),
            purpose: "system_action".into(),
            scope: Scope::System,
            login_id: login_id.clone(),
            login_generation: login_generation.clone(),
            source_generation: source_generation.clone(),
            expected_revision: revision,
            targets: Vec::new(),
            values: std::collections::BTreeMap::new(),
        };
        let context = ActionContext {
            domain: "power_action".into(),
            backend_id: "logind".into(),
            login_id,
            login_generation,
            source_generation,
            revision,
            observed_at: 0,
            health: luwe_services::protocol::Health::Online,
        };
        {
            let mut core = harness.core.lock().await;
            let bundle = core.bundle_for(&Caller {
                pid: 1,
                uid: 1000,
                session_id: "s1".into(),
                seat: None,
                start_time: 1,
            });
            bundle.actions.ledger.reject(
                request,
                &context,
                &ServiceError::new(
                    "authorization_unavailable",
                    None,
                    "luwe.services.error.subject_binding_unproven",
                ),
                0.0,
            );
            core.io = Arc::new(IoLimiter::with_limits(0, 0));
        }
        let map = action_request_map(
            &request_id,
            "power.suspend",
            "system_action",
            "system",
            &context.login_id,
            &context.login_generation,
            &context.source_generation,
            revision,
            &[],
            std::collections::HashMap::new(),
        );
        let result: HashMap<String, OwnedValue> = client
            .call_method(
                Some(luwe_services::daemon::BUS_NAME),
                luwe_services::daemon::OBJECT_PATH,
                Some(luwe_services::daemon::INTERFACE),
                "SubmitAction",
                &(map,),
            )
            .await
            .expect("retry is a query, not a refresh")
            .body()
            .deserialize()
            .expect("retry result");
        assert_eq!(
            map_text(&result, "request_id").as_deref(),
            Some(request_id.as_str())
        );
        assert_eq!(map_text(&result, "state").as_deref(), Some("rejected"));
        let changed = action_request_map(
            &request_id,
            "power.suspend",
            "shell_control",
            "system",
            &context.login_id,
            &context.login_generation,
            &context.source_generation,
            revision,
            &[],
            std::collections::HashMap::new(),
        );
        let error = client
            .call_method(
                Some(luwe_services::daemon::BUS_NAME),
                luwe_services::daemon::OBJECT_PATH,
                Some(luwe_services::daemon::INTERFACE),
                "SubmitAction",
                &(changed,),
            )
            .await
            .expect_err("reused id must be refused");
        assert!(error.to_string().contains("duplicate_request"), "{error}");
    }
    {
        let mut core = harness.core.lock().await;
        core.io = saved_io;
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    // Two live consumer processes fill the per-login quota; the third is busy.
    let (mut hold_a, mut hold_a_reader) = spawn_probe(&["hold", "network", "4"]).await;
    let (mut hold_b, mut hold_b_reader) = spawn_probe(&["hold", "network", "4"]).await;
    let _ = next_line(&mut hold_a_reader).await;
    let _ = next_line(&mut hold_b_reader).await;
    let third = run_probe(&["snapshot", "network"]).await;
    assert!(
        third.contains("consumer_limit") || third.contains("busy"),
        "third process should be refused: {third}"
    );
    let _ = hold_a.kill().await;
    let _ = hold_b.kill().await;
    let mut released = false;
    for _ in 0..20 {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let retry = run_probe(&["snapshot", "network"]).await;
        if retry.starts_with("snapshot") {
            released = true;
            break;
        }
    }
    assert!(
        released,
        "quota was not released after the consumers exited"
    );

    background.abort();
    watcher.abort();
    let _ = bus.kill();
    let _ = bus.wait();
}
