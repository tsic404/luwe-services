//! Consumer probe used by integration tests and operations diagnostics.
//!
//! Modes: `snapshot <domain>`, `hold <domain> <seconds>`, `watch <domain> <seconds>`.

use std::time::Duration;

use futures_util::StreamExt;
use luwe_services::adapters::bus::{map_text, map_unsigned};
use luwe_services::client::ServicesClient;
use luwe_services::daemon::INTERFACE;
use luwe_services::util::monotonic_ns;

fn print_snapshot(map: &std::collections::HashMap<String, zbus::zvariant::OwnedValue>) {
    println!(
        "snapshot domain={} revision={} source_generation={} health={} cursor={}",
        map_text(map, "domain").unwrap_or_default(),
        map_unsigned(map, "revision").unwrap_or_default(),
        map_text(map, "source_generation").unwrap_or_default(),
        map_text(map, "health").unwrap_or_default(),
        map_text(map, "cursor").unwrap_or_default(),
    );
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("snapshot");
    let domain = args.get(2).map(String::as_str).unwrap_or("network");
    let client = match ServicesClient::connect().await {
        Ok(client) => client,
        Err(error) => {
            println!("error connect {error}");
            std::process::exit(2);
        }
    };
    match mode {
        "snapshot" => match client.get_snapshot(domain).await {
            Ok(map) => print_snapshot(&map),
            Err(error) => println!("error {error}"),
        },
        "hold" => {
            let seconds: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(2);
            match client.get_snapshot(domain).await {
                Ok(map) => {
                    print_snapshot(&map);
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                }
                Err(error) => println!("error {error}"),
            }
        }
        "watch" => {
            let seconds: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(4);
            let mut stream = client.signal_stream();
            match client.subscribe_domain(domain).await {
                Ok(state) => println!("subscribed revision={}", state.revision),
                Err(error) => {
                    println!("error {error}");
                    return;
                }
            }
            let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds);
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, stream.next()).await {
                    Ok(Some(Ok(message))) => {
                        let header = message.header();
                        let interface = header.interface().map(|name| name.to_string());
                        let member = header.member().map(|name| name.to_string());
                        if interface.as_deref() != Some(INTERFACE) {
                            continue;
                        }
                        match member.as_deref() {
                            Some("Delta") => {
                                let Ok(map) =
                                    message.body().deserialize::<std::collections::HashMap<
                                        String,
                                        zbus::zvariant::OwnedValue,
                                    >>()
                                else {
                                    continue;
                                };
                                if let Some(outcome) = client.apply_delta_map(&map).await {
                                    println!(
                                        "delta outcome={outcome:?} revision={}",
                                        map_unsigned(&map, "revision").unwrap_or_default()
                                    );
                                }
                            }
                            Some("ResyncRequired") => {
                                let Ok(map) =
                                    message.body().deserialize::<std::collections::HashMap<
                                        String,
                                        zbus::zvariant::OwnedValue,
                                    >>()
                                else {
                                    continue;
                                };
                                let reason = map_text(&map, "reason_detail").unwrap_or_default();
                                println!("resync reason_detail={reason}");
                                client.apply_resync_map(&map).await;
                            }
                            Some("Unsubscribed") => {
                                println!("unsubscribed");
                            }
                            Some("Heartbeat") => {
                                client.on_heartbeat(monotonic_ns()).await;
                                println!("heartbeat");
                            }
                            _ => {}
                        }
                    }
                    _ => break,
                }
            }
        }
        "unsubscribe-watch" => {
            let mut stream = client.signal_stream();
            match client.subscribe_domain(domain).await {
                Ok(state) => println!("subscribed revision={}", state.revision),
                Err(error) => {
                    println!("error {error}");
                    return;
                }
            }
            match client.unsubscribe_domain(domain).await {
                Ok(true) => println!("unsubscribed"),
                Ok(false) => {
                    println!("error no-subscription");
                    return;
                }
                Err(error) => {
                    println!("error {error}");
                    return;
                }
            }
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < deadline {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                match tokio::time::timeout(remaining, stream.next()).await {
                    Ok(Some(Ok(message))) => {
                        let header = message.header();
                        let member = header.member().map(|name| name.to_string());
                        if member.as_deref() == Some("Unsubscribed") {
                            println!("unsubscribed-signal");

                            break;
                        }
                    }
                    _ => break,
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            let end = tokio::time::Instant::now() + Duration::from_millis(500);
            while tokio::time::Instant::now() < end {
                match tokio::time::timeout(
                    end.saturating_duration_since(tokio::time::Instant::now()),
                    stream.next(),
                )
                .await
                {
                    Ok(Some(Ok(message))) => {
                        let header = message.header();
                        let member = header.member().map(|name| name.to_string());
                        if member.as_deref() == Some("Delta") {
                            println!("delta-after-unsubscribe");
                        }
                    }
                    _ => break,
                }
            }
            println!("done");
        }
        _ => println!("error unknown-mode"),
    }
}
