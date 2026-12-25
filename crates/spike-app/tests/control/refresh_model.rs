//! The refresh model over HTTP: summaries, the connection change feed and the
//! refresh stream, against a real runtime.

#[path = "../support/runtime.rs"]
mod runtime;

use runtime::events::AsyncSse;
use runtime::{ChildGuard, TempRoot, spike_command};
use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Free loopback ports in the range reserved for tests.
fn reserve_ports(count: usize) -> Vec<u16> {
    let mut held = Vec::new();
    let mut ports = Vec::new();
    for port in 19500..19600 {
        if let Ok(listener) = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
            held.push(listener);
            ports.push(port);
            if ports.len() == count {
                return ports;
            }
        }
    }
    panic!("no free test ports in 19500..19600");
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

async fn wait_for_listener(runtime: &mut ChildGuard, port: u16) {
    runtime
        .wait_for_tcp_async(loopback(port), Duration::from_secs(5))
        .await;
}

async fn control_json(port: u16, path: &str) -> Value {
    let mut stream = TcpStream::connect(loopback(port)).await.unwrap();
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8(response).unwrap();
    assert!(text.starts_with("HTTP/1.1 200"), "{path}: {text}");
    let body = text.split_once("\r\n\r\n").unwrap().1;
    serde_json::from_str(body).unwrap()
}

/// `refresh` announcements from `GET /spike/refresh/stream`.
struct RefreshStream {
    sse: AsyncSse,
    /// The newest connections revision announced so far.
    announced: u64,
}

impl RefreshStream {
    async fn open(port: u16) -> Self {
        let url = format!("http://127.0.0.1:{port}/spike/refresh/stream");
        let sse = AsyncSse::open(&url, None, Duration::from_secs(10)).await;
        Self { sse, announced: 0 }
    }

    /// The revisions of the next announcement.
    async fn next(&mut self) -> Value {
        let revisions = self.sse.next_data("refresh").await;
        let connections = revisions["connections"].as_u64().unwrap();
        self.announced = self.announced.max(connections);
        revisions
    }

    /// Re-evaluates `check` after every announcement until it holds. The
    /// first evaluation covers a change announced before the call.
    async fn until(&mut self, mut check: impl AsyncFnMut() -> bool) {
        while !check().await {
            self.next().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn summaries_and_the_connection_change_feed_follow_a_live_connection() {
    let ports = reserve_ports(3);
    let (http_port, api_port, origin_port) = (ports[0], ports[1], ports[2]);
    let root = TempRoot::new("spike-refresh-model");
    let profile = root.write_profile("[General]\nloglevel = error\n[Rule]\nFINAL,DIRECT\n");
    let origin = TcpListener::bind(loopback(origin_port)).await.unwrap();
    let mut command = spike_command();
    command
        .args([
            "run",
            "--file",
            profile.to_str().unwrap(),
            "--no-profile-watch",
            "--listen",
            "127.0.0.1",
            "--http-port",
            &http_port.to_string(),
            "--api-port",
            &api_port.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut runtime = ChildGuard::spawn(&mut command);
    wait_for_listener(&mut runtime, http_port).await;
    wait_for_listener(&mut runtime, api_port).await;
    // Hold the accepted origin socket until the test releases it.
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let origin_task = tokio::spawn(async move {
        let (socket, _) = origin.accept().await.unwrap();
        let _ = released.await;
        drop(socket);
    });

    let summary = control_json(api_port, "/spike/refresh/summary").await;
    assert_eq!(summary["ok"], true);
    assert_eq!(summary["connections"]["live"], 0);
    assert!(
        summary["event_namespace"]
            .as_str()
            .is_some_and(|ns| !ns.is_empty())
    );
    assert!(summary["http_capture"]["cursor"].as_str().is_some());
    let event_sequence = summary["event_sequence"].as_u64().unwrap();
    let mut refresh = RefreshStream::open(api_port).await;
    let current = refresh.next().await;
    assert!(current["connections"].is_u64() && current["http_capture"].is_u64());
    let info = control_json(api_port, "/spike/api").await;
    assert_eq!(info["features"]["refresh_model"], 1);

    let first = control_json(api_port, "/spike/connections/changes").await;
    assert_eq!(first["reset"], true);
    let cursor = first["cursor"].as_str().unwrap().to_owned();
    let idle = control_json(
        api_port,
        &format!("/spike/connections/changes?since={cursor}"),
    )
    .await;
    assert_eq!(idle["reset"], false);
    assert_eq!(idle["live"].as_array().unwrap().len(), 0);

    let mut client = TcpStream::connect(loopback(http_port)).await.unwrap();
    client
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut established = [0u8; 39];
    client.read_exact(&mut established).await.unwrap();
    assert!(established.starts_with(b"HTTP/1.1 200"));

    let mut id = 0;
    refresh
        .until(async || {
            let delta = control_json(
                api_port,
                &format!("/spike/connections/changes?since={cursor}"),
            )
            .await;
            let live = delta["live"].as_array().unwrap();
            if live.len() == 1 {
                assert_eq!(delta["reset"], false);
                assert_eq!(live[0]["host"], "127.0.0.1");
                id = live[0]["id"].as_u64().unwrap();
                true
            } else {
                false
            }
        })
        .await;
    let live_summary = control_json(api_port, "/spike/connections/summary").await;
    assert_eq!(live_summary["live"], 1);
    // The legacy list still reports the same connection.
    let legacy = control_json(api_port, "/spike/connections").await;
    assert_eq!(legacy["live"][0]["id"], id);

    let mid = control_json(
        api_port,
        &format!("/spike/connections/changes?since={cursor}"),
    )
    .await;
    let mid_cursor = mid["cursor"].as_str().unwrap().to_owned();
    drop(client);
    let _ = release.send(());
    refresh
        .until(async || {
            let delta = control_json(
                api_port,
                &format!("/spike/connections/changes?since={mid_cursor}"),
            )
            .await;
            if delta["removed_live_ids"].as_array().unwrap().is_empty() {
                return false;
            }
            assert_eq!(delta["removed_live_ids"][0], id);
            assert_eq!(delta["recent"][0]["id"], id);
            assert_eq!(delta["recent_ids"][0], id);
            true
        })
        .await;
    origin_task.await.unwrap();
    // The start and the removal were announced on the refresh stream, with
    // a revision at least as new as the feed's cursor.
    let summary = control_json(api_port, "/spike/refresh/summary").await;
    let revision = summary["connections"]["revision"].as_u64().unwrap();
    while refresh.announced < revision {
        refresh.next().await;
    }
    assert_eq!(refresh.announced, revision);
    // The notifications stay out of the event journal.
    assert!(summary["event_sequence"].as_u64().unwrap() >= event_sequence);
    let events = control_json(api_port, "/spike/events?limit=500").await;
    assert!(
        events["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|event| !event["kind"].as_str().unwrap().ends_with(".changed"))
    );
}
