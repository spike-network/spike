//! The refresh model over HTTP: summaries, the connection change feed and the
//! change notifications on the event stream, against a real runtime.

use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct ChildGuard {
    child: Child,
    profile: PathBuf,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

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

async fn wait_for_listener(port: u16) {
    for _ in 0..200 {
        if TcpStream::connect(loopback(port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("listener on port {port} did not become ready");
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

async fn eventually(what: &str, mut check: impl AsyncFnMut() -> bool) {
    for _ in 0..100 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn summaries_and_the_connection_change_feed_follow_a_live_connection() {
    let ports = reserve_ports(3);
    let (http_port, api_port, origin_port) = (ports[0], ports[1], ports[2]);
    let profile = std::env::temp_dir().join(format!("spike-refresh-model-{}.conf", http_port));
    std::fs::write(
        &profile,
        "[General]\nloglevel = error\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let origin = TcpListener::bind(loopback(origin_port)).await.unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_spike"))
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
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _runtime = ChildGuard { child, profile };
    wait_for_listener(http_port).await;
    wait_for_listener(api_port).await;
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
    eventually("the live connection in the feed", async || {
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
    eventually("the connection to leave live", async || {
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
    // Both the start and the removal were announced as debug-level hints.
    eventually("a connections.changed event", async || {
        let events = control_json(api_port, "/spike/events?kind=connections.changed").await;
        let events = events["events"].as_array().unwrap();
        !events.is_empty()
            && events
                .iter()
                .all(|event| event["severity"] == "debug" && event["data"]["revision"].is_u64())
    })
    .await;
}
