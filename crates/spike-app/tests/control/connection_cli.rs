//! End-to-end contract for connection polling, authorization, and cancellation.

#[path = "../support/runtime.rs"]
mod runtime;

use runtime::events::EventStream;
use runtime::loopback::LoopbackServer;
use runtime::{DirMode, ReadyMode, RunningSpike, spike_command, stderr};
use serde_json::Value;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::Output;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

const CONTROL_PASSWORD: &str = "control-secret";

/// Echoes one tunnelled exchange and reports when the tunnel closed.
struct EchoServer {
    address: SocketAddr,
    closed: Receiver<()>,
    server: LoopbackServer,
}

impl EchoServer {
    fn start() -> Self {
        let (sender, closed) = mpsc::channel();
        let server = LoopbackServer::serve(move |mut stream| {
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            loop {
                let mut bytes = [0u8; 1024];
                match stream.read(&mut bytes) {
                    Ok(0) => break,
                    Ok(read) => stream.write_all(&bytes[..read]).unwrap(),
                    Err(error)
                        if matches!(
                            error.kind(),
                            ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                        ) =>
                    {
                        break;
                    }
                    Err(error) => panic!("echo read failed: {error}"),
                }
            }
            let _ = sender.send(());
        });
        Self {
            address: server.address(),
            closed,
            server,
        }
    }

    fn finish(self) {
        let closed = self.closed.recv_timeout(Duration::from_secs(5));
        self.server.stop();
        closed.expect("echo server never saw the tunnel close");
    }
}

fn start_spike() -> RunningSpike {
    RunningSpike::builder("spike-connection-cli")
        .profile(format!(
            "[General]\nloglevel = error\nhttp-api = {CONTROL_PASSWORD}@127.0.0.1:1\n\
             [Rule]\nFINAL,DIRECT\n"
        ))
        .dir_mode(DirMode::None)
        .ready_mode(ReadyMode::ApiAndMixedTcp)
        .start()
}

fn open_tunnel(runtime: &RunningSpike, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(runtime.mixed_addr().unwrap()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    write!(
        stream,
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
    )
    .unwrap();
    let mut response = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).unwrap();
        response.push(byte[0]);
        if response.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    assert!(response.starts_with(b"HTTP/1.1 200 "), "{response:?}");
    stream
}

fn connection_command(base_url: &str, args: &[&str], authenticated: bool) -> Output {
    let mut command_args = vec!["connection"];
    command_args.extend_from_slice(args);
    command_args.extend_from_slice(&["--url", base_url]);
    if authenticated {
        command_args.extend_from_slice(&["--bearer", CONTROL_PASSWORD]);
    }
    spike_command().args(command_args).output().unwrap()
}

fn connection_snapshot(base_url: &str) -> Value {
    let output = connection_command(base_url, &["list", "--json"], true);
    assert!(output.status.success(), "{}", stderr(&output));
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn connection_watch_and_concurrent_kill_enforce_auth_and_close_the_flow() {
    let echo = EchoServer::start();
    let runtime = start_spike();
    let mut tunnel = open_tunnel(&runtime, echo.address);

    let snapshot = connection_snapshot(runtime.base_url());
    assert_eq!(snapshot["schema_version"], 1);
    assert_eq!(snapshot["live"].as_array().unwrap().len(), 1);
    let id = snapshot["live"][0]["id"].as_u64().unwrap();
    let handshake_upload = snapshot["live"][0]["upload_bytes"].as_u64().unwrap();
    assert!(handshake_upload > 0);

    let unauthorized = connection_command(
        runtime.base_url(),
        &["kill", &id.to_string(), "--json"],
        false,
    );
    assert_eq!(
        unauthorized.status.code(),
        Some(4),
        "{}",
        stderr(&unauthorized)
    );
    tunnel.write_all(b"still-live").unwrap();
    let mut echoed = [0u8; 10];
    tunnel.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"still-live");

    let traffic = connection_snapshot(runtime.base_url());
    let live = &traffic["live"][0];
    assert!(live["upload_bytes"].as_u64().unwrap() >= handshake_upload + 10);
    assert!(live["download_bytes"].as_u64().unwrap() >= 10);

    let watch = connection_command(
        runtime.base_url(),
        &["watch", "--count", "2", "--interval", "50", "--json"],
        true,
    );
    assert!(watch.status.success(), "{}", stderr(&watch));
    let polls: Vec<Value> = String::from_utf8(watch.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(polls.len(), 2);
    assert!(polls.iter().all(|poll| poll["live"][0]["id"] == id));

    let mut events = EventStream::open(
        runtime.base_url(),
        Some(CONTROL_PASSWORD),
        Duration::from_secs(5),
    );
    let left_url = runtime.base_url().to_string();
    let right_url = runtime.base_url().to_string();
    let left_id = id.to_string();
    let right_id = left_id.clone();
    let left = std::thread::spawn(move || {
        connection_command(&left_url, &["kill", &left_id, "--json"], true)
    });
    let right = std::thread::spawn(move || {
        connection_command(&right_url, &["kill", &right_id, "--json"], true)
    });
    let outputs = [left.join().unwrap(), right.join().unwrap()];
    let mut already_requested = Vec::new();
    for output in outputs {
        assert!(output.status.success(), "{}", stderr(&output));
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["id"], id);
        already_requested.push(result["already_requested"].as_bool().unwrap());
    }
    already_requested.sort_unstable();
    assert_eq!(already_requested, [false, true]);

    let mut byte = [0u8; 1];
    match tunnel.read(&mut byte) {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
            ) => {}
        result => panic!("killed tunnel remained readable: {result:?}"),
    }

    let finished = events.next_of("connection.finished", |record| record["id"] == id);
    // The runtime publishes the event after it moves the record to recent.
    let snapshot = connection_snapshot(runtime.base_url());
    assert!(
        snapshot["live"]
            .as_array()
            .unwrap()
            .iter()
            .all(|record| record["id"] != id)
    );
    let record = snapshot["recent"]
        .as_array()
        .unwrap()
        .iter()
        .find(|record| record["id"] == id)
        .expect("finished connection is listed as recent");
    assert_eq!(record["ok"], false);
    assert_eq!(record["kill_requested"], true);
    assert_eq!(record["upload_bytes"], finished["upload_bytes"]);
    assert!(record["upload_bytes"].as_u64().unwrap() >= 10);
    assert!(record["download_bytes"].as_u64().unwrap() >= 10);
    assert!(
        record["error"]
            .as_str()
            .unwrap()
            .contains("killed by control API")
    );

    drop(tunnel);
    echo.finish();
}
