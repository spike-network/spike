//! End-to-end contract for selectable text/JSON runtime logging.

use serde_json::Value;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const AUTH_HEADER: &str = "dXNlcjpzZWNyZXQ=";
const AUTH_SECRET: &str = "secret";
const QUERY_SECRET: &str = "query-secret";

struct OriginServer {
    address: SocketAddr,
    request: Receiver<String>,
    thread: Option<JoinHandle<()>>,
}

impl OriginServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, request) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request_bytes = Vec::new();
            loop {
                let mut chunk = [0u8; 1024];
                let read = stream.read(&mut chunk).unwrap();
                if read == 0 {
                    break;
                }
                request_bytes.extend_from_slice(&chunk[..read]);
                if request_bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            sender
                .send(String::from_utf8(request_bytes).unwrap())
                .unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        });
        Self {
            address,
            request,
            thread: Some(thread),
        }
    }

    fn finish(mut self) -> String {
        let request = self.request.recv_timeout(Duration::from_secs(5)).unwrap();
        self.thread.take().unwrap().join().unwrap();
        request
    }
}

impl Drop for OriginServer {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct LoggedRuntime {
    child: Option<Child>,
    profile: PathBuf,
    mixed_address: SocketAddr,
}

impl LoggedRuntime {
    fn start(format: Option<&str>, loglevel: &str) -> Self {
        Self::start_with_options(format, loglevel, "ROUTE", None, None)
    }

    fn start_with_group(format: Option<&str>, loglevel: &str, group: &str) -> Self {
        Self::start_with_options(format, loglevel, group, None, None)
    }

    fn start_with_options(
        format: Option<&str>,
        loglevel: &str,
        group: &str,
        cli_log_level: Option<(&str, &str)>,
        rust_log: Option<&str>,
    ) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mixed_address = listener.local_addr().unwrap();
        drop(listener);
        let profile = std::env::temp_dir().join(format!(
            "spike-logging-cli-{}-{}.conf",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(
            &profile,
            format!(
                "[General]\nloglevel = {loglevel}\n\
                 [Proxy Group]\n{group} = select, DIRECT\n\
                 [Rule]\nFINAL,{group}\n"
            ),
        )
        .unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_spike"));
        command.args([
            "run",
            "--file",
            profile.to_str().unwrap(),
            "--listen",
            "127.0.0.1",
            "--mixed-port",
            &mixed_address.port().to_string(),
            "--proxy-auth",
            &format!("user:{AUTH_SECRET}"),
        ]);
        if let Some(format) = format {
            command.args(["--log-format", format]);
        }
        if let Some((flag, level)) = cli_log_level {
            command.args([flag, level]);
        }
        match rust_log {
            Some(filter) => {
                command.env("RUST_LOG", filter);
            }
            None => {
                command.env_remove("RUST_LOG");
            }
        }
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut runtime = Self {
            child: Some(child),
            profile,
            mixed_address,
        };
        for _ in 0..200 {
            if TcpStream::connect(mixed_address).is_ok() {
                return runtime;
            }
            if let Some(status) = runtime.child.as_mut().unwrap().try_wait().unwrap() {
                panic!("Spike exited before proxy startup: {status}");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("Spike proxy on {mixed_address} did not become ready");
    }

    fn request(&self, origin: SocketAddr) {
        let mut stream = TcpStream::connect(self.mixed_address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            stream,
            "GET http://{origin}/resource?token={QUERY_SECRET} HTTP/1.1\r\n\
             Host: {origin}\r\n\
             Proxy-Authorization: Basic {AUTH_HEADER}\r\n\
             Connection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(response.ends_with("\r\n\r\nok"), "{response}");
    }

    fn connect_request(&self, origin: SocketAddr) {
        let mut stream = TcpStream::connect(self.mixed_address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            stream,
            "CONNECT {origin} HTTP/1.1\r\n\
             Host: {origin}\r\n\
             Proxy-Authorization: Basic {AUTH_HEADER}\r\n\r\n"
        )
        .unwrap();
        let mut response = Vec::new();
        loop {
            let mut byte = [0_u8; 1];
            stream.read_exact(&mut byte).unwrap();
            response.push(byte[0]);
            if response.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        assert!(
            response.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
            "{}",
            String::from_utf8_lossy(&response)
        );
        write!(
            stream,
            "GET /through-tunnel HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(response.ends_with("\r\n\r\nok"), "{response}");
    }

    fn invalid_request(&self) {
        let mut stream = TcpStream::connect(self.mixed_address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(b"INVALID\r\n\r\n").unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    }

    fn finish(mut self) -> String {
        let mut child = self.child.take().unwrap();
        child.kill().unwrap();
        let output = child.wait_with_output().unwrap();
        let mut logs = String::from_utf8(output.stdout).unwrap();
        logs.push_str(&String::from_utf8(output.stderr).unwrap());
        logs
    }
}

impl Drop for LoggedRuntime {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_file(&self.profile);
    }
}

#[test]
fn json_logs_are_parseable_contextual_and_redacted() {
    let origin = OriginServer::start();
    let runtime = LoggedRuntime::start(Some("json"), "info");
    runtime.request(origin.address);
    let origin_request = origin.finish();
    assert!(origin_request.contains(&format!("?token={QUERY_SECRET}")));
    assert!(
        !origin_request
            .to_ascii_lowercase()
            .contains("proxy-authorization")
    );

    let logs = runtime.finish();
    assert!(!logs.contains(AUTH_SECRET), "{logs}");
    assert!(!logs.contains(AUTH_HEADER), "{logs}");
    assert!(!logs.contains(QUERY_SECRET), "{logs}");

    let events: Vec<Value> = logs
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("not JSON: {line}")))
        .collect();
    assert!(!events.is_empty());
    let request = events
        .iter()
        .find(|event| event["message"] == "HTTP request")
        .expect("missing HTTP request event");
    assert_eq!(request["method"], "GET");
    let span = request["span"].as_object().expect("missing current span");
    assert_eq!(span["name"], "data_plane");
    assert!(span["connection"].as_u64().unwrap() > 0);
    assert_eq!(span["chain"], "ROUTE -> DIRECT");
    assert_eq!(span["rule"], "FINAL#0");
    assert!(
        span["host"].as_str().is_some_and(|host| !host.is_empty()),
        "missing host in {request}"
    );

    for event in &events {
        let Some(span) = event["span"].as_object() else {
            continue;
        };
        if span.get("name") == Some(&Value::String("data_plane".into())) {
            for field in ["connection", "host", "chain", "rule"] {
                assert!(span.contains_key(field), "missing {field} in {event}");
            }
            for field in ["group", "policy", "policy_name", "policy_chain"] {
                assert!(!span.contains_key(field), "unexpected {field} in {event}");
            }
        }
    }
}

#[test]
fn text_logging_remains_the_default_compatible_format() {
    let origin = OriginServer::start();
    let runtime = LoggedRuntime::start(None, "info");
    runtime.request(origin.address);
    origin.finish();
    let logs = runtime.finish();
    assert!(logs.contains("HTTP request"), "{logs}");
    assert!(
        !logs.contains('\u{1b}'),
        "text logs must not contain ANSI: {logs}"
    );
    assert!(
        logs.lines()
            .any(|line| serde_json::from_str::<Value>(line).is_err())
    );
    assert!(!logs.contains(AUTH_SECRET), "{logs}");
    assert!(!logs.contains(QUERY_SECRET), "{logs}");
}

#[test]
fn text_logs_keep_one_chain_field_on_relay_events() {
    let origin = OriginServer::start();
    let runtime = LoggedRuntime::start(None, "verbose");
    runtime.connect_request(origin.address);
    origin.finish();
    let logs = runtime.finish();
    let relay = logs
        .lines()
        .find(|line| line.contains("relay: spawning two copy tasks"))
        .expect("missing relay debug event");

    assert_eq!(relay.matches(" chain=").count(), 1, "{relay}");
    assert!(!relay.contains(" policy="), "{relay}");
    assert!(!relay.contains("policy_chain="), "{relay}");
    assert!(!relay.contains(" group="), "{relay}");
    assert!(relay.contains("chain=ROUTE -> DIRECT"), "{relay}");
}

#[test]
fn text_logs_render_unicode_and_report_the_route_chain() {
    let origin = OriginServer::start();
    // "outbound connected" is debug-level; use verbose to capture it.
    let runtime = LoggedRuntime::start_with_group(None, "verbose", "▶️ YouTube");
    runtime.connect_request(origin.address);
    origin.finish();
    let logs = runtime.finish();
    let connected = logs
        .lines()
        .find(|line| line.contains("outbound connected"))
        .expect("missing outbound connected event");

    assert!(!logs.contains(r"\u{fe0f}"), "{logs}");
    assert!(
        connected.contains("chain=▶️ YouTube -> DIRECT"),
        "{connected}"
    );
    assert!(!connected.contains(" group="), "{connected}");
    assert!(!connected.contains("policy_chain="), "{connected}");
    assert!(!connected.contains(" node="), "{connected}");
}

#[test]
fn warning_only_json_logs_keep_pre_route_context_fields() {
    let runtime = LoggedRuntime::start(Some("json"), "warning");
    runtime.invalid_request();
    let logs = runtime.finish();
    let warning = logs
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|event| event["message"] == "invalid HTTP request line")
        .expect("missing invalid request warning");
    let span = warning["span"].as_object().expect("missing current span");
    assert_eq!(span["name"], "data_plane");
    for field in ["connection", "host", "chain", "rule"] {
        assert!(!span.contains_key(field), "unexpected {field} in {warning}");
    }
}

#[test]
fn log_level_overrides_rust_log_and_profile() {
    let origin = OriginServer::start();
    let runtime = LoggedRuntime::start_with_options(
        None,
        "warning",
        "ROUTE",
        Some(("--log-level", "verbose")),
        Some("error"),
    );
    runtime.connect_request(origin.address);
    origin.finish();
    let logs = runtime.finish();

    assert!(
        logs.contains("relay: spawning two copy tasks"),
        "CLI verbose must override RUST_LOG=error and Profile warning: {logs}"
    );
}

#[test]
fn loglevel_alias_overrides_rust_log_and_profile() {
    let origin = OriginServer::start();
    let runtime = LoggedRuntime::start_with_options(
        None,
        "verbose",
        "ROUTE",
        Some(("--loglevel", "warning")),
        Some("spike=debug"),
    );
    runtime.invalid_request();
    runtime.connect_request(origin.address);
    origin.finish();
    let logs = runtime.finish();

    assert!(logs.contains("invalid HTTP request line"), "{logs}");
    assert!(
        !logs.contains("relay: spawning two copy tasks"),
        "--loglevel warning must override RUST_LOG and Profile verbose: {logs}"
    );
}
