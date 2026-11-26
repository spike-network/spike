//! End-to-end contract for selectable text/JSON runtime logging.

use serde_json::Value;
use spike_control_client::ControlApiClient;
use spike_control_types::ControlReadiness;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{
    Arc, Mutex, MutexGuard,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

const AUTH_HEADER: &str = "dXNlcjpzZWNyZXQ=";
const AUTH_SECRET: &str = "secret";
const QUERY_SECRET: &str = "query-secret";

static RUNTIME_TEST_LOCK: Mutex<()> = Mutex::new(());

fn serial_runtime() -> MutexGuard<'static, ()> {
    RUNTIME_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

struct OriginServer {
    address: SocketAddr,
    request: Receiver<String>,
    thread: Option<JoinHandle<()>>,
    stop: Arc<AtomicBool>,
}

impl OriginServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let (sender, request) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            // Allow all three bounded runtime startup attempts before the request.
            let deadline = Instant::now() + Duration::from_secs(20);
            let mut stream = loop {
                if thread_stop.load(Ordering::Acquire) {
                    return;
                }
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < deadline,
                            "origin did not receive a connection"
                        );
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("origin accept failed: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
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
            stop,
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
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct LoggedRuntime {
    child: Option<Child>,
    profile: PathBuf,
    mixed_address: SocketAddr,
    api_address: SocketAddr,
    startup_attempts: usize,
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
        Self::start_with_first_address(format, loglevel, group, cli_log_level, rust_log, None)
    }

    fn start_with_first_address(
        format: Option<&str>,
        loglevel: &str,
        group: &str,
        cli_log_level: Option<(&str, &str)>,
        rust_log: Option<&str>,
        first_address: Option<SocketAddr>,
    ) -> Self {
        let profile = std::env::temp_dir().join(format!(
            "spike-logging-cli-{}-{}-{}.conf",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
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
        let profile = profile.canonicalize().unwrap();
        let mut runtime = Self {
            child: None,
            profile: profile.clone(),
            mixed_address: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            api_address: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            startup_attempts: 0,
        };
        for attempt in 1..=3 {
            // Hold both reservations until the command is ready to spawn.
            let mixed_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let mixed_address = if attempt == 1 {
                first_address.unwrap_or_else(|| mixed_reservation.local_addr().unwrap())
            } else {
                mixed_reservation.local_addr().unwrap()
            };
            let api_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let api_address = api_reservation.local_addr().unwrap();
            let client = ControlApiClient::new(
                &format!("http://{api_address}"),
                None,
                Duration::from_millis(100),
            )
            .unwrap();
            let mut command = spike_command();
            command.args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--listen",
                "127.0.0.1",
                "--mixed-port",
                &mixed_address.port().to_string(),
                "--api-port",
                &api_address.port().to_string(),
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

            drop(mixed_reservation);
            drop(api_reservation);
            runtime.child = Some(
                command
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap(),
            );
            runtime.mixed_address = mixed_address;
            runtime.api_address = api_address;
            runtime.startup_attempts = attempt;
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if runtime
                    .child
                    .as_mut()
                    .unwrap()
                    .try_wait()
                    .unwrap()
                    .is_some()
                {
                    break;
                }
                if client
                    .status()
                    .is_ok_and(|status| status.profile == profile.to_string_lossy())
                    && client
                        .get_json::<ControlReadiness>("/ready")
                        .is_ok_and(|ready| ready.ok)
                    && runtime
                        .child
                        .as_mut()
                        .unwrap()
                        .try_wait()
                        .unwrap()
                        .is_none()
                {
                    return runtime;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            let logs = runtime.stop();
            // Windows reports the localized WSAEADDRINUSE text.
            let bind_conflict = logs.contains("bind ")
                && (logs.contains("Address already in use") || logs.contains("os error 10048"));
            assert!(
                bind_conflict && attempt < 3,
                "Spike startup failed on attempt {attempt}: {logs}"
            );
        }
        unreachable!("the final startup attempt either succeeds or reports its logs")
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
        self.stop()
    }

    fn stop(&mut self) -> String {
        let mut child = self.child.take().unwrap();
        let _ = child.kill();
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
fn occupied_candidate_does_not_mistake_another_runtime_for_its_child() {
    let _guard = serial_runtime();
    let other = LoggedRuntime::start(None, "info");
    let runtime = LoggedRuntime::start_with_first_address(
        None,
        "info",
        "ROUTE",
        None,
        None,
        Some(other.mixed_address),
    );
    assert_ne!(runtime.mixed_address, other.mixed_address);
    assert!(runtime.startup_attempts >= 2);
    let origin = OriginServer::start();
    runtime.request(origin.address);
    origin.finish();
    assert!(runtime.finish().contains("HTTP request"));
    assert!(!other.finish().contains("HTTP request"));
}

#[test]
#[should_panic(expected = "Spike startup failed on attempt 1:")]
fn non_bind_startup_failure_is_not_retried() {
    let _guard = serial_runtime();
    LoggedRuntime::start_with_options(
        None,
        "info",
        "ROUTE",
        Some(("--log-level", "invalid-level")),
        None,
    );
}

#[test]
fn unused_origin_can_be_dropped_without_waiting_for_a_request() {
    let _guard = serial_runtime();
    let (finished, completion) = mpsc::channel();
    let origin = OriginServer::start();
    let cleanup = std::thread::spawn(move || {
        drop(origin);
        finished.send(()).unwrap();
    });
    completion.recv_timeout(Duration::from_secs(2)).unwrap();
    cleanup.join().unwrap();
}

#[test]
fn json_logs_are_parseable_contextual_and_redacted() {
    let _guard = serial_runtime();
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
    let _guard = serial_runtime();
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
    let _guard = serial_runtime();
    let origin = OriginServer::start();
    let runtime = LoggedRuntime::start(None, "verbose");
    runtime.connect_request(origin.address);
    origin.finish();
    let logs = runtime.finish();
    let relay = logs
        .lines()
        .find(|line| line.contains("relay: starting single-task bidirectional copy"))
        .expect("missing relay debug event");

    assert_eq!(relay.matches(" chain=").count(), 1, "{relay}");
    assert!(!relay.contains(" policy="), "{relay}");
    assert!(!relay.contains("policy_chain="), "{relay}");
    assert!(!relay.contains(" group="), "{relay}");
    assert!(relay.contains("chain=ROUTE -> DIRECT"), "{relay}");
}

#[test]
fn text_logs_render_unicode_and_report_the_route_chain() {
    let _guard = serial_runtime();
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
    let _guard = serial_runtime();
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
    let _guard = serial_runtime();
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
        logs.contains("relay: starting single-task bidirectional copy"),
        "CLI verbose must override RUST_LOG=error and Profile warning: {logs}"
    );
}

#[test]
fn loglevel_alias_overrides_rust_log_and_profile() {
    let _guard = serial_runtime();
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
        !logs.contains("relay: starting single-task bidirectional copy"),
        "--loglevel warning must override RUST_LOG and Profile verbose: {logs}"
    );
}

#[test]
fn reload_updates_profile_logging_but_preserves_explicit_cli_override() {
    let _guard = serial_runtime();
    for override_level in [None, Some(("--log-level", "warning"))] {
        let origin = OriginServer::start();
        let runtime =
            LoggedRuntime::start_with_options(None, "warning", "mock-route", override_level, None);
        let source = std::fs::read_to_string(&runtime.profile).unwrap();
        std::fs::write(
            &runtime.profile,
            source.replace("loglevel = warning", "loglevel = verbose"),
        )
        .unwrap();
        let client = ControlApiClient::new(
            &format!("http://{}", runtime.api_address),
            None,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(client.reload().unwrap().ok);
        runtime.connect_request(origin.address);
        origin.finish();
        let logs = runtime.finish();
        assert_eq!(
            logs.contains("relay: starting single-task bidirectional copy"),
            override_level.is_none(),
            "{logs}"
        );
    }
}

/// Spike command with cache and state redirected to a private per-process
/// directory, so tests never read or write the developer's real directories.
fn spike_command() -> std::process::Command {
    let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("xdg-{}", std::process::id()));
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_spike"));
    command
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("XDG_STATE_HOME", root.join("state"));
    command
}
