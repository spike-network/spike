#![cfg(unix)]

#[path = "support/runtime.rs"]
mod runtime;

use runtime::{ChildGuard as SharedChildGuard, TempRoot, reserve_port, spike_command, wait_exit};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::Duration;

/// Logged once listeners are closed and the remaining connections are
/// classified, immediately before the shutdown drain starts.
const DRAIN_STARTED: &str = "shutdown connection classes";

struct ChildGuard {
    child: SharedChildGuard,
    output: RuntimeOutput,
    _root: TempRoot,
}

/// Runtime stdout and stderr, read line by line as they are written so a test
/// can wait for the log line that marks a lifecycle phase.
struct RuntimeOutput {
    lines: Receiver<String>,
    seen: String,
}

impl RuntimeOutput {
    fn capture(child: &mut SharedChildGuard) -> Self {
        let stdout = child.child_mut().stdout.take().unwrap();
        let stderr = child.child_mut().stderr.take().unwrap();
        let (sender, lines) = mpsc::channel();
        for pipe in [Box::new(stdout) as Box<dyn Read + Send>, Box::new(stderr)] {
            let sender = sender.clone();
            thread::spawn(move || {
                for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                    if sender.send(line).is_err() {
                        break;
                    }
                }
            });
        }
        Self {
            lines,
            seen: String::new(),
        }
    }

    /// Blocks until a line containing `needle` arrives; the watchdog only
    /// bounds a runtime that never logs it.
    fn wait_for(&mut self, needle: &str) {
        loop {
            match self.lines.recv_timeout(Duration::from_secs(10)) {
                Ok(line) => {
                    let found = line.contains(needle);
                    self.seen.push_str(&line);
                    self.seen.push('\n');
                    if found {
                        return;
                    }
                }
                Err(error) => panic!("runtime never logged {needle:?}: {error}\n{}", self.seen),
            }
        }
    }

    /// Everything the runtime wrote, once both pipes have closed.
    fn finish(&mut self) -> String {
        loop {
            match self.lines.recv_timeout(Duration::from_secs(10)) {
                Ok(line) => {
                    self.seen.push_str(&line);
                    self.seen.push('\n');
                }
                Err(RecvTimeoutError::Disconnected) => return std::mem::take(&mut self.seen),
                Err(RecvTimeoutError::Timeout) => {
                    panic!("runtime output stayed open:\n{}", self.seen)
                }
            }
        }
    }
}

impl ChildGuard {
    fn read_logs(&mut self) -> String {
        self.output.finish()
    }
}

fn start_runtime(port: u16, extra_args: &[&str]) -> ChildGuard {
    let root = TempRoot::new("spike-unix-signals");
    let profile = root.write_profile("[General]\nloglevel = info\n[Rule]\nFINAL,DIRECT\n");
    let port = port.to_string();
    let mut command = spike_command();
    command
        .args([
            "run",
            "--file",
            profile.to_str().unwrap(),
            "--listen",
            "127.0.0.1",
            "--http-port",
            &port,
        ])
        .args(extra_args)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = SharedChildGuard::spawn(&mut command);
    let output = RuntimeOutput::capture(&mut child);
    ChildGuard {
        child,
        output,
        _root: root,
    }
}

/// Readiness is reported only after the signal handlers are installed, so a
/// signal sent afterwards always reaches them.
fn wait_for_listener(runtime: &mut ChildGuard, port: u16) {
    runtime
        .child
        .wait_for_tcp((Ipv4Addr::LOCALHOST, port), Duration::from_secs(5));
}

fn send_signal(child: &SharedChildGuard, signal: &str) {
    let status = Command::new("kill")
        .arg(format!("-{signal}"))
        .arg(child.id().to_string())
        .status()
        .unwrap();
    assert!(status.success(), "failed to send SIG{signal}");
}

fn wait_for_exit(child: &mut SharedChildGuard, limit: Duration, context: &str) -> ExitStatus {
    wait_exit(child.child_mut(), limit).unwrap_or_else(|| panic!("{context} within {limit:?}"))
}

fn assert_listener_closed(port: u16) {
    assert!(
        TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err(),
        "listener {port} remained open after shutdown"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_power_listener_registers_and_shutdown_releases_its_thread() {
    let port = reserve_port();
    let mut runtime = start_runtime(port, &["--wifi-access=false"]);
    wait_for_listener(&mut runtime, port);
    send_signal(&runtime.child, "TERM");
    let status = wait_for_exit(
        &mut runtime.child,
        Duration::from_secs(10),
        "runtime did not exit after SIGTERM",
    );
    assert!(status.success());
    let logs = runtime.read_logs();
    assert!(
        logs.contains("system sleep/wake listener started"),
        "{logs}"
    );
    assert!(!logs.contains("power listener exited"), "{logs}");
    assert_listener_closed(port);
}

fn open_connect_tunnel(proxy_port: u16, target_port: u16) -> TcpStream {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    write!(
        stream,
        "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
    )
    .unwrap();

    let mut response = Vec::new();
    let mut buf = [0u8; 256];
    while !response.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = stream.read(&mut buf).unwrap();
        assert!(read > 0, "proxy closed before the CONNECT response");
        response.extend_from_slice(&buf[..read]);
    }
    assert!(
        response.starts_with(b"HTTP/1.1 200"),
        "CONNECT failed: {}",
        String::from_utf8_lossy(&response)
    );
    stream
}

fn assert_drain_counts_logged(logs: &str) {
    assert!(
        logs.contains("shutdown connection drain complete"),
        "missing drain completion log:\n{logs}"
    );
    assert!(logs.contains("drained="), "missing drained count:\n{logs}");
    assert!(logs.contains("aborted="), "missing aborted count:\n{logs}");
}

/// Opens a CONNECT tunnel through the runtime on `proxy_port` and returns
/// both ends of it.
fn open_active_tunnel(proxy_port: u16) -> (TcpStream, TcpStream) {
    let upstream_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let tunnel = open_connect_tunnel(proxy_port, upstream_port);
    let (upstream, _) = upstream_listener.accept().unwrap();
    (tunnel, upstream)
}

#[test]
fn sigint_stops_listeners_and_exits_after_draining() {
    let port = reserve_port();
    let mut runtime = start_runtime(port, &[]);
    wait_for_listener(&mut runtime, port);
    send_signal(&runtime.child, "INT");
    let status = wait_for_exit(
        &mut runtime.child,
        Duration::from_secs(10),
        "runtime did not exit after SIGINT",
    );
    assert!(status.success(), "SIGINT exit was not successful: {status}");
    assert_listener_closed(port);
    let logs = runtime.read_logs();
    assert_drain_counts_logged(&logs);
}

#[test]
fn sighup_reloads_and_sigterm_waits_for_active_connections() {
    let port = reserve_port();
    let mut runtime = start_runtime(port, &[]);
    wait_for_listener(&mut runtime, port);
    send_signal(&runtime.child, "HUP");
    runtime.output.wait_for("SIGHUP received");
    assert!(
        runtime.child.try_wait().unwrap().is_none(),
        "SIGHUP terminated the runtime"
    );
    wait_for_listener(&mut runtime, port);

    let (tunnel, upstream) = open_active_tunnel(port);
    send_signal(&runtime.child, "TERM");
    runtime.output.wait_for(DRAIN_STARTED);
    assert_listener_closed(port);
    assert!(
        runtime.child.try_wait().unwrap().is_none(),
        "SIGTERM exited before the active connection drained"
    );
    drop(tunnel);
    drop(upstream);
    let status = wait_for_exit(
        &mut runtime.child,
        Duration::from_secs(10),
        "runtime did not exit after its last connection closed",
    );
    assert!(
        status.success(),
        "SIGTERM exit was not successful: {status}"
    );
    let logs = runtime.read_logs();
    assert_drain_counts_logged(&logs);
}

#[test]
fn shutdown_deadline_aborts_connections_that_outlive_it() {
    let port = reserve_port();
    let mut runtime = start_runtime(port, &["--shutdown-deadline", "1"]);
    wait_for_listener(&mut runtime, port);
    let (tunnel, upstream) = open_active_tunnel(port);

    send_signal(&runtime.child, "TERM");
    let status = wait_for_exit(
        &mut runtime.child,
        Duration::from_secs(10),
        "runtime did not exit at its shutdown deadline",
    );
    assert!(
        status.success(),
        "deadline exit was not successful: {status}"
    );
    assert_listener_closed(port);
    let logs = runtime.read_logs();
    assert_drain_counts_logged(&logs);
    // Without a forcing signal the drain only aborts a connection once the
    // configured deadline has expired.
    assert!(
        logs.contains("aborted=1") && logs.contains("forced=false"),
        "shutdown did not wait for the configured deadline:\n{logs}"
    );
    // Editor task shutdown time is charged against the configured deadline.
    let deadline = logs
        .split("deadline_seconds=")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|value| value.parse::<f64>().ok());
    assert!(
        deadline.is_some_and(|deadline| deadline > 0.9 && deadline <= 1.0),
        "missing configured deadline:\n{logs}"
    );
    drop(tunnel);
    drop(upstream);
}

#[test]
fn second_sigint_forces_an_immediate_exit() {
    let port = reserve_port();
    let mut runtime = start_runtime(port, &["--shutdown-deadline", "30"]);
    wait_for_listener(&mut runtime, port);
    let (tunnel, upstream) = open_active_tunnel(port);

    send_signal(&runtime.child, "INT");
    runtime.output.wait_for(DRAIN_STARTED);
    assert_listener_closed(port);
    assert!(
        runtime.child.try_wait().unwrap().is_none(),
        "first SIGINT did not allow the recently active tunnel to drain"
    );
    send_signal(&runtime.child, "INT");
    let status = wait_for_exit(
        &mut runtime.child,
        Duration::from_secs(1),
        "second SIGINT did not force an immediate exit",
    );
    assert!(status.success(), "forced SIGINT exit failed: {status}");
    let logs = runtime.read_logs();
    assert!(
        logs.contains("forced=true"),
        "missing forced shutdown log:\n{logs}"
    );
    drop(tunnel);
    drop(upstream);
}

#[test]
fn shutdown_cancels_idle_connections_without_waiting_for_the_deadline() {
    let port = reserve_port();
    let mut runtime = start_runtime(port, &[]);
    wait_for_listener(&mut runtime, port);
    let (tunnel, upstream) = open_active_tunnel(port);
    // The runtime classifies a connection as idle from its own monotonic
    // clock once it has carried no bytes for the fixed one-second shutdown
    // threshold; a separate process offers no clock to advance, so the
    // tunnel has to sit quiet for real.
    thread::sleep(Duration::from_millis(1_100));

    send_signal(&runtime.child, "TERM");
    let status = wait_for_exit(
        &mut runtime.child,
        Duration::from_secs(1),
        "idle connection was not cancelled before the SIGTERM deadline",
    );
    assert!(status.success(), "idle shutdown exit failed: {status}");
    let logs = runtime.read_logs();
    assert!(
        logs.contains("cancelled_idle=1"),
        "missing idle cancellation log:\n{logs}"
    );
    drop(tunnel);
    drop(upstream);
}
