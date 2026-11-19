#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

struct ChildGuard {
    child: Child,
    profile: PathBuf,
}

impl ChildGuard {
    fn read_logs(&mut self) -> String {
        let mut logs = String::new();
        self.child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut logs)
            .unwrap();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut logs)
            .unwrap();
        logs
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

fn reserve_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn temp_profile() -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-unix-signals-{}-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, "[General]\nloglevel = info\n[Rule]\nFINAL,DIRECT\n").unwrap();
    path
}

fn start_runtime(port: u16, extra_args: &[&str]) -> ChildGuard {
    let profile = temp_profile();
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
    let child = command.spawn().unwrap();
    ChildGuard { child, profile }
}

fn wait_for_listener(runtime: &mut ChildGuard, port: u16) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = runtime.child.try_wait().unwrap() {
            panic!("runtime exited before listening on {port}: {status}");
        }
        if TcpStream::connect_timeout(
            &(Ipv4Addr::LOCALHOST, port).into(),
            Duration::from_millis(50),
        )
        .is_ok()
        {
            thread::sleep(Duration::from_millis(100));
            return;
        }
        assert!(Instant::now() < deadline, "listener {port} did not start");
        thread::sleep(Duration::from_millis(20));
    }
}

fn send_signal(child: &Child, signal: &str) {
    let status = Command::new("kill")
        .arg(format!("-{signal}"))
        .arg(child.id().to_string())
        .status()
        .unwrap();
    assert!(status.success(), "failed to send SIG{signal}");
}

fn wait_for_exit(child: &mut Child) -> ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "runtime did not exit after signal"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_listener_to_close(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if TcpStream::connect_timeout(
            &(Ipv4Addr::LOCALHOST, port).into(),
            Duration::from_millis(50),
        )
        .is_err()
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "listener {port} remained open after shutdown"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_power_listener_registers_and_shutdown_releases_its_thread() {
    let port = reserve_port();
    let mut runtime = start_runtime(port, &["--wifi-access=false"]);
    wait_for_listener(&mut runtime, port);
    send_signal(&runtime.child, "TERM");
    assert!(wait_for_exit(&mut runtime.child).success());
    let logs = runtime.read_logs();
    assert!(
        logs.contains("system sleep/wake listener started"),
        "{logs}"
    );
    assert!(!logs.contains("power listener exited"), "{logs}");
    wait_for_listener_to_close(port);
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

#[test]
fn unix_signals_reload_or_shutdown_as_documented() {
    let sigint_port = reserve_port();
    let mut sigint_runtime = start_runtime(sigint_port, &[]);
    wait_for_listener(&mut sigint_runtime, sigint_port);
    send_signal(&sigint_runtime.child, "INT");
    let status = wait_for_exit(&mut sigint_runtime.child);
    assert!(status.success(), "SIGINT exit was not successful: {status}");
    wait_for_listener_to_close(sigint_port);
    let logs = sigint_runtime.read_logs();
    assert_drain_counts_logged(&logs);

    let sigterm_port = reserve_port();
    let mut sigterm_runtime = start_runtime(sigterm_port, &[]);
    wait_for_listener(&mut sigterm_runtime, sigterm_port);
    send_signal(&sigterm_runtime.child, "HUP");
    thread::sleep(Duration::from_millis(300));
    assert!(
        sigterm_runtime.child.try_wait().unwrap().is_none(),
        "SIGHUP terminated the runtime"
    );
    wait_for_listener(&mut sigterm_runtime, sigterm_port);

    let upstream_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let tunnel = open_connect_tunnel(sigterm_port, upstream_port);
    let (upstream, _) = upstream_listener.accept().unwrap();

    send_signal(&sigterm_runtime.child, "TERM");
    wait_for_listener_to_close(sigterm_port);
    assert!(
        sigterm_runtime.child.try_wait().unwrap().is_none(),
        "SIGTERM exited before the active connection drained"
    );
    drop(tunnel);
    drop(upstream);
    let status = wait_for_exit(&mut sigterm_runtime.child);
    assert!(
        status.success(),
        "SIGTERM exit was not successful: {status}"
    );
    let logs = sigterm_runtime.read_logs();
    assert_drain_counts_logged(&logs);

    let deadline_port = reserve_port();
    let mut deadline_runtime = start_runtime(deadline_port, &["--shutdown-deadline", "1"]);
    wait_for_listener(&mut deadline_runtime, deadline_port);
    let upstream_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let tunnel = open_connect_tunnel(deadline_port, upstream_port);
    let (upstream, _) = upstream_listener.accept().unwrap();

    let started = Instant::now();
    send_signal(&deadline_runtime.child, "TERM");
    let status = wait_for_exit(&mut deadline_runtime.child);
    assert!(
        status.success(),
        "deadline exit was not successful: {status}"
    );
    assert!(
        started.elapsed() >= Duration::from_millis(900),
        "shutdown did not wait for the configured deadline"
    );
    wait_for_listener_to_close(deadline_port);
    let logs = deadline_runtime.read_logs();
    assert_drain_counts_logged(&logs);
    assert!(
        logs.contains("aborted=1"),
        "missing aborted task count:\n{logs}"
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

    let forced_port = reserve_port();
    let mut forced_runtime = start_runtime(forced_port, &["--shutdown-deadline", "30"]);
    wait_for_listener(&mut forced_runtime, forced_port);
    let upstream_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let tunnel = open_connect_tunnel(forced_port, upstream_port);
    let (upstream, _) = upstream_listener.accept().unwrap();

    send_signal(&forced_runtime.child, "INT");
    wait_for_listener_to_close(forced_port);
    assert!(
        forced_runtime.child.try_wait().unwrap().is_none(),
        "first SIGINT did not allow the recently active tunnel to drain"
    );
    let forced_at = Instant::now();
    send_signal(&forced_runtime.child, "INT");
    let status = wait_for_exit(&mut forced_runtime.child);
    assert!(status.success(), "forced SIGINT exit failed: {status}");
    assert!(
        forced_at.elapsed() < Duration::from_secs(1),
        "second SIGINT did not force an immediate exit"
    );
    let logs = forced_runtime.read_logs();
    assert!(
        logs.contains("forced=true"),
        "missing forced shutdown log:\n{logs}"
    );
    drop(tunnel);
    drop(upstream);

    let idle_port = reserve_port();
    let mut idle_runtime = start_runtime(idle_port, &[]);
    wait_for_listener(&mut idle_runtime, idle_port);
    let upstream_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let tunnel = open_connect_tunnel(idle_port, upstream_port);
    let (upstream, _) = upstream_listener.accept().unwrap();
    thread::sleep(Duration::from_millis(1_100));

    let idle_shutdown_at = Instant::now();
    send_signal(&idle_runtime.child, "TERM");
    let status = wait_for_exit(&mut idle_runtime.child);
    assert!(status.success(), "idle shutdown exit failed: {status}");
    assert!(
        idle_shutdown_at.elapsed() < Duration::from_secs(1),
        "idle connection was not cancelled before the SIGTERM deadline"
    );
    let logs = idle_runtime.read_logs();
    assert!(
        logs.contains("cancelled_idle=1"),
        "missing idle cancellation log:\n{logs}"
    );
    drop(tunnel);
    drop(upstream);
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
