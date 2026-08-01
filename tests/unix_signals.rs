#![cfg(unix)]

use std::net::{Ipv4Addr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

fn reserve_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn temp_profile() -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-unix-signals-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&path, "[General]\nloglevel = error\n[Rule]\nFINAL,DIRECT\n").unwrap();
    path
}

fn start_runtime(port: u16) -> ChildGuard {
    let profile = temp_profile();
    let child = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args([
            "run",
            "--file",
            profile.to_str().unwrap(),
            "--listen",
            "127.0.0.1",
            "--http-port",
            &port.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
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
    let deadline = Instant::now() + Duration::from_secs(5);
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

#[test]
fn unix_signals_reload_or_shutdown_as_documented() {
    let sigint_port = reserve_port();
    let mut sigint_runtime = start_runtime(sigint_port);
    wait_for_listener(&mut sigint_runtime, sigint_port);
    send_signal(&sigint_runtime.child, "INT");
    let status = wait_for_exit(&mut sigint_runtime.child);
    assert!(status.success(), "SIGINT exit was not successful: {status}");
    wait_for_listener_to_close(sigint_port);

    let sigterm_port = reserve_port();
    let mut sigterm_runtime = start_runtime(sigterm_port);
    wait_for_listener(&mut sigterm_runtime, sigterm_port);
    send_signal(&sigterm_runtime.child, "HUP");
    thread::sleep(Duration::from_millis(300));
    assert!(
        sigterm_runtime.child.try_wait().unwrap().is_none(),
        "SIGHUP terminated the runtime"
    );
    wait_for_listener(&mut sigterm_runtime, sigterm_port);

    send_signal(&sigterm_runtime.child, "TERM");
    let status = wait_for_exit(&mut sigterm_runtime.child);
    assert!(
        status.success(),
        "SIGTERM exit was not successful: {status}"
    );
    wait_for_listener_to_close(sigterm_port);
}
