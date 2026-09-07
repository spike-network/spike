#![cfg(unix)]

use serde_json::Value;
use std::io::Read;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

struct TestRoot(PathBuf);

impl TestRoot {
    fn new(name: &str) -> Self {
        let path = PathBuf::from("/tmp").join(format!(
            "spike-{name}-{}-{:08x}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_spike"));
        command
            .env("XDG_CACHE_HOME", self.0.join("cache"))
            .env("XDG_STATE_HOME", self.0.join("state"))
            .env("XDG_RUNTIME_DIR", self.0.join("runtime"));
        command
    }

    fn profile(&self, api: Option<(u16, &str)>) -> PathBuf {
        let path = self.0.join("profile.conf");
        let api = api
            .map(|(port, password)| format!("http-api = {password}@127.0.0.1:{port}\n"))
            .unwrap_or_default();
        std::fs::write(
            &path,
            format!(
                "[General]\nloglevel = error\n{api}\
                 [Proxy Group]\nPROXY = select, DIRECT, REJECT\n\
                 [Rule]\nFINAL,PROXY\n"
            ),
        )
        .unwrap();
        path
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct RunningSpike {
    child: Child,
}

impl RunningSpike {
    fn spawn(command: &mut Command) -> Self {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        Self {
            child: command.spawn().unwrap(),
        }
    }

    fn wait_for_socket(&mut self, path: &Path) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if UnixStream::connect(path).is_ok() {
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!(
                    "Spike exited before Unix control startup: {status}: {}",
                    self.stderr()
                );
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("Unix control API did not start at {}", path.display());
    }

    fn wait_for_tcp(&mut self, port: u16) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok() {
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!(
                    "Spike exited before TCP control startup: {status}: {}",
                    self.stderr()
                );
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("TCP control API did not start on {port}");
    }

    fn terminate(mut self) {
        let result = unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM) };
        assert_eq!(result, 0, "send SIGTERM");
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "{status}: {}", self.stderr());
                return;
            }
            assert!(
                Instant::now() < deadline,
                "Spike did not stop after SIGTERM"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn stderr(&mut self) -> String {
        let mut stderr = String::new();
        if let Some(mut pipe) = self.child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        stderr
    }
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn reserve_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn spike_output(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_spike"))
        .args(args)
        .output()
        .unwrap()
}

/// The Unix listener is published (bind) before the accept loop is ready,
/// so a successful connect does not guarantee the API answers; CI machines
/// under load widen that window.
fn assert_status_retry(args: &[&str]) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let output = spike_output(args);
        if output.status.success() {
            let status: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(status["schema_version"], 1);
            assert_eq!(status["ok"], true);
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn wait_for_failure(mut child: Child) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success());
            let mut stderr = String::new();
            child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut stderr)
                .unwrap();
            return stderr;
        }
        assert!(
            Instant::now() < deadline,
            "Spike did not report startup failure"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn unix_control_supports_auth_cli_permissions_and_tcp_coexistence() {
    let root = TestRoot::new("control-unix-live");
    let api_port = reserve_port();
    let mixed_port = reserve_port();
    let profile = root.profile(Some((api_port, "control-secret")));
    let socket = root.path().join("api.sock");
    let mut command = root.command();
    command.args([
        "run",
        "--file",
        profile.to_str().unwrap(),
        "--mixed-port",
        &mixed_port.to_string(),
        "--api-port",
        &api_port.to_string(),
        "--api-socket",
        socket.to_str().unwrap(),
        "--api-socket-mode",
        "0660",
    ]);
    let mut runtime = RunningSpike::spawn(&mut command);
    runtime.wait_for_socket(&socket);
    runtime.wait_for_tcp(api_port);

    let metadata = std::fs::symlink_metadata(&socket).unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o660);

    assert_status_retry(&[
        "status",
        "--socket",
        socket.to_str().unwrap(),
        "--bearer",
        "control-secret",
        "--json",
    ]);
    let groups = spike_output(&[
        "group",
        "list",
        "--socket",
        socket.to_str().unwrap(),
        "--bearer",
        "control-secret",
        "--json",
    ]);
    assert!(
        groups.status.success(),
        "{}",
        String::from_utf8_lossy(&groups.stderr)
    );
    let groups: Value = serde_json::from_slice(&groups.stdout).unwrap();
    assert_eq!(groups["groups"][0]["name"], "PROXY");
    let policies = spike_output(&[
        "policy",
        "list",
        "--socket",
        socket.to_str().unwrap(),
        "--bearer",
        "control-secret",
        "--json",
    ]);
    assert!(
        policies.status.success(),
        "{}",
        String::from_utf8_lossy(&policies.stderr)
    );
    let policies: Value = serde_json::from_slice(&policies.stdout).unwrap();
    assert_eq!(policies["schema_version"], 1);
    assert_eq!(policies["ok"], true);
    assert!(
        policies["policies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|policy| policy["name"] == "DIRECT" && policy["type"] == "direct")
    );
    let route = spike_output(&[
        "rule",
        "match",
        "example.test",
        "--socket",
        socket.to_str().unwrap(),
        "--bearer",
        "control-secret",
        "--json",
    ]);
    assert!(
        route.status.success(),
        "{}",
        String::from_utf8_lossy(&route.stderr)
    );
    let route: Value = serde_json::from_slice(&route.stdout).unwrap();
    assert_eq!(
        route["schema_version"],
        spike_core::runtime::CONTROL_ROUTE_EXPLAIN_SCHEMA_VERSION
    );
    assert_eq!(route["rule_policy"], "PROXY");
    assert_eq!(route["resolution"]["builtin_action"], "direct");
    assert_status_retry(&[
        "status",
        "--url",
        &format!("http://127.0.0.1:{api_port}"),
        "--bearer",
        "control-secret",
        "--json",
    ]);

    runtime.terminate();
    assert!(!socket.exists(), "owned socket remained after shutdown");
}

#[test]
fn bare_socket_flags_resolve_through_xdg_runtime_dir() {
    let root = TestRoot::new("control-unix-xdg");
    let xdg = root.path().join("xdg");
    std::fs::create_dir(&xdg).unwrap();
    let profile = root.profile(None);
    let mixed_port = reserve_port();
    let socket = xdg.join("spike/control.sock");
    let mut command = root.command();
    command.env("XDG_RUNTIME_DIR", &xdg).args([
        "run",
        "--file",
        profile.to_str().unwrap(),
        "--mixed-port",
        &mixed_port.to_string(),
        "--api-socket",
    ]);
    let mut runtime = RunningSpike::spawn(&mut command);
    runtime.wait_for_socket(&socket);

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let output = Command::new(env!("CARGO_BIN_EXE_spike"))
            .env("XDG_RUNTIME_DIR", &xdg)
            .args(["status", "--socket", "--json"])
            .output()
            .unwrap();
        if output.status.success() {
            let status: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(status["schema_version"], 1);
            assert_eq!(status["ok"], true);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    runtime.terminate();
    assert!(!socket.exists());
}

#[test]
fn stale_socket_is_replaced_but_active_and_regular_paths_are_preserved() {
    let root = TestRoot::new("control-unix-conflicts");
    let profile = root.profile(None);
    let stale = root.path().join("stale.sock");
    drop(UnixListener::bind(&stale).unwrap());
    let mut stale_command = root.command();
    stale_command.args([
        "run",
        "--file",
        profile.to_str().unwrap(),
        "--mixed-port",
        &reserve_port().to_string(),
        "--api-socket",
        stale.to_str().unwrap(),
    ]);
    let mut runtime = RunningSpike::spawn(&mut stale_command);
    runtime.wait_for_socket(&stale);
    assert_status_retry(&["status", "--socket", stale.to_str().unwrap(), "--json"]);
    runtime.terminate();

    let active = root.path().join("active.sock");
    let active_listener = UnixListener::bind(&active).unwrap();
    let mut active_command = root.command();
    let active_child = active_command
        .args([
            "run",
            "--file",
            profile.to_str().unwrap(),
            "--mixed-port",
            &reserve_port().to_string(),
            "--api-socket",
            active.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = wait_for_failure(active_child);
    assert!(stderr.contains("already active"), "{stderr}");
    assert!(
        std::fs::symlink_metadata(&active)
            .unwrap()
            .file_type()
            .is_socket()
    );
    drop(active_listener);

    let regular = root.path().join("regular.sock");
    std::fs::write(&regular, "operator-owned").unwrap();
    let mut regular_command = root.command();
    let regular_child = regular_command
        .args([
            "run",
            "--file",
            profile.to_str().unwrap(),
            "--mixed-port",
            &reserve_port().to_string(),
            "--api-socket",
            regular.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = wait_for_failure(regular_child);
    assert!(
        stderr.contains("refusing to replace non-socket"),
        "{stderr}"
    );
    assert_eq!(std::fs::read_to_string(regular).unwrap(), "operator-owned");
}

#[test]
fn later_startup_failure_removes_only_the_owned_socket() {
    let root = TestRoot::new("control-unix-failed-start");
    let profile = root.profile(None);
    let socket = root.path().join("api.sock");
    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = occupied.local_addr().unwrap().port();
    let mut command = root.command();
    let child = command
        .args([
            "run",
            "--file",
            profile.to_str().unwrap(),
            "--mixed-port",
            &port.to_string(),
            "--api-socket",
            socket.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = wait_for_failure(child);
    assert!(stderr.contains("bind"), "{stderr}");
    assert!(!socket.exists(), "failed startup leaked its Unix socket");
}
