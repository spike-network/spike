#![cfg(unix)]

use serde_json::Value;
use std::io::Read;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// A child shares every open descriptor until it execs, so a reservation
/// dropped while another test spawns can keep its port or socket path
/// occupied when the runtime binds it. Reservations exist only between spawns.
static SPAWN: Mutex<()> = Mutex::new(());

fn spawn_lock() -> MutexGuard<'static, ()> {
    SPAWN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn spawn(command: &mut Command) -> Child {
    let _spawning = spawn_lock();
    command.spawn().unwrap()
}

fn output(command: &mut Command) -> Output {
    let child = {
        let _spawning = spawn_lock();
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    child.wait_with_output().unwrap()
}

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
            child: spawn(command),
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
    let _reserving = spawn_lock();
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn stop_command_returns_before_graceful_runtime_exit() {
    let root = TestRoot::new("stop-command");
    let socket = root.path().join("control.sock");
    let profile = root.profile(None);
    let mut command = root.command();
    command.args([
        "run",
        "--file",
        profile.to_str().unwrap(),
        "--mixed-port",
        &reserve_port().to_string(),
        "--no-profile-watch",
        "--api-socket",
        socket.to_str().unwrap(),
    ]);
    let mut runtime = RunningSpike::spawn(&mut command);
    runtime.wait_for_socket(&socket);

    let output = spike_output(&["stop", "--socket", socket.to_str().unwrap(), "--json"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["stopping"], true);

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = runtime.child.try_wait().unwrap() {
            assert!(status.success(), "{status}: {}", runtime.stderr());
            break;
        }
        assert!(
            Instant::now() < deadline,
            "Spike did not stop after the API request"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn private_client_configuration_tracks_actual_startup_and_rejects_old_runtime_requests() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let root = TestRoot::new("local-client");
    let socket = root.path().join("control.sock");
    let client_file = root.path().join("control.sock.client.json");
    let include = root.path().join("control.conf");
    let port = reserve_port();
    let profile = root.profile(None);
    let body = std::fs::read_to_string(&profile).unwrap();
    std::fs::write(
        &profile,
        body.replacen("[General]\n", "[General]\n#!include control.conf\n", 1),
    )
    .unwrap();
    std::fs::write(
        &include,
        format!("[General]\nhttp-api = mock-secret=one@127.0.0.1:{port}\n"),
    )
    .unwrap();
    let mut command = root.command();
    command.args([
        "run",
        "--file",
        profile.to_str().unwrap(),
        "--mixed-port",
        &reserve_port().to_string(),
        "--no-profile-watch",
        "--api-socket",
        socket.to_str().unwrap(),
        "--api-client-config",
        "--api-client-generation",
        "fixture-startup",
    ]);
    let mut runtime = RunningSpike::spawn(&mut command);
    runtime.wait_for_socket(&socket);
    assert_status_retry(&[
        "status",
        "--socket",
        socket.to_str().unwrap(),
        "--bearer",
        "mock-secret=one",
        "--json",
    ]);
    let first: Value = serde_json::from_slice(&std::fs::read(&client_file).unwrap()).unwrap();
    assert_status_retry(&[
        "status",
        "--client-config",
        client_file.to_str().unwrap(),
        "--client-generation",
        "fixture-startup",
        "--json",
    ]);
    let wrong_generation = spike_output(&[
        "status",
        "--client-config",
        client_file.to_str().unwrap(),
        "--client-generation",
        "other-startup",
        "--json",
    ]);
    assert!(!wrong_generation.status.success());
    assert!(!String::from_utf8_lossy(&wrong_generation.stderr).contains("mock-secret"));
    assert_eq!(first["bearer"], "mock-secret=one");
    assert_eq!(first["startup_generation"], "fixture-startup");
    assert_eq!(first["process_id"], runtime.child.id());
    assert_eq!(
        std::fs::metadata(&client_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let namespace = first["event_namespace"].as_str().unwrap();
    let client = reqwest::blocking::Client::builder()
        .unix_socket(socket.as_path())
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let send = |token: &str, namespace: &str| {
        client
            .put("http://localhost/spike/outbound")
            .bearer_auth(token)
            .header("spike-control-runtime-namespace", namespace)
            .header("content-type", "application/json")
            .body(r#"{"mode":"direct"}"#)
            .send()
            .unwrap()
    };
    assert_eq!(send("mock-secret=one", "old-process").status(), 412);
    assert_eq!(send("wrong-secret", "old-process").status(), 401);
    assert_eq!(send("mock-secret=one", "").status(), 412);
    let duplicate = client
        .put("http://localhost/spike/outbound")
        .bearer_auth("mock-secret=one")
        .header("spike-control-runtime-namespace", namespace)
        .header("spike-control-runtime-namespace", namespace)
        .header("content-type", "application/json")
        .body(r#"{"mode":"direct"}"#)
        .send()
        .unwrap();
    assert_eq!(duplicate.status(), 412);
    // A valid credential and socket must not let a stale file address this process.
    let stale_file = root.path().join("stale-client.json");
    let mut stale = first.clone();
    stale["event_namespace"] = Value::String("old-process".into());
    std::fs::write(&stale_file, serde_json::to_vec(&stale).unwrap()).unwrap();
    std::fs::set_permissions(&stale_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    for mut args in [vec!["status"], vec!["outbound", "set", "direct"]] {
        args.extend([
            "--client-config",
            stale_file.to_str().unwrap(),
            "--client-generation",
            "fixture-startup",
            "--json",
        ]);
        let output = spike_output(&args);
        assert!(!output.status.success(), "stale client was accepted");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("runtime has changed"), "{error}");
        assert!(!error.contains("mock-secret"));
    }
    let outbound: Value = serde_json::from_str(
        &client
            .get("http://localhost/spike/outbound")
            .bearer_auth("mock-secret=one")
            .send()
            .unwrap()
            .text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(outbound["mode"], "rule");
    assert!(send("mock-secret=one", namespace).status().is_success());

    std::fs::write(
        &include,
        format!("[General]\nhttp-api = mock-secret=two@127.0.0.1:{port}\n"),
    )
    .unwrap();
    let unchanged: Value = serde_json::from_slice(&std::fs::read(&client_file).unwrap()).unwrap();
    assert_eq!(unchanged, first);
    assert_status_retry(&[
        "status",
        "--client-config",
        client_file.to_str().unwrap(),
        "--client-generation",
        "fixture-startup",
        "--json",
    ]);
    runtime.child.kill().unwrap();
    runtime.child.wait().unwrap();
    drop(runtime);
    assert!(
        client_file.exists(),
        "SIGKILL leaves a recognized stale export"
    );
    let mut restarted = RunningSpike::spawn(&mut command);
    restarted.wait_for_socket(&socket);
    assert_status_retry(&[
        "status",
        "--socket",
        socket.to_str().unwrap(),
        "--bearer",
        "mock-secret=two",
        "--json",
    ]);
    let next: Value = serde_json::from_slice(&std::fs::read(&client_file).unwrap()).unwrap();
    assert_eq!(next["bearer"], "mock-secret=two");
    assert_eq!(next["startup_generation"], "fixture-startup");
    assert_ne!(next["event_namespace"], first["event_namespace"]);
    // Use a fresh connection, rather than a pooled connection to the dead daemon.
    let client = reqwest::blocking::Client::builder()
        .unix_socket(socket.as_path())
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let response = client
        .put("http://localhost/spike/outbound")
        .bearer_auth("mock-secret=two")
        .header("spike-control-runtime-namespace", namespace)
        .header("content-type", "application/json")
        .body(r#"{"mode":"direct"}"#)
        .send()
        .unwrap();
    assert_eq!(response.status(), 412);
    restarted.terminate();
    assert!(!client_file.exists());
}

fn spike_output(args: &[&str]) -> Output {
    output(Command::new(env!("CARGO_BIN_EXE_spike")).args(args))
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
        let output = output(
            Command::new(env!("CARGO_BIN_EXE_spike"))
                .env("XDG_RUNTIME_DIR", &xdg)
                .args(["status", "--socket", "--json"]),
        );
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
    {
        let _reserving = spawn_lock();
        drop(UnixListener::bind(&stale).unwrap());
    }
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
    active_command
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
        .stderr(Stdio::piped());
    let active_child = spawn(&mut active_command);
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
    regular_command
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
        .stderr(Stdio::piped());
    let regular_child = spawn(&mut regular_command);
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
    command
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
        .stderr(Stdio::piped());
    let child = spawn(&mut command);
    let stderr = wait_for_failure(child);
    assert!(stderr.contains("bind"), "{stderr}");
    assert!(!socket.exists(), "failed startup leaked its Unix socket");
}
