//! End-to-end contract for `run` startup option precedence.

use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// A child shares every open descriptor until it execs, so a port reservation
/// dropped while another test spawns can keep accepting, and then reset,
/// connections meant for the runtime. Reservations exist only between spawns.
static SPAWN: Mutex<()> = Mutex::new(());

fn spawn_lock() -> MutexGuard<'static, ()> {
    SPAWN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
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
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "spike-run-precedence-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn profile(&self, port: u16) -> PathBuf {
        let path = self.0.join("profile.conf");
        fs::write(
            &path,
            format!(
                "[General]\n\
                 loglevel = error\n\
                 http-listen = 127.0.0.2:{port}\n\
                 [Rule]\n\
                 FINAL,DIRECT\n"
            ),
        )
        .unwrap();
        path
    }

    fn command(&self, profile: &Path) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_spike"));
        command
            .arg("run")
            .arg("--file")
            .arg(profile)
            .arg("--cache-dir")
            .arg(self.0.join("cache"))
            .arg("--state-dir")
            .arg(self.0.join("state"))
            .arg("--runtime-dir")
            .arg(self.0.join("runtime"))
            .env_remove("SPIKE_LISTEN")
            .env_remove("SPIKE_HTTP_PORT")
            .env_remove("SPIKE_API_PORT")
            .env_remove("SPIKE_WIFI_ACCESS")
            .env_remove("SPIKE_WIFI_HTTP_PORT")
            .env_remove("SPIKE_MTPROTO_PORT")
            .env_remove("SPIKE_MAX_CONNECTIONS")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        command
    }

    fn directories(&self, command: &mut Command) {
        command
            .arg("--cache-dir")
            .arg(self.0.join("cache"))
            .arg("--state-dir")
            .arg(self.0.join("state"))
            .arg("--runtime-dir")
            .arg(self.0.join("runtime"));
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct RunningSpike(Child);

impl RunningSpike {
    fn spawn(command: &mut Command) -> Self {
        let _spawning = spawn_lock();
        Self(command.spawn().unwrap())
    }

    fn wait_for_tcp(&mut self, address: (Ipv4Addr, u16)) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if TcpStream::connect(address).is_ok() {
                return;
            }
            if let Some(status) = self.0.try_wait().unwrap() {
                let mut stderr = String::new();
                self.0
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_string(&mut stderr)
                    .unwrap();
                panic!("Spike exited before listener startup: {status}: {}", stderr);
            }
            assert!(
                Instant::now() < deadline,
                "listener {address:?} did not start"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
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

fn reserve_distinct_ports(count: usize) -> Vec<u16> {
    let _reserving = spawn_lock();
    let listeners = (0..count)
        .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
        .collect::<Vec<_>>();
    listeners
        .iter()
        .map(|listener| listener.local_addr().unwrap().port())
        .collect()
}

fn can_connect(address: (Ipv4Addr, u16)) -> bool {
    TcpStream::connect_timeout(&address.into(), Duration::from_millis(100)).is_ok()
}

fn connect_status(proxy_port: u16, target_port: u16) -> String {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    write!(
        stream,
        "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
    )
    .unwrap();
    stream.flush().unwrap();
    let mut response = [0_u8; 128];
    let read = stream.read(&mut response).unwrap();
    String::from_utf8_lossy(&response[..read])
        .lines()
        .next()
        .unwrap_or_default()
        .to_string()
}

#[test]
fn protocol_specific_hosts_start_separate_listeners_on_the_same_port() {
    for reverse in [false, true] {
        let root = TestRoot::new();
        let reserving = spawn_lock();
        let reservation = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let port = reservation.local_addr().unwrap().port();
        let ipv4_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
        let http = format!("http-listen=127.0.0.1:{port}");
        let socks = format!("socks5-listen=[::1]:{port}");
        let entries = if reverse {
            format!("{socks}\n{http}")
        } else {
            format!("{http}\n{socks}")
        };
        let profile = root.0.join("protocol-hosts.conf");
        fs::write(
            &profile,
            format!("[General]\nloglevel=error\n{entries}\n[Rule]\nFINAL,REJECT\n"),
        )
        .unwrap();
        drop(reservation);
        drop(ipv4_reservation);
        drop(reserving);
        let mut command = root.command(&profile);
        let mut runtime = RunningSpike::spawn(&mut command);
        runtime.wait_for_tcp((Ipv4Addr::LOCALHOST, port));
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut socks_stream = loop {
            if let Ok(stream) = TcpStream::connect((Ipv6Addr::LOCALHOST, port)) {
                break stream;
            }
            assert!(
                Instant::now() < deadline,
                "SOCKS5 IPv6 listener did not start"
            );
            std::thread::sleep(Duration::from_millis(25));
        };
        socks_stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socks_stream.write_all(&[5, 1, 0]).unwrap();
        let mut greeting = [0; 2];
        socks_stream.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 0]);
        assert!(connect_status(port, port).contains("403"));
    }
}

#[test]
fn profile_listener_lists_bind_every_address_and_match_effective_output() {
    let root = TestRoot::new();
    let ports = reserve_distinct_ports(4);
    let profile = root.0.join("listener-lists.conf");
    fs::write(&profile, format!(
        "[General]\nloglevel=error\nhttp-listen=127.0.0.1:{},127.0.0.1:{}\nsocks5-listen=127.0.0.1:{},127.0.0.1:{}\n[Rule]\nFINAL,REJECT\n",
        ports[0], ports[1], ports[2], ports[3],
    )).unwrap();
    let output = output(
        Command::new(env!("CARGO_BIN_EXE_spike"))
            .args(["effective", "--file"])
            .arg(&profile),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let effective: Value = serde_json::from_slice(&output.stdout).unwrap();
    let listeners = effective["listeners"].as_array().unwrap();
    assert_eq!(listeners.len(), 4);
    for (index, port) in ports.iter().enumerate() {
        assert_eq!(listeners[index]["address"], format!("127.0.0.1:{port}"));
        assert_eq!(
            listeners[index]["kind"],
            if index < 2 { "http" } else { "socks" }
        );
    }
    let mut runtime = RunningSpike::spawn(&mut root.command(&profile));
    for port in &ports {
        runtime.wait_for_tcp((Ipv4Addr::LOCALHOST, *port));
    }
    for port in &ports[..2] {
        assert!(connect_status(*port, *port).contains("403"));
    }
    for port in &ports[2..] {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, *port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream.write_all(&[5, 1, 0]).unwrap();
        let mut greeting = [0; 2];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 0]);
    }
}

#[test]
fn cli_protocol_port_override_removes_old_listeners_but_keeps_other_protocol_list() {
    let root = TestRoot::new();
    let ports = reserve_distinct_ports(5);
    let profile = root.0.join("listener-list-override.conf");
    fs::write(&profile, format!(
        "[General]\nloglevel=error\nhttp-listen=127.0.0.1:{},127.0.0.1:{}\nsocks5-listen=127.0.0.1:{},127.0.0.1:{}\n[Rule]\nFINAL,REJECT\n",
        ports[0], ports[1], ports[2], ports[3],
    )).unwrap();
    let mut command = root.command(&profile);
    command.args(["--http-port", &ports[4].to_string()]);
    let mut runtime = RunningSpike::spawn(&mut command);
    for port in &ports[2..] {
        runtime.wait_for_tcp((Ipv4Addr::LOCALHOST, *port));
    }
    for port in &ports[..2] {
        assert!(!can_connect((Ipv4Addr::LOCALHOST, *port)));
    }
}

#[test]
fn invalid_list_members_and_credentials_fail_run_and_effective_without_echo() {
    let root = TestRoot::new();
    for value in [
        "127.0.0.1:18080,",
        "127.0.0.1:18080,proxy.example.test:18081",
        "mock-secret@proxy.example.test:18080",
    ] {
        let profile = root.0.join("invalid-listener-list.conf");
        fs::write(
            &profile,
            format!("[General]\nhttp-listen={value}\n[Rule]\nFINAL,REJECT\n"),
        )
        .unwrap();
        for command in ["run", "effective"] {
            let output = if command == "run" {
                output(&mut root.command(&profile))
            } else {
                output(
                    Command::new(env!("CARGO_BIN_EXE_spike"))
                        .args([command, "--file"])
                        .arg(&profile),
                )
            };
            assert!(!output.status.success(), "{command}");
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(
                error.contains("invalid http proxy listen address"),
                "{error}"
            );
            assert!(!error.contains("mock-secret"), "{error}");
        }
    }
}

#[test]
fn environment_overrides_profile_listener_values() {
    let root = TestRoot::new();
    let ports = reserve_distinct_ports(2);
    let profile_port = ports[0];
    let environment_port = ports[1];
    let profile = root.profile(profile_port);
    let mut command = root.command(&profile);
    command
        .env("SPIKE_LISTEN", "127.0.0.1")
        .env("SPIKE_HTTP_PORT", environment_port.to_string());

    let mut runtime = RunningSpike::spawn(&mut command);
    runtime.wait_for_tcp((Ipv4Addr::LOCALHOST, environment_port));
    assert!(
        !can_connect((Ipv4Addr::new(127, 0, 0, 2), profile_port)),
        "Profile listener remained active after environment overrides"
    );
}

#[test]
fn explicit_cli_overrides_environment_and_profile_values() {
    let root = TestRoot::new();
    let ports = reserve_distinct_ports(3);
    let profile_port = ports[0];
    let environment_port = ports[1];
    let cli_port = ports[2];
    let profile = root.profile(profile_port);
    let mut command = root.command(&profile);
    command
        .env("SPIKE_LISTEN", "127.0.0.2")
        .env("SPIKE_HTTP_PORT", environment_port.to_string())
        .args([
            "--listen",
            "127.0.0.1",
            "--http-port",
            &cli_port.to_string(),
        ]);

    let mut runtime = RunningSpike::spawn(&mut command);
    runtime.wait_for_tcp((Ipv4Addr::LOCALHOST, cli_port));
    assert!(
        !can_connect((Ipv4Addr::new(127, 0, 0, 2), environment_port)),
        "environment listener remained active after explicit CLI overrides"
    );
}

#[test]
fn cli_can_disable_skip_proxy_direct_bypass() {
    let root = TestRoot::new();
    let ports = reserve_distinct_ports(2);
    let default_proxy_port = ports[0];
    let disabled_proxy_port = ports[1];
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_port = target.local_addr().unwrap().port();
    let profile = root.0.join("skip-proxy.conf");
    fs::write(
        &profile,
        format!(
            "[General]\n\
             loglevel = error\n\
             http-listen = 127.0.0.1:{default_proxy_port}\n\
             skip-proxy = 127.0.0.1\n\
             [Rule]\n\
             FINAL,REJECT\n"
        ),
    )
    .unwrap();

    let mut default_command = root.command(&profile);
    let mut default_runtime = RunningSpike::spawn(&mut default_command);
    default_runtime.wait_for_tcp((Ipv4Addr::LOCALHOST, default_proxy_port));
    assert_eq!(
        connect_status(default_proxy_port, target_port),
        "HTTP/1.1 200 Connection Established"
    );
    drop(default_runtime);

    let mut disabled_command = root.command(&profile);
    disabled_command.args([
        "--http-port",
        &disabled_proxy_port.to_string(),
        "--disable-skip-proxy",
    ]);
    let mut disabled_runtime = RunningSpike::spawn(&mut disabled_command);
    disabled_runtime.wait_for_tcp((Ipv4Addr::LOCALHOST, disabled_proxy_port));
    assert_eq!(
        connect_status(disabled_proxy_port, target_port),
        "HTTP/1.1 403 Forbidden"
    );
}

#[test]
fn run_only_environment_variables_do_not_change_effective() {
    let root = TestRoot::new();
    let ports = reserve_distinct_ports(2);
    let profile_port = ports[0];
    let environment_port = ports[1];
    let profile = root.profile(profile_port);
    let output = output(
        Command::new(env!("CARGO_BIN_EXE_spike"))
            .arg("effective")
            .arg("--file")
            .arg(&profile)
            .env("SPIKE_LISTEN", "127.0.0.1")
            .env("SPIKE_HTTP_PORT", environment_port.to_string()),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let effective: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        effective["listeners"][0]["address"],
        format!("127.0.0.2:{profile_port}")
    );
}

#[test]
fn explicit_cli_runtime_limit_overrides_environment() {
    let root = TestRoot::new();
    let profile = root.profile(reserve_port());
    let output = output(
        Command::new(env!("CARGO_BIN_EXE_spike"))
            .arg("run")
            .arg("--file")
            .arg(profile)
            .env("SPIKE_MAX_CONNECTIONS", "not-a-number")
            .args([
                "--max-connections",
                "7",
                "--tun-name",
                "invalid-without-tun",
            ]),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--tun-name <NAME>") && stderr.contains("--tun"),
        "CLI did not override the invalid environment value: {stderr}"
    );
    assert!(!stderr.contains("SPIKE_MAX_CONNECTIONS"), "{stderr}");
}

#[test]
fn invalid_runtime_limit_environment_value_is_rejected() {
    let root = TestRoot::new();
    let profile = root.profile(reserve_port());
    let output = output(
        Command::new(env!("CARGO_BIN_EXE_spike"))
            .arg("run")
            .arg("--file")
            .arg(profile)
            .env("SPIKE_MAX_CONNECTIONS", "not-a-number"),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("--max-connections <COUNT>"), "{stderr}");
    assert!(stderr.contains("not-a-number"), "{stderr}");
}

#[test]
fn environment_can_supply_the_run_profile() {
    let root = TestRoot::new();
    let ports = reserve_distinct_ports(2);
    let profile_port = ports[0];
    let environment_port = ports[1];
    let profile = root.profile(profile_port);
    let mut command = Command::new(env!("CARGO_BIN_EXE_spike"));
    command
        .arg("run")
        .env("SPIKE_PROFILE", profile)
        .env("SPIKE_LISTEN", "127.0.0.1")
        .env("SPIKE_HTTP_PORT", environment_port.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    root.directories(&mut command);

    let mut runtime = RunningSpike::spawn(&mut command);
    runtime.wait_for_tcp((Ipv4Addr::LOCALHOST, environment_port));
}

#[test]
fn explicit_cli_can_disable_profile_wifi_access() {
    let root = TestRoot::new();
    let ports = reserve_distinct_ports(2);
    let http_port = ports[0];
    let wifi_port = ports[1];
    let profile = root.0.join("wifi.conf");
    fs::write(
        &profile,
        format!(
            "[General]\n\
             loglevel = error\n\
             http-listen = 127.0.0.1:{http_port}\n\
             allow-wifi-access = true\n\
             wifi-access-http-port = {wifi_port}\n\
             [Rule]\n\
             FINAL,DIRECT\n"
        ),
    )
    .unwrap();
    let mut command = root.command(&profile);
    command.args(["--wifi-access=false"]);

    let mut runtime = RunningSpike::spawn(&mut command);
    runtime.wait_for_tcp((Ipv4Addr::LOCALHOST, http_port));
    assert!(!can_connect((Ipv4Addr::LOCALHOST, wifi_port)));
}

#[test]
fn environment_overrides_wifi_and_mtproto_profile_values() {
    let root = TestRoot::new();
    let profile_wifi_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let profile_wifi_port = profile_wifi_reservation.local_addr().unwrap().port();
    let profile_mtproto_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let profile_mtproto_port = profile_mtproto_reservation.local_addr().unwrap().port();
    let ports = reserve_distinct_ports(4);
    let http_port = ports[0];
    let environment_wifi_port = ports[1];
    let environment_mtproto_port = ports[2];
    let api_port = ports[3];
    let profile = root.0.join("wifi-mtproto-env.conf");
    fs::write(
        &profile,
        format!(
            "[General]\n\
             loglevel = error\n\
             http-api = test-secret@127.0.0.1:{api_port}\n\
             http-listen = 127.0.0.1:{http_port}\n\
             allow-wifi-access = false\n\
             wifi-access-http-port = {profile_wifi_port}\n\
             [MTProto]\n\
             interface = 127.0.0.1\n\
             port = {profile_mtproto_port}\n\
             secret = 0123456789abcdef0123456789abcdef\n\
             [Rule]\n\
             FINAL,DIRECT\n"
        ),
    )
    .unwrap();
    let mut command = root.command(&profile);
    command
        .env("SPIKE_WIFI_ACCESS", "true")
        .env("SPIKE_WIFI_HTTP_PORT", environment_wifi_port.to_string())
        .env("SPIKE_MTPROTO_PORT", environment_mtproto_port.to_string());

    let mut runtime = RunningSpike::spawn(&mut command);
    runtime.wait_for_tcp((Ipv4Addr::LOCALHOST, http_port));
    runtime.wait_for_tcp((Ipv4Addr::LOCALHOST, environment_wifi_port));
    runtime.wait_for_tcp((Ipv4Addr::LOCALHOST, environment_mtproto_port));
    runtime.wait_for_tcp((Ipv4Addr::LOCALHOST, api_port));
    spike_core::runtime::ensure_rustls_provider();
    let status: Value = reqwest::blocking::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(format!("http://127.0.0.1:{api_port}/spike/status"))
        .bearer_auth("test-secret")
        .send()
        .unwrap()
        .error_for_status()
        .unwrap()
        .bytes()
        .map(|body| serde_json::from_slice(&body).unwrap())
        .unwrap();
    assert!(
        status["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .any(|listener| {
                listener["kind"] == "mtproto"
                    && listener["address"] == format!("127.0.0.1:{environment_mtproto_port}")
            })
    );
    drop(profile_wifi_reservation);
    drop(profile_mtproto_reservation);
}

#[test]
fn cli_overrides_wifi_and_mtproto_ports() {
    let root = TestRoot::new();
    let ports = reserve_distinct_ports(10);
    let http_port = ports[0];
    let profile_wifi_port = ports[1];
    let profile_wifi_socks_port = ports[2];
    let profile_mtproto_port = ports[3];
    let environment_wifi_port = ports[4];
    let environment_wifi_socks_port = ports[5];
    let environment_mtproto_port = ports[6];
    let cli_wifi_port = ports[7];
    let cli_wifi_socks_port = ports[8];
    let cli_mtproto_port = ports[9];
    let profile = root.0.join("wifi-mtproto.conf");
    fs::write(
        &profile,
        format!(
            "[General]\n\
             loglevel = error\n\
             http-listen = 127.0.0.1:{http_port}\n\
             allow-wifi-access = true\n\
             wifi-access-http-port = {profile_wifi_port}\n\
             wifi-access-socks5-port = {profile_wifi_socks_port}\n\
             [MTProto]\n\
             interface = 127.0.0.1\n\
             port = {profile_mtproto_port}\n\
             secret = 0123456789abcdef0123456789abcdef\n\
             [Rule]\n\
             FINAL,DIRECT\n"
        ),
    )
    .unwrap();
    let mut command = root.command(&profile);
    command
        .env("SPIKE_WIFI_ACCESS", "false")
        .env("SPIKE_WIFI_HTTP_PORT", environment_wifi_port.to_string())
        .env(
            "SPIKE_WIFI_SOCKS_PORT",
            environment_wifi_socks_port.to_string(),
        )
        .env("SPIKE_MTPROTO_PORT", environment_mtproto_port.to_string())
        .args([
            "--wifi-access",
            "--wifi-http-port",
            &cli_wifi_port.to_string(),
            "--wifi-socks-port",
            &cli_wifi_socks_port.to_string(),
            "--mtproto-port",
            &cli_mtproto_port.to_string(),
        ]);

    let mut runtime = RunningSpike::spawn(&mut command);
    runtime.wait_for_tcp((Ipv4Addr::LOCALHOST, http_port));
    runtime.wait_for_tcp((Ipv4Addr::LOCALHOST, cli_wifi_port));
    runtime.wait_for_tcp((Ipv4Addr::LOCALHOST, cli_wifi_socks_port));
    runtime.wait_for_tcp((Ipv4Addr::LOCALHOST, cli_mtproto_port));
    assert!(!can_connect((Ipv4Addr::LOCALHOST, profile_wifi_port)));
    assert!(!can_connect((Ipv4Addr::LOCALHOST, profile_wifi_socks_port)));
    assert!(!can_connect((Ipv4Addr::LOCALHOST, profile_mtproto_port)));
    assert!(!can_connect((Ipv4Addr::LOCALHOST, environment_wifi_port)));
    assert!(!can_connect((
        Ipv4Addr::LOCALHOST,
        environment_wifi_socks_port
    )));
    assert!(!can_connect((
        Ipv4Addr::LOCALHOST,
        environment_mtproto_port
    )));
}
