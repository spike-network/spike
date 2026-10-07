//! Startup contract for fail-closed public listeners.

use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "spike-listener-security-{label}-{}-{:08x}",
            std::process::id(),
            rand::random::<u32>()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn profile(&self, general: &str) -> PathBuf {
        let path = self.0.join("profile.conf");
        fs::write(
            &path,
            format!("[General]\nloglevel = error\n{general}[Rule]\nFINAL,DIRECT\n"),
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
            .arg(self.0.join("runtime"));
        command
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct RunningSpike(Child);

impl RunningSpike {
    fn spawn(command: &mut Command) -> Self {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        Self(command.spawn().unwrap())
    }

    fn wait_for_tcp(&mut self, port: u16) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok() {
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
                panic!("Spike exited before listener startup: {status}: {stderr}");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("listener did not start on port {port}");
    }
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn reserve_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn unsafe_public_listeners_fail_before_any_tcp_bind() {
    let root = TempRoot::new("reject");
    let held_data = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let held_api = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let data_port = held_data.local_addr().unwrap().port();
    let api_port = held_api.local_addr().unwrap().port();
    let profile = root.profile(&format!("http-api = 0.0.0.0:{api_port}\n"));
    let output = root
        .command(&profile)
        .args([
            "--listen",
            "0.0.0.0",
            "--mixed-port",
            &data_port.to_string(),
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unsafe listener configuration"), "{stderr}");
    assert!(stderr.contains("control API"), "{stderr}");
    assert!(stderr.contains("explicit proxy listener"), "{stderr}");
    assert!(!stderr.contains("Address already in use"), "{stderr}");
}

#[test]
fn shared_auth_allows_public_explicit_listener() {
    let root = TempRoot::new("auth");
    let port = reserve_port();
    let profile = root.profile("");
    let mut command = root.command(&profile);
    command.args([
        "--listen",
        "0.0.0.0",
        "--mixed-port",
        &port.to_string(),
        "--proxy-auth",
        "alice:secret",
    ]);
    let mut runtime = RunningSpike::spawn(&mut command);
    runtime.wait_for_tcp(port);
}

#[test]
fn lan_restriction_allows_public_explicit_listener() {
    let root = TempRoot::new("lan");
    let port = reserve_port();
    let profile = root.profile("proxy-restricted-to-lan = true\n");
    let mut command = root.command(&profile);
    command.args(["--listen", "0.0.0.0", "--mixed-port", &port.to_string()]);
    let mut runtime = RunningSpike::spawn(&mut command);
    runtime.wait_for_tcp(port);
}

#[test]
fn password_allows_public_tcp_control_api() {
    let root = TempRoot::new("control-auth");
    let data_port = reserve_port();
    let api_port = reserve_port();
    let profile = root.profile(&format!("http-api = control-secret@0.0.0.0:{api_port}\n"));
    let mut command = root.command(&profile);
    command.args(["--mixed-port", &data_port.to_string()]);
    let mut runtime = RunningSpike::spawn(&mut command);
    runtime.wait_for_tcp(api_port);
}

#[test]
fn independent_http_credentials_guard_connect_and_shared_auth_takes_precedence() {
    use base64::Engine as _;
    let root = TempRoot::new("http-auth");
    let first = reserve_port();
    let second = reserve_port();
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let profile = root.profile(&format!(
        "http-listen=mock-user:mock-first@0.0.0.0:{first},mock-second@127.0.0.1:{second}\n"
    ));
    let connect = |port, credential: Option<&str>| {
        let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let auth = credential
            .map(|credential| {
                format!(
                    "Proxy-Authorization: Basic {}\r\n",
                    base64::engine::general_purpose::STANDARD.encode(credential)
                )
            })
            .unwrap_or_default();
        write!(
            socket,
            "CONNECT {target_address} HTTP/1.1\r\nHost: {target_address}\r\n{auth}\r\n"
        )
        .unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            socket.read_exact(&mut byte).unwrap();
            header.push(byte[0]);
            assert!(header.len() < 8192);
        }
        (String::from_utf8(header).unwrap(), socket)
    };
    let mut runtime = RunningSpike::spawn(&mut root.command(&profile));
    runtime.wait_for_tcp(first);
    runtime.wait_for_tcp(second);
    for (port, credential) in [
        (first, None),
        (first, Some("mock-second")),
        (second, Some("mock-user:mock-first")),
    ] {
        assert!(connect(port, credential).0.contains("407"));
    }
    for (port, credential) in [(first, "mock-user:mock-first"), (second, "mock-second")] {
        let (response, mut client) = connect(port, Some(credential));
        assert!(response.contains("200"), "{response}");
        let (mut upstream, _) = target.accept().unwrap();
        upstream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client.write_all(b"mock-payload").unwrap();
        let mut payload = [0; 12];
        upstream.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"mock-payload");
    }
    drop(runtime);
    let mut command = root.command(&profile);
    command.args(["--proxy-auth", "mock-shared:mock-pass"]);
    let mut runtime = RunningSpike::spawn(&mut command);
    runtime.wait_for_tcp(first);
    for port in [first, second] {
        assert!(
            connect(port, Some("mock-user:mock-first"))
                .0
                .contains("407")
        );
        assert!(
            connect(port, Some("mock-shared:mock-pass"))
                .0
                .contains("200")
        );
    }
}
