//! Startup contract for fail-closed public listeners.

use std::fs;
use std::io::Read;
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
