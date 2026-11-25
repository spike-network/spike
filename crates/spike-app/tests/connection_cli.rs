//! End-to-end contract for connection polling, authorization, and cancellation.

use serde_json::Value;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Output, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CONTROL_PASSWORD: &str = "control-secret";

struct EchoServer {
    address: SocketAddr,
    thread: Option<JoinHandle<bool>>,
}

impl EchoServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return false;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("echo accept failed: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            loop {
                let mut bytes = [0u8; 1024];
                match stream.read(&mut bytes) {
                    Ok(0) => return true,
                    Ok(read) => stream.write_all(&bytes[..read]).unwrap(),
                    Err(error)
                        if matches!(
                            error.kind(),
                            ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                        ) =>
                    {
                        return true;
                    }
                    Err(error) => panic!("echo read failed: {error}"),
                }
            }
        });
        Self {
            address,
            thread: Some(thread),
        }
    }

    fn finish(mut self) {
        assert!(self.thread.take().unwrap().join().unwrap());
    }
}

impl Drop for EchoServer {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct RunningSpike {
    child: Child,
    profile: PathBuf,
    mixed_address: SocketAddr,
    base_url: String,
}

impl RunningSpike {
    /// The ports are reserved and released before Spike binds them, so a
    /// parallel test can take one first. Spike then exits, and the start is
    /// retried on fresh ports.
    fn start() -> Self {
        for _ in 0..3 {
            if let Some(runtime) = Self::try_start() {
                return runtime;
            }
        }
        panic!("Spike exited before its listeners started on three port pairs");
    }

    fn try_start() -> Option<Self> {
        let listeners: Vec<_> = (0..2)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
            .collect();
        let ports: Vec<_> = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap().port())
            .collect();
        drop(listeners);

        let profile = std::env::temp_dir().join(format!(
            "spike-connection-cli-{}-{}.conf",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(
            &profile,
            format!(
                "[General]\nloglevel = error\nhttp-api = {CONTROL_PASSWORD}@127.0.0.1:1\n\
                 [Rule]\nFINAL,DIRECT\n"
            ),
        )
        .unwrap();

        let mixed_address = SocketAddr::from((Ipv4Addr::LOCALHOST, ports[0]));
        let api_address = SocketAddr::from((Ipv4Addr::LOCALHOST, ports[1]));
        let child = spike_command()
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--listen",
                "127.0.0.1",
                "--mixed-port",
                &mixed_address.port().to_string(),
                "--api-port",
                &api_address.port().to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut runtime = Self {
            child,
            profile,
            mixed_address,
            base_url: format!("http://{api_address}"),
        };
        for _ in 0..200 {
            // The control API opens before the proxy listener, and Spike
            // exits when the proxy port is taken.
            let ready = TcpStream::connect(api_address).is_ok()
                && TcpStream::connect(mixed_address).is_ok();
            if runtime.child.try_wait().unwrap().is_some() {
                return None;
            }
            if ready {
                return Some(runtime);
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("Spike listeners on {mixed_address} and {api_address} did not become ready");
    }

    fn open_tunnel(&self, target: SocketAddr) -> TcpStream {
        let mut stream = TcpStream::connect(self.mixed_address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        write!(
            stream,
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
        )
        .unwrap();
        let mut response = Vec::new();
        loop {
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).unwrap();
            response.push(byte[0]);
            if response.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        assert!(response.starts_with(b"HTTP/1.1 200 "), "{response:?}");
        stream
    }
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

fn connection_command(base_url: &str, args: &[&str], authenticated: bool) -> Output {
    let mut command_args = vec!["connection"];
    command_args.extend_from_slice(args);
    command_args.extend_from_slice(&["--url", base_url]);
    if authenticated {
        command_args.extend_from_slice(&["--bearer", CONTROL_PASSWORD]);
    }
    spike_command().args(command_args).output().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn connection_snapshot(base_url: &str) -> Value {
    let output = connection_command(base_url, &["list", "--json"], true);
    assert!(output.status.success(), "{}", stderr(&output));
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn connection_watch_and_concurrent_kill_enforce_auth_and_close_the_flow() {
    let echo = EchoServer::start();
    let runtime = RunningSpike::start();
    let mut tunnel = runtime.open_tunnel(echo.address);

    let snapshot = connection_snapshot(&runtime.base_url);
    assert_eq!(snapshot["schema_version"], 1);
    assert_eq!(snapshot["live"].as_array().unwrap().len(), 1);
    let id = snapshot["live"][0]["id"].as_u64().unwrap();
    let handshake_upload = snapshot["live"][0]["upload_bytes"].as_u64().unwrap();
    assert!(handshake_upload > 0);

    let unauthorized = connection_command(
        &runtime.base_url,
        &["kill", &id.to_string(), "--json"],
        false,
    );
    assert_eq!(
        unauthorized.status.code(),
        Some(4),
        "{}",
        stderr(&unauthorized)
    );
    tunnel.write_all(b"still-live").unwrap();
    let mut echoed = [0u8; 10];
    tunnel.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"still-live");

    let traffic = connection_snapshot(&runtime.base_url);
    let live = &traffic["live"][0];
    assert!(live["upload_bytes"].as_u64().unwrap() >= handshake_upload + 10);
    assert!(live["download_bytes"].as_u64().unwrap() >= 10);

    let watch = connection_command(
        &runtime.base_url,
        &["watch", "--count", "2", "--interval", "50", "--json"],
        true,
    );
    assert!(watch.status.success(), "{}", stderr(&watch));
    let polls: Vec<Value> = String::from_utf8(watch.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(polls.len(), 2);
    assert!(polls.iter().all(|poll| poll["live"][0]["id"] == id));

    let left_url = runtime.base_url.clone();
    let right_url = runtime.base_url.clone();
    let left_id = id.to_string();
    let right_id = left_id.clone();
    let left = std::thread::spawn(move || {
        connection_command(&left_url, &["kill", &left_id, "--json"], true)
    });
    let right = std::thread::spawn(move || {
        connection_command(&right_url, &["kill", &right_id, "--json"], true)
    });
    let outputs = [left.join().unwrap(), right.join().unwrap()];
    let mut already_requested = Vec::new();
    for output in outputs {
        assert!(output.status.success(), "{}", stderr(&output));
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["id"], id);
        already_requested.push(result["already_requested"].as_bool().unwrap());
    }
    already_requested.sort_unstable();
    assert_eq!(already_requested, [false, true]);

    let mut byte = [0u8; 1];
    match tunnel.read(&mut byte) {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
            ) => {}
        result => panic!("killed tunnel remained readable: {result:?}"),
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let snapshot = connection_snapshot(&runtime.base_url);
        if snapshot["recent"]
            .as_array()
            .unwrap()
            .iter()
            .any(|record| record["id"] == id)
        {
            let record = snapshot["recent"]
                .as_array()
                .unwrap()
                .iter()
                .find(|record| record["id"] == id)
                .unwrap();
            assert_eq!(record["ok"], false);
            assert_eq!(record["kill_requested"], true);
            assert!(record["upload_bytes"].as_u64().unwrap() >= 10);
            assert!(record["download_bytes"].as_u64().unwrap() >= 10);
            assert!(
                record["error"]
                    .as_str()
                    .unwrap()
                    .contains("killed by control API")
            );
            break;
        }
        assert!(Instant::now() < deadline, "killed connection stayed live");
        std::thread::sleep(Duration::from_millis(20));
    }

    drop(tunnel);
    echo.finish();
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
