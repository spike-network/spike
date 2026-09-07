//! End-to-end relay throughput measurement (not a correctness test).
//!
//! Ignored by default; run manually before/after data-plane changes:
//! `cargo test --test throughput -- --ignored --nocapture`

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;

struct Sink {
    address: SocketAddr,
}

impl Sink {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                std::thread::spawn(move || {
                    let mut buffer = [0u8; CHUNK];
                    while let Ok(read) = stream.read(&mut buffer) {
                        if read == 0 {
                            break;
                        }
                    }
                });
            }
        });
        Self { address }
    }
}

fn start_spike(root: &std::path::Path, mixed_port: u16, api_port: u16) -> Child {
    let profile = root.join("profile.conf");
    std::fs::write(
        &profile,
        "[General]\nloglevel = error\nhttp-api = mock-secret@127.0.0.1:1\n\
         [Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    Command::new(env!("CARGO_BIN_EXE_spike"))
        .args([
            "run",
            "--file",
            profile.to_str().unwrap(),
            "--listen",
            "127.0.0.1",
            "--mixed-port",
            &mixed_port.to_string(),
            "--api-port",
            &api_port.to_string(),
        ])
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env_remove("RUST_LOG")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

#[test]
#[ignore = "manual throughput measurement, run with --ignored --nocapture"]
fn direct_relay_throughput() {
    let sink = Sink::start();
    let root = std::env::temp_dir().join(format!(
        "spike-throughput-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();

    let ports: Vec<u16> = (0..2)
        .map(|_| {
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        })
        .collect();
    let mut child = start_spike(&root, ports[0], ports[1]);

    let mixed = SocketAddr::from((Ipv4Addr::LOCALHOST, ports[0]));
    let mut proxy = None;
    for _ in 0..240 {
        if let Ok(stream) = TcpStream::connect(mixed) {
            proxy = Some(stream);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let mut proxy = proxy.expect("mixed listener did not come up");

    proxy
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
                port = sink.address.port()
            )
            .as_bytes(),
        )
        .unwrap();
    let mut response = [0u8; 1024];
    let read = proxy.read(&mut response).unwrap();
    let head = String::from_utf8_lossy(&response[..read]);
    assert!(head.starts_with("HTTP/1.1 200"), "CONNECT failed: {head}");

    let chunk = vec![0xA5u8; CHUNK];
    let start = Instant::now();
    let mut sent: u64 = 0;
    while sent < TOTAL_BYTES {
        proxy.write_all(&chunk).unwrap();
        sent += CHUNK as u64;
    }
    proxy.flush().unwrap();
    let elapsed = start.elapsed();

    let mib_per_sec = (sent as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
    println!("relay throughput: {mib_per_sec:.0} MiB/s ({sent} bytes in {elapsed:.2?})");

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&root);
}
