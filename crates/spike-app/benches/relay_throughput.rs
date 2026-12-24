//! End-to-end relay throughput measurement, run before and after data-plane
//! changes: `cargo bench -p spike-app --bench relay_throughput`

#[path = "../tests/support/runtime.rs"]
mod runtime;

use runtime::{DirMode, ReadyMode, RunningSpike};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::time::Instant;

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

fn main() {
    let sink = Sink::start();
    let runtime = RunningSpike::builder("spike-throughput")
        .profile(
            "[General]\nloglevel = error\nhttp-api = mock-secret@127.0.0.1:1\n\
             [Rule]\nFINAL,DIRECT\n",
        )
        .dir_mode(DirMode::XdgEnv)
        .env_remove("RUST_LOG")
        .ready_mode(ReadyMode::ApiAndMixedTcp)
        .start();

    let mut proxy = TcpStream::connect(runtime.mixed_addr().unwrap()).unwrap();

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
}
