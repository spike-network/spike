//! One DIRECT UDP session, for the per-datagram session path.

use super::*;
use crate::runtime::dns::DnsConfig;

/// Static `[Host]` name the `static_host` destination uses.
const STATIC_HOST: &str = "echo.bench.test";
/// Datagrams in flight at once; well below the loopback socket buffers, so
/// none is dropped.
const UDP_BENCH_BURST: usize = 16;

/// How the session names the echo server.
#[derive(Debug, Clone, Copy)]
pub enum Destination {
    /// An IP literal, as for a TUN flow to a real address.
    Ip,
    /// A name answered by a static host mapping, standing in for a name the
    /// resolver already caches. Nothing leaves the host.
    StaticHost,
}

/// A DIRECT session with a configured resolver, replying into a channel as a
/// TUN flow does, towards a loopback echo server.
pub struct DirectSessionFixture {
    runtime: tokio::runtime::Runtime,
    packets: mpsc::Sender<UdpSessionPacket>,
    replies: mpsc::Receiver<UdpSessionPacket>,
    host: String,
    port: u16,
    payload: Vec<u8>,
}

impl DirectSessionFixture {
    pub fn new(destination: Destination) -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build DIRECT UDP benchmark runtime");
        let (packets, replies, port) = runtime.block_on(async {
            let echo = UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind UDP echo server");
            let port = echo.local_addr().expect("UDP echo address").port();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 2048];
                while let Ok((n, peer)) = echo.recv_from(&mut buffer).await {
                    let _ = echo.send_to(&buffer[..n], peer).await;
                }
            });
            let mut config = DnsConfig {
                read_etc_hosts: false,
                ..Default::default()
            };
            config
                .static_hosts
                .insert(STATIC_HOST.into(), vec!["127.0.0.1".parse().unwrap()]);
            let (packets, rx) = mpsc::channel(UDP_BENCH_BURST * 2);
            let (reply_tx, replies) = mpsc::channel(UDP_BENCH_BURST * 2);
            tokio::spawn(session_direct(
                UdpReplySink::Channel(reply_tx),
                rx,
                Duration::from_secs(600),
                DialOptions::default(),
                Some(DnsResolver::new(config)),
                crate::runtime::stats::RuntimeMetrics::new(),
                None,
            ));
            (packets, replies, port)
        });
        let host = match destination {
            Destination::Ip => "127.0.0.1",
            Destination::StaticHost => STATIC_HOST,
        };
        Self {
            runtime,
            packets,
            replies,
            host: host.into(),
            port,
            payload: vec![0xA5; 64],
        }
    }

    /// Sends `datagrams` through the session in bursts and waits for each
    /// echo. Each datagram is handed over as the session table would: an
    /// owned host and payload.
    pub fn round_trips(&mut self, datagrams: u64) -> Duration {
        let Self {
            runtime,
            packets,
            replies,
            host,
            port,
            payload,
        } = self;
        runtime.block_on(async {
            let start = Instant::now();
            let mut remaining = datagrams as usize;
            while remaining > 0 {
                let burst = remaining.min(UDP_BENCH_BURST);
                for _ in 0..burst {
                    packets
                        .send((host.clone(), *port, payload.clone()))
                        .await
                        .expect("DIRECT UDP session stopped");
                }
                for _ in 0..burst {
                    replies.recv().await.expect("DIRECT UDP session stopped");
                }
                remaining -= burst;
            }
            start.elapsed()
        })
    }
}
