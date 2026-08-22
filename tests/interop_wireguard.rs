#![cfg(feature = "interop-wireguard")]

#[path = "support/interop.rs"]
mod interop;

use base64::Engine as _;
use boringtun::x25519;
use interop::{DockerNetwork, DockerService, DockerServiceSpec, IpFamily, PublishedPort};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const TUNNEL_SERVER: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const TUNNEL_CLIENT: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const TUNNEL_SERVER_V6: Ipv6Addr = Ipv6Addr::new(0xfd77, 1, 0, 0, 0, 0, 0, 1);
const TUNNEL_CLIENT_V6: Ipv6Addr = Ipv6Addr::new(0xfd77, 1, 0, 0, 0, 0, 0, 2);
const WG_PORT: u16 = 51_820;
const DNS_PORT: u16 = 5_353;
const ORIGIN_NAME: &str = "origin.example.test";
const WG_ENDPOINT_NAME: &str = "wireguard.example.test";
const WG_REFRESH_NAME: &str = "refresh.example.test";
const SS_PASSWORD: &str = "interop-password";

struct KeyPair {
    private: [u8; 32],
    public: [u8; 32],
}

impl KeyPair {
    fn generate() -> Self {
        loop {
            let private = rand::random::<[u8; 32]>();
            if private == [0; 32] {
                continue;
            }
            let secret = x25519::StaticSecret::from(private);
            let public = x25519::PublicKey::from(&secret).to_bytes();
            return Self { private, public };
        }
    }
}

struct TestFiles {
    directory: PathBuf,
    wg_confs: PathBuf,
}

struct ProfilePeer<'a> {
    public_key: &'a [u8; 32],
    preshared_key: &'a [u8; 32],
    endpoint_host: String,
    endpoint_port: u16,
    allowed_ips: String,
}

impl TestFiles {
    fn new(server: &KeyPair, client: &KeyPair, preshared_key: &[u8; 32]) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "spike-interop-wireguard-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let wg_confs = directory.join("wg_confs");
        std::fs::create_dir_all(&wg_confs).unwrap();
        let encode = |key: &[u8; 32]| base64::engine::general_purpose::STANDARD.encode(key);
        std::fs::write(
            wg_confs.join("wg0.conf"),
            format!(
                "[Interface]\n\
                 Address = {TUNNEL_SERVER}/24,{TUNNEL_SERVER_V6}/64\n\
                 ListenPort = {WG_PORT}\n\
                 PrivateKey = {}\n\
                 PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth+ -j MASQUERADE; ip6tables -A FORWARD -i %i -j ACCEPT || true; ip6tables -A FORWARD -o %i -j ACCEPT || true; ip6tables -t nat -A POSTROUTING -o eth+ -j MASQUERADE || true\n\
                 PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth+ -j MASQUERADE; ip6tables -D FORWARD -i %i -j ACCEPT || true; ip6tables -D FORWARD -o %i -j ACCEPT || true; ip6tables -t nat -D POSTROUTING -o eth+ -j MASQUERADE || true\n\
                 \n\
                 [Peer]\n\
                 PublicKey = {}\n\
                 PresharedKey = {}\n\
                 AllowedIPs = {TUNNEL_CLIENT}/32,{TUNNEL_CLIENT_V6}/128\n",
                encode(&server.private),
                encode(&client.public),
                encode(preshared_key),
            ),
        )
        .unwrap();
        Self {
            directory,
            wg_confs,
        }
    }

    #[allow(clippy::too_many_arguments)] // arguments mirror the WireGuard reference profile
    fn profile(
        &self,
        name: &str,
        client_private: &[u8; 32],
        server_public: &[u8; 32],
        preshared_key: &[u8; 32],
        endpoint_host: &str,
        endpoint_port: u16,
        dns_server: Ipv4Addr,
        underlying: bool,
        endpoint_dns: Option<SocketAddr>,
    ) -> PathBuf {
        let profile = self.directory.join(format!("{name}.conf"));
        let encode = |key: &[u8; 32]| base64::engine::general_purpose::STANDARD.encode(key);
        let underlay = if underlying {
            format!(
                "Underlay = ss, 127.0.0.1, {SS_PORT_PLACEHOLDER}, encrypt-method=aes-128-gcm, password={SS_PASSWORD}, udp-relay=true\n"
            )
        } else {
            String::new()
        };
        let underlying_parameter = if underlying {
            ", underlying-proxy=Underlay"
        } else {
            ""
        };
        let general = endpoint_dns.map_or_else(String::new, |server| {
            format!("[General]\nencrypted-dns-server = tcp://{server}\nipv6 = true\n\n")
        });
        std::fs::write(
            &profile,
            format!(
                "{general}[Proxy]\n\
                 {underlay}\
                 Reference = wireguard, section-name=reference{underlying_parameter}\n\
                 \n\
                 [WireGuard reference]\n\
                 private-key = {}\n\
                 self-ip = {TUNNEL_CLIENT}\n\
                 self-ip-v6 = {TUNNEL_CLIENT_V6}\n\
                 dns-server = {dns_server}:{DNS_PORT}\n\
                 mtu = 1280\n\
                 peer = (public-key = {}, preshared-key = {}, allowed-ips = \"0.0.0.0/0, ::/0\", endpoint = {endpoint_host}:{endpoint_port}, keepalive = 5)\n\
                 \n\
                 [Rule]\n\
                 FINAL,Reference\n",
                encode(client_private),
                encode(server_public),
                encode(preshared_key),
            ),
        )
        .unwrap();
        profile
    }

    fn multi_peer_profile(
        &self,
        name: &str,
        client_private: &[u8; 32],
        peers: &[ProfilePeer<'_>],
        dns_server: Ipv4Addr,
        underlying: bool,
        endpoint_dns: Option<SocketAddr>,
    ) -> PathBuf {
        let profile = self.directory.join(format!("{name}.conf"));
        let encode = |key: &[u8; 32]| base64::engine::general_purpose::STANDARD.encode(key);
        let underlay = if underlying {
            format!(
                "Underlay = ss, 127.0.0.1, {SS_PORT_PLACEHOLDER}, encrypt-method=aes-128-gcm, password={SS_PASSWORD}, udp-relay=true\n"
            )
        } else {
            String::new()
        };
        let underlying_parameter = if underlying {
            ", underlying-proxy=Underlay"
        } else {
            ""
        };
        let general = endpoint_dns.map_or_else(String::new, |server| {
            format!("[General]\nencrypted-dns-server = tcp://{server}\nipv6 = true\n\n")
        });
        let peers = peers
            .iter()
            .map(|peer| {
                format!(
                    "peer = (public-key = {}, preshared-key = {}, allowed-ips = \"{}\", endpoint = {}:{}, keepalive = 5)\n",
                    encode(peer.public_key),
                    encode(peer.preshared_key),
                    peer.allowed_ips,
                    peer.endpoint_host,
                    peer.endpoint_port,
                )
            })
            .collect::<String>();
        std::fs::write(
            &profile,
            format!(
                "{general}[Proxy]\n\
                 {underlay}\
                 Reference = wireguard, section-name=reference{underlying_parameter}\n\
                 \n\
                 [WireGuard reference]\n\
                 private-key = {}\n\
                 self-ip = {TUNNEL_CLIENT}\n\
                 dns-server = {dns_server}:{DNS_PORT}\n\
                 mtu = 1280\n\
                 {peers}\
                 \n\
                 [Rule]\n\
                 FINAL,Reference\n",
                encode(client_private),
            ),
        )
        .unwrap();
        profile
    }
}

impl Drop for TestFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

const SS_PORT_PLACEHOLDER: &str = "__SS_PORT__";

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    http_port: u16,
    socks_port: u16,
}

impl SpikeProcess {
    async fn start(profile: PathBuf, ss_port: Option<u16>) -> Self {
        if let Some(ss_port) = ss_port {
            let source = std::fs::read_to_string(&profile).unwrap();
            std::fs::write(
                &profile,
                source.replace(SS_PORT_PLACEHOLDER, &ss_port.to_string()),
            )
            .unwrap();
        }
        let http_port = reserve_tcp_port();
        let mut socks_port = reserve_tcp_port();
        while socks_port == http_port {
            socks_port = reserve_tcp_port();
        }
        let log_directory = std::env::var_os("SPIKE_INTEROP_LOG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| interop::manifest_dir().join("target/interop-logs/wireguard"));
        std::fs::create_dir_all(&log_directory).unwrap();
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_directory.join(format!("spike-{http_port}-{socks_port}.log")))
            .unwrap();
        let stderr = log.try_clone().unwrap();
        let child = Command::new(interop::spike_binary())
            .env("SPIKE_INTEROP_WIREGUARD_REFRESH_MS", "200")
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--no-profile-watch",
                "--listen",
                "127.0.0.1",
                "--http-port",
                &http_port.to_string(),
                "--socks-port",
                &socks_port.to_string(),
                "--log-level",
                "verbose",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(stderr))
            .spawn()
            .unwrap();
        let mut process = Self {
            child,
            profile,
            http_port,
            socks_port,
        };
        process.wait_until_ready().await;
        process
    }

    async fn wait_until_ready(&mut self) {
        for address in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, self.http_port)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, self.socks_port)),
        ] {
            for _ in 0..200 {
                if TcpStream::connect(address).await.is_ok() {
                    break;
                }
                if let Some(status) = self.child.try_wait().unwrap() {
                    panic!("Spike exited before WireGuard interop startup: {status}");
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                TcpStream::connect(address).await.is_ok(),
                "Spike listener on {address} did not become ready"
            );
        }
    }
}

struct EndpointDns {
    address: SocketAddr,
    switched: Arc<AtomicBool>,
    queries: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl EndpointDns {
    async fn start(initial: Ipv4Addr, refreshed: Ipv6Addr) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let switched = Arc::new(AtomicBool::new(false));
        let queries = Arc::new(AtomicUsize::new(0));
        let task = {
            let switched = Arc::clone(&switched);
            let queries = Arc::clone(&queries);
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let switched = Arc::clone(&switched);
                    let queries = Arc::clone(&queries);
                    tokio::spawn(async move {
                        loop {
                            let Ok(length) = stream.read_u16().await else {
                                return;
                            };
                            let mut query = vec![0; usize::from(length)];
                            if stream.read_exact(&mut query).await.is_err() {
                                return;
                            }
                            let query_type = query
                                .len()
                                .checked_sub(4)
                                .map(|index| u16::from_be_bytes([query[index], query[index + 1]]));
                            let switched = switched.load(Ordering::Acquire);
                            let response = match (switched, query_type) {
                                (false, Some(1)) => a_response(&query, initial),
                                (true, Some(28)) => aaaa_response(&query, refreshed),
                                _ => empty_dns_response(&query),
                            };
                            if matches!(query_type, Some(1 | 28)) {
                                queries.fetch_add(1, Ordering::Relaxed);
                            };
                            if stream.write_u16(response.len() as u16).await.is_err()
                                || stream.write_all(&response).await.is_err()
                            {
                                return;
                            }
                        }
                    });
                }
            })
        };
        Self {
            address,
            switched,
            queries,
            task,
        }
    }

    fn switch(&self) {
        self.switched.store(true, Ordering::Release);
    }

    fn query_count(&self) -> usize {
        self.queries.load(Ordering::Relaxed)
    }
}

impl Drop for EndpointDns {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct EndpointRelay {
    forwarded: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl EndpointRelay {
    async fn start(port: u16, target: SocketAddr) -> Self {
        let socket = UdpSocket::bind((Ipv6Addr::LOCALHOST, port)).await.unwrap();
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let forwarded = Arc::new(AtomicUsize::new(0));
        let task = {
            let forwarded = Arc::clone(&forwarded);
            tokio::spawn(async move {
                let mut request = vec![0; 65_535];
                let mut response = vec![0; 65_535];
                let mut client = None;
                loop {
                    tokio::select! {
                        received = socket.recv_from(&mut request) => {
                            let Ok((length, source)) = received else {
                                return;
                            };
                            client = Some(source);
                            forwarded.fetch_add(1, Ordering::Relaxed);
                            if upstream.send_to(&request[..length], target).await.is_err() {
                                return;
                            }
                        }
                        received = upstream.recv_from(&mut response) => {
                            let Ok((length, _)) = received else {
                                return;
                            };
                            if let Some(client) = client
                                && socket.send_to(&response[..length], client).await.is_err()
                            {
                                return;
                            }
                        }
                    }
                }
            })
        };
        Self { forwarded, task }
    }

    fn forwarded(&self) -> usize {
        self.forwarded.load(Ordering::Relaxed)
    }
}

impl Drop for EndpointRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Drop for SpikeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker NET_ADMIN; run only in the dedicated WireGuard interop job"]
async fn wireguard_tcp_udp_dns_auth_and_underlying_interoperate() {
    let network = DockerNetwork::start("wireguard", true).unwrap();
    let root = interop::manifest_dir();
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "wireguard-origin",
            interop::reference_image("nginx-smoke").unwrap(),
        )
        .network(&network)
        .network_alias(ORIGIN_NAME)
        .mount_read_only(
            root.join("testdata/interop/nginx-dual-stack.conf"),
            "/etc/nginx/conf.d/default.conf",
        ),
    )
    .unwrap();
    let origin_ip = match origin.network_address(&network, IpFamily::Ipv4).unwrap() {
        IpAddr::V4(address) => address,
        IpAddr::V6(_) => unreachable!(),
    };

    let upstream = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, interop::host_udp_bind_port()))
        .await
        .unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let upstream_task = tokio::spawn(async move {
        let mut packet = [0u8; 4096];
        while let Ok((length, peer)) = upstream.recv_from(&mut packet).await {
            let response = a_response(&packet[..length], origin_ip);
            if upstream.send_to(&response, peer).await.is_err() {
                return;
            }
        }
    });
    let dns = DockerService::start(
        DockerServiceSpec::new(
            "wireguard-dns",
            interop::reference_image("dnsproxy").unwrap(),
        )
        .network(&network)
        .network_alias("dns.example.test")
        .extra_host("upstream.example.test", network.host_gateway().unwrap())
        .command([
            "-l".to_string(),
            "0.0.0.0".to_string(),
            "-p".to_string(),
            DNS_PORT.to_string(),
            "-u".to_string(),
            format!("upstream.example.test:{upstream_port}"),
        ]),
    )
    .unwrap();
    let dns_ip = match dns.network_address(&network, IpFamily::Ipv4).unwrap() {
        IpAddr::V4(address) => address,
        IpAddr::V6(_) => unreachable!(),
    };

    let server_key = KeyPair::generate();
    let client_key = KeyPair::generate();
    let preshared_key = rand::random::<[u8; 32]>();
    let files = TestFiles::new(&server_key, &client_key, &preshared_key);
    let bridge_gateway = network.host_gateway().unwrap();
    let wireguard = DockerService::start(
        DockerServiceSpec::new(
            "wireguard-server",
            interop::reference_image("wireguard-server").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::udp(WG_PORT))
        .publish_host(
            PublishedPort::udp(WG_PORT),
            bridge_gateway.clone(),
            interop::host_udp_forward_port(),
        )
        .environment("PUID", "1000")
        .environment("PGID", "1000")
        .environment("TZ", "Etc/UTC")
        .environment("LOG_CONFS", "false")
        .mount_read_write(&files.wg_confs, "/config/wg_confs")
        .capability("NET_ADMIN")
        .sysctl("net.ipv4.conf.all.src_valid_mark", "1")
        .sysctl("net.ipv6.conf.all.forwarding", "1"),
    )
    .unwrap();
    let wireguard_endpoint = wireguard
        .wait_for_udp(WG_PORT, Duration::from_secs(30))
        .unwrap();
    wait_for_wireguard(&wireguard);

    let shadowsocks = DockerService::start(
        DockerServiceSpec::new(
            "wireguard-underlying",
            interop::reference_image("shadowsocks-rust").unwrap(),
        )
        .network(&network)
        .extra_host(WG_ENDPOINT_NAME, network.host_gateway().unwrap())
        .publish(PublishedPort::udp(8388))
        .mount_read_only(
            root.join("testdata/interop/shadowsocks-rust-aes128.json"),
            "/etc/shadowsocks-rust/config.json",
        ),
    )
    .unwrap();
    let shadowsocks_port = shadowsocks
        .wait_for_udp(8388, Duration::from_secs(20))
        .unwrap()
        .port();

    let direct_profile = files.profile(
        "direct",
        &client_key.private,
        &server_key.public,
        &preshared_key,
        "127.0.0.1",
        wireguard_endpoint.port(),
        dns_ip,
        false,
        None,
    );
    let udp_echo = DockerService::start(
        DockerServiceSpec::new(
            "wireguard-udp-echo",
            interop::reference_image("netshoot").unwrap(),
        )
        .network(&network)
        .command([
            "sh",
            "-c",
            "socat UDP4-RECVFROM:7777,fork,reuseaddr EXEC:/bin/cat & exec socat UDP6-RECVFROM:7777,fork,reuseaddr EXEC:/bin/cat",
        ]),
    )
    .unwrap();
    let udp_echo_ip = ipv4_address(&udp_echo, &network);
    let udp_echo_ip6 = match udp_echo.network_address(&network, IpFamily::Ipv6).unwrap() {
        IpAddr::V6(address) => address,
        IpAddr::V4(_) => unreachable!(),
    };

    let direct = SpikeProcess::start(direct_profile, None).await;
    assert_http_round_trip(direct.http_port, ORIGIN_NAME).await;
    assert_http_round_trip(direct.http_port, &origin_ip.to_string()).await;
    assert_socks_udp_dns(direct.socks_port, dns_ip, origin_ip).await;
    let fragment = workload_payload(0, 0, 1300);
    assert_socks_udp_round_trip(direct.socks_port, udp_echo_ip, 7777, &fragment).await;
    assert_socks_udp_round_trip_ip(direct.socks_port, IpAddr::V6(udp_echo_ip6), 7777, &fragment)
        .await;
    drop(direct);

    let endpoint_dns = EndpointDns::start(Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST).await;
    let endpoint_relay = EndpointRelay::start(
        wireguard_endpoint.port(),
        SocketAddr::from((Ipv4Addr::LOCALHOST, wireguard_endpoint.port())),
    )
    .await;
    let refresh_profile = files.profile(
        "endpoint-refresh",
        &client_key.private,
        &server_key.public,
        &preshared_key,
        WG_REFRESH_NAME,
        wireguard_endpoint.port(),
        dns_ip,
        false,
        Some(endpoint_dns.address),
    );
    let refreshing = SpikeProcess::start(refresh_profile, None).await;
    assert_http_round_trip(refreshing.http_port, &origin_ip.to_string()).await;
    assert_eq!(endpoint_relay.forwarded(), 0);
    let initial_queries = endpoint_dns.query_count();
    endpoint_dns.switch();
    for _ in 0..100 {
        if endpoint_dns.query_count() > initial_queries {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        endpoint_dns.query_count() > initial_queries,
        "WireGuard endpoint was not re-resolved"
    );
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_http_round_trip(refreshing.http_port, &origin_ip.to_string()).await;
    assert!(
        endpoint_relay.forwarded() > 0,
        "WireGuard did not move encrypted datagrams to the refreshed endpoint"
    );
    drop(refreshing);

    let wrong_client = KeyPair::generate();
    let wrong_profile = files.profile(
        "wrong-key",
        &wrong_client.private,
        &server_key.public,
        &preshared_key,
        "127.0.0.1",
        wireguard_endpoint.port(),
        dns_ip,
        false,
        None,
    );
    let wrong = SpikeProcess::start(wrong_profile, None).await;
    assert_proxy_failure(wrong.http_port, &origin_ip.to_string()).await;
    drop(wrong);

    let chained_endpoint_port = wireguard
        .host_port_at(PublishedPort::udp(WG_PORT), &bridge_gateway)
        .unwrap();
    let chained_profile = files.profile(
        "chained",
        &client_key.private,
        &server_key.public,
        &preshared_key,
        WG_ENDPOINT_NAME,
        chained_endpoint_port,
        dns_ip,
        true,
        None,
    );
    let chained = SpikeProcess::start(chained_profile, Some(shadowsocks_port)).await;
    assert_http_round_trip(chained.http_port, ORIGIN_NAME).await;
    assert_socks_udp_dns(chained.socks_port, dns_ip, origin_ip).await;
    drop(chained);

    let show = Command::new("docker")
        .args(["exec", wireguard.container_id(), "wg", "show", "wg0"])
        .output()
        .unwrap();
    assert!(
        show.status.success(),
        "{}",
        String::from_utf8_lossy(&show.stderr)
    );
    let show = String::from_utf8(show.stdout).unwrap();
    assert!(show.contains("latest handshake"), "{show}");
    assert!(show.contains("transfer:"), "{show}");

    let shadowsocks_log = std::fs::read_to_string(shadowsocks.stop().unwrap()).unwrap();
    assert!(
        shadowsocks_log.contains("ssserver-rust:v1.24.0@sha256:"),
        "{shadowsocks_log}"
    );
    let wireguard_log = std::fs::read_to_string(wireguard.stop().unwrap()).unwrap();
    assert!(
        wireguard_log.contains("wireguard:1.0.20260223-r0-ls120@sha256:"),
        "{wireguard_log}"
    );
    let dns_log = std::fs::read_to_string(dns.stop().unwrap()).unwrap();
    assert!(
        dns_log.contains("adguard/dnsproxy:v0.83.2@sha256:"),
        "{dns_log}"
    );
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert!(
        origin_log.matches("GET / HTTP/1.1").count() >= 3,
        "{origin_log}"
    );
    let udp_echo_log = std::fs::read_to_string(udp_echo.stop().unwrap()).unwrap();
    assert!(
        udp_echo_log.contains("nicolaka/netshoot:v0.14@sha256:"),
        "{udp_echo_log}"
    );
    upstream_task.abort();
    network.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker NET_ADMIN; run only through the opt-in endurance runner"]
async fn wireguard_l3_endurance() {
    let network = DockerNetwork::start("wireguard-endurance", false).unwrap();
    let root = interop::manifest_dir();
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "wireguard-endurance-origin",
            interop::reference_image("nginx-smoke").unwrap(),
        )
        .network(&network)
        .network_alias(ORIGIN_NAME)
        .mount_read_only(
            root.join("testdata/interop/nginx-dual-stack.conf"),
            "/etc/nginx/conf.d/default.conf",
        ),
    )
    .unwrap();
    let origin_ip = ipv4_address(&origin, &network);
    let udp_echo = DockerService::start(
        DockerServiceSpec::new(
            "wireguard-endurance-udp-echo",
            interop::reference_image("netshoot").unwrap(),
        )
        .network(&network)
        .command([
            "socat",
            "UDP4-RECVFROM:7777,fork,reuseaddr",
            "EXEC:/bin/cat",
        ]),
    )
    .unwrap();
    let udp_echo_ip = ipv4_address(&udp_echo, &network);

    let dns = DockerService::start(
        DockerServiceSpec::new(
            "wireguard-endurance-dns",
            interop::reference_image("netshoot").unwrap(),
        )
        .network(&network)
        .network_alias("dns.example.test")
        .command([
            "python3".to_string(),
            "-c".to_string(),
            format!(
                "import socket,struct\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.bind(('0.0.0.0',{DNS_PORT}))\nwhile True:\n q,p=s.recvfrom(4096)\n r=bytearray(q); r[2:4]=b'\\x81\\x80'; r[6:8]=b'\\x00\\x01'; r+=b'\\xc0\\x0c\\x00\\x01\\x00\\x01\\x00\\x00\\x00\\x3c\\x00\\x04'+socket.inet_aton('{origin_ip}'); s.sendto(r,p)"
            ),
        ]),
    )
    .unwrap();
    let dns_ip = ipv4_address(&dns, &network);

    let server_a = KeyPair::generate();
    let server_b = KeyPair::generate();
    let direct_client = KeyPair::generate();
    let psk_a = rand::random::<[u8; 32]>();
    let psk_b = rand::random::<[u8; 32]>();
    let files_a = TestFiles::new(&server_a, &direct_client, &psk_a);
    let files_b = TestFiles::new(&server_b, &direct_client, &psk_b);
    let bridge_gateway = network.host_gateway().unwrap();
    let server_a_service = start_wireguard_server(
        &network,
        "wireguard-endurance-server-a",
        &files_a,
        &bridge_gateway,
    );
    let server_b_service = start_wireguard_server(
        &network,
        "wireguard-endurance-server-b",
        &files_b,
        &bridge_gateway,
    );
    let endpoint_a = server_a_service
        .wait_for_udp(WG_PORT, Duration::from_secs(30))
        .unwrap();
    let endpoint_b = server_b_service
        .wait_for_udp(WG_PORT, Duration::from_secs(30))
        .unwrap();
    wait_for_wireguard(&server_a_service);
    wait_for_wireguard(&server_b_service);
    let endpoint_dns = EndpointDns::start(Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST).await;
    let endpoint_relay = EndpointRelay::start(
        endpoint_a.port(),
        SocketAddr::from((Ipv4Addr::LOCALHOST, endpoint_a.port())),
    )
    .await;

    let route_a = format!("{origin_ip}/32,{udp_echo_ip}/32");
    let route_b = format!("{dns_ip}/32");
    let direct_profile = files_a.multi_peer_profile(
        "direct-endurance",
        &direct_client.private,
        &[
            ProfilePeer {
                public_key: &server_a.public,
                preshared_key: &psk_a,
                endpoint_host: WG_REFRESH_NAME.to_string(),
                endpoint_port: endpoint_a.port(),
                allowed_ips: route_a.clone(),
            },
            ProfilePeer {
                public_key: &server_b.public,
                preshared_key: &psk_b,
                endpoint_host: endpoint_b.ip().to_string(),
                endpoint_port: endpoint_b.port(),
                allowed_ips: route_b.clone(),
            },
        ],
        dns_ip,
        false,
        Some(endpoint_dns.address),
    );
    let direct = SpikeProcess::start(direct_profile, None).await;

    let shadowsocks = DockerService::start(
        DockerServiceSpec::new(
            "wireguard-endurance-underlying",
            interop::reference_image("shadowsocks-rust").unwrap(),
        )
        .network(&network)
        .extra_host(WG_ENDPOINT_NAME, network.host_gateway().unwrap())
        .publish(PublishedPort::udp(8388))
        .mount_read_only(
            root.join("testdata/interop/shadowsocks-rust-aes128.json"),
            "/etc/shadowsocks-rust/config.json",
        ),
    )
    .unwrap();
    let shadowsocks_port = shadowsocks
        .wait_for_udp(8388, Duration::from_secs(20))
        .unwrap()
        .port();
    let chained_server_a = KeyPair::generate();
    let chained_server_b = KeyPair::generate();
    let chained_client = KeyPair::generate();
    let chained_psk_a = rand::random::<[u8; 32]>();
    let chained_psk_b = rand::random::<[u8; 32]>();
    let chained_files_a = TestFiles::new(&chained_server_a, &chained_client, &chained_psk_a);
    let chained_files_b = TestFiles::new(&chained_server_b, &chained_client, &chained_psk_b);
    let chained_server_a_service = start_wireguard_server(
        &network,
        "wireguard-endurance-chained-server-a",
        &chained_files_a,
        &bridge_gateway,
    );
    let chained_server_b_service = start_wireguard_server(
        &network,
        "wireguard-endurance-chained-server-b",
        &chained_files_b,
        &bridge_gateway,
    );
    chained_server_a_service
        .wait_for_udp(WG_PORT, Duration::from_secs(30))
        .unwrap();
    chained_server_b_service
        .wait_for_udp(WG_PORT, Duration::from_secs(30))
        .unwrap();
    wait_for_wireguard(&chained_server_a_service);
    wait_for_wireguard(&chained_server_b_service);
    let chained_endpoint_a = chained_server_a_service
        .host_port_at(PublishedPort::udp(WG_PORT), &bridge_gateway)
        .unwrap();
    let chained_endpoint_b = chained_server_b_service
        .host_port_at(PublishedPort::udp(WG_PORT), &bridge_gateway)
        .unwrap();
    let chained_profile = chained_files_a.multi_peer_profile(
        "chained-endurance",
        &chained_client.private,
        &[
            ProfilePeer {
                public_key: &chained_server_a.public,
                preshared_key: &chained_psk_a,
                endpoint_host: WG_ENDPOINT_NAME.to_string(),
                endpoint_port: chained_endpoint_a,
                allowed_ips: route_a,
            },
            ProfilePeer {
                public_key: &chained_server_b.public,
                preshared_key: &chained_psk_b,
                endpoint_host: WG_ENDPOINT_NAME.to_string(),
                endpoint_port: chained_endpoint_b,
                allowed_ips: route_b,
            },
        ],
        dns_ip,
        true,
        None,
    );
    let chained = SpikeProcess::start(chained_profile, Some(shadowsocks_port)).await;

    let concurrency = interop::soak_concurrency();
    for _ in 0..concurrency {
        assert_http_round_trip(direct.http_port, &origin_ip.to_string()).await;
    }
    assert_eq!(endpoint_relay.forwarded(), 0);
    let initial_queries = endpoint_dns.query_count();
    endpoint_dns.switch();
    for _ in 0..100 {
        if endpoint_dns.query_count() > initial_queries {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        endpoint_dns.query_count() > initial_queries,
        "WireGuard endpoint was not re-resolved during endurance coverage"
    );
    tokio::time::sleep(Duration::from_millis(250)).await;
    for _ in 0..concurrency {
        assert_http_round_trip(direct.http_port, &origin_ip.to_string()).await;
    }
    assert!(
        endpoint_relay.forwarded() > 0,
        "WireGuard did not move encrypted datagrams to the refreshed endpoint"
    );

    let mut schedule = interop::SoakSchedule::start().await;
    while schedule.should_run() {
        let iteration = schedule.iteration();
        tokio::join!(
            run_l3_workload_iteration(
                "direct",
                direct.http_port,
                direct.socks_port,
                origin_ip,
                udp_echo_ip,
                dns_ip,
                iteration,
                concurrency,
            ),
            run_l3_workload_iteration(
                "chained",
                chained.http_port,
                chained.socks_port,
                origin_ip,
                udp_echo_ip,
                dns_ip,
                iteration,
                concurrency,
            ),
        );
        schedule.complete_iteration();
        schedule.begin_measurement_if_ready().await;
    }
    let iterations = schedule.iteration();
    schedule.finish().await;

    drop(direct);
    drop(chained);

    for service in [
        &server_a_service,
        &server_b_service,
        &chained_server_a_service,
        &chained_server_b_service,
    ] {
        let show = wireguard_show(service);
        assert!(
            show.contains("latest handshake") && show.contains("transfer:"),
            "{show}"
        );
    }
    let shadowsocks_log = std::fs::read_to_string(shadowsocks.stop().unwrap()).unwrap();
    assert!(shadowsocks_log.contains("ssserver-rust:v1.24.0@sha256:"));
    let server_a_log = std::fs::read_to_string(server_a_service.stop().unwrap()).unwrap();
    let server_b_log = std::fs::read_to_string(server_b_service.stop().unwrap()).unwrap();
    let chained_server_a_log =
        std::fs::read_to_string(chained_server_a_service.stop().unwrap()).unwrap();
    let chained_server_b_log =
        std::fs::read_to_string(chained_server_b_service.stop().unwrap()).unwrap();
    assert!(server_a_log.contains("wireguard:1.0.20260223-r0-ls120@sha256:"));
    assert!(server_b_log.contains("wireguard:1.0.20260223-r0-ls120@sha256:"));
    assert!(chained_server_a_log.contains("wireguard:1.0.20260223-r0-ls120@sha256:"));
    assert!(chained_server_b_log.contains("wireguard:1.0.20260223-r0-ls120@sha256:"));
    let udp_log = std::fs::read_to_string(udp_echo.stop().unwrap()).unwrap();
    assert!(udp_log.contains("nicolaka/netshoot:v0.14@sha256:"));
    let dns_log = std::fs::read_to_string(dns.stop().unwrap()).unwrap();
    assert!(dns_log.contains("nicolaka/netshoot:v0.14@sha256:"));
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert!(origin_log.matches("GET / HTTP/1.1").count() >= (2 * iterations + 2) * concurrency);
    network.stop().unwrap();
}

fn ipv4_address(service: &DockerService, network: &DockerNetwork) -> Ipv4Addr {
    match service.network_address(network, IpFamily::Ipv4).unwrap() {
        IpAddr::V4(address) => address,
        IpAddr::V6(_) => unreachable!(),
    }
}

fn start_wireguard_server(
    network: &DockerNetwork,
    name: &str,
    files: &TestFiles,
    bridge_gateway: &str,
) -> DockerService {
    DockerService::start(
        DockerServiceSpec::new(name, interop::reference_image("wireguard-server").unwrap())
            .network(network)
            .publish(PublishedPort::udp(WG_PORT))
            .publish_host(PublishedPort::udp(WG_PORT), bridge_gateway, 0)
            .environment("PUID", "1000")
            .environment("PGID", "1000")
            .environment("TZ", "Etc/UTC")
            .environment("LOG_CONFS", "false")
            .mount_read_write(&files.wg_confs, "/config/wg_confs")
            .capability("NET_ADMIN")
            .sysctl("net.ipv4.conf.all.src_valid_mark", "1")
            .sysctl("net.ipv6.conf.all.forwarding", "1"),
    )
    .unwrap()
}

fn wireguard_show(service: &DockerService) -> String {
    let output = Command::new("docker")
        .args(["exec", service.container_id(), "wg", "show", "wg0"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[allow(clippy::too_many_arguments)] // arguments identify one explicit interop path and fixture set
async fn run_l3_workload_iteration(
    path: &'static str,
    http_port: u16,
    socks_port: u16,
    origin_ip: Ipv4Addr,
    udp_echo_ip: Ipv4Addr,
    dns_ip: Ipv4Addr,
    iteration: usize,
    concurrency: usize,
) {
    let mut tasks = tokio::task::JoinSet::new();
    for operation in 0..concurrency {
        tasks.spawn(async move {
            assert_http_round_trip_labeled(path, http_port, &origin_ip.to_string()).await;
            let payload = workload_payload(iteration, operation, 256);
            assert_socks_udp_round_trip_labeled(path, socks_port, udp_echo_ip, 7777, &payload)
                .await;
            assert_socks_udp_dns(socks_port, dns_ip, origin_ip).await;
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    let payload = workload_payload(iteration, 0, 1300);
    assert_socks_udp_round_trip_labeled(path, socks_port, udp_echo_ip, 7777, &payload).await;
}

fn workload_payload(iteration: usize, operation: usize, length: usize) -> Vec<u8> {
    (0..length)
        .map(|offset| (offset ^ iteration ^ operation) as u8)
        .collect()
}

fn wait_for_wireguard(service: &DockerService) {
    for _ in 0..200 {
        let output = Command::new("docker")
            .args(["exec", service.container_id(), "wg", "show", "wg0"])
            .output()
            .unwrap();
        if output.status.success() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("WireGuard reference interface did not become ready");
}

async fn assert_http_round_trip(spike_port: u16, target: &str) {
    assert_http_round_trip_labeled("WireGuard interop", spike_port, target).await;
}

async fn assert_http_round_trip_labeled(path: &'static str, spike_port: u16, target: &str) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
        .await
        .unwrap();
    stream
        .write_all(format!("CONNECT {target}:80 HTTP/1.1\r\nHost: {target}:80\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let head = read_http_head(&mut stream).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "{path}: {}",
        String::from_utf8_lossy(&head)
    );
    stream
        .write_all(
            format!("GET / HTTP/1.1\r\nHost: {ORIGIN_NAME}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut response = read_http_head(&mut stream).await;
    let content_length = response
        .split(|byte| *byte == b'\n')
        .find_map(|line| {
            let line = std::str::from_utf8(line).ok()?.trim();
            line.strip_prefix("Content-Length:")
                .or_else(|| line.strip_prefix("content-length:"))?
                .trim()
                .parse::<usize>()
                .ok()
        })
        .expect("Nginx response is missing Content-Length");
    let body_start = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap()
        + 4;
    let missing = content_length.saturating_sub(response.len() - body_start);
    if missing > 0 {
        let mut body = vec![0; missing];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut body))
            .await
            .unwrap()
            .unwrap();
        response.extend_from_slice(&body);
    }
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "{}",
        String::from_utf8_lossy(&response)
    );
}

async fn assert_proxy_failure(spike_port: u16, target: &str) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
        .await
        .unwrap();
    stream
        .write_all(format!("CONNECT {target}:80 HTTP/1.1\r\nHost: {target}:80\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let head = tokio::time::timeout(Duration::from_secs(15), read_http_head(&mut stream))
        .await
        .expect("wrong WireGuard key did not fail within the dial timeout");
    assert!(
        !head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "wrong WireGuard key unexpectedly established a tunnel"
    );
}

async fn read_http_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    loop {
        let mut byte = [0; 1];
        let read = stream.read(&mut byte).await.unwrap();
        if read == 0 {
            return head;
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return head;
        }
    }
}

async fn assert_socks_udp_dns(socks_port: u16, target: Ipv4Addr, answer: Ipv4Addr) {
    let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))
        .await
        .unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0; 2];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut response = [0; 10];
    control.read_exact(&mut response).await.unwrap();
    assert_eq!(&response[..4], &[5, 0, 0, 1]);
    let relay = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        u16::from_be_bytes([response[8], response[9]]),
    );
    let query = dns_query(0x5152, ORIGIN_NAME);
    let mut packet = vec![0, 0, 0, 1];
    packet.extend_from_slice(&target.octets());
    packet.extend_from_slice(&DNS_PORT.to_be_bytes());
    packet.extend_from_slice(&query);
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    socket.send_to(&packet, relay).await.unwrap();
    let mut received = [0; 4096];
    let (length, _) =
        tokio::time::timeout(Duration::from_secs(10), socket.recv_from(&mut received))
            .await
            .unwrap()
            .unwrap();
    assert!(length >= 10 + query.len());
    assert_eq!(&received[length - 4..length], &answer.octets());
}

async fn assert_socks_udp_round_trip(
    socks_port: u16,
    target: Ipv4Addr,
    target_port: u16,
    payload: &[u8],
) {
    assert_socks_udp_round_trip_labeled(
        "WireGuard interop",
        socks_port,
        target,
        target_port,
        payload,
    )
    .await;
}

async fn assert_socks_udp_round_trip_labeled(
    path: &'static str,
    socks_port: u16,
    target: Ipv4Addr,
    target_port: u16,
    payload: &[u8],
) {
    assert_socks_udp_round_trip_ip_labeled(
        path,
        socks_port,
        IpAddr::V4(target),
        target_port,
        payload,
    )
    .await;
}

async fn assert_socks_udp_round_trip_ip(
    socks_port: u16,
    target: IpAddr,
    target_port: u16,
    payload: &[u8],
) {
    assert_socks_udp_round_trip_ip_labeled(
        "WireGuard interop",
        socks_port,
        target,
        target_port,
        payload,
    )
    .await;
}

async fn assert_socks_udp_round_trip_ip_labeled(
    path: &'static str,
    socks_port: u16,
    target: IpAddr,
    target_port: u16,
    payload: &[u8],
) {
    let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))
        .await
        .unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0; 2];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut response = [0; 10];
    control.read_exact(&mut response).await.unwrap();
    assert_eq!(&response[..4], &[5, 0, 0, 1]);
    let relay = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        u16::from_be_bytes([response[8], response[9]]),
    );
    let mut packet = vec![0, 0, 0];
    match target {
        IpAddr::V4(address) => {
            packet.push(1);
            packet.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            packet.push(4);
            packet.extend_from_slice(&address.octets());
        }
    }
    packet.extend_from_slice(&target_port.to_be_bytes());
    let header_len = packet.len();
    packet.extend_from_slice(payload);
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    socket.send_to(&packet, relay).await.unwrap();
    let mut received = vec![0; packet.len() + 64];
    let (length, _) =
        tokio::time::timeout(Duration::from_secs(10), socket.recv_from(&mut received))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{path} UDP response timed out via SOCKS {socks_port} to {target}:{target_port} for {} bytes",
                    payload.len()
                )
            })
            .unwrap();
    assert_eq!(&received[..3], &[0, 0, 0]);
    match target {
        IpAddr::V4(address) => {
            assert_eq!(received[3], 1);
            assert_eq!(&received[4..8], &address.octets());
            assert_eq!(&received[8..10], &target_port.to_be_bytes());
        }
        IpAddr::V6(address) => {
            assert_eq!(received[3], 4);
            assert_eq!(&received[4..20], &address.octets());
            assert_eq!(&received[20..22], &target_port.to_be_bytes());
        }
    }
    assert_eq!(&received[header_len..length], payload);
}

fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut query = Vec::new();
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    query
}

fn a_response(query: &[u8], answer: Ipv4Addr) -> Vec<u8> {
    let mut response = query.to_vec();
    response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[0xc0, 0x0c]);
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&60u32.to_be_bytes());
    response.extend_from_slice(&4u16.to_be_bytes());
    response.extend_from_slice(&answer.octets());
    response
}

fn aaaa_response(query: &[u8], answer: Ipv6Addr) -> Vec<u8> {
    let mut response = query.to_vec();
    response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[0xc0, 0x0c]);
    response.extend_from_slice(&28u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&60u32.to_be_bytes());
    response.extend_from_slice(&16u16.to_be_bytes());
    response.extend_from_slice(&answer.octets());
    response
}

fn empty_dns_response(query: &[u8]) -> Vec<u8> {
    let mut response = query.to_vec();
    response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    response[6..8].fill(0);
    response
}

fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
