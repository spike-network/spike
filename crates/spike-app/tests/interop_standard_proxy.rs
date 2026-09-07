#![cfg(feature = "interop-standard-proxy")]

#[path = "support/interop.rs"]
mod interop;

use base64::Engine as _;
use interop::{DockerNetwork, DockerService, DockerServiceSpec, IpFamily, PublishedPort};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const USERNAME: &str = "spike";
const PASSWORD: &str = "interop-password";
const WRONG_PASSWORD: &str = "wrong-password";
const PKCS12_PASSWORD: &str = "interop-p12-password";
const HOST_ECHO_NAME: &str = "udp-echo.example.test";

#[derive(Clone, Copy, Debug)]
enum ProxyKind {
    Http,
    Https,
    Socks5,
    Socks5Tls,
}

impl ProxyKind {
    const ALL: [Self; 4] = [Self::Http, Self::Https, Self::Socks5, Self::Socks5Tls];

    fn profile_type(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks5 => "socks5",
            Self::Socks5Tls => "socks5-tls",
        }
    }

    fn container_port(self) -> u16 {
        match self {
            Self::Http => 8080,
            Self::Https => 8443,
            Self::Socks5 => 1080,
            Self::Socks5Tls => 1081,
        }
    }

    fn uses_tls(self) -> bool {
        matches!(self, Self::Https | Self::Socks5Tls)
    }

    fn supports_udp(self) -> bool {
        matches!(self, Self::Socks5 | Self::Socks5Tls)
    }
}

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    port: u16,
    socks_port: u16,
}

struct InboundSpike {
    child: Child,
    profile: PathBuf,
    http_port: u16,
    socks_port: u16,
    mixed_port: u16,
}

impl InboundSpike {
    async fn start() -> Self {
        let profile = write_direct_profile();
        let http_port = reserve_tcp_port();
        let socks_port = reserve_tcp_port();
        let mixed_port = reserve_tcp_port();
        let proxy_auth = format!("{USERNAME}:{PASSWORD}");
        let child = Command::new(interop::spike_binary())
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--listen",
                "127.0.0.1",
                "--http-port",
                &http_port.to_string(),
                "--socks-port",
                &socks_port.to_string(),
                "--mixed-port",
                &mixed_port.to_string(),
                "--proxy-auth",
                &proxy_auth,
                "--tcp-idle-timeout",
                &interop::tcp_idle_timeout_seconds(),
                "--no-profile-watch",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut process = Self {
            child,
            profile,
            http_port,
            socks_port,
            mixed_port,
        };
        process.wait_until_ready().await;
        process
    }

    async fn wait_until_ready(&mut self) {
        for port in [self.http_port, self.socks_port, self.mixed_port] {
            let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            for _ in 0..200 {
                if TcpStream::connect(address).await.is_ok() {
                    break;
                }
                if let Some(status) = self.child.try_wait().unwrap() {
                    panic!("Spike exited before inbound listener startup: {status}");
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                TcpStream::connect(address).await.is_ok(),
                "Spike inbound listener on {address} did not become ready"
            );
        }
    }
}

impl Drop for InboundSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

impl SpikeProcess {
    async fn start(
        kind: ProxyKind,
        server: &str,
        proxy_port: u16,
        password: &str,
        skip_cert_verify: bool,
        client_pkcs12: Option<&str>,
    ) -> Self {
        Self::start_profile(write_profile(
            kind,
            server,
            proxy_port,
            password,
            skip_cert_verify,
            client_pkcs12,
        ))
        .await
    }

    async fn start_profile(profile: PathBuf) -> Self {
        let port = reserve_tcp_port();
        let socks_port = reserve_tcp_port();
        let child = Command::new(interop::spike_binary())
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--listen",
                "127.0.0.1",
                "--http-port",
                &port.to_string(),
                "--socks-port",
                &socks_port.to_string(),
                "--tcp-idle-timeout",
                &interop::tcp_idle_timeout_seconds(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut process = Self {
            child,
            profile,
            port,
            socks_port,
        };
        process.wait_until_ready().await;
        process
    }

    async fn wait_until_ready(&mut self) {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        for _ in 0..200 {
            if TcpStream::connect(address).await.is_ok() {
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("Spike exited before listener startup: {status}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("Spike listener on {} did not become ready", self.port);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Linux; run only through the opt-in endurance runner"]
async fn system_resolver_fallback_endurance() {
    let echo = TcpEcho::start().await;
    let process = SpikeProcess::start_profile(write_system_resolver_profile()).await;
    let mut live = open_system_resolver_tunnel(
        process.port,
        echo.port,
        "system resolver live tunnel before workload",
    )
    .await;
    let concurrency = interop::soak_concurrency();
    let mut schedule = interop::SoakSchedule::start().await;

    while schedule.should_run() {
        let iteration = schedule.iteration();
        let mut operations = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let spike_port = process.port;
            let echo_port = echo.port;
            operations.spawn(async move {
                open_system_resolver_tunnel(
                    spike_port,
                    echo_port,
                    &format!("system resolver endurance {iteration}/{operation}"),
                )
                .await;
            });
        }
        while let Some(result) = operations.join_next().await {
            result.unwrap();
        }

        assert_inbound_echo(
            &mut live,
            format!("system-live-{iteration}").as_bytes(),
            "system resolver live tunnel during workload",
        )
        .await;
        schedule.complete_iteration();
        schedule.begin_measurement_if_ready().await;
    }

    assert!(schedule.iteration() > 0);
    schedule.finish().await;
    drop(live);
    drop(process);
    drop(echo);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Linux; run only through the opt-in endurance runner"]
async fn direct_udp_endurance() {
    let echo = UdpEcho::start().await;
    let process = SpikeProcess::start_profile(write_direct_profile()).await;
    let concurrency = interop::soak_concurrency();
    let mut schedule = interop::SoakSchedule::start().await;

    while schedule.should_run() {
        let iteration = schedule.iteration();
        let mut operations = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let socks_port = process.socks_port;
            let echo_port = echo.port;
            operations.spawn(async move {
                assert_udp_round_trip(
                    socks_port,
                    echo_port,
                    &format!("direct UDP endurance {iteration}/{operation}"),
                )
                .await;
            });
        }
        while let Some(result) = operations.join_next().await {
            result.unwrap();
        }
        schedule.complete_iteration();
        schedule.begin_measurement_if_ready().await;
    }

    assert!(schedule.iteration() > 0);
    schedule.finish().await;
    drop(process);
    drop(echo);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Linux; run only through the opt-in endurance runner"]
async fn explicit_proxy_inbound_endurance() {
    let tcp_echo = TcpEcho::start().await;
    let http_origin = HttpOrigin::start().await;
    let udp_echo = UdpEcho::start().await;
    let process = InboundSpike::start().await;

    let (_, unauthenticated) =
        connect_response(process.http_port, "127.0.0.1", tcp_echo.port).await;
    assert_status(
        &unauthenticated,
        407,
        ProxyKind::Http,
        "HTTP authentication rejection",
    );
    let (_, wrong_password) = connect_response_with_credentials(
        process.mixed_port,
        "127.0.0.1",
        tcp_echo.port,
        Some((USERNAME, WRONG_PASSWORD)),
    )
    .await;
    assert_status(
        &wrong_password,
        407,
        ProxyKind::Http,
        "mixed HTTP authentication rejection",
    );
    assert_socks5_auth_rejected(process.socks_port, "SOCKS5 authentication rejection").await;

    let mut live = open_authenticated_http_connect(
        process.mixed_port,
        tcp_echo.port,
        "mixed live tunnel before workload",
    )
    .await;
    assert_inbound_echo(
        &mut live,
        b"mixed-live-before",
        "mixed live tunnel before workload",
    )
    .await;

    let concurrency = interop::soak_concurrency();
    let mut schedule = interop::SoakSchedule::start().await;
    while schedule.should_run() {
        let iteration = schedule.iteration();
        let mut tcp_operations = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let http_port = process.http_port;
            let socks_port = process.socks_port;
            let mixed_port = process.mixed_port;
            let tcp_echo_port = tcp_echo.port;
            tcp_operations.spawn(async move {
                let case = format!("explicit inbound {iteration}/{operation}");
                match operation % 4 {
                    0 => assert_authenticated_http_echo(http_port, tcp_echo_port, &case).await,
                    1 => assert_socks5_tcp_round_trip(socks_port, tcp_echo_port, &case).await,
                    2 => assert_authenticated_http_echo(mixed_port, tcp_echo_port, &case).await,
                    _ => assert_socks5_tcp_round_trip(mixed_port, tcp_echo_port, &case).await,
                }
            });
        }
        while let Some(result) = tcp_operations.join_next().await {
            result.unwrap();
        }

        assert_absolute_http_round_trip(
            process.http_port,
            http_origin.port,
            "HTTP absolute-form inbound",
        )
        .await;
        assert_absolute_http_round_trip(
            process.mixed_port,
            http_origin.port,
            "mixed absolute-form inbound",
        )
        .await;

        let mut udp_operations = tokio::task::JoinSet::new();
        for operation in 0..concurrency.min(8) {
            let listener_port = if operation.is_multiple_of(2) {
                process.socks_port
            } else {
                process.mixed_port
            };
            let echo_port = udp_echo.port;
            udp_operations.spawn(async move {
                assert_udp_round_trip_with_credentials(
                    listener_port,
                    echo_port,
                    &format!("explicit inbound UDP {iteration}/{operation}"),
                    Some((USERNAME, PASSWORD)),
                )
                .await;
            });
        }
        while let Some(result) = udp_operations.join_next().await {
            result.unwrap();
        }

        assert_inbound_echo(
            &mut live,
            format!("mixed-live-{iteration}").as_bytes(),
            "mixed live tunnel during workload",
        )
        .await;
        schedule.complete_iteration();
        if schedule.begin_measurement_if_ready().await {
            drop(live);
            live = open_authenticated_http_connect(
                process.mixed_port,
                tcp_echo.port,
                "mixed live tunnel after resource baseline",
            )
            .await;
        }
    }

    assert!(schedule.iteration() > 0);
    schedule.finish().await;
    drop(live);
    drop(process);
    drop(udp_echo);
    drop(http_origin);
    drop(tcp_echo);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Linux and Docker; run only through the opt-in endurance runner"]
async fn standard_proxy_chain_endurance() {
    let network = DockerNetwork::start("standard-proxy-endurance", false).unwrap();
    let root = interop::manifest_dir();
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "standard-proxy-endurance-origin",
            interop::reference_image("nginx-smoke").unwrap(),
        )
        .network(&network)
        .network_alias("origin.test")
        .mount_read_only(
            root.join("testdata/interop/nginx-dual-stack.conf"),
            "/etc/nginx/conf.d/default.conf",
        ),
    )
    .unwrap();
    let udp_echo = DockerService::start(
        DockerServiceSpec::new(
            "standard-proxy-endurance-udp-echo",
            interop::reference_image("netshoot").unwrap(),
        )
        .network(&network)
        .network_alias(HOST_ECHO_NAME)
        .command([
            "socat",
            "UDP4-RECVFROM:7777,fork,reuseaddr",
            "EXEC:/bin/cat",
        ]),
    )
    .unwrap();
    let foundation_port = reserve_tcp_port();
    let socks_host_port = reserve_tcp_port();
    let mut proxy = DockerService::start(
        DockerServiceSpec::new(
            "standard-proxy-endurance-server",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish_host(PublishedPort::tcp(8080), "127.0.0.1", foundation_port)
        .publish(PublishedPort::tcp(8443))
        .publish_host(PublishedPort::tcp(1081), "127.0.0.1", socks_host_port)
        .publish_host(PublishedPort::udp(1081), "127.0.0.1", socks_host_port)
        .command([
            "-L",
            "http://spike:interop-password@:8080",
            "-L",
            "http+tls://spike:interop-password@:8443",
            "-L",
            "socks5+tls://spike:interop-password@:1081?notls=true&udp=true",
        ]),
    )
    .unwrap();
    for port in [8080, 8443, 1081] {
        proxy.wait_for_tcp(port, Duration::from_secs(20)).unwrap();
    }
    let process =
        SpikeProcess::start_profile(write_chain_profile(foundation_port, socks_host_port)).await;

    let (mut live, head) = connect_response(process.port, "origin.test", 80).await;
    assert_status(&head, 200, ProxyKind::Https, "three-hop idle tunnel");
    tokio::time::sleep(Duration::from_secs(interop::soak_idle_seconds())).await;
    assert_http_response(&mut live, ProxyKind::Https, "three-hop idle tunnel").await;

    let concurrency = interop::soak_concurrency();
    let restart_every = interop::soak_restart_every();
    let mut schedule = interop::SoakSchedule::start().await;
    let mut restarts = 0usize;
    while schedule.should_run() {
        let iteration = schedule.iteration();
        let mut operations = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let port = process.port;
            operations.spawn(async move {
                assert_tcp_round_trip(
                    port,
                    "origin.test",
                    80,
                    ProxyKind::Https,
                    &format!("three-hop endurance {iteration}/{operation}"),
                )
                .await;
            });
        }
        while let Some(result) = operations.join_next().await {
            result.unwrap();
        }

        let mut udp_operations = tokio::task::JoinSet::new();
        for operation in 0..concurrency.min(8) {
            let socks_port = process.socks_port;
            udp_operations.spawn(async move {
                assert_udp_round_trip(
                    socks_port,
                    7777,
                    &format!("SOCKS5-TLS endurance {iteration}/{operation}"),
                )
                .await;
            });
        }
        while let Some(result) = udp_operations.join_next().await {
            result.unwrap();
        }
        schedule.complete_iteration();

        if schedule.iteration().is_multiple_of(restart_every) && schedule.has_more_work() {
            proxy.restart().unwrap();
            for port in [8080, 8443, 1081] {
                proxy.wait_for_tcp(port, Duration::from_secs(20)).unwrap();
            }
            assert_eq!(
                proxy.host_port(PublishedPort::tcp(8080)).unwrap(),
                foundation_port,
                "reference restart changed its published port"
            );
            assert_tcp_round_trip_eventually(
                process.port,
                ProxyKind::Https,
                "three-hop restart recovery",
            )
            .await;
            restarts += 1;
        }
        schedule.begin_measurement_if_ready().await;
    }
    let iterations = schedule.iteration();
    assert!(restarts > 0 || iterations <= restart_every);
    schedule.finish().await;

    drop(process);
    let proxy_log = std::fs::read_to_string(proxy.stop().unwrap()).unwrap();
    assert!(
        proxy_log.contains("gogost/gost:3.2.6@sha256:"),
        "{proxy_log}"
    );
    let udp_echo_log = std::fs::read_to_string(udp_echo.stop().unwrap()).unwrap();
    assert!(
        udp_echo_log.contains("nicolaka/netshoot:v0.14@sha256:"),
        "{udp_echo_log}"
    );
    origin.stop().unwrap();
    network.stop().unwrap();
}

async fn assert_tcp_round_trip_eventually(spike_port: u16, kind: ProxyKind, case: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let (mut stream, head) = connect_response(spike_port, "origin.test", 80).await;
        let status = status_code(&head);
        if status == Some(200) {
            assert_http_response(&mut stream, kind, case).await;
            return;
        }
        assert_eq!(
            status,
            Some(502),
            "{kind:?} {case}: {}",
            String::from_utf8_lossy(&head)
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "{kind:?} {case} did not recover"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

struct MtlsFixture {
    directory: PathBuf,
    ca_certificate: PathBuf,
    server_certificate: PathBuf,
    server_key: PathBuf,
    client_pkcs12: String,
}

impl MtlsFixture {
    fn generate() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "spike-interop-mtls-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();

        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();

        let server_key_pair = KeyPair::generate().unwrap();
        let mut server_params =
            CertificateParams::new(vec!["mtls-proxy.example.test".into()]).unwrap();
        server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_certificate = server_params.signed_by(&server_key_pair, &ca).unwrap();

        let client_key_pair = KeyPair::generate().unwrap();
        let mut client_params =
            CertificateParams::new(vec!["spike-client.example.test".into()]).unwrap();
        client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let client_certificate = client_params.signed_by(&client_key_pair, &ca).unwrap();

        let ca_certificate_path = directory.join("ca.pem");
        let server_certificate_path = directory.join("server.pem");
        let server_key_path = directory.join("server-key.pem");
        std::fs::write(&ca_certificate_path, ca.pem()).unwrap();
        std::fs::write(&server_certificate_path, server_certificate.pem()).unwrap();
        std::fs::write(&server_key_path, server_key_pair.serialize_pem()).unwrap();

        let private_key =
            p12_keystore::PrivateKey::from_der(&client_key_pair.serialize_der()).unwrap();
        let client_certificate =
            p12_keystore::Certificate::from_der(client_certificate.der()).unwrap();
        let ca_certificate = p12_keystore::Certificate::from_der(ca.der()).unwrap();
        let keychain = p12_keystore::PrivateKeyChain::new(
            "spike-client",
            private_key,
            [client_certificate, ca_certificate],
        );
        let mut keystore = p12_keystore::KeyStore::new();
        keystore.add_entry(
            "spike-client",
            p12_keystore::KeyStoreEntry::PrivateKeyChain(keychain),
        );
        let client_pkcs12 = base64::engine::general_purpose::STANDARD
            .encode(keystore.writer(PKCS12_PASSWORD).write().unwrap());

        Self {
            directory,
            ca_certificate: ca_certificate_path,
            server_certificate: server_certificate_path,
            server_key: server_key_path,
            client_pkcs12,
        }
    }
}

impl Drop for MtlsFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

impl Drop for SpikeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

struct UdpEcho {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

struct TcpEcho {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl TcpEcho {
    async fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut clients = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else {
                            break;
                        };
                        clients.spawn(async move {
                            let mut buffer = [0u8; 16 * 1024];
                            loop {
                                let read = stream.read(&mut buffer).await?;
                                if read == 0 {
                                    break;
                                }
                                stream.write_all(&buffer[..read]).await?;
                            }
                            std::io::Result::Ok(())
                        });
                    }
                    Some(result) = clients.join_next(), if !clients.is_empty() => {
                        result.unwrap().unwrap();
                    }
                }
            }
        });
        Self { port, task }
    }
}

impl Drop for TcpEcho {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct HttpOrigin {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl HttpOrigin {
    async fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut clients = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else {
                            break;
                        };
                        clients.spawn(async move {
                            let head = read_http_head(&mut stream).await;
                            let request = String::from_utf8_lossy(&head);
                            let valid = request.starts_with("GET /inbound HTTP/1.1\r\n")
                                && !request.to_ascii_lowercase().contains("proxy-authorization:");
                            if valid {
                                stream
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\ninbound-ok\n",
                                    )
                                    .await?;
                            } else {
                                stream
                                    .write_all(
                                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
                                    )
                                    .await?;
                            }
                            std::io::Result::Ok(())
                        });
                    }
                    Some(result) = clients.join_next(), if !clients.is_empty() => {
                        result.unwrap().unwrap();
                    }
                }
            }
        });
        Self { port, task }
    }
}

impl Drop for HttpOrigin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl UdpEcho {
    async fn start() -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, interop::host_udp_bind_port()))
            .await
            .unwrap();
        let port = socket.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; 65_535];
            while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
                if socket.send_to(&buffer[..length], peer).await.is_err() {
                    break;
                }
            }
        });
        Self { port, task }
    }
}

impl Drop for UdpEcho {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated standard-proxy interop job"]
async fn http_and_socks5_reference_servers_interoperate() {
    let network = DockerNetwork::start("standard-proxy", true).unwrap();
    let udp_echo = UdpEcho::start().await;
    let mtls = MtlsFixture::generate();
    let nginx_config = interop::manifest_dir().join("testdata/interop/nginx-dual-stack.conf");
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "standard-origin",
            interop::reference_image("nginx-smoke").unwrap(),
        )
        .network(&network)
        .network_alias("origin.test")
        .mount_read_only(nginx_config, "/etc/nginx/conf.d/default.conf"),
    )
    .unwrap();
    let origin_ipv4 = origin.network_address(&network, IpFamily::Ipv4).unwrap();
    let origin_ipv6 = origin.network_address(&network, IpFamily::Ipv6).unwrap();

    let proxy = DockerService::start(
        DockerServiceSpec::new(
            "standard-proxy",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .extra_host(HOST_ECHO_NAME, network.host_gateway().unwrap())
        .publish(PublishedPort::tcp(8080))
        .publish(PublishedPort::tcp(8443))
        .publish(PublishedPort::tcp(1080))
        .publish(PublishedPort::tcp(1081))
        .publish(PublishedPort::tcp(8444))
        .mount_read_only(&mtls.ca_certificate, "/certs/ca.pem")
        .mount_read_only(&mtls.server_certificate, "/certs/server.pem")
        .mount_read_only(&mtls.server_key, "/certs/server-key.pem")
        .command([
            "-L",
            "http://spike:interop-password@:8080",
            "-L",
            "http+tls://spike:interop-password@:8443",
            "-L",
            "socks5://spike:interop-password@:1080?notls=true&udp=true&udpBufferSize=65535",
            "-L",
            "socks5+tls://spike:interop-password@:1081?notls=true&udp=true&udpBufferSize=65535",
            "-L",
            "http+tls://:8444?certFile=/certs/server.pem&keyFile=/certs/server-key.pem&caFile=/certs/ca.pem",
        ]),
    )
    .unwrap();
    for kind in ProxyKind::ALL {
        proxy
            .wait_for_tcp(kind.container_port(), Duration::from_secs(20))
            .unwrap();
    }

    let targets = [
        ("domain", "origin.test".to_string()),
        ("IPv4", expect_family(origin_ipv4, IpFamily::Ipv4)),
        ("IPv6", expect_family(origin_ipv6, IpFamily::Ipv6)),
    ];
    for kind in ProxyKind::ALL {
        let (proxy_host, proxy_port) = if kind.supports_udp() {
            (
                expect_family(
                    proxy.network_address(&network, IpFamily::Ipv4).unwrap(),
                    IpFamily::Ipv4,
                ),
                kind.container_port(),
            )
        } else {
            (
                "127.0.0.1".to_string(),
                proxy
                    .host_port(PublishedPort::tcp(kind.container_port()))
                    .unwrap(),
            )
        };
        let spike = SpikeProcess::start(kind, &proxy_host, proxy_port, PASSWORD, true, None).await;
        for (label, target) in &targets {
            assert_tcp_round_trip(spike.port, target, 80, kind, label).await;
        }
        if kind.supports_udp() {
            assert_udp_round_trip(spike.socks_port, udp_echo.port, kind.profile_type()).await;
        }
        assert_connect_status(spike.port, "origin.test", 1, 502, kind, "closed target").await;
        drop(spike);

        let wrong_auth =
            SpikeProcess::start(kind, &proxy_host, proxy_port, WRONG_PASSWORD, true, None).await;
        assert_connect_status(wrong_auth.port, "origin.test", 80, 502, kind, "wrong auth").await;
        drop(wrong_auth);

        if kind.uses_tls() {
            let verified =
                SpikeProcess::start(kind, &proxy_host, proxy_port, PASSWORD, false, None).await;
            assert_connect_status(
                verified.port,
                "origin.test",
                80,
                502,
                kind,
                "untrusted certificate",
            )
            .await;
        }
    }

    proxy.wait_for_tcp(8444, Duration::from_secs(20)).unwrap();
    let mtls_port = proxy.host_port(PublishedPort::tcp(8444)).unwrap();
    let with_certificate = SpikeProcess::start(
        ProxyKind::Https,
        "127.0.0.1",
        mtls_port,
        PASSWORD,
        true,
        Some(&mtls.client_pkcs12),
    )
    .await;
    assert_tcp_round_trip(
        with_certificate.port,
        "origin.test",
        80,
        ProxyKind::Https,
        "PKCS#12 client certificate",
    )
    .await;
    drop(with_certificate);

    let without_certificate = SpikeProcess::start(
        ProxyKind::Https,
        "127.0.0.1",
        mtls_port,
        PASSWORD,
        true,
        None,
    )
    .await;
    assert_connect_status(
        without_certificate.port,
        "origin.test",
        80,
        502,
        ProxyKind::Https,
        "missing client certificate",
    )
    .await;

    let proxy_log = proxy.stop().unwrap();
    let proxy_log = std::fs::read_to_string(proxy_log).unwrap();
    assert!(
        proxy_log.contains("gogost/gost:3.2.6@sha256:"),
        "{proxy_log}"
    );
    let origin_log = origin.stop().unwrap();
    let origin_log = std::fs::read_to_string(origin_log).unwrap();
    assert!(origin_log.contains("GET / HTTP/1.1"), "{origin_log}");
    network.stop().unwrap();
}

fn expect_family(address: IpAddr, family: IpFamily) -> String {
    assert!(
        matches!(
            (address, family),
            (IpAddr::V4(_), IpFamily::Ipv4) | (IpAddr::V6(_), IpFamily::Ipv6)
        ),
        "unexpected target address {address}"
    );
    address.to_string()
}

fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_profile(
    kind: ProxyKind,
    server: &str,
    proxy_port: u16,
    password: &str,
    skip_cert_verify: bool,
    client_pkcs12: Option<&str>,
) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-standard-{}-{}-{}.conf",
        kind.profile_type(),
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let tls_options = if kind.uses_tls() {
        let client_cert = if client_pkcs12.is_some() {
            ", client-cert=Interop Client"
        } else {
            ""
        };
        format!(", sni=localhost, skip-cert-verify={skip_cert_verify}{client_cert}")
    } else {
        String::new()
    };
    let udp_option = if kind.supports_udp() {
        ", udp-relay=true"
    } else {
        ""
    };
    let keystore = client_pkcs12.map_or_else(String::new, |encoded| {
        format!(
            "[Keystore]\nInterop Client = type=p12, base64={encoded}, password={PKCS12_PASSWORD}\n"
        )
    });
    std::fs::write(
        &path,
        format!(
            "[General]\n\
             loglevel = error\n\
             ipv6 = true\n\
             [Proxy]\n\
             Reference = {}, {server}, {proxy_port}, {USERNAME}, {password}{tls_options}{udp_option}\n\
             [Rule]\n\
             FINAL,Reference\n\
             {keystore}",
            kind.profile_type()
        ),
    )
    .unwrap();
    path
}

fn write_chain_profile(foundation_port: u16, socks_host_port: u16) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-standard-chain-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(
        &path,
        format!(
            "[General]\n\
             loglevel = error\n\
             [Proxy]\n\
             Foundation = http, 127.0.0.1, {foundation_port}, {USERNAME}, {PASSWORD}\n\
             Middle = socks5-tls, 127.0.0.1, 1081, {USERNAME}, {PASSWORD}, sni=localhost, skip-cert-verify=true, underlying-proxy=Foundation\n\
             Exit = https, 127.0.0.1, 8443, {USERNAME}, {PASSWORD}, sni=localhost, skip-cert-verify=true, underlying-proxy=Middle\n\
             UdpReference = socks5-tls, 127.0.0.1, {socks_host_port}, {USERNAME}, {PASSWORD}, sni=localhost, skip-cert-verify=true, udp-relay=true\n\
             [Rule]\n\
             PROTOCOL,UDP,UdpReference\n\
             FINAL,Exit\n"
        ),
    )
    .unwrap();
    path
}

fn write_direct_profile() -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-direct-udp-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(
        &path,
        format!(
            "[General]\n\
             loglevel = error\n\
             [Host]\n\
             {HOST_ECHO_NAME} = 127.0.0.1\n\
             [Rule]\n\
             FINAL,DIRECT\n"
        ),
    )
    .unwrap();
    path
}

fn write_system_resolver_profile() -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-system-resolver-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(
        &path,
        "[General]\n\
         loglevel = error\n\
         dns-server = system\n\
         read-etc-hosts = false\n\
         [Rule]\n\
         FINAL,DIRECT\n",
    )
    .unwrap();
    path
}

async fn open_system_resolver_tunnel(spike_port: u16, target_port: u16, case: &str) -> TcpStream {
    let (mut stream, head) = connect_response(spike_port, "localhost", target_port).await;
    assert_status(&head, 200, ProxyKind::Http, case);
    assert_inbound_echo(&mut stream, case.as_bytes(), case).await;
    stream
}

async fn assert_tcp_round_trip(
    spike_port: u16,
    target: &str,
    target_port: u16,
    kind: ProxyKind,
    target_label: &str,
) {
    let (mut stream, head) = connect_response(spike_port, target, target_port).await;
    assert_status(&head, 200, kind, target_label);
    assert_http_response(&mut stream, kind, target_label).await;
}

async fn assert_http_response(stream: &mut TcpStream, kind: ProxyKind, target_label: &str) {
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .expect("origin response timed out")
        .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK\r\n")
            && response
                .windows(b"spike-interop\n".len())
                .any(|window| { window == b"spike-interop\n" }),
        "{kind:?} {target_label} relay failed: {}",
        String::from_utf8_lossy(&response)
    );
}

async fn assert_connect_status(
    spike_port: u16,
    target: &str,
    target_port: u16,
    expected: u16,
    kind: ProxyKind,
    case: &str,
) {
    let (_, head) = connect_response(spike_port, target, target_port).await;
    assert_status(&head, expected, kind, case);
}

async fn connect_response(spike_port: u16, target: &str, target_port: u16) -> (TcpStream, Vec<u8>) {
    connect_response_with_credentials(spike_port, target, target_port, None).await
}

async fn connect_response_with_credentials(
    spike_port: u16,
    target: &str,
    target_port: u16,
    credentials: Option<(&str, &str)>,
) -> (TcpStream, Vec<u8>) {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, spike_port));
    let mut stream = TcpStream::connect(address).await.unwrap();
    let authority = if target.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{target}]:{target_port}")
    } else {
        format!("{target}:{target_port}")
    };
    let authorization = credentials.map_or_else(String::new, |(username, password)| {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        format!("Proxy-Authorization: Basic {encoded}\r\n")
    });
    stream
        .write_all(
            format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{authorization}\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();

    let mut head = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let mut chunk = [0u8; 1024];
            let read = stream.read(&mut chunk).await.unwrap();
            assert!(read > 0, "Spike closed before an HTTP response");
            head.extend_from_slice(&chunk[..read]);
            if head.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
            assert!(head.len() <= 16 * 1024, "Spike response head is too large");
        }
    })
    .await
    .expect("Spike CONNECT response timed out");
    (stream, head)
}

async fn assert_udp_round_trip(spike_port: u16, echo_port: u16, case: &str) {
    assert_udp_round_trip_with_credentials(spike_port, echo_port, case, None).await;
}

async fn assert_udp_round_trip_with_credentials(
    spike_port: u16,
    echo_port: u16,
    case: &str,
    credentials: Option<(&str, &str)>,
) {
    let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
        .await
        .unwrap();
    authenticate_socks5(&mut control, credentials, case).await;

    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client_port = client.local_addr().unwrap().port();
    let mut associate = vec![0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1];
    associate.extend_from_slice(&client_port.to_be_bytes());
    control.write_all(&associate).await.unwrap();
    let relay_port = read_socks5_reply_port(&mut control, case).await;

    let payload = format!("spike-udp-{case}").into_bytes();
    let mut packet = vec![0x00, 0x00, 0x00, 0x03, HOST_ECHO_NAME.len() as u8];
    packet.extend_from_slice(HOST_ECHO_NAME.as_bytes());
    packet.extend_from_slice(&echo_port.to_be_bytes());
    packet.extend_from_slice(&payload);
    client
        .send_to(&packet, (Ipv4Addr::LOCALHOST, relay_port))
        .await
        .unwrap();

    let mut response = vec![0u8; 65_535];
    let length = tokio::time::timeout(Duration::from_secs(10), client.recv(&mut response))
        .await
        .unwrap_or_else(|_| panic!("{case}: UDP response timed out"))
        .unwrap();
    response.truncate(length);
    assert_eq!(
        socks5_udp_payload(&response),
        payload,
        "{case}: UDP payload"
    );
}

async fn open_authenticated_http_connect(spike_port: u16, echo_port: u16, case: &str) -> TcpStream {
    let (stream, head) = connect_response_with_credentials(
        spike_port,
        "127.0.0.1",
        echo_port,
        Some((USERNAME, PASSWORD)),
    )
    .await;
    assert_status(&head, 200, ProxyKind::Http, case);
    stream
}

async fn assert_authenticated_http_echo(spike_port: u16, echo_port: u16, case: &str) {
    let mut stream = open_authenticated_http_connect(spike_port, echo_port, case).await;
    assert_inbound_echo(&mut stream, case.as_bytes(), case).await;
}

async fn assert_inbound_echo(stream: &mut TcpStream, payload: &[u8], case: &str) {
    stream
        .write_all(payload)
        .await
        .unwrap_or_else(|error| panic!("{case}: write failed: {error}"));
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut echoed))
        .await
        .unwrap_or_else(|_| panic!("{case}: echo timed out"))
        .unwrap_or_else(|error| panic!("{case}: echo read failed: {error}"));
    assert_eq!(echoed, payload, "{case}");
}

async fn assert_absolute_http_round_trip(spike_port: u16, origin_port: u16, case: &str) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
        .await
        .unwrap();
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(format!("{USERNAME}:{PASSWORD}"));
    stream
        .write_all(
            format!(
                "GET http://127.0.0.1:{origin_port}/inbound HTTP/1.1\r\n\
                 Host: 127.0.0.1:{origin_port}\r\n\
                 Proxy-Authorization: Basic {encoded}\r\n\
                 Connection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
        .await
        .unwrap_or_else(|_| panic!("{case}: response timed out"))
        .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK\r\n") && response.ends_with(b"inbound-ok\n"),
        "{case}: {}",
        String::from_utf8_lossy(&response)
    );
}

async fn assert_socks5_tcp_round_trip(spike_port: u16, echo_port: u16, case: &str) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
        .await
        .unwrap();
    authenticate_socks5(&mut stream, Some((USERNAME, PASSWORD)), case).await;
    let target = b"127.0.0.1";
    let mut request = vec![0x05, 0x01, 0x00, 0x03, target.len() as u8];
    request.extend_from_slice(target);
    request.extend_from_slice(&echo_port.to_be_bytes());
    stream.write_all(&request).await.unwrap();
    read_socks5_reply(&mut stream, case).await;
    assert_inbound_echo(&mut stream, case.as_bytes(), case).await;
}

async fn authenticate_socks5(
    control: &mut TcpStream,
    credentials: Option<(&str, &str)>,
    case: &str,
) {
    let method = if credentials.is_some() { 0x02 } else { 0x00 };
    control.write_all(&[0x05, 0x01, method]).await.unwrap();
    let mut greeting = [0u8; 2];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [0x05, method], "{case}: SOCKS5 greeting");
    if let Some((username, password)) = credentials {
        let mut authentication = vec![0x01, username.len() as u8];
        authentication.extend_from_slice(username.as_bytes());
        authentication.push(password.len() as u8);
        authentication.extend_from_slice(password.as_bytes());
        control.write_all(&authentication).await.unwrap();
        let mut response = [0u8; 2];
        control.read_exact(&mut response).await.unwrap();
        assert_eq!(response, [0x01, 0x00], "{case}: SOCKS5 authentication");
    }
}

async fn assert_socks5_auth_rejected(spike_port: u16, case: &str) {
    let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
        .await
        .unwrap();
    control.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut greeting = [0u8; 2];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [0x05, 0x02], "{case}: SOCKS5 greeting");
    let mut authentication = vec![0x01, USERNAME.len() as u8];
    authentication.extend_from_slice(USERNAME.as_bytes());
    authentication.push(WRONG_PASSWORD.len() as u8);
    authentication.extend_from_slice(WRONG_PASSWORD.as_bytes());
    control.write_all(&authentication).await.unwrap();
    let mut response = [0u8; 2];
    control.read_exact(&mut response).await.unwrap();
    assert_eq!(response[0], 0x01, "{case}: SOCKS5 auth version");
    assert_ne!(response[1], 0x00, "{case}: wrong password was accepted");
}

async fn read_socks5_reply(control: &mut TcpStream, case: &str) {
    let mut head = [0u8; 4];
    control.read_exact(&mut head).await.unwrap();
    assert_eq!(head[..3], [0x05, 0x00, 0x00], "{case}: SOCKS5 CONNECT");
    let remaining = match head[3] {
        0x01 => 6,
        0x04 => 18,
        0x03 => {
            let mut length = [0u8; 1];
            control.read_exact(&mut length).await.unwrap();
            length[0] as usize + 2
        }
        address_type => panic!("{case}: unexpected SOCKS5 address type {address_type}"),
    };
    let mut address_and_port = vec![0u8; remaining];
    control.read_exact(&mut address_and_port).await.unwrap();
}

async fn read_http_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    loop {
        assert!(head.len() <= 16 * 1024, "HTTP request head is too large");
        let mut byte = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut byte))
            .await
            .expect("HTTP request head timed out")
            .unwrap();
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return head;
        }
    }
}

async fn read_socks5_reply_port(control: &mut TcpStream, case: &str) -> u16 {
    let mut head = [0u8; 4];
    control.read_exact(&mut head).await.unwrap();
    assert_eq!(head[..3], [0x05, 0x00, 0x00], "{case}: UDP ASSOCIATE");
    match head[3] {
        0x01 => {
            let mut address_and_port = [0u8; 6];
            control.read_exact(&mut address_and_port).await.unwrap();
            u16::from_be_bytes([address_and_port[4], address_and_port[5]])
        }
        0x04 => {
            let mut address_and_port = [0u8; 18];
            control.read_exact(&mut address_and_port).await.unwrap();
            u16::from_be_bytes([address_and_port[16], address_and_port[17]])
        }
        address_type => panic!("{case}: unexpected UDP ASSOCIATE address type {address_type}"),
    }
}

fn socks5_udp_payload(packet: &[u8]) -> Vec<u8> {
    assert!(packet.len() >= 4 && packet[..3] == [0x00, 0x00, 0x00]);
    let address_length = match packet[3] {
        0x01 => 4,
        0x03 => 1 + packet.get(4).copied().unwrap_or_default() as usize,
        0x04 => 16,
        address_type => panic!("unexpected SOCKS5 UDP address type {address_type}"),
    };
    let payload_offset = 4 + address_length + 2;
    assert!(packet.len() >= payload_offset);
    packet[payload_offset..].to_vec()
}

fn assert_status(head: &[u8], expected: u16, kind: ProxyKind, case: &str) {
    let status = status_code(head);
    let head = String::from_utf8_lossy(head);
    assert_eq!(status, Some(expected), "{kind:?} {case}: {head}");
}

fn status_code(head: &[u8]) -> Option<u16> {
    let head = String::from_utf8_lossy(head);
    head.lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse::<u16>().ok())
}
