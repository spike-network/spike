#![cfg(feature = "interop-dns")]

#[path = "support/interop.rs"]
mod interop;

use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const DOQ_PORT: u16 = 8853;
const DOH3_PORT: u16 = 8443;
const DOH_PORT: u16 = 8444;
const DOT_PORT: u16 = 8854;
const TCP_PORT: u16 = 5353;
const ANSWER_NAME: &str = "encrypted-dns-answer.example.test";
const ANSWER_ADDRESS: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 77);

#[derive(Clone, Copy)]
enum DedicatedDnsTransport {
    PlainUdp,
    PlainTcp,
    Doh,
    Doh3,
    Dot,
    Doq,
}

impl DedicatedDnsTransport {
    fn label(self) -> &'static str {
        match self {
            Self::PlainUdp => "udp",
            Self::PlainTcp => "tcp",
            Self::Doh => "doh",
            Self::Doh3 => "doh3",
            Self::Dot => "dot",
            Self::Doq => "doq",
        }
    }

    fn port(self) -> u16 {
        match self {
            Self::PlainUdp | Self::PlainTcp => TCP_PORT,
            Self::Doh => DOH_PORT,
            Self::Doh3 => DOH3_PORT,
            Self::Dot => DOT_PORT,
            Self::Doq => DOQ_PORT,
        }
    }

    fn endpoint(self, host_port: u16) -> String {
        match self {
            Self::PlainUdp => format!("127.0.0.1:{host_port}"),
            Self::PlainTcp => format!("tcp://127.0.0.1:{host_port}"),
            Self::Doh => format!("https://127.0.0.1:{host_port}/dns-query"),
            Self::Doh3 => format!("h3://127.0.0.1:{host_port}/dns-query"),
            Self::Dot => format!("tls://127.0.0.1:{host_port}"),
            Self::Doq => format!("quic://127.0.0.1:{host_port}"),
        }
    }

    fn server_command(self, origin_port: u16) -> Vec<String> {
        let mut command = vec!["-l".into(), "0.0.0.0".into()];
        command.extend([
            match self {
                Self::PlainUdp | Self::PlainTcp => "-p".into(),
                Self::Doh | Self::Doh3 => "--https-port".into(),
                Self::Dot => "--tls-port".into(),
                Self::Doq => "--quic-port".into(),
            },
            self.port().to_string(),
        ]);
        if matches!(self, Self::Doh3) {
            command.push("--http3".into());
        }
        if !matches!(self, Self::PlainUdp | Self::PlainTcp) {
            command.extend([
                "--tls-crt".into(),
                "/config/server.crt".into(),
                "--tls-key".into(),
                "/config/server.key".into(),
                "-p".into(),
                "0".into(),
            ]);
        }
        command.extend(["-u".into(), format!("origin.example.test:{origin_port}")]);
        command
    }

    fn published_port(self) -> PublishedPort {
        match self {
            Self::PlainTcp | Self::Doh | Self::Dot => PublishedPort::tcp(self.port()),
            Self::PlainUdp | Self::Doh3 | Self::Doq => PublishedPort::udp(self.port()),
        }
    }

    fn profile_setting(self, endpoint: &str) -> String {
        match self {
            Self::PlainUdp | Self::PlainTcp => format!("dns-server = {endpoint}"),
            Self::Doh | Self::Doh3 | Self::Dot | Self::Doq => {
                format!("encrypted-dns-server = {endpoint}")
            }
        }
    }
}

struct TestFiles {
    directory: PathBuf,
    certificate: PathBuf,
    key: PathBuf,
    profile: PathBuf,
    state_directory: PathBuf,
    runtime_directory: PathBuf,
}

impl TestFiles {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "spike-interop-encrypted-dns-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let certificate = directory.join("server.crt");
        let key = directory.join("server.key");
        let profile = directory.join("spike.conf");
        let state_directory = directory.join("state");
        let runtime_directory = directory.join("run");
        std::fs::create_dir(&state_directory).unwrap();
        std::fs::create_dir(&runtime_directory).unwrap();
        let certified =
            rcgen::generate_simple_self_signed(vec!["encrypted-dns-reference.example.test".into()])
                .unwrap();
        std::fs::write(&certificate, certified.cert.pem()).unwrap();
        std::fs::write(&key, certified.signing_key.serialize_pem()).unwrap();
        Self {
            directory,
            certificate,
            key,
            profile,
            state_directory,
            runtime_directory,
        }
    }

    fn write_profile(
        &self,
        transport: DedicatedDnsTransport,
        endpoint: &str,
        dns_port: u16,
        always_real_ip: &str,
    ) {
        std::fs::write(
            &self.profile,
            format!(
                "[General]\n\
                 loglevel = info\n\
                 mixed-port = 0\n\
                 hijack-dns = 127.0.0.1:{dns_port}\n\
                 {}\n\
                 encrypted-dns-skip-cert-verification = true\n\
                 read-etc-hosts = false\n\
                 always-real-ip = {always_real_ip}\n\
                 [Rule]\n\
                 FINAL,DIRECT\n",
                transport.profile_setting(endpoint),
            ),
        )
        .unwrap();
    }

    fn write_hijack_profile(&self, dns_address: SocketAddr, upstream: SocketAddr) {
        std::fs::write(
            &self.profile,
            format!(
                "[General]\n\
                 loglevel = info\n\
                 mixed-port = 0\n\
                 ipv6 = true\n\
                 hijack-dns = {dns_address}\n\
                 dns-server = {upstream}\n\
                 read-etc-hosts = false\n\
                 always-real-ip = *.real.example.test\n\
                 [Rule]\n\
                 FINAL,DIRECT\n"
            ),
        )
        .unwrap();
    }
}

impl Drop for TestFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

struct SpikeProcess {
    child: Child,
}

impl SpikeProcess {
    async fn start(files: &TestFiles, dns_address: SocketAddr) -> Self {
        let child = Command::new(interop::spike_binary())
            .args(["run", "--file"])
            .arg(&files.profile)
            .arg("--state-dir")
            .arg(&files.state_directory)
            .arg("--runtime-dir")
            .arg(&files.runtime_directory)
            .arg("--no-profile-watch")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut process = Self { child };
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(dns_address).await.is_ok() {
                return process;
            }
            if let Some(status) = process.child.try_wait().unwrap() {
                panic!("Spike exited before dedicated-DNS listener startup: {status}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("Spike dedicated-DNS listener did not start");
    }
}

impl Drop for SpikeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated DNS interop job"]
async fn doq_reference_server_interoperates() {
    reference_server_interoperates(DedicatedDnsTransport::Doq).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated DNS interop job"]
async fn dot_reference_server_interoperates() {
    reference_server_interoperates(DedicatedDnsTransport::Dot).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated DNS interop job"]
async fn doh3_reference_server_interoperates() {
    reference_server_interoperates(DedicatedDnsTransport::Doh3).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated DNS interop job"]
async fn doh_reference_server_interoperates() {
    reference_server_interoperates(DedicatedDnsTransport::Doh).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated DNS interop job"]
async fn dns_over_udp_reference_server_interoperates() {
    reference_server_interoperates(DedicatedDnsTransport::PlainUdp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated DNS interop job"]
async fn dns_over_tcp_reference_server_interoperates() {
    reference_server_interoperates(DedicatedDnsTransport::PlainTcp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker; run only through the opt-in endurance runner"]
async fn dns_over_udp_reference_server_endurance() {
    reference_server_endures(DedicatedDnsTransport::PlainUdp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker; run only through the opt-in endurance runner"]
async fn dns_over_tcp_reference_server_endurance() {
    reference_server_endures(DedicatedDnsTransport::PlainTcp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Linux; run only through the opt-in endurance runner"]
async fn dns_hijack_listener_endurance() {
    let origin = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin_address = origin.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let mut packet = [0u8; 4096];
        loop {
            let Ok((length, peer)) = origin.recv_from(&mut packet).await else {
                return;
            };
            let response = a_response(&packet[..length], ANSWER_ADDRESS);
            if origin.send_to(&response, peer).await.is_err() {
                return;
            }
        }
    });

    let ipv4_address = SocketAddr::from((Ipv4Addr::LOCALHOST, reserve_dns_port()));
    let ipv6_address = SocketAddr::from((Ipv6Addr::LOCALHOST, reserve_ipv6_dns_port()));
    let ipv4_files = TestFiles::new();
    let ipv6_files = TestFiles::new();
    ipv4_files.write_hijack_profile(ipv4_address, origin_address);
    ipv6_files.write_hijack_profile(ipv6_address, origin_address);
    let ipv4_spike = SpikeProcess::start(&ipv4_files, ipv4_address).await;
    let ipv6_spike = SpikeProcess::start(&ipv6_files, ipv6_address).await;
    let mut persistent_ipv4 = TcpStream::connect(ipv4_address).await.unwrap();
    let mut persistent_ipv6 = TcpStream::connect(ipv6_address).await.unwrap();

    let concurrency = interop::soak_concurrency();
    let mut schedule = interop::SoakSchedule::start().await;
    while schedule.should_run() {
        let iteration = schedule.iteration();
        let mut operations = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let slot = (iteration % 512) * concurrency + operation;
            operations.spawn(async move {
                assert_hijack_listener_operation(
                    ipv4_address,
                    ipv6_address,
                    iteration,
                    operation,
                    slot,
                )
                .await;
            });
        }
        while let Some(result) = operations.join_next().await {
            result.unwrap();
        }

        let persistent_real = format!("persistent-{iteration}.real.example.test");
        assert_real_dns_answer(
            dns_tcp_exchange_on_stream(
                &mut persistent_ipv4,
                &query_with_type_and_id(&persistent_real, u16::MAX - 1, 1),
                "persistent IPv4 DNS TCP",
            )
            .await,
            "persistent IPv4 DNS TCP",
        );
        let persistent_fake = format!("persistent-{}.fake-v6.example.test", iteration % 512);
        assert_fake_ipv6_answer(
            &dns_tcp_exchange_on_stream(
                &mut persistent_ipv6,
                &query_with_type_and_id(&persistent_fake, u16::MAX, 28),
                "persistent IPv6 DNS TCP",
            )
            .await,
            "persistent IPv6 DNS TCP",
        );

        schedule.complete_iteration();
        if schedule.begin_measurement_if_ready().await {
            persistent_ipv4 = TcpStream::connect(ipv4_address).await.unwrap();
            persistent_ipv6 = TcpStream::connect(ipv6_address).await.unwrap();
        }
    }

    let persisted_name = "fake-v4-0.example.test";
    let persisted_before = assert_fake_ipv4_answer(
        &dns_udp_exchange(
            ipv4_address,
            &query_with_type_and_id(persisted_name, 0x7000, 1),
            "fake IPv4 before restart",
        )
        .await,
        "fake IPv4 before restart",
    );
    schedule.finish().await;
    drop(persistent_ipv4);
    drop(persistent_ipv6);
    drop(ipv4_spike);
    drop(ipv6_spike);

    let restarted_ipv4 = SpikeProcess::start(&ipv4_files, ipv4_address).await;
    let persisted_after = assert_fake_ipv4_answer(
        &dns_udp_exchange(
            ipv4_address,
            &query_with_type_and_id(persisted_name, 0x7001, 1),
            "fake IPv4 after restart",
        )
        .await,
        "fake IPv4 after restart",
    );
    assert_eq!(persisted_after, persisted_before);
    drop(restarted_ipv4);
    origin_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker; run only through the opt-in endurance runner"]
async fn doh_reference_server_endurance() {
    reference_server_endures(DedicatedDnsTransport::Doh).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker; run only through the opt-in endurance runner"]
async fn dot_reference_server_endurance() {
    reference_server_endures(DedicatedDnsTransport::Dot).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker; run only through the opt-in endurance runner"]
async fn doq_reference_server_endurance() {
    reference_server_endures(DedicatedDnsTransport::Doq).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker; run only through the opt-in endurance runner"]
async fn doh3_reference_server_endurance() {
    reference_server_endures(DedicatedDnsTransport::Doh3).await;
}

async fn reference_server_interoperates(transport: DedicatedDnsTransport) {
    let origin = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, interop::host_udp_bind_port()))
        .await
        .unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let origin_task = tokio::spawn(async move {
        let mut packet = [0u8; 4096];
        let (length, peer) = origin.recv_from(&mut packet).await.unwrap();
        let response = a_response(&packet[..length], ANSWER_ADDRESS);
        origin.send_to(&response, peer).await.unwrap();
    });

    let dns_port = reserve_dns_port();
    let files = TestFiles::new();
    let service = DockerService::start(
        DockerServiceSpec::new(
            format!("{}-reference", transport.label()),
            interop::reference_image("dnsproxy").unwrap(),
        )
        .publish(transport.published_port())
        .extra_host("origin.example.test", "host-gateway")
        .mount_read_only(&files.certificate, "/config/server.crt")
        .mount_read_only(&files.key, "/config/server.key")
        .command(transport.server_command(origin_port)),
    )
    .unwrap();
    let endpoint_address = match transport {
        DedicatedDnsTransport::PlainTcp
        | DedicatedDnsTransport::Doh
        | DedicatedDnsTransport::Dot => service
            .wait_for_tcp(transport.port(), Duration::from_secs(30))
            .unwrap(),
        DedicatedDnsTransport::PlainUdp
        | DedicatedDnsTransport::Doh3
        | DedicatedDnsTransport::Doq => service
            .wait_for_udp(transport.port(), Duration::from_secs(30))
            .unwrap(),
    };

    files.write_profile(
        transport,
        &transport.endpoint(endpoint_address.port()),
        dns_port,
        ANSWER_NAME,
    );
    let dns_address = SocketAddr::from((Ipv4Addr::LOCALHOST, dns_port));
    let _spike = SpikeProcess::start(&files, dns_address).await;
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client
        .send_to(&query(ANSWER_NAME), dns_address)
        .await
        .unwrap();
    let mut response = [0u8; 4096];
    let (length, peer) =
        tokio::time::timeout(Duration::from_secs(10), client.recv_from(&mut response))
            .await
            .unwrap_or_else(|_| panic!("Spike did not return the {} answer", transport.label()))
            .unwrap();
    assert_eq!(peer, dns_address);
    assert_eq!(&response[length - 4..length], &ANSWER_ADDRESS.octets());
    origin_task.await.unwrap();

    let log = std::fs::read_to_string(service.stop().unwrap()).unwrap();
    assert!(log.contains("adguard/dnsproxy:v0.83.2@sha256:"), "{log}");
}

async fn reference_server_endures(transport: DedicatedDnsTransport) {
    let origin = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, interop::host_udp_bind_port()))
        .await
        .unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let origin_task = tokio::spawn(async move {
        let mut packet = [0u8; 4096];
        loop {
            let Ok((length, peer)) = origin.recv_from(&mut packet).await else {
                return;
            };
            let response = a_response(&packet[..length], ANSWER_ADDRESS);
            if origin.send_to(&response, peer).await.is_err() {
                return;
            }
        }
    });

    let dns_port = reserve_dns_port();
    let reference_port = reserve_dns_port();
    let files = TestFiles::new();
    let network =
        DockerNetwork::start(&format!("dns-{}-endurance", transport.label()), false).unwrap();
    let mut service = DockerService::start(
        DockerServiceSpec::new(
            format!("{}-endurance-reference", transport.label()),
            interop::reference_image("dnsproxy").unwrap(),
        )
        .network(&network)
        .publish_host(
            transport.published_port(),
            Ipv4Addr::LOCALHOST.to_string(),
            reference_port,
        )
        .extra_host("origin.example.test", network.host_gateway().unwrap())
        .mount_read_only(&files.certificate, "/config/server.crt")
        .mount_read_only(&files.key, "/config/server.key")
        .command(transport.server_command(origin_port)),
    )
    .unwrap();
    let endpoint_address = wait_for_reference(&service, transport);

    files.write_profile(
        transport,
        &transport.endpoint(endpoint_address.port()),
        dns_port,
        &format!("*.{ANSWER_NAME}"),
    );
    let dns_address = SocketAddr::from((Ipv4Addr::LOCALHOST, dns_port));
    let spike = SpikeProcess::start(&files, dns_address).await;
    let concurrency = interop::soak_concurrency();
    assert!(
        concurrency <= usize::from(u16::MAX),
        "DNS endurance concurrency exceeds the transaction ID space"
    );
    let restart_every = interop::soak_restart_every();
    let mut schedule = interop::SoakSchedule::start().await;
    let mut restarts = 0usize;

    while schedule.should_run() {
        let iteration = schedule.iteration();
        let mut operations = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let name = format!("query-{iteration}-{operation}.{ANSWER_NAME}");
            let transaction_id = u16::try_from(operation + 1).unwrap();
            operations.spawn(async move {
                assert_dns_round_trip_with_retries(dns_address, &name, transaction_id).await;
            });
        }
        while let Some(result) = operations.join_next().await {
            result.unwrap();
        }
        schedule.complete_iteration();

        if schedule.iteration().is_multiple_of(restart_every) && schedule.has_more_work() {
            service.restart().unwrap();
            let restarted_address = wait_for_reference(&service, transport);
            assert_eq!(
                restarted_address.port(),
                endpoint_address.port(),
                "{} reference restart changed its published port",
                transport.label()
            );
            let recovery_name = format!("recovery-{restarts}.{ANSWER_NAME}");
            assert_dns_round_trip_with_retries(dns_address, &recovery_name, u16::MAX).await;
            restarts += 1;
        }
        schedule.begin_measurement_if_ready().await;
    }

    let iterations = schedule.iteration();
    assert!(restarts > 0 || iterations <= restart_every);
    schedule.finish().await;
    drop(spike);
    origin_task.abort();
    let log = std::fs::read_to_string(service.stop().unwrap()).unwrap();
    assert!(log.contains("adguard/dnsproxy:v0.83.2@sha256:"), "{log}");
}

fn wait_for_reference(service: &DockerService, transport: DedicatedDnsTransport) -> SocketAddr {
    match transport {
        DedicatedDnsTransport::PlainTcp
        | DedicatedDnsTransport::Doh
        | DedicatedDnsTransport::Dot => service
            .wait_for_tcp(transport.port(), Duration::from_secs(30))
            .unwrap(),
        DedicatedDnsTransport::PlainUdp
        | DedicatedDnsTransport::Doh3
        | DedicatedDnsTransport::Doq => service
            .wait_for_udp(transport.port(), Duration::from_secs(30))
            .unwrap(),
    }
}

async fn assert_dns_round_trip_with_retries(
    dns_address: SocketAddr,
    name: &str,
    transaction_id: u16,
) {
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let request = query_with_id(name, transaction_id);
    let mut response = [0u8; 4096];
    let mut last_response = None;
    for _ in 0..3 {
        client.send_to(&request, dns_address).await.unwrap();
        if let Ok(Ok((length, peer))) =
            tokio::time::timeout(Duration::from_secs(10), client.recv_from(&mut response)).await
        {
            assert_eq!(peer, dns_address);
            if length >= 4 && response[length - 4..length] == ANSWER_ADDRESS.octets() {
                return;
            }
            last_response = Some(response[..length].to_vec());
        }
    }
    panic!(
        "Spike did not return the expected DNS answer for {name} after retries; last packet={last_response:02x?}"
    );
}

async fn assert_hijack_listener_operation(
    ipv4_address: SocketAddr,
    ipv6_address: SocketAddr,
    iteration: usize,
    operation: usize,
    slot: usize,
) {
    let real_name = format!("query-{iteration}-{operation}.real.example.test");
    let transaction_id = u16::try_from(operation + 1).unwrap();
    assert_dns_round_trip_with_retries(ipv4_address, &real_name, transaction_id).await;
    assert_real_dns_answer(
        dns_tcp_exchange(
            ipv4_address,
            &query_with_type_and_id(&real_name, transaction_id, 1),
            "short IPv4 real DNS TCP",
        )
        .await,
        "short IPv4 real DNS TCP",
    );

    let fake_ipv4_name = format!("fake-v4-{slot}.example.test");
    let fake_ipv4_query = query_with_type_and_id(&fake_ipv4_name, transaction_id, 1);
    let fake_ipv4_udp = dns_udp_exchange(ipv4_address, &fake_ipv4_query, "fake IPv4 UDP").await;
    let fake_ipv4_tcp = dns_tcp_exchange(ipv4_address, &fake_ipv4_query, "fake IPv4 TCP").await;
    assert_eq!(
        assert_fake_ipv4_answer(&fake_ipv4_udp, "fake IPv4 UDP"),
        assert_fake_ipv4_answer(&fake_ipv4_tcp, "fake IPv4 TCP")
    );

    let fake_ipv6_name = format!("fake-v6-{slot}.example.test");
    let fake_ipv6_query = query_with_type_and_id(&fake_ipv6_name, transaction_id, 28);
    let fake_ipv6_udp = dns_udp_exchange(ipv6_address, &fake_ipv6_query, "fake IPv6 UDP").await;
    let fake_ipv6_tcp = dns_tcp_exchange(ipv6_address, &fake_ipv6_query, "fake IPv6 TCP").await;
    assert_eq!(
        assert_fake_ipv6_answer(&fake_ipv6_udp, "fake IPv6 UDP"),
        assert_fake_ipv6_answer(&fake_ipv6_tcp, "fake IPv6 TCP")
    );

    let ipv4_cross_family = dns_udp_exchange(
        ipv4_address,
        &query_with_type_and_id(&fake_ipv4_name, transaction_id, 28),
        "IPv4 listener AAAA query",
    )
    .await;
    assert_eq!(dns_answer_count(&ipv4_cross_family), 0);
    let ipv6_cross_family = dns_udp_exchange(
        ipv6_address,
        &query_with_type_and_id(&fake_ipv6_name, transaction_id, 1),
        "IPv6 listener A query",
    )
    .await;
    assert_eq!(dns_answer_count(&ipv6_cross_family), 0);
}

async fn dns_udp_exchange(address: SocketAddr, request: &[u8], case: &str) -> Vec<u8> {
    let socket = match address.ip() {
        IpAddr::V4(_) => UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap(),
        IpAddr::V6(_) => UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap(),
    };
    let mut response = [0u8; 4096];
    for _ in 0..3 {
        socket.send_to(request, address).await.unwrap();
        if let Ok(Ok((length, peer))) =
            tokio::time::timeout(Duration::from_secs(10), socket.recv_from(&mut response)).await
        {
            assert_eq!(peer, address, "{case}");
            return response[..length].to_vec();
        }
    }
    panic!("{case}: DNS UDP response timed out");
}

async fn dns_tcp_exchange(address: SocketAddr, request: &[u8], case: &str) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).await.unwrap();
    dns_tcp_exchange_on_stream(&mut stream, request, case).await
}

async fn dns_tcp_exchange_on_stream(stream: &mut TcpStream, request: &[u8], case: &str) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(10), async {
        stream
            .write_all(&(request.len() as u16).to_be_bytes())
            .await?;
        stream.write_all(request).await?;
        let length = stream.read_u16().await?;
        let mut response = vec![0u8; usize::from(length)];
        stream.read_exact(&mut response).await?;
        std::io::Result::Ok(response)
    })
    .await
    .unwrap_or_else(|_| panic!("{case}: DNS TCP response timed out"))
    .unwrap_or_else(|error| panic!("{case}: DNS TCP exchange failed: {error}"))
}

fn assert_real_dns_answer(response: Vec<u8>, case: &str) {
    assert_eq!(dns_answer_count(&response), 1, "{case}");
    assert_eq!(
        &response[response.len() - 4..],
        &ANSWER_ADDRESS.octets(),
        "{case}"
    );
}

fn assert_fake_ipv4_answer(response: &[u8], case: &str) -> Ipv4Addr {
    assert_eq!(dns_answer_count(response), 1, "{case}");
    let bytes: [u8; 4] = response[response.len() - 4..].try_into().unwrap();
    let address = Ipv4Addr::from(bytes);
    assert_eq!(u32::from(address) & 0xfffe_0000, 0xc612_0000, "{case}");
    address
}

fn assert_fake_ipv6_answer(response: &[u8], case: &str) -> Ipv6Addr {
    assert_eq!(dns_answer_count(response), 1, "{case}");
    let bytes: [u8; 16] = response[response.len() - 16..].try_into().unwrap();
    let address = Ipv6Addr::from(bytes);
    assert_eq!(&address.octets()[..4], &[0xfd, 0x00, 0x61, 0x52], "{case}");
    address
}

fn dns_answer_count(response: &[u8]) -> u16 {
    u16::from_be_bytes([response[6], response[7]])
}

fn reserve_dns_port() -> u16 {
    let tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = tcp.local_addr().unwrap().port();
    let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
    drop(udp);
    drop(tcp);
    port
}

fn reserve_ipv6_dns_port() -> u16 {
    let tcp = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    let port = tcp.local_addr().unwrap().port();
    let udp = std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, port)).unwrap();
    drop(udp);
    drop(tcp);
    port
}

fn query(name: &str) -> Vec<u8> {
    query_with_id(name, 0x5192)
}

fn query_with_id(name: &str, transaction_id: u16) -> Vec<u8> {
    query_with_type_and_id(name, transaction_id, 1)
}

fn query_with_type_and_id(name: &str, transaction_id: u16, query_type: u16) -> Vec<u8> {
    let mut query = transaction_id.to_be_bytes().to_vec();
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&query_type.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    query
}

fn a_response(query: &[u8], address: Ipv4Addr) -> Vec<u8> {
    let mut response = query.to_vec();
    response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response[8..12].fill(0);
    response.extend_from_slice(&[
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
    ]);
    response.extend_from_slice(&address.octets());
    response
}
