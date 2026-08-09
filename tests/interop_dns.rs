#![cfg(feature = "interop-dns")]

#[path = "support/interop.rs"]
mod interop;

use interop::{DockerService, DockerServiceSpec, PublishedPort};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;

const DOQ_PORT: u16 = 8853;
const ANSWER_NAME: &str = "doq-answer.example.test";
const ANSWER_ADDRESS: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 77);

struct TestFiles {
    directory: PathBuf,
    certificate: PathBuf,
    key: PathBuf,
    profile: PathBuf,
}

impl TestFiles {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "spike-interop-doq-{}-{}",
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
        let certified =
            rcgen::generate_simple_self_signed(vec!["doq-reference.example.test".into()]).unwrap();
        std::fs::write(&certificate, certified.cert.pem()).unwrap();
        std::fs::write(&key, certified.signing_key.serialize_pem()).unwrap();
        Self {
            directory,
            certificate,
            key,
            profile,
        }
    }

    fn write_profile(&self, doq_port: u16, dns_port: u16) {
        std::fs::write(
            &self.profile,
            format!(
                "[General]\n\
                 loglevel = info\n\
                 mixed-port = 0\n\
                 hijack-dns = 127.0.0.1:{dns_port}\n\
                 encrypted-dns-server = quic://127.0.0.1:{doq_port}\n\
                 encrypted-dns-skip-cert-verification = true\n\
                 read-etc-hosts = false\n\
                 always-real-ip = {ANSWER_NAME}\n\
                 [Rule]\n\
                 FINAL,DIRECT\n"
            ),
        )
        .unwrap();
    }
}

impl Drop for TestFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.certificate);
        let _ = std::fs::remove_file(&self.key);
        let _ = std::fs::remove_file(&self.profile);
        let _ = std::fs::remove_dir(&self.directory);
    }
}

struct SpikeProcess {
    child: Child,
}

impl SpikeProcess {
    async fn start(profile: &std::path::Path, dns_address: SocketAddr) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args(["run", "--file"])
            .arg(profile)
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
                panic!("Spike exited before DoQ DNS listener startup: {status}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("Spike DoQ DNS listener did not start");
    }
}

impl Drop for SpikeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated encrypted-DNS interop job"]
async fn doq_reference_server_interoperates() {
    let origin = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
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
            "doq-reference",
            interop::reference_image("dnsproxy").unwrap(),
        )
        .publish(PublishedPort::udp(DOQ_PORT))
        .extra_host("origin.example.test", "host-gateway")
        .mount_read_only(&files.certificate, "/config/server.crt")
        .mount_read_only(&files.key, "/config/server.key")
        .command([
            "-l".to_string(),
            "0.0.0.0".to_string(),
            "--quic-port".to_string(),
            DOQ_PORT.to_string(),
            "--tls-crt".to_string(),
            "/config/server.crt".to_string(),
            "--tls-key".to_string(),
            "/config/server.key".to_string(),
            "-u".to_string(),
            format!("origin.example.test:{origin_port}"),
            "-p".to_string(),
            "0".to_string(),
        ]),
    )
    .unwrap();
    let doq_address = service
        .wait_for_udp(DOQ_PORT, Duration::from_secs(30))
        .unwrap();

    files.write_profile(doq_address.port(), dns_port);
    let dns_address = SocketAddr::from((Ipv4Addr::LOCALHOST, dns_port));
    let _spike = SpikeProcess::start(&files.profile, dns_address).await;
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client
        .send_to(&query(ANSWER_NAME), dns_address)
        .await
        .unwrap();
    let mut response = [0u8; 4096];
    let (length, peer) =
        tokio::time::timeout(Duration::from_secs(10), client.recv_from(&mut response))
            .await
            .expect("Spike did not return the DoQ answer")
            .unwrap();
    assert_eq!(peer, dns_address);
    assert_eq!(&response[length - 4..length], &ANSWER_ADDRESS.octets());
    origin_task.await.unwrap();

    let log = std::fs::read_to_string(service.stop().unwrap()).unwrap();
    assert!(log.contains("adguard/dnsproxy:v0.83.2@sha256:"), "{log}");
}

fn reserve_dns_port() -> u16 {
    let tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = tcp.local_addr().unwrap().port();
    let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
    drop(udp);
    drop(tcp);
    port
}

fn query(name: &str) -> Vec<u8> {
    let mut query = vec![0x51, 0x92, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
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
