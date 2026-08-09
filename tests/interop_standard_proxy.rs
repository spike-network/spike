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
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const USERNAME: &str = "spike";
const PASSWORD: &str = "interop-password";
const WRONG_PASSWORD: &str = "wrong-password";
const PKCS12_PASSWORD: &str = "interop-p12-password";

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
}

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    port: u16,
}

impl SpikeProcess {
    async fn start(
        kind: ProxyKind,
        proxy_port: u16,
        password: &str,
        skip_cert_verify: bool,
        client_pkcs12: Option<&str>,
    ) -> Self {
        let port = reserve_tcp_port();
        let profile = write_profile(kind, proxy_port, password, skip_cert_verify, client_pkcs12);
        let child = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--listen",
                "127.0.0.1",
                "--http-port",
                &port.to_string(),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Docker; run only in the dedicated standard-proxy interop job"]
async fn http_and_socks5_reference_servers_interoperate() {
    let network = DockerNetwork::start("standard-proxy", true).unwrap();
    let mtls = MtlsFixture::generate();
    let nginx_config =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/interop/nginx-dual-stack.conf");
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
            "socks5://spike:interop-password@:1080?notls=true",
            "-L",
            "socks5+tls://spike:interop-password@:1081?notls=true",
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
        let proxy_port = proxy
            .host_port(PublishedPort::tcp(kind.container_port()))
            .unwrap();
        let spike = SpikeProcess::start(kind, proxy_port, PASSWORD, true, None).await;
        for (label, target) in &targets {
            assert_tcp_round_trip(spike.port, target, 80, kind, label).await;
        }
        assert_connect_status(spike.port, "origin.test", 1, 502, kind, "closed target").await;
        drop(spike);

        let wrong_auth = SpikeProcess::start(kind, proxy_port, WRONG_PASSWORD, true, None).await;
        assert_connect_status(wrong_auth.port, "origin.test", 80, 502, kind, "wrong auth").await;
        drop(wrong_auth);

        if kind.uses_tls() {
            let verified = SpikeProcess::start(kind, proxy_port, PASSWORD, false, None).await;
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

    let without_certificate =
        SpikeProcess::start(ProxyKind::Https, mtls_port, PASSWORD, true, None).await;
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
             Reference = {}, 127.0.0.1, {proxy_port}, {USERNAME}, {password}{tls_options}\n\
             [Rule]\n\
             FINAL,Reference\n\
             {keystore}",
            kind.profile_type()
        ),
    )
    .unwrap();
    path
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
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, spike_port));
    let mut stream = TcpStream::connect(address).await.unwrap();
    let authority = if target.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{target}]:{target_port}")
    } else {
        format!("{target}:{target_port}")
    };
    stream
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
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

fn assert_status(head: &[u8], expected: u16, kind: ProxyKind, case: &str) {
    let head = String::from_utf8_lossy(head);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse::<u16>().ok());
    assert_eq!(status, Some(expected), "{kind:?} {case}: {head}");
}
