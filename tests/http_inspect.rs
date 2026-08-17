//! URL Rewrite, Header Rewrite, and HTTP CONNECT MITM.

use base64::Engine as _;
use p12_keystore::{Certificate, KeyStore, KeyStoreEntry, PrivateKey, PrivateKeyChain};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyUsagePurpose};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PASSWORD: &str = "mock-secret";

struct RunningSpike {
    child: Child,
    profile: PathBuf,
    address: SocketAddr,
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

fn reserve_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn test_ca() -> String {
    let mut params = CertificateParams::new(vec!["Spike Inspect CA".into()]).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
    let key = rcgen::KeyPair::generate().unwrap();
    let ca = CertifiedIssuer::self_signed(params, key).unwrap();
    let chain = PrivateKeyChain::new(
        "inspect-ca",
        PrivateKey::from_der(&ca.key().serialize_der()).unwrap(),
        [Certificate::from_der(ca.der()).unwrap()],
    );
    let mut store = KeyStore::new();
    store.add_entry("inspect-ca", KeyStoreEntry::PrivateKeyChain(chain));
    base64::engine::general_purpose::STANDARD.encode(store.writer(PASSWORD).write().unwrap())
}

async fn start_spike(profile_body: String) -> RunningSpike {
    let port = reserve_port();
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let profile = std::env::temp_dir().join(format!(
        "spike-http-inspect-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&profile, profile_body).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args([
            "run",
            "--file",
            profile.to_str().unwrap(),
            "--listen",
            "127.0.0.1",
            "--http-port",
            &port.to_string(),
            "--no-profile-watch",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut runtime = RunningSpike {
        child,
        profile,
        address,
    };
    for _ in 0..200 {
        if TcpStream::connect(address).await.is_ok() {
            return runtime;
        }
        if let Some(status) = runtime.child.try_wait().unwrap() {
            panic!("Spike exited before HTTP listener startup: {status}");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("Spike HTTP listener on {address} did not become ready");
}

async fn origin_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0; 4096];
        let _ = socket.read(&mut buf).await;
        let request = String::from_utf8_lossy(&buf);
        let extra = if request.contains("DNT: 1") {
            "x-rewrite: seen"
        } else {
            "x-rewrite: missing"
        };
        let body = "ok";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n\r\n{body}",
            body.len()
        );
        let _ = socket.write_all(response.as_bytes()).await;
    });
    (address, task)
}

#[tokio::test]
async fn url_rewrite_reject_stops_plaintext_http() {
    let spike = start_spike(
        "[General]\nloglevel = error\n\
         [URL Rewrite]\n^http://ads.example.test/.* _ reject\n\
         [Rule]\nFINAL,DIRECT\n"
            .into(),
    )
    .await;
    let mut client = TcpStream::connect(spike.address).await.unwrap();
    client
        .write_all(
            b"GET http://ads.example.test/banner.png HTTP/1.1\r\nHost: ads.example.test\r\n\r\n",
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8(response).unwrap();
    assert!(response.starts_with("HTTP/1.1 404"), "{response}");
}

#[tokio::test]
async fn header_rewrite_adds_request_header_on_plaintext_http() {
    let (origin, origin_task) = origin_server().await;
    let spike = start_spike(format!(
        "[General]\nloglevel = error\n\
         [Header Rewrite]\nhttp-request ^http://127.0.0.1:{}/ header-add DNT 1\n\
         [Rule]\nFINAL,DIRECT\n",
        origin.port()
    ))
    .await;
    let mut client = TcpStream::connect(spike.address).await.unwrap();
    let request = format!(
        "GET http://127.0.0.1:{}/ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        origin.port(),
        origin.port()
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8(response).unwrap();
    origin_task.await.unwrap();
    assert!(response.contains("x-rewrite: seen"), "{response}");
}

#[tokio::test]
async fn mitm_connect_applies_url_reject() {
    spike_core::runtime::ensure_rustls_provider();
    let encoded = test_ca();
    let spike = start_spike(format!(
        "[General]\nloglevel = error\n\
         [MITM]\nhostname = blocked.example.test\nca-p12 = {encoded}\nca-passphrase = {PASSWORD}\n\
         [URL Rewrite]\n^https://blocked.example.test/ad _ reject\n\
         [Rule]\nFINAL,DIRECT\n"
    ))
    .await;
    let mut client = TcpStream::connect(spike.address).await.unwrap();
    client
        .write_all(
            b"CONNECT blocked.example.test:443 HTTP/1.1\r\nHost: blocked.example.test:443\r\n\r\n",
        )
        .await
        .unwrap();
    let mut preface = [0u8; 64];
    let read = client.read(&mut preface).await.unwrap();
    let preface = String::from_utf8_lossy(&preface[..read]);
    assert!(preface.contains("200 Connection Established"), "{preface}");
}
