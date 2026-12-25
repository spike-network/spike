//! Opt-in reference check. Every endpoint is loopback; no downloads in tests.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const ID: &str = "00000000-0000-4000-8000-000000000001";
const PUBLIC: &str = "E75P6uryBMf9M1j8nAByGIHRdCeBKCJ-xnTzf3_pe20";

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct Task(tokio::task::JoinHandle<()>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn fixture() -> (Task, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["cover.example.test".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let task = tokio::spawn(async move {
        // Drop each connection before accepting the next, so no detached
        // fixture work survives its owning task.
        while let Ok((stream, _)) = listener.accept().await {
            let _ = tokio::time::timeout(Duration::from_secs(3), acceptor.accept(stream)).await;
        }
    });
    (Task(task), port)
}

async fn tcp_echo() -> (Task, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buffer = [0; 4096];
            while let Ok(size) = stream.read(&mut buffer).await {
                if size == 0 || stream.write_all(&buffer[..size]).await.is_err() {
                    break;
                }
            }
        }
    });
    (Task(task), port)
}

async fn udp_echo() -> (Task, u16) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        while let Ok((size, peer)) = socket.recv_from(&mut buffer).await {
            let _ = socket.send_to(&buffer[..size], peer).await;
        }
    });
    (Task(task), port)
}

async fn tcp_roundtrip(config: &VlessConfig, port: u16, preconnected: bool) {
    let transport = if preconnected {
        Some(AnyStream::new(
            TcpStream::connect(("127.0.0.1", config.port))
                .await
                .unwrap(),
        ))
    } else {
        None
    };
    let stream = connect(config, transport, Default::default())
        .await
        .unwrap();
    let mut stream = dial_over(stream, &config.id, "127.0.0.1", port)
        .await
        .unwrap();
    // Multiple records and writes exercise the real TLS/VLESS stream, rather
    // than only comparing an independently constructed ClientHello.
    for payload in [vec![0; 1], vec![42; 32768]] {
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
        let mut reply = vec![0; payload.len()];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, payload);
    }
    stream.shutdown().await.unwrap();
}

async fn run_reference(variable: &str, version: &str) {
    let binary = std::env::var_os(variable)
        .unwrap_or_else(|| panic!("set {variable} to a verified Xray v{version} binary"));
    let output = Command::new(&binary).arg("version").output().unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains(&format!("Xray {version}")));
    let (_cover, cover_port) = fixture().await;
    let (_tcp, tcp_port) = tcp_echo().await;
    let (_udp, udp_port) = udp_echo().await;
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = reservation.local_addr().unwrap().port();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("mock-xray.json");
    let config = serde_json::json!({
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": {"clients": [{"id": ID}], "decryption": "none"},
            "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
                // `dest` is the spelling every release accepts.
                "dest": format!("127.0.0.1:{cover_port}"), "serverNames": ["cover.example.test"],
                "privateKey": URL_SAFE_NO_PAD.encode([7; 32]), "shortIds": ["0102"]
            }}}],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [
            {"action": "allow", "ip": ["127.0.0.1/32"]},
            {"action": "block", "delay": 0}
        ]}}]
    });
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    drop(reservation);
    let mut process = Process(
        Command::new(&binary)
            .args(["run", "-c"])
            .arg(&path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    // The reference announces no readiness, so its listener is the signal.
    // Each round only yields; the caller's timeout bounds a reference that
    // never serves.
    loop {
        assert!(process.0.try_wait().unwrap().is_none(), "reference exited");
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            break;
        }
        tokio::task::yield_now().await;
    }
    // The default (`auto`) template, then the Chromium template.
    for suffix in ["", ", client-fingerprint=chromium-155"] {
        let body = format!(
            "vless, 127.0.0.1, {port}, username={ID}, sni=cover.example.test, reality-public-key={PUBLIC}, reality-short-id=0102{suffix}"
        );
        let crate::runtime::outbound::Outbound::Vless(config) =
            crate::runtime::policy::outbound_from_proxy_body(&body).unwrap()
        else {
            panic!("VLESS config")
        };
        let fingerprint = config.reality.as_ref().unwrap().fingerprint();
        eprintln!("REALITY reference: {}", fingerprint.as_str());
        for preconnected in [false, true] {
            eprintln!("REALITY reference: TCP, preconnected={preconnected}");
            tcp_roundtrip(&config, tcp_port, preconnected).await;
            eprintln!("REALITY reference: UDP, preconnected={preconnected}");
            let transport = if preconnected {
                Some(AnyStream::new(
                    TcpStream::connect(("127.0.0.1", port)).await.unwrap(),
                ))
            } else {
                None
            };
            let stream = connect(&config, transport, Default::default())
                .await
                .unwrap();
            let mut stream = open_udp_over(stream, &config.id, "127.0.0.1", udp_port)
                .await
                .unwrap();
            write_udp_frame(&mut stream, b"mock-udp").await.unwrap();
            assert_eq!(
                read_udp_frame(&mut stream).await.unwrap().as_deref(),
                Some(&b"mock-udp"[..])
            );
            stream.shutdown().await.unwrap();
        }
        for (public, short_id) in [
            (URL_SAFE_NO_PAD.encode([9; 32]), "0102"),
            (PUBLIC.to_owned(), "0304"),
        ] {
            let mut wrong = config.as_ref().clone();
            wrong.reality = Some(
                spike_transport::reality::RealityConfig::new(
                    "cover.example.test",
                    &public,
                    short_id,
                    fingerprint,
                )
                .unwrap(),
            );
            let error = connect(&wrong, None, Default::default())
                .await
                .err()
                .expect("authentication must fail");
            assert!(
                format!("{error:#}").contains("REALITY server authentication failed"),
                "{error:#}"
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires opt-in SPIKE_INTEROP_XRAY_BINARY, pinned Xray v26.11.9"]
async fn reality_xray_local_tcp_udp_and_wrong_key() {
    tokio::time::timeout(
        Duration::from_secs(30),
        run_reference("SPIKE_INTEROP_XRAY_BINARY", "26.11.9"),
    )
    .await
    .expect("local reference test timed out");
}

// A release older than 25.5.16, for servers that were never upgraded.
#[tokio::test]
#[ignore = "requires opt-in SPIKE_INTEROP_XRAY_LEGACY_BINARY, pinned Xray v25.4.30"]
async fn reality_legacy_xray_local_tcp_udp_and_wrong_key() {
    tokio::time::timeout(
        Duration::from_secs(30),
        run_reference("SPIKE_INTEROP_XRAY_LEGACY_BINARY", "25.4.30"),
    )
    .await
    .expect("local reference test timed out");
}
