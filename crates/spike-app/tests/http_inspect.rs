//! URL Rewrite, Header Rewrite, and HTTP CONNECT MITM.

use base64::Engine as _;
use p12_keystore::{Certificate, KeyStore, KeyStoreEntry, PrivateKey, PrivateKeyChain};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

const PASSWORD: &str = "mock-secret";
static SPIKE_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct RunningSpike {
    _guard: tokio::sync::MutexGuard<'static, ()>,
    child: Child,
    profile: PathBuf,
    cache_dir: PathBuf,
    address: SocketAddr,
    socks: Option<SocketAddr>,
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
        let _ = std::fs::remove_dir_all(&self.cache_dir);
    }
}

/// Upper bound for any single wait on the Spike process or a mock peer, so a
/// stalled exchange fails the test instead of hanging the whole suite.
const IO_TIMEOUT: Duration = Duration::from_secs(60);

/// Sends one HTTP/1.1 request with `Connection: close` and reads the complete
/// response, failing the test if the exchange does not finish in time.
async fn exchange_close(address: SocketAddr, head: &str) -> String {
    let request = format!("{head}Connection: close\r\n\r\n");
    tokio::time::timeout(IO_TIMEOUT, async {
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        String::from_utf8(response).unwrap()
    })
    .await
    .expect("timed out waiting for Spike response")
}

fn reserve_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn test_ca() -> (String, Vec<u8>) {
    let mut params = CertificateParams::new(vec!["Spike Inspect CA".into()]).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
    let key = rcgen::KeyPair::generate().unwrap();
    let ca = CertifiedIssuer::self_signed(params, key).unwrap();
    let certificate = ca.der().to_vec();
    let chain = PrivateKeyChain::new(
        "inspect-ca",
        PrivateKey::from_der(&ca.key().serialize_der()).unwrap(),
        [Certificate::from_der(ca.der()).unwrap()],
    );
    let mut store = KeyStore::new();
    store.add_entry("inspect-ca", KeyStoreEntry::PrivateKeyChain(chain));
    (
        base64::engine::general_purpose::STANDARD.encode(store.writer(PASSWORD).write().unwrap()),
        certificate,
    )
}

fn mitm_connector(ca_der: &[u8]) -> TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config))
}

async fn start_spike(profile_body: String) -> RunningSpike {
    start_spike_inner(profile_body, false).await
}

async fn start_spike_with_socks(profile_body: String) -> RunningSpike {
    start_spike_inner(profile_body, true).await
}

async fn start_spike_inner(profile_body: String, socks: bool) -> RunningSpike {
    let guard = SPIKE_TEST_LOCK.lock().await;
    let port = reserve_port();
    let socks_port = socks.then(reserve_port);
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let socks_address = socks_port.map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    let profile = std::env::temp_dir().join(format!(
        "spike-http-inspect-{}-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&profile, profile_body).unwrap();
    // Remote Map Local bodies are cached by URL. Without a private cache a
    // previous run that used the same ephemeral port satisfies the fetch from
    // disk and the mock file server is never contacted.
    let cache_dir = std::env::temp_dir().join(format!(
        "spike-http-inspect-cache-{}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let mut args = vec![
        "run".into(),
        "--file".into(),
        profile.to_str().unwrap().to_string(),
        "--cache-dir".into(),
        cache_dir.to_str().unwrap().to_string(),
        "--listen".into(),
        "127.0.0.1".into(),
        "--http-port".into(),
        port.to_string(),
        "--no-profile-watch".into(),
    ];
    if let Some(socks_port) = socks_port {
        args.push("--socks-port".into());
        args.push(socks_port.to_string());
    }
    let child = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut runtime = RunningSpike {
        _guard: guard,
        child,
        profile,
        cache_dir,
        address,
        socks: socks_address,
    };
    let ready = socks_address.unwrap_or(address);
    // Startup can be slow on a loaded machine; allow a generous deadline.
    let deadline = tokio::time::Instant::now() + IO_TIMEOUT;
    while tokio::time::Instant::now() < deadline {
        if TcpStream::connect(ready).await.is_ok() {
            return runtime;
        }
        if let Some(status) = runtime.child.try_wait().unwrap() {
            panic!("Spike exited before listener startup: {status}");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("Spike listener on {ready} did not become ready");
}

async fn socks_connect(address: SocketAddr, host: &str, port: u16) -> TcpStream {
    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut auth = [0u8; 2];
    client.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, [0x05, 0x00], "SOCKS5 no-auth");
    let mut request = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        request.push(0x01);
        request.extend_from_slice(&ip.octets());
    } else {
        request.push(0x03);
        request.push(u8::try_from(host.len()).unwrap());
        request.extend_from_slice(host.as_bytes());
    }
    request.extend_from_slice(&port.to_be_bytes());
    client.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], 0x05, "SOCKS5 reply version");
    assert_eq!(reply[1], 0x00, "SOCKS5 CONNECT succeeded");
    client
}

async fn mitm_get(stream: TcpStream, ca_der: &[u8], server_name: &str, path: &str) -> String {
    let connector = mitm_connector(ca_der);
    let name = ServerName::try_from(server_name.to_string()).unwrap();
    let mut tls = connector.connect(name, stream).await.unwrap();
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: {server_name}\r\nConnection: close\r\n\r\n");
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    match tls.read_to_end(&mut response).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {}
        Err(error) => panic!("MITM TLS read failed: {error}"),
    }
    String::from_utf8_lossy(&response).into_owned()
}

async fn read_http1_head<S>(stream: &mut S) -> Option<String>
where
    S: AsyncReadExt + Unpin,
{
    let mut head = Vec::new();
    while head.len() < 64 * 1024 {
        let mut byte = [0u8; 1];
        let read = stream.read(&mut byte).await.unwrap();
        if read == 0 {
            return if head.is_empty() {
                None
            } else {
                Some(String::from_utf8(head).unwrap())
            };
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return Some(String::from_utf8(head).unwrap());
        }
    }
    panic!("HTTP/1 headers exceeded test limit");
}

async fn read_http1_response<S>(stream: &mut S) -> String
where
    S: AsyncReadExt + Unpin,
{
    let head = read_http1_head(stream).await.unwrap();
    let length = head
        .lines()
        .find_map(|line| {
            line.strip_prefix("Content-Length: ")
                .or_else(|| line.strip_prefix("content-length: "))
        })
        .unwrap()
        .parse::<usize>()
        .unwrap();
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await.unwrap();
    format!("{head}{}", String::from_utf8(body).unwrap())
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
async fn body_rewrite_replaces_plaintext_response() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin = listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0; 4096];
        let _ = socket.read(&mut buf).await;
        let body = "see the documents";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = socket.write_all(response.as_bytes()).await;
    });
    let spike = start_spike(format!(
        "[General]\nloglevel = error\n\
         [Body Rewrite]\nhttp-response ^http://127.0.0.1:{}/ documents Surge\n\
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
    assert!(response.contains("see the Surge"), "{response}");
}

#[tokio::test]
async fn body_rewrite_skips_informational_responses() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin = listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0; 4096];
        let _ = socket.read(&mut buf).await;
        let body = "see the documents";
        let response = format!(
            "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n\
             HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = socket.write_all(response.as_bytes()).await;
    });
    let spike = start_spike(format!(
        "[General]\nloglevel = error\n\
         [Body Rewrite]\nhttp-response ^http://127.0.0.1:{}/ documents records\n\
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
    assert!(response.contains("HTTP/1.1 103 Early Hints"), "{response}");
    assert!(response.contains("HTTP/1.1 200 OK"), "{response}");
    assert!(response.contains("see the records"), "{response}");
}

#[tokio::test]
async fn jq_body_rewrite_selects_json_field() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin = listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0; 4096];
        let _ = socket.read(&mut buf).await;
        let body = r#"{"foo":"bar"}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = socket.write_all(response.as_bytes()).await;
    });
    let spike = start_spike(format!(
        "[General]\nloglevel = error\n\
         [Body Rewrite]\nhttp-response-jq ^http://127.0.0.1:{}/ .foo\n\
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
    assert!(response.contains(r#""bar""#), "{response}");
}

#[tokio::test]
async fn map_local_returns_text_without_origin() {
    let spike = start_spike(
        "[General]\nloglevel = error\n\
         [Map Local]\n^http://mock.example.test/json data-type=text data=\"{}\" status-code=500\n\
         [Rule]\nFINAL,DIRECT\n"
            .into(),
    )
    .await;
    let response = exchange_close(
        spike.address,
        "GET http://mock.example.test/json HTTP/1.1\r\nHost: mock.example.test\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 500 "), "{response}");
    assert!(response.contains("{}"), "{response}");
}

#[tokio::test]
async fn http_request_script_receives_body_and_can_mock() {
    let dir = std::env::temp_dir().join(format!(
        "spike-http-script-{}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("req.js");
    std::fs::write(
        &script,
        "$done({response:{status:200,headers:{'Content-Type':'text/plain'},body:'got:'+$request.body}});\n",
    )
    .unwrap();
    let spike = start_spike(format!(
        "[General]\nloglevel = error\n\
         [Script]\n\
         rewrite = type=http-request,pattern=^http://mock\\.example\\.test/,script-path={},requires-body=true\n\
         [Rule]\nFINAL,DIRECT\n",
        script.display()
    ))
    .await;
    let mut client = TcpStream::connect(spike.address).await.unwrap();
    client
        .write_all(
            b"POST http://mock.example.test/echo HTTP/1.1\r\n\
Host: mock.example.test\r\n\
Content-Length: 5\r\n\
Connection: close\r\n\r\n\
hello",
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8(response).unwrap();
    let _ = std::fs::remove_dir_all(dir);
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert!(response.contains("got:hello"), "{response}");
}

#[tokio::test]
async fn map_local_fetches_remote_file_without_origin() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let file_addr = listener.local_addr().unwrap();
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // Serve any number of connections: the fetch may be retried or happen at
    // any point, and the test must not depend on when (or whether) it occurs.
    let file_task = {
        let hits = Arc::clone(&hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    continue;
                };
                hits.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut buf = vec![0; 1024];
                    let _ = socket.read(&mut buf).await;
                    let body = br#"{"remote":true}"#;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.write_all(body).await;
                    let _ = socket.shutdown().await;
                });
            }
        })
    };
    let spike = start_spike(format!(
        "[General]\nloglevel = error\n\
         [Map Local]\n^http://mock.example.test/remote data-type=file data=\"http://127.0.0.1:{}/payload.json\"\n\
         [Rule]\nFINAL,DIRECT\n",
        file_addr.port()
    ))
    .await;
    let response = exchange_close(
        spike.address,
        "GET http://mock.example.test/remote HTTP/1.1\r\nHost: mock.example.test\r\n",
    )
    .await;
    file_task.abort();
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert!(response.contains(r#"{"remote":true}"#), "{response}");
    assert!(
        response.contains("Content-Type: application/json"),
        "{response}"
    );
    assert!(
        hits.load(Ordering::Relaxed) >= 1,
        "file server was never contacted"
    );
}

#[tokio::test]
async fn mitm_http2_applies_url_reject() {
    spike_core::runtime::ensure_rustls_provider();
    let (encoded, ca_der) = test_ca();
    let spike = start_spike(format!(
        "[General]\nloglevel = error\n\
         [MITM]\nhostname = blocked.example.test\nh2 = true\nca-p12 = {encoded}\nca-passphrase = {PASSWORD}\n\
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
    assert!(
        String::from_utf8_lossy(&preface[..read]).contains("200 Connection Established"),
        "{}",
        String::from_utf8_lossy(&preface[..read])
    );
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der)).unwrap();
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(tls));
    let name = ServerName::try_from("blocked.example.test").unwrap();
    let tls = connector.connect(name, client).await.unwrap();
    let (mut h2, connection) = h2::client::handshake(tls).await.unwrap();
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method("GET")
        .uri("https://blocked.example.test/ad")
        .body(())
        .unwrap();
    let (response, _) = h2.send_request(request, true).unwrap();
    let response = response.await.unwrap();
    driver.abort();
    assert_eq!(response.status(), 404);
}

#[tokio::test]
async fn mitm_http2_applies_url_redirect_location() {
    spike_core::runtime::ensure_rustls_provider();
    let (encoded, ca_der) = test_ca();
    let spike = start_spike(format!(
        "[General]\nloglevel = error\n\
         [MITM]\nhostname = cn.search.example.test\nh2 = true\nca-p12 = {encoded}\nca-passphrase = {PASSWORD}\n\
         [URL Rewrite]\n^https://.+\\.search\\.example\\.test/search\\?(.*)$ https://www.google.example.test/search?$1 302\n\
         [Rule]\nFINAL,DIRECT\n"
    ))
    .await;
    let mut client = TcpStream::connect(spike.address).await.unwrap();
    client
        .write_all(
            b"CONNECT cn.search.example.test:443 HTTP/1.1\r\nHost: cn.search.example.test:443\r\n\r\n",
        )
        .await
        .unwrap();
    let mut preface = [0u8; 64];
    let read = client.read(&mut preface).await.unwrap();
    assert!(
        String::from_utf8_lossy(&preface[..read]).contains("200 Connection Established"),
        "{}",
        String::from_utf8_lossy(&preface[..read])
    );
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der)).unwrap();
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(tls));
    let name = ServerName::try_from("cn.search.example.test").unwrap();
    let tls = connector.connect(name, client).await.unwrap();
    let (mut h2, connection) = h2::client::handshake(tls).await.unwrap();
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method("GET")
        .uri("https://cn.search.example.test/search?q=asf")
        .body(())
        .unwrap();
    let (response, _) = h2.send_request(request, true).unwrap();
    let response = response.await.unwrap();
    driver.abort();
    assert_eq!(response.status(), 302);
    assert_eq!(
        response
            .headers()
            .get("location")
            .map(|value| value.to_str().unwrap()),
        Some("https://www.google.example.test/search?q=asf")
    );
}

fn origin_server_tls(alpn: &[&[u8]]) -> rustls::ServerConfig {
    let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into(),
        )
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
    config
}

async fn mitm_h2_request(
    spike: &RunningSpike,
    ca_der: &[u8],
    host: &str,
    port: u16,
    path: &str,
) -> http::Response<h2::RecvStream> {
    let mut client = TcpStream::connect(spike.address).await.unwrap();
    let connect = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
    client.write_all(connect.as_bytes()).await.unwrap();
    let mut preface = [0u8; 64];
    let read = client.read(&mut preface).await.unwrap();
    assert!(
        String::from_utf8_lossy(&preface[..read]).contains("200 Connection Established"),
        "{}",
        String::from_utf8_lossy(&preface[..read])
    );
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(tls));
    let name = ServerName::try_from(host.to_string()).unwrap();
    let tls = connector.connect(name, client).await.unwrap();
    let (mut h2, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method("GET")
        .uri(format!("https://{host}:{port}{path}"))
        .body(())
        .unwrap();
    let (response, _) = h2.send_request(request, true).unwrap();
    response.await.unwrap()
}

#[tokio::test]
async fn mitm_http2_origin_uses_h2_when_server_offers_it() {
    spike_core::runtime::ensure_rustls_provider();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin = listener.local_addr().unwrap();
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(origin_server_tls(&[b"h2"])));
        let tls = acceptor.accept(socket).await.unwrap();
        let mut connection = h2::server::handshake(tls).await.unwrap();
        if let Some(Ok((request, mut respond))) = connection.accept().await {
            let _ = seen_tx.send(format!("h2 {} {}", request.method(), request.uri()));
            let mut send = respond
                .send_response(
                    http::Response::builder().status(200).body(()).unwrap(),
                    false,
                )
                .unwrap();
            send.send_data(bytes::Bytes::from_static(b"ok"), true)
                .unwrap();
        }
        while connection.accept().await.is_some() {}
    });
    let (encoded, ca_der) = test_ca();
    let spike = start_spike(format!(
        "[General]\nloglevel = error\n\
         [MITM]\nhostname = 127.0.0.1:0\nh2 = true\nskip-server-cert-verify = true\n\
         ca-p12 = {encoded}\nca-passphrase = {PASSWORD}\n\
         [Rule]\nFINAL,DIRECT\n"
    ))
    .await;
    let response = mitm_h2_request(&spike, &ca_der, "127.0.0.1", origin.port(), "/item").await;
    let seen = seen_rx.await.unwrap();
    assert_eq!(response.status(), 200, "{seen}");
    assert!(seen.starts_with("h2 GET "), "{seen}");
    assert!(seen.contains("/item"), "{seen}");
}

#[tokio::test]
async fn mitm_http2_reuses_origin_connection() {
    spike_core::runtime::ensure_rustls_provider();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin = listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(origin_server_tls(&[b"h2"])));
        let (socket, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(socket).await.unwrap();
        let mut first = h2::server::handshake(tls).await.unwrap();
        let (_, mut respond) = first.accept().await.unwrap().unwrap();
        respond
            .send_response(
                http::Response::builder().status(200).body(()).unwrap(),
                true,
            )
            .unwrap();
        tokio::select! {
            request = first.accept() => {
                if let Some(Ok((_, mut respond))) = request {
                    respond
                        .send_response(http::Response::builder().status(200).body(()).unwrap(), true)
                        .unwrap();
                    let _ = tokio::time::timeout(Duration::from_millis(50), first.accept()).await;
                    1usize
                } else {
                    let (socket, _) = listener.accept().await.unwrap();
                    let tls = acceptor.accept(socket).await.unwrap();
                    let mut second = h2::server::handshake(tls).await.unwrap();
                    let (_, mut respond) = second.accept().await.unwrap().unwrap();
                    respond
                        .send_response(http::Response::builder().status(200).body(()).unwrap(), true)
                        .unwrap();
                    let _ = tokio::time::timeout(Duration::from_millis(50), second.accept()).await;
                    2usize
                }
            }
            accepted = listener.accept() => {
                let (socket, _) = accepted.unwrap();
                let tls = acceptor.accept(socket).await.unwrap();
                let mut second = h2::server::handshake(tls).await.unwrap();
                let (_, mut respond) = second.accept().await.unwrap().unwrap();
                respond
                    .send_response(http::Response::builder().status(200).body(()).unwrap(), true)
                    .unwrap();
                let _ = tokio::time::timeout(Duration::from_millis(50), second.accept()).await;
                2usize
            }
        }
    });
    let (encoded, ca_der) = test_ca();
    let spike = start_spike(format!(
        "[General]\nloglevel = error\n\
         [MITM]\nhostname = 127.0.0.1:0\nh2 = true\nskip-server-cert-verify = true\n\
         ca-p12 = {encoded}\nca-passphrase = {PASSWORD}\n\
         [Rule]\nFINAL,DIRECT\n"
    ))
    .await;
    let mut client = TcpStream::connect(spike.address).await.unwrap();
    client
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                origin.port(),
                origin.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let established = read_http1_head(&mut client).await.unwrap();
    assert!(established.contains("200 Connection Established"));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der)).unwrap();
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(tls));
    let name = ServerName::try_from("127.0.0.1").unwrap();
    let tls = connector.connect(name, client).await.unwrap();
    let (mut h2, connection) = h2::client::handshake(tls).await.unwrap();
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut responses = Vec::new();
    for path in ["/one", "/two"] {
        h2 = h2.ready().await.unwrap();
        let request = http::Request::builder()
            .method("GET")
            .uri(format!("https://127.0.0.1:{}{path}", origin.port()))
            .body(())
            .unwrap();
        let (response, _) = h2.send_request(request, true).unwrap();
        responses.push(response);
    }
    for response in responses {
        let mut response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        while response.body_mut().data().await.is_some() {}
    }
    assert_eq!(origin_task.await.unwrap(), 1);
    driver.abort();
}

#[tokio::test]
async fn mitm_http2_origin_falls_back_to_http1_without_h2() {
    spike_core::runtime::ensure_rustls_provider();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin = listener.local_addr().unwrap();
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(origin_server_tls(&[b"http/1.1"])));
        let mut tls = acceptor.accept(socket).await.unwrap();
        let mut buf = vec![0; 2048];
        let read = tls.read(&mut buf).await.unwrap();
        let _ = seen_tx.send(String::from_utf8_lossy(&buf[..read]).into_owned());
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });
    let (encoded, ca_der) = test_ca();
    let spike = start_spike(format!(
        "[General]\nloglevel = error\n\
         [MITM]\nhostname = 127.0.0.1:0\nh2 = true\nskip-server-cert-verify = true\n\
         ca-p12 = {encoded}\nca-passphrase = {PASSWORD}\n\
         [Rule]\nFINAL,DIRECT\n"
    ))
    .await;
    let response = mitm_h2_request(&spike, &ca_der, "127.0.0.1", origin.port(), "/item").await;
    let seen = seen_rx.await.unwrap();
    assert_eq!(response.status(), 200, "{seen}");
    assert!(seen.starts_with("GET /item "), "{seen}");
}

#[tokio::test]
async fn mitm_http1_reuses_origin_connection() {
    spike_core::runtime::ensure_rustls_provider();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin = listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(origin_server_tls(&[b"http/1.1"])));
        let mut accepted = 0usize;
        let mut requests = 0usize;
        while requests < 2 {
            let (socket, _) = listener.accept().await.unwrap();
            accepted += 1;
            let mut tls = acceptor.accept(socket).await.unwrap();
            loop {
                let Some(request) = read_http1_head(&mut tls).await else {
                    break;
                };
                requests += 1;
                assert!(!request.to_ascii_lowercase().contains("connection: close"));
                let connection = if requests == 2 { "close" } else { "keep-alive" };
                tls.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: {connection}\r\n\r\nok"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
                if requests == 2 {
                    break;
                }
            }
        }
        accepted
    });
    let (encoded, ca_der) = test_ca();
    let spike = start_spike(format!(
        "[General]\nloglevel = error\n\
         [MITM]\nhostname = 127.0.0.1:0\nskip-server-cert-verify = true\n\
         ca-p12 = {encoded}\nca-passphrase = {PASSWORD}\n\
         [Rule]\nFINAL,DIRECT\n"
    ))
    .await;
    let mut client = TcpStream::connect(spike.address).await.unwrap();
    client
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                origin.port(),
                origin.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let established = read_http1_head(&mut client).await.unwrap();
    assert!(established.contains("200 Connection Established"));
    let connector = mitm_connector(&ca_der);
    let name = ServerName::try_from("127.0.0.1").unwrap();
    let mut tls = connector.connect(name, client).await.unwrap();
    tls.write_all(
        format!(
            "GET /one HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: keep-alive\r\n\r\n",
            origin.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    assert!(read_http1_response(&mut tls).await.ends_with("ok"));
    tls.write_all(
        format!(
            "GET /two HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            origin.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    assert!(read_http1_response(&mut tls).await.ends_with("ok"));
    assert_eq!(origin_task.await.unwrap(), 1);
}

#[tokio::test]
async fn mitm_connect_applies_url_reject() {
    spike_core::runtime::ensure_rustls_provider();
    let (encoded, _) = test_ca();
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

#[tokio::test]
async fn mitm_empty_session_after_handshake_is_not_a_failure() {
    spike_core::runtime::ensure_rustls_provider();
    let (encoded, ca_der) = test_ca();
    let spike = start_spike(format!(
        "[General]\nloglevel = error\n\
         [MITM]\nhostname = pinned.example.test\nca-p12 = {encoded}\nca-passphrase = {PASSWORD}\n\
         [Rule]\nFINAL,DIRECT\n"
    ))
    .await;
    let mut client = TcpStream::connect(spike.address).await.unwrap();
    client
        .write_all(
            b"CONNECT pinned.example.test:443 HTTP/1.1\r\nHost: pinned.example.test:443\r\n\r\n",
        )
        .await
        .unwrap();
    let mut preface = [0u8; 64];
    let read = client.read(&mut preface).await.unwrap();
    assert!(
        String::from_utf8_lossy(&preface[..read]).contains("200 Connection Established"),
        "{}",
        String::from_utf8_lossy(&preface[..read])
    );
    let connector = mitm_connector(&ca_der);
    let name = ServerName::try_from("pinned.example.test").unwrap();
    let mut tls = connector.connect(name, client).await.unwrap();
    tls.shutdown().await.unwrap();
    assert!(TcpStream::connect(spike.address).await.is_ok());
}

#[tokio::test]
async fn socks_domain_connect_reuses_mitm_session() {
    spike_core::runtime::ensure_rustls_provider();
    let (encoded, ca_der) = test_ca();
    let spike = start_spike_with_socks(format!(
        "[General]\nloglevel = error\n\
         [MITM]\nhostname = blocked.example.test\nca-p12 = {encoded}\nca-passphrase = {PASSWORD}\n\
         [URL Rewrite]\n^https://blocked.example.test/ad _ reject\n\
         [Rule]\nFINAL,DIRECT\n"
    ))
    .await;
    let socks = spike.socks.expect("socks listener");
    let stream = socks_connect(socks, "blocked.example.test", 443).await;
    let response = mitm_get(stream, &ca_der, "blocked.example.test", "/ad").await;
    assert!(response.starts_with("HTTP/1.1 404"), "{response}");
}

#[tokio::test]
async fn socks_ip_connect_peeks_sni_before_mitm() {
    spike_core::runtime::ensure_rustls_provider();
    let (encoded, ca_der) = test_ca();
    let spike = start_spike_with_socks(format!(
        "[General]\nloglevel = error\n\
         [MITM]\nhostname = blocked.example.test:0\nca-p12 = {encoded}\nca-passphrase = {PASSWORD}\n\
         [URL Rewrite]\n^https://blocked.example.test/ad _ reject\n\
         [Rule]\nFINAL,DIRECT\n"
    ))
    .await;
    let socks = spike.socks.expect("socks listener");
    let stream = socks_connect(socks, "127.0.0.1", 443).await;
    let response = mitm_get(stream, &ca_der, "blocked.example.test", "/ad").await;
    assert!(response.starts_with("HTTP/1.1 404"), "{response}");
}

#[tokio::test]
async fn socks_force_http_engine_rewrites_plaintext() {
    let (origin, origin_task) = origin_server().await;
    let spike = start_spike_with_socks(format!(
        "[General]\nloglevel = error\nforce-http-engine-hosts = 127.0.0.1:0\n\
         [Header Rewrite]\nhttp-request ^http://127.0.0.1:{}/ header-add DNT 1\n\
         [Rule]\nFINAL,DIRECT\n",
        origin.port()
    ))
    .await;
    let socks = spike.socks.expect("socks listener");
    let mut client = socks_connect(socks, "127.0.0.1", origin.port()).await;
    let request = format!(
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        origin.port()
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8(response).unwrap();
    origin_task.await.unwrap();
    assert!(response.contains("x-rewrite: seen"), "{response}");
}
