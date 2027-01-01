use super::*;
use crate::profile::{ParseOptions, parse_str};
use crate::runtime::geoip::GeoDb;
use crate::runtime::group::PolicyEngine;
use crate::runtime::policy::PolicyTable;
use crate::runtime::router::Router;
use std::path::PathBuf;

mod proxy_endpoint_tests;

#[cfg(feature = "scripting")]
mod script_tests;

mod fake_ip_tests;

mod editor_tests;

mod quic_closed_tests;

#[cfg(target_os = "macos")]
mod traffic_tests;

mod edns_and_quic_pool;
mod encrypted_and_dot;
mod guards_and_pooling;
mod hijack_and_cache;

/// Binds a TCP listener and a UDP socket to the same loopback port, retrying
/// when another process already owns the UDP side of the ephemeral TCP port.
pub(super) async fn bind_tcp_udp_pair(ip: IpAddr) -> (TcpListener, UdpSocket) {
    for _ in 0..32 {
        let tcp = TcpListener::bind(SocketAddr::new(ip, 0)).await.unwrap();
        match UdpSocket::bind(tcp.local_addr().unwrap()).await {
            Ok(udp) => return (tcp, udp),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("bind UDP beside TCP: {error}"),
        }
    }
    panic!("no shared TCP/UDP loopback port was available");
}

pub(super) fn test_dns_config() -> DnsConfig {
    DnsConfig {
        read_etc_hosts: false,
        use_system_resolvers: false,
        ..Default::default()
    }
}

pub(super) fn test_udp_config(servers: impl Into<Vec<SocketAddr>>) -> DnsConfig {
    DnsConfig {
        servers: servers.into(),
        ..test_dns_config()
    }
}

pub(super) fn test_encrypted_config(encrypted: impl Into<Vec<EncryptedUpstream>>) -> DnsConfig {
    DnsConfig {
        encrypted: encrypted.into(),
        encrypted_configured: true,
        ..test_dns_config()
    }
}

pub(super) fn loopback_static_host(host: &str) -> HashMap<String, Vec<IpAddr>> {
    HashMap::from([(host.into(), vec![Ipv4Addr::LOCALHOST.into()])])
}

pub(super) async fn spawn_udp_dns_once<F>(responder: F) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    F: FnOnce(&[u8]) -> Vec<u8> + Send + 'static,
{
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        let (length, peer) = server.recv_from(&mut query).await.unwrap();
        let response = responder(&query[..length]);
        server.send_to(&response, peer).await.unwrap();
    });
    (address, task)
}

pub(super) async fn spawn_udp_dns_n<F>(
    count: usize,
    mut responder: F,
) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    F: FnMut(&[u8]) -> Vec<u8> + Send + 'static,
{
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        for _ in 0..count {
            let (length, peer) = server.recv_from(&mut query).await.unwrap();
            let response = responder(&query[..length]);
            server.send_to(&response, peer).await.unwrap();
        }
    });
    (address, task)
}

pub(super) async fn write_dns_tcp_frame<S>(stream: &mut S, payload: &[u8])
where
    S: AsyncWrite + Unpin,
{
    stream.write_u16(payload.len() as u16).await.unwrap();
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();
}

pub(super) async fn spawn_tcp_dns_n<F>(
    count: usize,
    mut responder: F,
) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    F: FnMut(&[u8]) -> Vec<u8> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        for _ in 0..count {
            let query = read_dot_query(&mut stream).await;
            let response = responder(&query);
            write_dns_tcp_frame(&mut stream, &response).await;
        }
    });
    (address, task)
}

pub(super) async fn spawn_http_doh_once<F>(
    responder: F,
) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    F: FnOnce(&[u8]) -> Vec<u8> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let query = read_http_request(&mut stream).await;
        let response = responder(&query);
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    response.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        stream.write_all(&response).await.unwrap();
    });
    (address, task)
}

pub(super) async fn spawn_dot_dns_once(host: &str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = tls_test_acceptor(host, &[]);
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        let query = read_dot_query(&mut stream).await;
        write_dot_response(&mut stream, &query).await;
    });
    (address, task)
}

pub(super) async fn spawn_bootstrap_server(
    expected: &'static str,
) -> (SocketAddr, tokio::task::JoinHandle<String>) {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = bootstrap.local_addr().unwrap();
    let task = tokio::spawn(serve_bootstrap_query(bootstrap, expected));
    (address, task)
}

pub(super) fn tls_server_config(host: &str, alpn: &[&[u8]]) -> rustls::ServerConfig {
    let certified = rcgen::generate_simple_self_signed(vec![host.into()]).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                .into(),
        )
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
    config
}

pub(super) fn tls_test_acceptor(host: &str, alpn: &[&[u8]]) -> tokio_rustls::TlsAcceptor {
    tokio_rustls::TlsAcceptor::from(Arc::new(tls_server_config(host, alpn)))
}

pub(super) fn doh_dns_response(payload: Vec<u8>) -> hyper::Response<Full<Bytes>> {
    hyper::Response::builder()
        .status(hyper::StatusCode::OK)
        .header(hyper::header::CONTENT_TYPE, "application/dns-message")
        .body(Full::new(Bytes::from(payload)))
        .unwrap()
}

pub(super) async fn spawn_doh_h2_server<F, Fut>(
    host: &str,
    handler: F,
) -> (u16, tokio::task::JoinHandle<()>)
where
    F: Fn(Bytes) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Vec<u8>> + Send + 'static,
{
    let acceptor = tls_test_acceptor(host, &[b"h2"]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(stream).await.unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let service =
            hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                let handler = Arc::clone(&handler);
                async move {
                    let query = request.into_body().collect().await.unwrap().to_bytes();
                    Ok::<_, std::convert::Infallible>(doh_dns_response(handler(query).await))
                }
            });
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(tls), service)
            .await
            .unwrap();
    });
    (port, task)
}

fn empty_response(query: &[u8]) -> Vec<u8> {
    let end = parse_dns_question(query).map_or(query.len(), |q| q.end);
    let mut response = query[..end].to_vec();
    response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    response[6..12].fill(0);
    response
}

#[tokio::test]
async fn dns_record_dump_preserves_declaration_order_and_exact_legacy_names_across_page_cuts() {
    let profile = parse_str(
        "[General]\nread-etc-hosts = false\n[Host]\n\
         z.example.test = 192.0.2.3\n\
         b.example.test = target.example.test\n\
         *.example.test = 192.0.2.1\n\
         b.example.test = 192.0.2.2\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut config = DnsConfig::from_general(&profile, &GeneralSettings::from_profile(&profile));
    for name in [
        "a.example.test",
        "B.example.test",
        "*.example.test",
        "z.example.test",
    ] {
        config
            .static_hosts
            .insert(name.into(), vec!["192.0.2.4".parse().unwrap()]);
    }
    let resolver = DnsResolver::new(config);
    let expected = [
        ("*.example.test", "192.0.2.1"),
        ("B.example.test", "192.0.2.4"),
        ("a.example.test", "192.0.2.4"),
        ("b.example.test", "target.example.test"),
        ("b.example.test", "192.0.2.2"),
        ("z.example.test", "192.0.2.3"),
    ];
    for limit in 0..=expected.len() + 1 {
        let (records, cache) = resolver.dump_records(limit, 1).await;
        assert!(cache.is_empty());
        let actual = records
            .iter()
            .map(|record| {
                assert_eq!(record.kind, "local");
                (record.domain.as_str(), record.value[0].as_str())
            })
            .collect::<Vec<_>>();
        assert_eq!(actual, &expected[..limit.min(expected.len())]);
    }
}

#[tokio::test]
async fn dns_record_dump_limits_cache_and_records_independently_and_reflects_live_changes() {
    let resolver = DnsResolver::new(DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    });
    for id in (1..=5).rev() {
        resolver.cache.write().await.insert(
            format!("mock-{id}.example.test"),
            CacheEntry {
                ips: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, id))],
                expires: Instant::now() - Duration::from_secs(1),
                has_upstream_ttl: true,
                server: Some("192.0.2.53".into()),
                last_access: AtomicU64::new(1),
            },
        );
    }
    for (rows, summary) in [(0, 3), (1, 0), (2, 4), (5, 2)] {
        let (records, cache) = resolver.dump_records(rows, summary).await;
        assert_eq!((records.len(), cache.len()), (rows, summary));
        for (index, record) in records.iter().enumerate() {
            assert_eq!(record.domain, format!("mock-{}.example.test", index + 1));
            assert_eq!(record.expires, Some(0));
            assert_eq!(record.kind, "dynamic");
        }
        for (index, entry) in cache.iter().enumerate() {
            assert_eq!(entry.domain, format!("mock-{}.example.test", index + 1));
        }
    }
    resolver.cache.write().await.remove("mock-1.example.test");
    let page = crate::runtime::http_api::context::dns_cache_value(&resolver, &GeoDb::empty()).await;
    assert_eq!(
        page["dnsCache"][0],
        serde_json::json!({
            "domain": "mock-2.example.test", "address": ["192.0.2.2"], "expires": 0,
        })
    );
    assert_eq!(page["records"][0]["server"], "192.0.2.53");
    assert_eq!(page["records"][0]["addresses"][0]["address"], "192.0.2.2");
}

#[tokio::test]
async fn dns_record_dump_preserves_host_actions_and_answering_server() {
    let profile = parse_str(
        "[General]\nread-etc-hosts = false\n[Host]\nmapped.example.test = 192.0.2.1\nalias.example.test = mapped.example.test\n*.custom.example.test = server:192.0.2.53\n",
        &ParseOptions { expand_includes: false, ..Default::default() },
    ).unwrap();
    let general = GeneralSettings::from_profile(&profile);
    let (address, task) =
        spawn_udp_dns_once(|query| a_response_with_ttl(query, Ipv4Addr::new(203, 0, 113, 1), 60))
            .await;
    let mut config = DnsConfig::from_general(&profile, &general);
    config.servers = vec![address];
    config.use_system_resolvers = false;
    config.ipv6 = false;
    let resolver = DnsResolver::new(config);
    resolver
        .query_diagnostic("dynamic.example.test", 1, false)
        .await
        .unwrap();
    task.await.unwrap();
    let (records, cache) = resolver.dump_records(20, 10).await;
    let mapped = records
        .iter()
        .find(|record| record.domain == "mapped.example.test")
        .unwrap();
    assert_eq!(mapped.kind, "local");
    assert_eq!(mapped.value, ["192.0.2.1"]);
    assert!(mapped.server.is_none());
    let alias = records
        .iter()
        .find(|record| record.domain == "alias.example.test")
        .unwrap();
    assert_eq!(alias.value, ["mapped.example.test"]);
    let custom = records
        .iter()
        .find(|record| record.domain == "*.custom.example.test")
        .unwrap();
    assert_eq!(custom.server.as_deref(), Some("192.0.2.53:53"));
    assert!(custom.value.is_empty());
    let dynamic = records
        .iter()
        .find(|record| record.domain == "dynamic.example.test")
        .unwrap();
    assert_eq!(dynamic.kind, "dynamic");
    assert_eq!(dynamic.value, ["203.0.113.1"]);
    assert_eq!(
        dynamic.server.as_deref(),
        Some(address.to_string().as_str())
    );
    assert!(dynamic.expires.is_some_and(|ttl| ttl > 0));
    assert!(dynamic.interface.is_none());
    assert!(!records.iter().any(|record| record.kind == "system"));
    assert_eq!(cache[0].domain, dynamic.domain);
    assert_eq!(Some(cache[0].expires_in), dynamic.expires);
    let (limited, cache) = resolver.dump_records(2, 10).await;
    assert_eq!(limited.len(), 2);
    assert_eq!(cache[0].domain, dynamic.domain);
}

#[tokio::test]
async fn upstream_probe_measures_each_configured_server_without_system_fallback() {
    let (address, task) = spawn_udp_dns_once(empty_response).await;
    let resolver = DnsResolver::new(test_udp_config(vec![address]));
    let probes = resolver.probe_upstreams().await;
    assert_eq!(probes.len(), 1);
    assert_eq!(probes[0].server, address.to_string());
    assert!(probes[0].delay_us.is_some_and(|delay| delay > 0));
    assert!(probes[0].error.is_none());
    task.await.unwrap();
}

#[tokio::test]
async fn upstream_probe_reports_dns_error_for_one_server() {
    let (address, task) = spawn_udp_dns_once(|query| {
        let mut response = empty_response(query);
        response[2..4].copy_from_slice(&0x8182u16.to_be_bytes());
        response
    })
    .await;
    let resolver = DnsResolver::new(test_udp_config(vec![address]));
    let probes = resolver.probe_upstreams().await;
    assert_eq!(probes.len(), 1);
    assert!(probes[0].delay_us.is_none());
    assert!(
        probes[0]
            .error
            .as_deref()
            .is_some_and(|error| error.contains('2'))
    );
    task.await.unwrap();
}

#[tokio::test]
async fn encrypted_upstream_probe_excludes_plain_servers() {
    let (address, task) =
        spawn_tcp_dns_n(1, |query| a_response(query, Ipv4Addr::new(203, 0, 113, 53))).await;
    let port = address.port();
    let resolver = DnsResolver::new(DnsConfig {
        static_hosts: loopback_static_host("tcp-dns.test"),
        ..test_encrypted_config(vec![EncryptedUpstream::Tcp {
            host: "tcp-dns.test".into(),
            port,
        }])
    });
    assert!(resolver.probe_upstreams().await.is_empty());
    let probes = resolver.probe_encrypted_upstreams().await;
    assert_eq!(probes.len(), 1);
    assert_eq!(probes[0].server, format!("tcp://tcp-dns.test:{port}"));
    assert!(probes[0].delay_us.is_some_and(|delay| delay > 0));
    assert!(probes[0].error.is_none());
    task.await.unwrap();
}

fn a_response(query: &[u8], address: Ipv4Addr) -> Vec<u8> {
    a_response_with_ttl(query, address, 60)
}

pub(crate) fn a_response_with_ttl(query: &[u8], address: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut response = empty_response(query);
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[
        0xc0, 0x0c, // question-name pointer
        0x00, 0x01, // A
        0x00, 0x01, // IN
    ]);
    response.extend_from_slice(&ttl.to_be_bytes());
    response.extend_from_slice(&[0x00, 0x04]);
    response.extend_from_slice(&address.octets());
    response
}

fn append_a_answer(response: &mut Vec<u8>, address: Ipv4Addr, ttl: u32) {
    response.extend_from_slice(&[
        0xc0, 0x0c, // question-name pointer
        0x00, 0x01, // A
        0x00, 0x01, // IN
    ]);
    response.extend_from_slice(&ttl.to_be_bytes());
    response.extend_from_slice(&[0x00, 0x04]);
    response.extend_from_slice(&address.octets());
}

fn aaaa_response(query: &[u8], address: Ipv6Addr) -> Vec<u8> {
    let mut response = empty_response(query);
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[
        0xc0, 0x0c, // question-name pointer
        0x00, 0x1c, // AAAA
        0x00, 0x01, // IN
        0x00, 0x00, 0x00, 0x3c, // 60s TTL
        0x00, 0x10,
    ]);
    response.extend_from_slice(&address.octets());
    response
}

fn txt_response(query: &[u8], text: &[u8]) -> Vec<u8> {
    assert!(text.len() <= u8::MAX as usize);
    let mut response = empty_response(query);
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[
        0xc0, 0x0c, // question-name pointer
        0x00, 0x10, // TXT
        0x00, 0x01, // IN
        0x00, 0x00, 0x00, 0x3c, // 60s TTL
    ]);
    let data_length = u16::try_from(text.len() + 1).unwrap();
    response.extend_from_slice(&data_length.to_be_bytes());
    response.push(text.len() as u8);
    response.extend_from_slice(text);
    response
}

fn dot_test_acceptor() -> tokio_rustls::TlsAcceptor {
    tls_test_acceptor("dot.test", &[])
}

fn encrypted_quic_test_endpoint(server_name: &str, alpn: &[u8]) -> quinn::Endpoint {
    use quinn::crypto::rustls::QuicServerConfig;

    let tls = tls_server_config(server_name, &[alpn]);
    let server =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap()
}

async fn serve_doh3_queries(
    endpoint: quinn::Endpoint,
    count: usize,
) -> (
    Vec<String>,
    quinn::Endpoint,
    quinn::Connection,
    h3::server::Connection<h3_quinn::Connection, Bytes>,
) {
    let incoming = endpoint
        .accept()
        .await
        .expect("DoH3 client did not connect");
    let connection = incoming.await.expect("DoH3 handshake failed");
    let connection_guard = connection.clone();
    let mut h3 = h3::server::Connection::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    let mut names = Vec::with_capacity(count);
    for _ in 0..count {
        let resolver = h3.accept().await.unwrap().expect("missing DoH3 request");
        let (request, mut stream) = resolver.resolve_request().await.unwrap();
        assert_eq!(request.method(), http::Method::POST);
        assert_eq!(request.uri().scheme_str(), Some("https"));
        assert_eq!(request.uri().path(), "/dns-query");
        assert_eq!(
            request.headers()[hyper::header::CONTENT_TYPE],
            "application/dns-message"
        );
        let mut query = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.unwrap() {
            while chunk.has_remaining() {
                let bytes = chunk.chunk();
                query.extend_from_slice(bytes);
                let length = bytes.len();
                chunk.advance(length);
            }
        }
        names.push(parse_dns_question(&query).unwrap().name);
        let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 55));
        stream
            .send_response(
                http::Response::builder()
                    .status(http::StatusCode::OK)
                    .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        stream.send_data(Bytes::from(response)).await.unwrap();
        stream.finish().await.unwrap();
    }
    (names, endpoint, connection_guard, h3)
}

async fn serve_doq_queries(endpoint: quinn::Endpoint, count: usize) -> Vec<String> {
    let incoming = endpoint.accept().await.expect("DoQ client did not connect");
    let connection = incoming.await.expect("DoQ handshake failed");
    let mut names = Vec::with_capacity(count);
    for _ in 0..count {
        let (mut send, mut receive) = connection.accept_bi().await.unwrap();
        let length = receive.read_u16().await.unwrap() as usize;
        let mut query = vec![0; length];
        receive.read_exact(&mut query).await.unwrap();
        assert!(receive.read_to_end(1).await.unwrap().is_empty());
        assert_eq!(&query[0..2], &[0, 0], "DoQ query ID must be zero");
        names.push(parse_dns_question(&query).unwrap().name);

        let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 54));
        send.write_all(&(response.len() as u16).to_be_bytes())
            .await
            .unwrap();
        send.write_all(&response).await.unwrap();
        send.finish().unwrap();
        send.stopped().await.unwrap();
    }
    names
}

async fn read_dot_query<S>(stream: &mut S) -> Vec<u8>
where
    S: AsyncRead + Unpin,
{
    let length = stream.read_u16().await.unwrap() as usize;
    let mut query = vec![0; length];
    stream.read_exact(&mut query).await.unwrap();
    query
}

async fn write_dot_response<S>(stream: &mut S, query: &[u8])
where
    S: AsyncWrite + Unpin,
{
    let response = a_response(query, Ipv4Addr::new(203, 0, 113, 53));
    write_dns_tcp_frame(stream, &response).await;
}

async fn outbound_resolver(
    config: DnsConfig,
    rules: &str,
    selection: Option<(&str, &str)>,
) -> Arc<DnsResolver> {
    let profile = parse_str(
        rules,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let router = Arc::new(Router::from_profile(&profile, PathBuf::from(".")));
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    if let Some((group, member)) = selection {
        engine.select_member(group, member).await.unwrap();
    }
    crate::runtime::snapshot::new_dns_with_outbound(config, router, engine, GeoDb::empty())
}

async fn serve_bootstrap_query(socket: UdpSocket, expected: &str) -> String {
    let mut request = [0u8; 512];
    let (length, peer) = socket.recv_from(&mut request).await.unwrap();
    let question = parse_dns_question(&request[..length]).unwrap();
    assert_eq!(question.name, expected);
    let response = a_response(&request[..length], Ipv4Addr::LOCALHOST);
    socket.send_to(&response, peer).await.unwrap();
    question.name
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut request = Vec::new();
    let (header_end, content_length) = loop {
        let mut chunk = [0u8; 1024];
        let length = stream.read(&mut chunk).await.unwrap();
        assert!(length > 0, "HTTP request closed before headers");
        request.extend_from_slice(&chunk[..length]);
        assert!(
            request.len() <= 16 * 1024,
            "HTTP request headers are too large"
        );
        if let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
            let header_end = header_end + 4;
            let headers = std::str::from_utf8(&request[..header_end]).unwrap();
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap();
            break (header_end, content_length);
        }
    };
    while request.len() < header_end + content_length {
        let mut chunk = [0u8; 1024];
        let length = stream.read(&mut chunk).await.unwrap();
        assert!(length > 0, "HTTP request closed before body");
        request.extend_from_slice(&chunk[..length]);
    }
    request[header_end..header_end + content_length].to_vec()
}

#[test]
fn host_section_parsed() {
    let p = parse_str(
        "[Host]\nexample.com = 1.2.3.4\nfoo.bar = 10.0.0.1, 10.0.0.2\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let cfg = DnsConfig::from_profile(&p, true, false, None);
    assert_eq!(
        cfg.static_hosts.get("example.com").unwrap()[0],
        "1.2.3.4".parse::<IpAddr>().unwrap()
    );
}

#[test]
fn host_server_directive() {
    let p = parse_str(
        "[Host]\ncorp.internal = server:10.0.0.53\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let cfg = DnsConfig::from_profile(&p, true, false, None);
    assert!(cfg.domain_servers.contains_key("corp.internal"));
    assert_eq!(
        cfg.domain_servers["corp.internal"][0].ip(),
        "10.0.0.53".parse::<IpAddr>().unwrap()
    );
}

#[test]
fn advanced_host_resolvers_are_parsed_atomically() {
    let profile = parse_str(
            "[Host]\n\
             plain.test = server:192.0.2.53, [2001:db8::53]:5353\n\
             encrypted.test = server:tcp://dns.example.test:5353, https://dns.example.test/dns-query, h3://dns.example.test/dns-query, tls://[2001:db8::53]:8853, quic://dns.example.test:8853\n\
             system.test = server:system, syslib, force-syslib\n\
             invalid.test = server:https://dns.example.test/dns-query#fragment\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
    let config = DnsConfig::from_profile(&profile, false, true, None);

    assert!(matches!(
        config.host_mappings[0].action,
        HostMappingAction::Resolvers(ref endpoints)
            if endpoints == &[
                HostResolverEndpoint::Plain("192.0.2.53:53".parse().unwrap()),
                HostResolverEndpoint::Plain("[2001:db8::53]:5353".parse().unwrap()),
            ]
    ));
    assert!(matches!(
        config.host_mappings[1].action,
        HostMappingAction::Resolvers(ref endpoints)
            if endpoints.len() == 5
                && matches!(endpoints[0], HostResolverEndpoint::Encrypted(EncryptedUpstream::Tcp { ref host, port: 5353 }) if host == "dns.example.test")
                && matches!(endpoints[1], HostResolverEndpoint::Encrypted(EncryptedUpstream::Doh { .. }))
                && matches!(endpoints[2], HostResolverEndpoint::Encrypted(EncryptedUpstream::Doh3 { .. }))
                && matches!(endpoints[3], HostResolverEndpoint::Encrypted(EncryptedUpstream::Dot { addr, ref sni }) if addr == "[2001:db8::53]:8853".parse().unwrap() && sni == "2001:db8::53")
                && matches!(endpoints[4], HostResolverEndpoint::Encrypted(EncryptedUpstream::Doq { .. }))
    ));
    assert!(matches!(
        config.host_mappings[2].action,
        HostMappingAction::Resolvers(ref endpoints)
            if endpoints == &[
                HostResolverEndpoint::System,
                HostResolverEndpoint::System,
                HostResolverEndpoint::ForceSystem,
            ]
    ));
    assert!(matches!(
        config.host_mappings[3].action,
        HostMappingAction::Invalid
    ));
}

#[test]
fn editor_host_sets_use_loaded_contents_and_reject_unknown_local_sources() {
    struct Fixture(std::path::PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    let fixture = Fixture(std::env::temp_dir().join(format!(
        "spike-host-binding-{:032x}",
        rand::random::<u128>()
    )));
    crate::runtime::directories::ensure_private_directory(&fixture.0).unwrap();
    let path = fixture.0.join("Hosts.list");
    std::fs::write(&path, "changed.example.test\n").unwrap();
    let profile = parse_str(
        "[Host]\nDOMAIN-SET:Hosts.list = 192.0.2.5\n",
        &Default::default(),
    )
    .unwrap();
    let local = HashMap::from([(
        path.canonicalize().unwrap(),
        Arc::<str>::from("frozen.example.test\n"),
    )]);
    let config = DnsConfig::from_profile(&profile, false, false, None)
        .with_loaded_host_set_mappings(
            &profile,
            fixture.0.clone(),
            &HashMap::new(),
            &local,
            &HashMap::new(),
        )
        .unwrap();
    assert_eq!(config.host_mappings.len(), 1);
    assert_eq!(config.host_mappings[0].pattern, "frozen.example.test");
    assert!(
        DnsConfig::from_profile(&profile, false, false, None)
            .with_loaded_host_set_mappings(
                &profile,
                fixture.0.clone(),
                &HashMap::new(),
                &HashMap::new(),
                &HashMap::new(),
            )
            .is_err()
    );
    let ordinary = DnsConfig::from_profile(&profile, false, false, None)
        .with_host_set_mappings(
            &profile,
            fixture.0.clone(),
            &HashMap::new(),
            &HashMap::new(),
        )
        .unwrap();
    assert_eq!(ordinary.host_mappings[0].pattern, "changed.example.test");
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "changed.example.test\n"
    );
}

#[test]
fn host_sets_expand_domain_rules_in_declaration_order() {
    let profile = parse_str(
        "[Ruleset Local]\n\
             DOMAIN,exact.set.test\n\
             DOMAIN-SUFFIX,suffix.set.test\n\
             DOMAIN-KEYWORD,needle\n\
             IP-CIDR,192.0.2.0/24\n\
             [Host]\n\
             first.test = 192.0.2.1\n\
             RULE-SET:Local = server:192.0.2.53\n\
             *.suffix.set.test = 192.0.2.2\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let base = std::env::temp_dir();
    let mappings = expand_host_set_mappings(&profile, base, &HashMap::new()).unwrap();

    assert_eq!(
        mappings
            .iter()
            .map(|mapping| mapping.pattern.as_str())
            .collect::<Vec<_>>(),
        [
            "first.test",
            "exact.set.test",
            "suffix.set.test",
            "*.suffix.set.test",
            "*needle*",
            "*.suffix.set.test",
        ]
    );
    let resolver = DnsResolver::new(
        DnsConfig::from_profile(&profile, false, false, None)
            .with_host_set_mappings(
                &profile,
                std::env::temp_dir(),
                &HashMap::new(),
                &HashMap::new(),
            )
            .unwrap(),
    );
    assert!(matches!(
        resolver.host_lookup("suffix.set.test"),
        HostLookup::Resolvers { .. }
    ));
    assert!(matches!(
        resolver.host_lookup("child.suffix.set.test"),
        HostLookup::Resolvers { .. }
    ));
    assert!(matches!(
        resolver.host_lookup("child.exact.set.test"),
        HostLookup::None { .. }
    ));
}

#[test]
fn host_sets_expand_geosite_categories_into_domain_patterns() {
    use crate::profile::{GeoSiteDatabase, GeoSiteKind, encode_geosite_list};
    let profile = parse_str(
        "[General]\n\
         geosite-url = https://geo.example.test/geosite.dat\n\
         [Ruleset Local]\n\
         GEOSITE,mock\n\
         [Host]\n\
         RULE-SET:Local = 192.0.2.9\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let database = encode_geosite_list(&[(
        "mock",
        &[
            (GeoSiteKind::Full, "exact.geo.test", &[]),
            (GeoSiteKind::Suffix, "suffix.geo.test", &[]),
            (GeoSiteKind::Keyword, "needle", &[]),
            // Host patterns cannot hold a regular expression.
            (GeoSiteKind::Regex, r"^cdn\d+\.geo\.test$", &[]),
        ],
    )]);
    let geosite = HashMap::from([(
        "https://geo.example.test/geosite.dat".to_string(),
        GeoSiteDatabase::decode(database).unwrap(),
    )]);
    let config = DnsConfig::from_profile(&profile, false, false, None)
        .with_host_set_mappings(&profile, std::env::temp_dir(), &HashMap::new(), &geosite)
        .unwrap();
    assert_eq!(
        config
            .host_mappings
            .iter()
            .map(|mapping| mapping.pattern.as_str())
            .collect::<Vec<_>>(),
        [
            "exact.geo.test",
            "suffix.geo.test",
            "*.suffix.geo.test",
            "*needle*"
        ]
    );
    // Without the database the set cannot be expanded, which fails visibly.
    let error = DnsConfig::from_profile(&profile, false, false, None)
        .with_host_set_mappings(
            &profile,
            std::env::temp_dir(),
            &HashMap::new(),
            &HashMap::new(),
        )
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("GEOSITE database is unavailable"),
        "{error}"
    );
}

#[test]
fn host_set_expansion_uses_remote_text_and_ignores_ip_rules() {
    let profile = parse_str(
        "[Host]\n\
             RULE-SET:https://sets.example.test/hosts.list = 192.0.2.20\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut remote = HashMap::new();
    remote.insert(
        "https://sets.example.test/hosts.list".to_string(),
        "DOMAIN,remote.set.test\nIP-CIDR,192.0.2.0/24\n".to_string(),
    );

    let mappings = expand_host_set_mappings(&profile, std::env::temp_dir(), &remote).unwrap();
    assert_eq!(mappings.len(), 1);
    assert_eq!(mappings[0].pattern, "remote.set.test");
    assert!(matches!(
        mappings[0].action,
        HostMappingAction::Addresses(ref addresses)
            if addresses == &["192.0.2.20".parse::<IpAddr>().unwrap()]
    ));
}

#[test]
fn invalid_host_set_candidate_fails_closed() {
    let profile = parse_str(
        "[Host]\n\
             DOMAIN-SET:https://sets.example.test/missing.list = 192.0.2.30\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let error =
        expand_host_set_mappings(&profile, std::env::temp_dir(), &HashMap::new()).unwrap_err();
    assert!(error.to_string().contains("remote source is unavailable"));
    assert!(!error.to_string().contains("https://"));
}

#[test]
fn resolver_suffix_matching_prefers_the_longest_item() {
    let profile = parse_str(
        "[Host]\n\
             example.test = server:192.0.2.1\n\
             child.example.test = server:192.0.2.2\n\
             *.wild.test = server:192.0.2.3\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let config = DnsConfig::from_profile(&profile, false, false, None);
    let endpoint = |host| match config.host_mappings.lookup(host) {
        Some(mapping) => match &mapping.action {
            HostMappingAction::Resolvers(endpoints) => endpoints[0].clone(),
            _ => panic!("missing resolver mapping for {host}"),
        },
        None => panic!("missing resolver mapping for {host}"),
    };

    assert_eq!(
        endpoint("deep.child.example.test"),
        HostResolverEndpoint::Plain("192.0.2.2:53".parse().unwrap())
    );
    assert_eq!(
        endpoint("other.example.test"),
        HostResolverEndpoint::Plain("192.0.2.1:53".parse().unwrap())
    );
    assert_eq!(
        endpoint("one.wild.test"),
        HostResolverEndpoint::Plain("192.0.2.3:53".parse().unwrap())
    );
}

#[test]
fn proxy_target_uses_address_and_alias_mappings() {
    let profile = parse_str(
        "[Host]\n\
             multi.example.test = 192.0.2.10, 192.0.2.11, 2001:db8::10\n\
             alias.example.test = multi.example.test\n\
             named.example.test = Target.Example.Test., server:192.0.2.53\n\
             literal.example.test = target.example.test, server:192.0.2.53\n\
             resolver.example.test = server:192.0.2.53\n\
             *.wild.example.test = 192.0.2.20\n\
             *.alias-wild.example.test = wild-target.example.test\n\
             first.example.test = server:192.0.2.53\n\
             first.example.test = 192.0.2.30\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let resolver = DnsResolver::new(DnsConfig::from_profile(&profile, false, false, None));
    let hostname = |name: &str| Some(LocalProxyTarget::Hostname(name.into()));

    let Some(LocalProxyTarget::Address(selected)) =
        resolver.local_proxy_target("multi.example.test")
    else {
        panic!("address mappings select one address");
    };
    assert!(
        ["192.0.2.10", "192.0.2.11", "2001:db8::10"]
            .into_iter()
            .any(|address| address.parse::<IpAddr>().unwrap() == selected)
    );
    assert_eq!(
        resolver.local_proxy_target("one.wild.example.test"),
        Some(LocalProxyTarget::Address("192.0.2.20".parse().unwrap()))
    );
    // Alias targets are sent verbatim, one hop, without re-reading `[Host]`.
    assert_eq!(
        resolver.local_proxy_target("alias.example.test"),
        hostname("multi.example.test")
    );
    assert_eq!(
        resolver.local_proxy_target("named.example.test"),
        hostname("target.example.test")
    );
    assert_eq!(
        resolver.local_proxy_target("literal.example.test"),
        hostname("target.example.test")
    );
    assert_eq!(
        resolver.local_proxy_target("one.alias-wild.example.test"),
        hostname("wild-target.example.test")
    );
    assert_eq!(resolver.local_proxy_target("resolver.example.test"), None);
    assert_eq!(
        resolver.local_proxy_target("first.example.test"),
        None,
        "the first matching item wins even when it has no destination"
    );
    assert_eq!(resolver.local_proxy_target("192.0.2.99"), None);
    assert_eq!(resolver.local_proxy_target("unmapped.example.test"), None);
}

#[test]
fn alias_proxy_target_keeps_ip_literals_as_addresses() {
    assert_eq!(
        local_proxy_alias_target("[2001:db8::5]"),
        Some(LocalProxyTarget::Address("2001:db8::5".parse().unwrap()))
    );
    assert_eq!(
        local_proxy_alias_target("Target.Example.Test."),
        Some(LocalProxyTarget::Hostname("target.example.test".into()))
    );
    assert_eq!(local_proxy_alias_target(" "), None);
}

#[test]
fn proxy_target_random_choice_ignores_ip_family() {
    let addresses = [
        "192.0.2.1".parse().unwrap(),
        "2001:db8::1".parse().unwrap(),
        "192.0.2.2".parse().unwrap(),
    ];
    assert_eq!(
        choose_local_proxy_address(&addresses, |len| len - 1),
        Some("192.0.2.2".parse().unwrap())
    );
    assert_eq!(
        choose_local_proxy_address(&addresses, |_| 1),
        Some("2001:db8::1".parse().unwrap())
    );
    assert_eq!(choose_local_proxy_address(&[], |_| 0), None);
}

#[test]
fn proxy_target_is_not_filtered_by_the_ipv6_setting() {
    let profile = parse_str(
        "[Host]\n\
             v6only.example.test = 2001:db8::10\n\
             pinned.example.test = 2001:db8::11, server:192.0.2.53\n\
             mixed.example.test = 2001:db8::12, 2001:db8::13\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    for ipv6 in [false, true] {
        let resolver = DnsResolver::new(DnsConfig::from_profile(&profile, false, ipv6, None));
        let address = |text: &str| Some(LocalProxyTarget::Address(text.parse().unwrap()));
        assert_eq!(
            resolver.local_proxy_target("v6only.example.test"),
            address("2001:db8::10"),
            "ipv6 = {ipv6}"
        );
        assert_eq!(
            resolver.local_proxy_target("pinned.example.test"),
            address("2001:db8::11"),
            "ipv6 = {ipv6}"
        );
        assert!(
            resolver
                .local_proxy_target("mixed.example.test")
                .is_some_and(
                    |target| matches!(target, LocalProxyTarget::Address(a) if a.is_ipv6())
                ),
            "ipv6 = {ipv6}"
        );
    }
}

#[test]
fn explicit_wildcard_keeps_declaration_order_over_suffix_fallback() {
    let profile = parse_str(
        "[Host]\n\
             *.example.test = server:192.0.2.10\n\
             child.example.test = server:192.0.2.11\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let config = DnsConfig::from_profile(&profile, false, false, None);
    let mapping = config.host_mappings.lookup("child.example.test").unwrap();
    assert_eq!(mapping.pattern, "*.example.test");
}

#[tokio::test]
async fn multiple_host_resolvers_race_for_the_first_address_answer() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_address = silent.local_addr().unwrap();
    let (working_address, server) =
        spawn_udp_dns_once(|query| a_response(query, Ipv4Addr::new(203, 0, 113, 23))).await;
    let profile = parse_str(
        &format!("[Host]\nrace.test = server:{silent_address}, {working_address}\n"),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let resolver = DnsResolver::new(DnsConfig::from_profile(&profile, false, false, None));

    let diagnostic = resolver
        .query_diagnostic("race.test", 1, false)
        .await
        .unwrap();
    assert_eq!(
        diagnostic.addresses,
        vec!["203.0.113.23".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        diagnostic.server.as_deref(),
        Some(working_address.to_string().as_str())
    );
    let cached = resolver
        .query_diagnostic("race.test", 1, false)
        .await
        .unwrap();
    assert!(cached.cached);
    assert_eq!(cached.server, None);
    server.await.unwrap();
}

#[tokio::test]
async fn host_doh_resolver_reuses_the_encrypted_exchange_path() {
    let (doh_address, server) = spawn_http_doh_once(|query| {
        assert_eq!(parse_dns_question(query).unwrap().name, "mapped.test");
        a_response(query, Ipv4Addr::new(203, 0, 113, 24))
    })
    .await;
    let profile = parse_str(
        &format!("[Host]\nmapped.test = server:http://{doh_address}/dns-query\n"),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let resolver = DnsResolver::new(DnsConfig::from_profile(&profile, false, false, None));

    let diagnostic = resolver
        .query_diagnostic("mapped.test", 1, false)
        .await
        .unwrap();
    assert_eq!(
        diagnostic.addresses,
        vec!["203.0.113.24".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        diagnostic.server.as_deref(),
        Some(format!("http://{doh_address}/dns-query").as_str())
    );
    server.await.unwrap();
}

#[tokio::test]
async fn host_mappings_preserve_order_wildcards_and_addresses() {
    let profile = parse_str(
        "[Host]\n\
             *.example = 203.0.113.1\n\
             exact.example = 203.0.113.2\n\
             single?.test = 203.0.113.3, 2001:db8::3\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut config = DnsConfig::from_profile(&profile, false, true, None);
    config.use_system_resolvers = false;
    let resolver = DnsResolver::new(config);

    assert_eq!(
        resolver.resolve("exact.example").await,
        vec!["203.0.113.1".parse::<IpAddr>().unwrap()],
        "the first wildcard wins over a later exact item"
    );
    assert_eq!(
        resolver.resolve("single1.test").await,
        vec![
            "203.0.113.3".parse::<IpAddr>().unwrap(),
            "2001:db8::3".parse::<IpAddr>().unwrap(),
        ]
    );
    assert!(resolver.resolve("single12.test").await.is_empty());
    assert!(resolver.resolve("unmatched.invalid").await.is_empty());
}

/// Binds a loopback UDP socket on a port in the 19000-19999 test range.
async fn bind_test_udp() -> UdpSocket {
    for port in 19000..20000 {
        if let Ok(socket) = UdpSocket::bind(("127.0.0.1", port)).await {
            return socket;
        }
    }
    panic!("no loopback UDP port was free in the test range");
}

/// Answers A queries from a fixed name table and records every query name.
fn serve_alias_targets(
    socket: UdpSocket,
    answers: Vec<(&'static str, Ipv4Addr)>,
) -> (
    Arc<std::sync::Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let names = Arc::clone(&seen);
    let task = tokio::spawn(async move {
        let mut buffer = [0_u8; 1024];
        loop {
            let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let query = &buffer[..length];
            let name = parse_dns_question(query).unwrap().name;
            names.lock().unwrap().push(name.clone());
            let response = answers
                .iter()
                .find(|(target, _)| *target == name)
                .map_or_else(
                    || empty_response(query),
                    |(_, address)| a_response(query, *address),
                );
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    (seen, task)
}

#[tokio::test]
async fn host_alias_resolves_its_target_once_through_the_upstreams() {
    let upstream = bind_test_udp().await;
    let address = upstream.local_addr().unwrap();
    let (seen, task) = serve_alias_targets(
        upstream,
        vec![
            ("b1.target.example.test", Ipv4Addr::new(198, 51, 100, 1)),
            ("b2.target.example.test", Ipv4Addr::new(198, 51, 100, 2)),
            ("cdn.zone.example.test", Ipv4Addr::new(198, 51, 100, 3)),
            ("cycle-b.example.test", Ipv4Addr::new(198, 51, 100, 4)),
        ],
    );
    let profile = parse_str(
        "[Host]\n\
         a1.alias.example.test=b1.target.example.test\n\
         A2.Alias.Example.Test. = B2.Target.Example.Test.\n\
         0f0f0f0f-1111-2222-3333-444444444444.alias.example.test=b1.target.example.test\n\
         *.zone.example.test = cdn.zone.example.test\n\
         b1.target.example.test = 192.0.2.99\n\
         cycle-a.example.test = cycle-b.example.test\n\
         cycle-b.example.test = cycle-a.example.test\n\
         invalid.example.test = bad alias\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut config = DnsConfig::from_profile(&profile, false, false, None);
    config.servers = vec![address];
    config.use_system_resolvers = false;
    let resolver = DnsResolver::new(config);
    let ip = |text: &str| vec![text.parse::<IpAddr>().unwrap()];

    assert_eq!(
        resolver.resolve("a1.alias.example.test").await,
        ip("198.51.100.1"),
        "the alias target is asked upstream, not matched against its own item"
    );
    assert_eq!(
        resolver.resolve("b1.target.example.test").await,
        ip("192.0.2.99")
    );
    assert_eq!(
        resolver.resolve("A2.ALIAS.example.test.").await,
        ip("198.51.100.2")
    );
    assert_eq!(
        resolver
            .resolve("0f0f0f0f-1111-2222-3333-444444444444.alias.example.test")
            .await,
        ip("198.51.100.1")
    );
    assert_eq!(
        resolver.resolve("img.zone.example.test").await,
        ip("198.51.100.3"),
        "a wildcard may alias to a name inside its own zone"
    );
    assert_eq!(
        resolver.resolve("cycle-a.example.test").await,
        ip("198.51.100.4"),
        "mutual aliases take one hop and cannot loop"
    );
    assert!(resolver.resolve("invalid.example.test").await.is_empty());
    task.abort();
    let seen = seen.lock().unwrap().clone();
    assert!(
        seen.iter()
            .all(|name| !name.contains(".alias.") && name != "img.zone.example.test"),
        "the original alias names never reach the upstream: {seen:?}"
    );
    assert!(seen.iter().any(|name| name == "b2.target.example.test"));
}

#[tokio::test]
async fn host_alias_with_servers_resolves_its_target_through_those_servers() {
    let global = bind_test_udp().await;
    let global_address = global.local_addr().unwrap();
    let (global_seen, global_task) = serve_alias_targets(
        global,
        vec![("via.target.example.test", Ipv4Addr::new(198, 51, 100, 8))],
    );
    let item = bind_test_udp().await;
    let item_address = item.local_addr().unwrap();
    let (item_seen, item_task) = serve_alias_targets(
        item,
        vec![("via.target.example.test", Ipv4Addr::new(203, 0, 113, 7))],
    );
    let profile = parse_str(
        &format!(
            "[Host]\n\
             via.alias.example.test = via.target.example.test, server:{item_address}\n\
             Tight.Alias.Example.Test.=Via.Target.Example.Test.,server:{item_address}\n\
             pinned.example.test = 192.0.2.77, server:{item_address}\n\
             several.example.test = 192.0.2.1, 192.0.2.2, server:{item_address}\n"
        ),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut config = DnsConfig::from_profile(&profile, false, false, None);
    config.servers = vec![global_address];
    config.use_system_resolvers = false;
    let resolver = DnsResolver::new(config);
    let ip = |text: &str| vec![text.parse::<IpAddr>().unwrap()];

    assert_eq!(
        resolver.resolve("via.alias.example.test").await,
        ip("203.0.113.7")
    );
    assert_eq!(
        resolver.resolve("tight.alias.example.test").await,
        ip("203.0.113.7")
    );
    assert_eq!(
        resolver.resolve("pinned.example.test").await,
        ip("192.0.2.77"),
        "an address with servers is answered locally"
    );
    assert!(
        resolver.resolve("several.example.test").await.is_empty(),
        "servers apply to one target only"
    );
    global_task.abort();
    item_task.abort();
    let global_seen = global_seen.lock().unwrap().clone();
    let item_seen = item_seen.lock().unwrap().clone();
    assert!(
        !global_seen
            .iter()
            .any(|name| name == "via.target.example.test"),
        "the target skips the global upstreams: {global_seen:?}"
    );
    assert!(
        item_seen
            .iter()
            .all(|name| name == "via.target.example.test"),
        "only the target reaches the item's servers: {item_seen:?}"
    );

    for (value, kind) in [
        ("target.example.test, server:192.0.2.53", Some("alias")),
        (
            "target.example.test,server:192.0.2.53,198.51.100.53",
            Some("alias"),
        ),
        ("target.example.test, server:system", Some("alias")),
        ("192.0.2.1, server:192.0.2.53", Some("addresses")),
        ("192.0.2.1, 192.0.2.2, server:192.0.2.53", None),
        ("target.example.test, server:", None),
        ("target.example.test, server:not a server", None),
        (", server:192.0.2.53", None),
        ("bad target, server:192.0.2.53", None),
    ] {
        assert_eq!(
            super::inspect_host_mapping("alias.example.test", value).ok(),
            kind,
            "{value}"
        );
    }
    for value in [
        "target.example.test",
        "target.example.test, server:192.0.2.53",
    ] {
        for name in ["DOMAIN-SET:hosts", "RULE-SET:hosts"] {
            assert_eq!(
                super::inspect_host_mapping(name, value).ok(),
                Some("alias"),
                "{name} = {value}"
            );
        }
    }
    assert!(super::inspect_host_mapping("DOMAIN-SET:hosts", "script:resolver").is_err());
    assert!(super::inspect_host_mapping("DOMAIN-SET:hosts", "bad alias").is_err());
}

#[tokio::test]
async fn host_set_alias_maps_every_set_domain_like_a_single_alias() {
    let upstream = bind_test_udp().await;
    let upstream_address = upstream.local_addr().unwrap();
    let (seen, task) = serve_alias_targets(
        upstream,
        vec![
            ("set-target.example.test", Ipv4Addr::new(198, 51, 100, 21)),
            (
                "pinned-target.example.test",
                Ipv4Addr::new(198, 51, 100, 22),
            ),
        ],
    );
    let item = bind_test_udp().await;
    let item_address = item.local_addr().unwrap();
    let (item_seen, item_task) = serve_alias_targets(
        item,
        vec![("pinned-target.example.test", Ipv4Addr::new(203, 0, 113, 23))],
    );
    let profile = parse_str(
        &format!(
            "[Ruleset Plain]\n\
             DOMAIN,exact.set.test\n\
             DOMAIN-SUFFIX,suffix.set.test\n\
             IP-CIDR,192.0.2.0/24\n\
             [Ruleset Pinned]\n\
             DOMAIN,pinned.set.test\n\
             [Host]\n\
             RULE-SET:Plain = Set-Target.Example.Test.\n\
             RULE-SET:Pinned = pinned-target.example.test, server:{item_address}\n\
             exact.set.test = 192.0.2.1\n"
        ),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut config = DnsConfig::from_profile(&profile, false, false, None)
        .with_host_set_mappings(
            &profile,
            std::env::temp_dir(),
            &HashMap::new(),
            &HashMap::new(),
        )
        .unwrap();
    config.servers = vec![upstream_address];
    config.use_system_resolvers = false;
    let resolver = DnsResolver::new(config);
    let ip = |text: &str| vec![text.parse::<IpAddr>().unwrap()];
    let hostname = |name: &str| Some(LocalProxyTarget::Hostname(name.into()));

    // Every domain of the set maps to the alias; the first match wins, so the
    // later direct item for the same name never applies.
    assert_eq!(
        resolver.resolve("exact.set.test").await,
        ip("198.51.100.21")
    );
    assert_eq!(
        resolver.resolve("a.suffix.set.test").await,
        ip("198.51.100.21")
    );
    assert_eq!(
        resolver.resolve("pinned.set.test").await,
        ip("203.0.113.23"),
        "`target, server:dns` resolves the target through its own servers"
    );
    assert_eq!(
        resolver.local_proxy_target("a.suffix.set.test"),
        hostname("set-target.example.test")
    );
    assert_eq!(
        resolver.local_proxy_target("pinned.set.test"),
        hostname("pinned-target.example.test")
    );
    assert_eq!(resolver.local_proxy_target("other.example.test"), None);
    task.abort();
    item_task.abort();
    let seen = seen.lock().unwrap().clone();
    assert!(
        seen.iter()
            .all(|name| name.ends_with("-target.example.test")),
        "only alias targets reach the upstream: {seen:?}"
    );
    assert!(
        item_seen
            .lock()
            .unwrap()
            .iter()
            .all(|name| name == "pinned-target.example.test")
    );
}

#[tokio::test]
async fn proxy_server_resolution_honors_host_mappings() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let profile = parse_str(
        "[Host]\nproxy.example.test = 203.0.113.53\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut config = DnsConfig::from_profile(&profile, false, false, None);
    config.servers = vec![upstream_address];
    let resolver = DnsResolver::new(config);

    assert_eq!(
        resolver.resolve("proxy.example.test").await,
        vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        resolver.resolve_proxy_server("proxy.example.test").await,
        vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
    );
    let mut query = [0_u8; 512];
    assert_eq!(
        upstream.try_recv_from(&mut query).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "a static Host mapping answers without asking the upstream"
    );
}

#[test]
fn host_wildcards_match_the_whole_hostname() {
    assert!(DomainWildcardPattern::new("*google.com").is_match("google.com"));
    assert!(DomainWildcardPattern::new("*google.com").is_match("foo.google.com"));
    assert!(DomainWildcardPattern::new("*google.com").is_match("bargoogle.com"));
    assert!(!DomainWildcardPattern::new("*.google.com").is_match("google.com"));
    assert!(DomainWildcardPattern::new("host?.test").is_match("host1.test"));
    assert!(!DomainWildcardPattern::new("host?.test").is_match("host12.test"));
}

fn add_edns(mut query: Vec<u8>, payload_size: u16) -> Vec<u8> {
    query[10..12].copy_from_slice(&1u16.to_be_bytes());
    query.push(0);
    query.extend_from_slice(&41u16.to_be_bytes());
    query.extend_from_slice(&payload_size.to_be_bytes());
    query.extend_from_slice(&0u32.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    query
}

/// Assert a well-formed negative answer and return its SOA TTL. An
/// `expected_ttl` of zero skips the TTL comparison.
fn assert_negative_answer(query: &[u8], response: &[u8], rcode: u16, expected_ttl: u32) -> u32 {
    let question = parse_dns_question(query).unwrap();
    let flags = u16::from_be_bytes([response[2], response[3]]);
    let query_flags = u16::from_be_bytes([query[2], query[3]]);
    assert_eq!(&response[..2], &query[..2], "transaction id");
    assert_ne!(flags & 0x8000, 0, "QR");
    assert_eq!(flags & 0x0100, query_flags & 0x0100, "RD echoed");
    assert_ne!(flags & 0x0080, 0, "RA");
    assert_eq!(flags & 0x0010, query_flags & 0x0010, "CD echoed");
    assert_eq!(flags & 0x0200, 0, "TC");
    assert_eq!(flags & 0x000f, rcode);
    assert_eq!(u16::from_be_bytes([response[4], response[5]]), 1, "QDCOUNT");
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0, "ANCOUNT");
    assert_eq!(u16::from_be_bytes([response[8], response[9]]), 1, "NSCOUNT");
    assert_eq!(
        u16::from_be_bytes([response[10], response[11]]),
        0,
        "ARCOUNT"
    );
    assert_eq!(
        &response[12..question.end],
        &query[12..question.end],
        "question"
    );
    let soa = &response[question.end..];
    assert_eq!(soa.len(), 12 + 24, "one SOA record");
    assert_eq!(&soa[..2], &[0xc0, 0x0c]);
    assert_eq!(u16::from_be_bytes([soa[2], soa[3]]), 6, "SOA type");
    assert_eq!(u16::from_be_bytes([soa[4], soa[5]]), 1, "IN class");
    let ttl = u32::from_be_bytes([soa[6], soa[7], soa[8], soa[9]]);
    assert_eq!(u16::from_be_bytes([soa[10], soa[11]]), 24, "RDLENGTH");
    let minimum = u32::from_be_bytes([soa[32], soa[33], soa[34], soa[35]]);
    assert_eq!(minimum, ttl, "SOA minimum matches record TTL");
    if expected_ttl != 0 {
        assert_eq!(ttl, expected_ttl);
    }
    assert_eq!(dns_udp_payload_limit(response).unwrap(), 512);
    ttl
}
