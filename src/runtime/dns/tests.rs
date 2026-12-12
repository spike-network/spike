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

/// Binds a TCP listener and a UDP socket to the same loopback port, retrying
/// when another process already owns the UDP side of the ephemeral TCP port.
#[cfg(target_os = "macos")]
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

fn empty_response(query: &[u8]) -> Vec<u8> {
    let end = parse_dns_question(query).map_or(query.len(), |q| q.end);
    let mut response = query[..end].to_vec();
    response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    response[6..12].fill(0);
    response
}

#[tokio::test]
async fn dns_record_dump_preserves_host_actions_and_answering_server() {
    let profile = parse_str(
        "[General]\nread-etc-hosts = false\n[Host]\nmapped.example.test = 192.0.2.1\nalias.example.test = mapped.example.test\n*.custom.example.test = server:192.0.2.53\n",
        &ParseOptions { expand_includes: false, ..Default::default() },
    ).unwrap();
    let general = GeneralSettings::from_profile(&profile);
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        let (length, peer) = server.recv_from(&mut query).await.unwrap();
        server
            .send_to(
                &a_response_with_ttl(&query[..length], Ipv4Addr::new(203, 0, 113, 1), 60),
                peer,
            )
            .await
            .unwrap();
    });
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
    let records = resolver.dump_records(20).await;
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
    assert_eq!(resolver.dump_records(2).await.len(), 2);
}

#[tokio::test]
async fn upstream_probe_measures_each_configured_server_without_system_fallback() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        let (length, peer) = server.recv_from(&mut query).await.unwrap();
        server
            .send_to(&empty_response(&query[..length]), peer)
            .await
            .unwrap();
    });
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![address],
        use_system_resolvers: false,
        ..Default::default()
    });
    let probes = resolver.probe_upstreams().await;
    assert_eq!(probes.len(), 1);
    assert_eq!(probes[0].server, address.to_string());
    assert!(probes[0].delay_us.is_some_and(|delay| delay > 0));
    assert!(probes[0].error.is_none());
    task.await.unwrap();
}

#[tokio::test]
async fn upstream_probe_reports_dns_error_for_one_server() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        let (length, peer) = server.recv_from(&mut query).await.unwrap();
        let mut response = empty_response(&query[..length]);
        response[2..4].copy_from_slice(&0x8182u16.to_be_bytes());
        server.send_to(&response, peer).await.unwrap();
    });
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![address],
        use_system_resolvers: false,
        ..Default::default()
    });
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let query = read_dot_query(&mut stream).await;
        write_dot_response(&mut stream, &query).await;
    });
    let resolver = DnsResolver::new(DnsConfig {
        encrypted: vec![EncryptedUpstream::Tcp {
            host: "tcp-dns.test".into(),
            port,
        }],
        encrypted_configured: true,
        use_system_resolvers: false,
        static_hosts: HashMap::from([("tcp-dns.test".into(), vec![Ipv4Addr::LOCALHOST.into()])]),
        ..Default::default()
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
    let certified = rcgen::generate_simple_self_signed(vec!["dot.test".into()]).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                .into(),
        )
        .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

fn encrypted_quic_test_endpoint(server_name: &str, alpn: &[u8]) -> quinn::Endpoint {
    use quinn::crypto::rustls::QuicServerConfig;

    let certified = rcgen::generate_simple_self_signed(vec![server_name.into()]).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                .into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![alpn.to_vec()];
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
    stream.write_u16(response.len() as u16).await.unwrap();
    stream.write_all(&response).await.unwrap();
    stream.flush().await.unwrap();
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
        .with_loaded_host_set_mappings(&profile, fixture.0.clone(), &HashMap::new(), &local)
        .unwrap();
    assert_eq!(config.host_mappings.len(), 1);
    assert_eq!(config.host_mappings[0].pattern, "frozen.example.test");
    assert!(
        DnsConfig::from_profile(&profile, false, false, None)
            .with_loaded_host_set_mappings(
                &profile,
                fixture.0.clone(),
                &HashMap::new(),
                &HashMap::new()
            )
            .is_err()
    );
    let ordinary = DnsConfig::from_profile(&profile, false, false, None)
        .with_host_set_mappings(&profile, fixture.0.clone(), &HashMap::new())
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
            .with_host_set_mappings(&profile, std::env::temp_dir(), &HashMap::new())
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
    let endpoint = |host| match matching_host_mapping(&config.host_mappings, host) {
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
    let mapping = matching_host_mapping(&config.host_mappings, "child.example.test").unwrap();
    assert_eq!(mapping.pattern, "*.example.test");
}

#[tokio::test]
async fn multiple_host_resolvers_race_for_the_first_address_answer() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_address = silent.local_addr().unwrap();
    let working = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let working_address = working.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        let (length, peer) = working.recv_from(&mut query).await.unwrap();
        let response = a_response(&query[..length], Ipv4Addr::new(203, 0, 113, 23));
        working.send_to(&response, peer).await.unwrap();
    });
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
    let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_address = doh.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = doh.accept().await.unwrap();
        let query = read_http_request(&mut stream).await;
        assert_eq!(parse_dns_question(&query).unwrap().name, "mapped.test");
        let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 24));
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
        .with_host_set_mappings(&profile, std::env::temp_dir(), &HashMap::new())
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

#[test]
fn encrypted_parse_doh_doh3_dot_and_doq() {
    let list = parse_encrypted_list(Some(
        "tcp://dns.example:5353, https://cloudflare-dns.com/dns-query, tls://1.1.1.1, 8.8.8.8, quic://dns.example:8853, h3://dns.example/dns-query",
    ));
    assert_eq!(list.len(), 6);
    assert!(matches!(
        &list[0],
        EncryptedUpstream::Tcp { host, port }
            if host == "dns.example" && *port == 5353
    ));
    assert!(matches!(list[1], EncryptedUpstream::Doh { .. }));
    assert!(matches!(list[2], EncryptedUpstream::Dot { .. }));
    assert!(matches!(list[3], EncryptedUpstream::Dot { .. }));
    assert!(matches!(
        &list[4],
        EncryptedUpstream::Doq { host, port }
            if host == "dns.example" && *port == 8853
    ));
    assert!(matches!(
        &list[5],
        EncryptedUpstream::Doh3 { url }
            if url == "h3://dns.example/dns-query"
    ));
    assert!(matches!(
        parse_encrypted_list(Some("quic://[2001:db8::53]"))[0],
        EncryptedUpstream::Doq { ref host, port }
            if host == "2001:db8::53" && port == 853
    ));
    assert!(parse_encrypted_list(Some("quic://dns.example/path")).is_empty());
    assert!(parse_encrypted_list(Some("h3://mock-user@dns.example/dns-query")).is_empty());
}

#[test]
fn dns_server_parse_separates_udp_and_tcp_endpoints() {
    let (plain, tcp, configured, use_system) = parse_dns_server_list(
        Some(
            "192.0.2.53, tcp://dns.example:5353, tcp://[2001:db8::53], https://doh.example.test/dns-query, h3://doh3.example.test/dns-query, tls://dot.example.test, quic://doq.example.test, system, [2001:db8::54]:53",
        ),
        false,
    );
    assert!(configured);
    assert!(use_system);
    assert_eq!(plain, ["192.0.2.53:53".parse().unwrap()]);
    assert!(matches!(
        &tcp[0],
        EncryptedUpstream::Tcp { host, port }
            if host == "dns.example" && *port == 5353
    ));
    assert!(matches!(
        &tcp[1],
        EncryptedUpstream::Tcp { host, port }
            if host == "2001:db8::53" && *port == 53
    ));
    assert!(
        matches!(&tcp[2], EncryptedUpstream::Doh { url } if url == "https://doh.example.test/dns-query")
    );
    assert!(
        matches!(&tcp[3], EncryptedUpstream::Doh3 { url } if url == "h3://doh3.example.test/dns-query")
    );
    assert!(matches!(&tcp[4], EncryptedUpstream::Dot { sni, .. } if sni == "dot.example.test"));
    assert!(
        matches!(&tcp[5], EncryptedUpstream::Doq { host, port } if host == "doq.example.test" && *port == 853)
    );
    let (_, invalid, configured, use_system) =
        parse_dns_server_list(Some("tcp://dns.example/path"), false);
    assert!(configured, "invalid TCP intent must remain fail-closed");
    assert!(invalid.is_empty());
    assert!(!use_system);
    assert!(parse_dns_server_list(None, false).3);

    let profile = parse_str(
        "[General]\ndns-server = 192.0.2.53, tcp://dns.example:5353\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let general = GeneralSettings::from_profile(&profile);
    let config = DnsConfig::from_general(&profile, &general);
    assert!(config.encrypted_configured);
    assert!(!config.use_system_resolvers);
    assert_eq!(config.servers, ["192.0.2.53:53".parse().unwrap()]);
    assert!(matches!(
        &config.encrypted[0],
        EncryptedUpstream::Tcp { host, port }
            if host == "dns.example" && *port == 5353
    ));
}

#[tokio::test]
async fn explicit_dns_servers_do_not_fall_back_to_the_system_resolver() {
    let resolver = DnsResolver::new(DnsConfig {
        use_system_resolvers: false,
        read_etc_hosts: false,
        ..Default::default()
    });
    assert!(resolver.resolve("unresolved.example.test").await.is_empty());

    let resolver = DnsResolver::new(DnsConfig {
        use_system_resolvers: true,
        read_etc_hosts: false,
        ..Default::default()
    });
    assert!(!resolver.resolve("localhost").await.is_empty());
}

#[tokio::test]
async fn system_address_lookup_is_bounded_and_deduplicated() {
    let answer = query_system_addresses("localhost", true).await.unwrap();
    assert!(!answer.ips.is_empty());
    for (index, address) in answer.ips.iter().enumerate() {
        assert!(!answer.ips[..index].contains(address));
    }
}

#[tokio::test]
async fn tcp_dns_uses_rfc_framing_and_reuses_one_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut names = Vec::new();
        for _ in 0..2 {
            let query = read_dot_query(&mut stream).await;
            names.push(parse_dns_question(&query).unwrap().name);
            write_dot_response(&mut stream, &query).await;
        }
        names
    });
    let resolver = DnsResolver::new(DnsConfig {
        encrypted: vec![EncryptedUpstream::Tcp {
            host: "tcp-dns.test".into(),
            port,
        }],
        encrypted_configured: true,
        read_etc_hosts: false,
        static_hosts: HashMap::from([("tcp-dns.test".into(), vec![Ipv4Addr::LOCALHOST.into()])]),
        ..Default::default()
    });

    for name in ["tcp-first.test", "tcp-second.test"] {
        let query = build_query(name, 1).unwrap();
        let addresses = resolver
            .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
            .await
            .unwrap();
        assert_eq!(
            addresses.ips,
            vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
        );
    }
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap(),
        ["tcp-first.test", "tcp-second.test"]
    );
}

#[tokio::test]
async fn tcp_dns_makes_udp_peer_bootstrap_only() {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bootstrap_address = bootstrap.local_addr().unwrap();
    let bootstrap_task = tokio::spawn(async move {
        let mut packet = [0u8; 512];
        let (length, peer) = bootstrap.recv_from(&mut packet).await.unwrap();
        let question = parse_dns_question(&packet[..length]).unwrap();
        let response = a_response(&packet[..length], Ipv4Addr::LOCALHOST);
        bootstrap.send_to(&response, peer).await.unwrap();
        let leaked =
            tokio::time::timeout(Duration::from_millis(150), bootstrap.recv_from(&mut packet))
                .await
                .ok()
                .and_then(Result::ok)
                .and_then(|(length, _)| parse_dns_question(&packet[..length]).ok())
                .map(|question| question.name);
        (question.name, leaked)
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        for _ in 0..2 {
            let query = read_dot_query(&mut stream).await;
            write_dot_response(&mut stream, &query).await;
        }
    });
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![bootstrap_address],
        encrypted: vec![EncryptedUpstream::Tcp {
            host: "tcp-dns.test".into(),
            port,
        }],
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    });
    for name in ["tcp-target-first.test", "tcp-target-second.test"] {
        let result = resolver.query_diagnostic(name, 1, false).await.unwrap();
        assert_eq!(
            result.addresses,
            ["203.0.113.53".parse::<IpAddr>().unwrap()]
        );
    }
    server.await.unwrap();
    let (bootstrap_name, leaked) = bootstrap_task.await.unwrap();
    assert_eq!(bootstrap_name, "tcp-dns.test");
    assert_eq!(leaked, None, "target query leaked to UDP DNS: {leaked:?}");
}

#[tokio::test]
async fn tcp_dns_follow_outbound_uses_dns_protocol_rule() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let query = read_dot_query(&mut stream).await;
        write_dot_response(&mut stream, &query).await;
        parse_dns_question(&query).unwrap().name
    });
    let resolver = outbound_resolver(
        DnsConfig {
            encrypted: vec![EncryptedUpstream::Tcp {
                host: "tcp-dns.test".into(),
                port,
            }],
            encrypted_configured: true,
            follow_outbound: true,
            read_etc_hosts: false,
            static_hosts: HashMap::from([(
                "tcp-dns.test".into(),
                vec![Ipv4Addr::LOCALHOST.into()],
            )]),
            ..Default::default()
        },
        "[Rule]\nPROTOCOL,DNS,DIRECT\nFINAL,REJECT\n",
        None,
    )
    .await;
    let query = build_query("tcp-policy.test", 1).unwrap();
    let addresses = resolver
        .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
        .await
        .unwrap();
    assert_eq!(
        addresses.ips,
        vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(server.await.unwrap(), "tcp-policy.test");
}

#[tokio::test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn diagnostic_interface_binds_doh3_socket() {
    #[cfg(target_os = "macos")]
    let interface = "lo0";
    #[cfg(target_os = "linux")]
    let interface = "lo";
    let endpoint = encrypted_quic_test_endpoint("doh3.test", b"h3");
    let port = endpoint.local_addr().unwrap().port();
    let server = tokio::spawn(serve_doh3_queries(endpoint, 1));
    let resolver = DnsResolver::new(DnsConfig {
        encrypted: vec![EncryptedUpstream::Doh3 {
            url: format!("h3://doh3.test:{port}/dns-query"),
        }],
        encrypted_configured: true,
        skip_cert_verify: true,
        read_etc_hosts: false,
        static_hosts: HashMap::from([("doh3.test".into(), vec![Ipv4Addr::LOCALHOST.into()])]),
        ..Default::default()
    });
    let result = resolver
        .query_diagnostic_on_interface("bound-doh3.test", 1, interface)
        .await
        .unwrap();
    assert_eq!(result.source, "encrypted");
    assert_eq!(
        result.addresses,
        vec!["203.0.113.55".parse::<IpAddr>().unwrap()]
    );
    let (names, _endpoint, _connection, _h3) = server.await.unwrap();
    assert_eq!(names, ["bound-doh3.test"]);
}

#[tokio::test]
async fn doh3_posts_dns_messages_and_reuses_one_connection() {
    const QUERIES: usize = 128;
    let endpoint = encrypted_quic_test_endpoint("doh3.test", b"h3");
    let port = endpoint.local_addr().unwrap().port();
    let server = tokio::spawn(serve_doh3_queries(endpoint, QUERIES));
    let resolver = DnsResolver::new(DnsConfig {
        encrypted: vec![EncryptedUpstream::Doh3 {
            url: format!("h3://doh3.test:{port}/dns-query"),
        }],
        encrypted_configured: true,
        skip_cert_verify: true,
        read_etc_hosts: false,
        static_hosts: HashMap::from([("doh3.test".into(), vec![Ipv4Addr::LOCALHOST.into()])]),
        ..Default::default()
    });

    let expected = (0..QUERIES)
        .map(|index| format!("query-{index}.example.test"))
        .collect::<Vec<_>>();
    for name in &expected {
        let query = build_query(name, 1).unwrap();
        let addresses = resolver
            .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
            .await
            .unwrap();
        assert_eq!(
            addresses.ips,
            vec!["203.0.113.55".parse::<IpAddr>().unwrap()]
        );
    }
    let (names, _endpoint, _connection, _h3) = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(names, expected);
}

#[tokio::test]
async fn doh3_follow_outbound_uses_doh3_protocol_rule() {
    let endpoint = encrypted_quic_test_endpoint("doh3.test", b"h3");
    let port = endpoint.local_addr().unwrap().port();
    let server = tokio::spawn(serve_doh3_queries(endpoint, 1));
    let resolver = outbound_resolver(
        DnsConfig {
            encrypted: vec![EncryptedUpstream::Doh3 {
                url: format!("h3://doh3.test:{port}/dns-query"),
            }],
            encrypted_configured: true,
            follow_outbound: true,
            skip_cert_verify: true,
            read_etc_hosts: false,
            static_hosts: HashMap::from([("doh3.test".into(), vec![Ipv4Addr::LOCALHOST.into()])]),
            ..Default::default()
        },
        "[Rule]\nPROTOCOL,DOH3,DIRECT\nFINAL,REJECT\n",
        None,
    )
    .await;
    let query = build_query("doh3-policy.test", 1).unwrap();
    let addresses = resolver
        .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
        .await
        .unwrap();
    assert_eq!(
        addresses.ips,
        vec!["203.0.113.55".parse::<IpAddr>().unwrap()]
    );
    let (names, _endpoint, _connection, _h3) = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(names, ["doh3-policy.test"]);
}

#[tokio::test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn diagnostic_interface_binds_doq_socket() {
    #[cfg(target_os = "macos")]
    let interface = "lo0";
    #[cfg(target_os = "linux")]
    let interface = "lo";
    let endpoint = encrypted_quic_test_endpoint("doq.test", b"doq");
    let port = endpoint.local_addr().unwrap().port();
    let server = tokio::spawn(serve_doq_queries(endpoint, 1));
    let resolver = DnsResolver::new(DnsConfig {
        encrypted: vec![EncryptedUpstream::Doq {
            host: "doq.test".into(),
            port,
        }],
        encrypted_configured: true,
        skip_cert_verify: true,
        read_etc_hosts: false,
        static_hosts: HashMap::from([("doq.test".into(), vec![Ipv4Addr::LOCALHOST.into()])]),
        ..Default::default()
    });
    let result = resolver
        .query_diagnostic_on_interface("bound-doq.test", 1, interface)
        .await
        .unwrap();
    assert_eq!(result.source, "encrypted");
    assert_eq!(
        result.addresses,
        vec!["203.0.113.54".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(server.await.unwrap(), ["bound-doq.test"]);
}

#[tokio::test]
async fn doq_uses_rfc_framing_and_reuses_one_connection() {
    let endpoint = encrypted_quic_test_endpoint("doq.test", b"doq");
    let port = endpoint.local_addr().unwrap().port();
    let server = tokio::spawn(serve_doq_queries(endpoint, 2));
    let resolver = DnsResolver::new(DnsConfig {
        encrypted: vec![EncryptedUpstream::Doq {
            host: "doq.test".into(),
            port,
        }],
        encrypted_configured: true,
        skip_cert_verify: true,
        read_etc_hosts: false,
        static_hosts: HashMap::from([("doq.test".into(), vec![Ipv4Addr::LOCALHOST.into()])]),
        ..Default::default()
    });

    for name in ["doq-first.test", "doq-second.test"] {
        let query = build_query(name, 1).unwrap();
        let addresses = resolver
            .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
            .await
            .unwrap();
        assert_eq!(
            addresses.ips,
            vec!["203.0.113.54".parse::<IpAddr>().unwrap()]
        );
    }
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap(),
        ["doq-first.test", "doq-second.test"]
    );
}

#[tokio::test]
async fn doq_rejects_an_untrusted_certificate() {
    let endpoint = encrypted_quic_test_endpoint("doq.test", b"doq");
    let port = endpoint.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let incoming = endpoint.accept().await.unwrap();
        incoming.await
    });
    let resolver = DnsResolver::new(DnsConfig {
        encrypted: vec![EncryptedUpstream::Doq {
            host: "doq.test".into(),
            port,
        }],
        encrypted_configured: true,
        read_etc_hosts: false,
        static_hosts: HashMap::from([("doq.test".into(), vec![Ipv4Addr::LOCALHOST.into()])]),
        ..Default::default()
    });
    let query = build_query("doq-cert.test", 1).unwrap();
    let error = resolver
        .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("DoQ QUIC handshake"),
        "{error:#}"
    );
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn doq_follow_outbound_uses_doq_protocol_rule() {
    let endpoint = encrypted_quic_test_endpoint("doq.test", b"doq");
    let port = endpoint.local_addr().unwrap().port();
    let server = tokio::spawn(serve_doq_queries(endpoint, 1));
    let resolver = outbound_resolver(
        DnsConfig {
            encrypted: vec![EncryptedUpstream::Doq {
                host: "doq.test".into(),
                port,
            }],
            encrypted_configured: true,
            follow_outbound: true,
            skip_cert_verify: true,
            read_etc_hosts: false,
            static_hosts: HashMap::from([("doq.test".into(), vec![Ipv4Addr::LOCALHOST.into()])]),
            ..Default::default()
        },
        "[Rule]\nPROTOCOL,DOQ,DIRECT\nFINAL,REJECT\n",
        None,
    )
    .await;
    let query = build_query("doq-policy.test", 1).unwrap();
    let addresses = resolver
        .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
        .await
        .unwrap();
    assert_eq!(
        addresses.ips,
        vec!["203.0.113.54".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap(),
        ["doq-policy.test"]
    );
}

#[test]
fn encrypted_off_does_not_enable_fail_closed_mode() {
    assert!(!encrypted_dns_is_explicitly_enabled("off"));
    assert!(!encrypted_dns_is_explicitly_enabled("  "));
    assert!(encrypted_dns_is_explicitly_enabled("quic://dns.example"));
}

#[tokio::test]
async fn encrypted_failure_never_falls_back_to_plain_or_system_dns() {
    let plain = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let plain_address = plain.local_addr().unwrap();
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_address = closed.local_addr().unwrap();
    drop(closed);

    let resolver = DnsResolver::new(DnsConfig {
        read_etc_hosts: false,
        servers: vec![plain_address],
        failed_servers: vec![DnsFallbackUpstream::Udp(plain_address)],
        encrypted: vec![EncryptedUpstream::Doh {
            url: format!("http://{closed_address}/dns-query"),
        }],
        ..Default::default()
    });
    let result = resolver
        .query_diagnostic("no-plaintext-leak.invalid", 1, false)
        .await
        .unwrap();

    assert!(result.addresses.is_empty());
    assert!(
        result
            .steps
            .iter()
            .any(|step| step.stage == "encrypted" && step.status == "failed")
    );
    for stage in ["plain", "system", "failed-server"] {
        assert!(
            result
                .steps
                .iter()
                .any(|step| { step.stage == stage && step.status == "blocked-encrypted" })
        );
    }
    let mut packet = [0u8; 512];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), plain.recv_from(&mut packet))
            .await
            .is_err(),
        "target query leaked to the configured plain DNS server"
    );
}

#[tokio::test]
async fn failed_server_runs_after_normal_chain_and_is_diagnostic() {
    let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fallback_address = fallback.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        let (length, peer) = fallback.recv_from(&mut query).await.unwrap();
        let response = a_response(&query[..length], Ipv4Addr::new(203, 0, 113, 90));
        fallback.send_to(&response, peer).await.unwrap();
    });
    let resolver = DnsResolver::new(DnsConfig {
        read_etc_hosts: false,
        failed_servers: vec![DnsFallbackUpstream::Udp(fallback_address)],
        use_system_resolvers: false,
        ..Default::default()
    });

    let result = resolver
        .query_diagnostic("fallback-only.invalid", 1, false)
        .await
        .unwrap();
    assert_eq!(
        result.addresses,
        ["203.0.113.90".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(result.source, "failed-server");
    assert!(
        result
            .steps
            .iter()
            .any(|step| { step.stage == "failed-server" && step.status == "success" })
    );
    server.await.unwrap();
}

#[tokio::test]
async fn normal_dns_success_skips_failed_server() {
    let normal = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let normal_address = normal.local_addr().unwrap();
    let normal_task = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        let (length, peer) = normal.recv_from(&mut query).await.unwrap();
        let response = a_response(&query[..length], Ipv4Addr::new(203, 0, 113, 91));
        normal.send_to(&response, peer).await.unwrap();
    });
    let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fallback_address = fallback.local_addr().unwrap();
    let fallback_task = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        tokio::time::timeout(Duration::from_millis(250), fallback.recv_from(&mut query)).await
    });
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![normal_address],
        failed_servers: vec![DnsFallbackUpstream::Udp(fallback_address)],
        read_etc_hosts: false,
        use_system_resolvers: false,
        ..Default::default()
    });

    let result = resolver
        .query_diagnostic("normal-first.invalid", 1, false)
        .await
        .unwrap();
    assert_eq!(result.source, "plain");
    assert!(
        result
            .steps
            .iter()
            .any(|step| { step.stage == "failed-server" && step.status == "skipped" })
    );
    normal_task.await.unwrap();
    assert!(fallback_task.await.unwrap().is_err());
}

#[tokio::test]
async fn invalid_only_encrypted_config_never_leaks_to_plain_dns() {
    let plain = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let plain_address = plain.local_addr().unwrap();
    let profile = parse_str(
            &format!(
                "[General]\ndns-server = {plain_address}\n\
                 encrypted-dns-server = quic://dns.example/dns-query, h3://dns.example/dns-query#fragment\n"
            ),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
    let general = GeneralSettings::from_profile(&profile);
    let config = DnsConfig::from_general(&profile, &general);
    assert!(config.encrypted_configured);
    assert!(config.encrypted.is_empty());
    let resolver = DnsResolver::new(config);

    let result = resolver
        .query_diagnostic("unsupported-only.invalid", 1, false)
        .await
        .unwrap();
    assert!(result.addresses.is_empty());
    assert!(
        result
            .steps
            .iter()
            .any(|step| step.stage == "encrypted" && step.status == "unavailable")
    );
    for stage in ["plain", "system"] {
        assert!(
            result
                .steps
                .iter()
                .any(|step| { step.stage == stage && step.status == "blocked-encrypted" })
        );
    }
    let mut packet = [0u8; 512];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), plain.recv_from(&mut packet))
            .await
            .is_err(),
        "invalid encrypted endpoint leaked the target query to plain DNS"
    );
}

#[tokio::test]
async fn diagnostic_all_returns_both_address_families() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_address = upstream.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let mut packet = [0_u8; 512];
            let (length, peer) = upstream.recv_from(&mut packet).await.unwrap();
            let query = &packet[..length];
            let question = parse_dns_question(query).unwrap();
            assert_eq!(question.name, "dual-family.test");
            let response = match question.qtype {
                1 => a_response(query, Ipv4Addr::new(203, 0, 113, 45)),
                28 => aaaa_response(query, "2001:db8::45".parse().unwrap()),
                other => panic!("unexpected DNS query type {other}"),
            };
            upstream.send_to(&response, peer).await.unwrap();
        }
    });
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![server_address],
        ipv6: true,
        use_system_resolvers: false,
        read_etc_hosts: false,
        ..Default::default()
    });
    let result = resolver
        .query_diagnostic("dual-family.test", 0, false)
        .await
        .unwrap();
    assert_eq!(result.source, "plain");
    assert!(result.addresses.contains(&"203.0.113.45".parse().unwrap()));
    assert!(result.addresses.contains(&"2001:db8::45".parse().unwrap()));
    server.await.unwrap();
}

#[tokio::test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn diagnostic_interface_binds_configured_plain_dns() {
    #[cfg(target_os = "macos")]
    let interface = "lo0";
    #[cfg(target_os = "linux")]
    let interface = "lo";

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = upstream.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        let (length, peer) = upstream.recv_from(&mut query).await.unwrap();
        assert_eq!(
            parse_dns_question(&query[..length]).unwrap().name,
            "bound-udp.test"
        );
        let response = a_response(&query[..length], Ipv4Addr::new(203, 0, 113, 43));
        upstream.send_to(&response, peer).await.unwrap();
    });
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![address],
        use_system_resolvers: false,
        read_etc_hosts: false,
        ..Default::default()
    });
    let result = resolver
        .query_diagnostic_on_interface("bound-udp.test", 1, interface)
        .await
        .unwrap();
    assert_eq!(result.source, "plain");
    assert_eq!(result.server, Some(address.to_string()));
    assert_eq!(
        result.addresses,
        vec!["203.0.113.43".parse::<IpAddr>().unwrap()]
    );
    server.await.unwrap();
}

#[tokio::test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn diagnostic_interface_bootstraps_doh_hostname_on_same_interface() {
    #[cfg(target_os = "macos")]
    let interface = "lo0";
    #[cfg(target_os = "linux")]
    let interface = "lo";

    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bootstrap_address = bootstrap.local_addr().unwrap();
    let bootstrap_task = tokio::spawn(serve_bootstrap_query(bootstrap, "doh.test"));
    let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = doh.local_addr().unwrap().port();
    let doh_task = tokio::spawn(async move {
        let (mut stream, _) = doh.accept().await.unwrap();
        let query = read_http_request(&mut stream).await;
        assert_eq!(parse_dns_question(&query).unwrap().name, "target.test");
        let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 44));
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
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![bootstrap_address],
        encrypted: vec![EncryptedUpstream::Doh {
            url: format!("http://doh.test:{port}/dns-query"),
        }],
        encrypted_configured: true,
        use_system_resolvers: false,
        read_etc_hosts: false,
        ..Default::default()
    });
    let result = resolver
        .query_diagnostic_on_interface("target.test", 1, interface)
        .await
        .unwrap();
    assert_eq!(result.source, "encrypted");
    assert_eq!(
        result.addresses,
        vec!["203.0.113.44".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(bootstrap_task.await.unwrap(), "doh.test");
    doh_task.await.unwrap();
}

#[tokio::test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn interface_following_proxy_endpoints_use_encrypted_dns_on_that_interface() {
    #[cfg(target_os = "macos")]
    let interface = "lo0";
    #[cfg(target_os = "linux")]
    let interface = "lo";

    let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = doh.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = doh.accept().await.unwrap();
        let query = read_http_request(&mut stream).await;
        assert_eq!(
            parse_dns_question(&query).unwrap().name,
            "proxy.example.test"
        );
        let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 46));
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
    let resolver = DnsResolver::new(DnsConfig {
        encrypted: vec![EncryptedUpstream::Doh {
            url: format!("http://127.0.0.1:{port}/dns-query"),
        }],
        encrypted_configured: true,
        use_system_resolvers: false,
        read_etc_hosts: false,
        ..Default::default()
    });
    let binding = crate::runtime::outbound::InterfaceBinding::new(interface, false, true).unwrap();

    let addresses = resolver
        .resolve_proxy_endpoint("proxy.example.test", false, Some(binding), None)
        .await
        .unwrap();
    assert_eq!(addresses, vec!["203.0.113.46".parse::<IpAddr>().unwrap()]);
    server.await.unwrap();
}

#[tokio::test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn diagnostic_interface_keeps_configured_doh_and_rejects_missing_interface() {
    #[cfg(target_os = "macos")]
    let interface = "lo0";
    #[cfg(target_os = "linux")]
    let interface = "lo";

    let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = doh.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = doh.accept().await.unwrap();
        let query = read_http_request(&mut stream).await;
        assert_eq!(parse_dns_question(&query).unwrap().name, "bound.test");
        let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 42));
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
    let resolver = DnsResolver::new(DnsConfig {
        encrypted: vec![EncryptedUpstream::Doh {
            url: format!("http://127.0.0.1:{port}/dns-query"),
        }],
        encrypted_configured: true,
        use_system_resolvers: false,
        read_etc_hosts: false,
        ..Default::default()
    });

    let error = resolver
        .query_diagnostic_on_interface("bound.test", 1, "spike-missing-if")
        .await
        .err()
        .expect("missing interface must be rejected");
    assert!(error.to_string().contains("unavailable"));
    let result = resolver
        .query_diagnostic_on_interface("bound.test", 1, interface)
        .await
        .unwrap();
    assert_eq!(result.source, "encrypted");
    assert_eq!(
        result.server,
        Some(format!("http://127.0.0.1:{port}/dns-query"))
    );
    assert_eq!(
        result.addresses,
        vec!["203.0.113.42".parse::<IpAddr>().unwrap()]
    );
    assert!(!result.cached);
    server.await.unwrap();
}

#[tokio::test]
async fn doh_endpoint_bootstrap_is_plain_but_target_query_follows_rules() {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bootstrap_address = bootstrap.local_addr().unwrap();
    let bootstrap_task = tokio::spawn(serve_bootstrap_query(bootstrap, "doh.test"));

    let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_port = doh.local_addr().unwrap().port();
    let doh_task = tokio::spawn(async move {
        let (mut stream, _) = doh.accept().await.unwrap();
        let query = read_http_request(&mut stream).await;
        assert_eq!(parse_dns_question(&query).unwrap().name, "answer.test");
        let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 19));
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

    let resolver = outbound_resolver(
        DnsConfig {
            read_etc_hosts: false,
            servers: vec![bootstrap_address],
            encrypted: vec![EncryptedUpstream::Doh {
                url: format!("http://doh.test:{doh_port}/dns-query"),
            }],
            follow_outbound: true,
            ..Default::default()
        },
        "[Proxy Group]\nDnsRoute = select, REJECT, DIRECT\n\
             [Rule]\nPROTOCOL,DOH,DnsRoute\nFINAL,REJECT\n",
        Some(("DnsRoute", "DIRECT")),
    )
    .await;
    let result = resolver
        .query_diagnostic("answer.test", 1, false)
        .await
        .unwrap();

    assert_eq!(result.source, "encrypted");
    assert_eq!(
        result.addresses,
        vec!["203.0.113.19".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(bootstrap_task.await.unwrap(), "doh.test");
    // Dropping the resolver closes the pooled DoH connection, which lets
    // the server-side connection finish.
    drop(resolver);
    doh_task.await.unwrap();
}

#[tokio::test]
async fn doh_over_policy_negotiates_h2_with_an_h2_only_server() {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bootstrap_address = bootstrap.local_addr().unwrap();
    let bootstrap_task = tokio::spawn(serve_bootstrap_query(bootstrap, "doh.test"));

    let certified = rcgen::generate_simple_self_signed(vec!["doh.test".into()]).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                .into(),
        )
        .unwrap();
    tls_config.alpn_protocols = vec![b"h2".to_vec()];

    let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_port = doh.local_addr().unwrap().port();
    let doh_task = tokio::spawn(async move {
        let (stream, _) = doh.accept().await.unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config))
            .accept(stream)
            .await
            .unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let service = hyper::service::service_fn(
            |request: hyper::Request<hyper::body::Incoming>| async move {
                let query = request.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(parse_dns_question(&query).unwrap().name, "h2-answer.test");
                let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 20));
                Ok::<_, std::convert::Infallible>(
                    hyper::Response::builder()
                        .status(hyper::StatusCode::OK)
                        .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                        .body(Full::new(Bytes::from(response)))
                        .unwrap(),
                )
            },
        );
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(tls), service)
            .await
            .unwrap();
    });

    let resolver = outbound_resolver(
        DnsConfig {
            read_etc_hosts: false,
            servers: vec![bootstrap_address],
            encrypted: vec![EncryptedUpstream::Doh {
                url: format!("https://doh.test:{doh_port}/dns-query"),
            }],
            follow_outbound: true,
            skip_cert_verify: true,
            ..Default::default()
        },
        "[Rule]\nPROTOCOL,DOH,DIRECT\nFINAL,REJECT\n",
        None,
    )
    .await;
    let result = resolver
        .query_diagnostic("h2-answer.test", 1, false)
        .await
        .unwrap();

    assert_eq!(result.source, "encrypted");
    assert_eq!(
        result.addresses,
        vec!["203.0.113.20".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(bootstrap_task.await.unwrap(), "doh.test");
    // Dropping the resolver closes the pooled DoH connection, which lets
    // the server-side connection finish.
    drop(resolver);
    doh_task.await.unwrap();
}

#[tokio::test]
async fn pooled_dot_stall_reconnects_within_the_query_budget() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = dot_test_acceptor();
    let server = tokio::spawn(async move {
        let (primary, _) = listener.accept().await.unwrap();
        let mut primary = acceptor.accept(primary).await.unwrap();

        let first = read_dot_query(&mut primary).await;
        write_dot_response(&mut primary, &first).await;

        // Accept the reused query but deliberately leave it unanswered,
        // modelling a connection that became half-open while pooled.
        let second = read_dot_query(&mut primary).await;
        let (retry, _) = listener.accept().await.unwrap();
        let mut retry = acceptor.accept(retry).await.unwrap();
        let retried = read_dot_query(&mut retry).await;
        assert_eq!(retried, second);
        write_dot_response(&mut retry, &retried).await;
    });

    let pool = DotPool::default();
    let first = build_query("first.test", 1).unwrap();
    let response = query_dot(&pool, address, "dot.test", &first, true)
        .await
        .unwrap();
    validate_dns_response(&first, &response).unwrap();

    let second = build_query("second.test", 1).unwrap();
    let response = tokio::time::timeout(
        Duration::from_secs(6),
        query_dot(&pool, address, "dot.test", &second, true),
    )
    .await
    .expect("pooled DoT retry exhausted the query budget")
    .unwrap();
    validate_dns_response(&second, &response).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn dot_endpoint_uses_every_resolved_address_candidate() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = dot_test_acceptor();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        let query = read_dot_query(&mut stream).await;
        write_dot_response(&mut stream, &query).await;
    });

    let query = build_query("happy-eyeballs.test", 1).unwrap();
    let response = query_dot_endpoint(
        &DotPool::default(),
        DotEndpoint {
            host: "dot.test",
            port,
            sni: "dot.test",
            skip_cert: true,
        },
        &query,
        DialOptions {
            ipv6: true,
            timeout: Duration::from_secs(2),
            ..DialOptions::default()
        },
        ResolvedAddresses::resolved(["::1".parse::<IpAddr>().unwrap(), Ipv4Addr::LOCALHOST.into()]),
    )
    .await
    .unwrap();

    validate_dns_response(&query, &response).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn dot_bootstrap_queries_both_address_families() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let mut query = [0_u8; 512];
            let (length, peer) = socket.recv_from(&mut query).await.unwrap();
            let query = &query[..length];
            let question = parse_dns_question(query).unwrap();
            let response = match question.qtype {
                1 => a_response(query, Ipv4Addr::new(203, 0, 113, 9)),
                28 => aaaa_response(query, "2001:db8::9".parse().unwrap()),
                other => panic!("unexpected bootstrap qtype {other}"),
            };
            socket.send_to(&response, peer).await.unwrap();
        }
    });

    let started = Instant::now();
    let addresses = query_endpoint_addresses(address, "dot.test", true, None)
        .await
        .unwrap();
    let query_elapsed = started.elapsed();
    let server_result = server.await;
    assert!(
        server_result.is_ok(),
        "bootstrap test server failed: {server_result:?}"
    );
    assert_eq!(
        addresses.addresses().unwrap(),
        [
            "203.0.113.9".parse::<IpAddr>().unwrap(),
            "2001:db8::9".parse::<IpAddr>().unwrap(),
        ]
    );
    assert!(
        query_elapsed < Duration::from_secs(1),
        "dual-stack bootstrap took {query_elapsed:?}"
    );
}

#[tokio::test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn diagnostic_interface_binds_dot_socket() {
    #[cfg(target_os = "macos")]
    let interface = "lo0";
    #[cfg(target_os = "linux")]
    let interface = "lo";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = dot_test_acceptor();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        let query = read_dot_query(&mut stream).await;
        write_dot_response(&mut stream, &query).await;
    });
    let resolver = DnsResolver::new(DnsConfig {
        encrypted: vec![EncryptedUpstream::Dot {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            sni: "dot.test".into(),
        }],
        encrypted_configured: true,
        skip_cert_verify: true,
        read_etc_hosts: false,
        ..Default::default()
    });
    let result = resolver
        .query_diagnostic_on_interface("bound-dot.test", 1, interface)
        .await
        .unwrap();
    assert_eq!(result.source, "encrypted");
    assert_eq!(
        result.addresses,
        vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
    );
    server.await.unwrap();
}

#[tokio::test]
async fn dot_follow_outbound_preserves_same_policy_candidates() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = dot_test_acceptor();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        let query = read_dot_query(&mut stream).await;
        write_dot_response(&mut stream, &query).await;
    });

    let resolver = outbound_resolver(
        DnsConfig {
            encrypted: vec![EncryptedUpstream::Dot {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                sni: "dot.test".into(),
            }],
            encrypted_configured: true,
            follow_outbound: true,
            read_etc_hosts: false,
            ipv6: true,
            static_hosts: HashMap::from([(
                "dot.test".into(),
                vec!["::1".parse().unwrap(), Ipv4Addr::LOCALHOST.into()],
            )]),
            skip_cert_verify: true,
            ..Default::default()
        },
        "[Rule]\nFINAL,DIRECT\n",
        None,
    )
    .await;
    let query = build_query("dot-answer.test", 1).unwrap();
    let result = resolver
        .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
        .await;
    let server_result = server.await;
    assert!(
        server_result.is_ok(),
        "DoT test server failed: {server_result:?}"
    );
    let addresses = result.unwrap();

    assert_eq!(
        addresses.ips,
        vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
    );
    drop(resolver);
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn tfo_udp_retry_keeps_an_explicit_ipv6_upstream_with_ipv6_answers_disabled() {
    let (listener, udp) = bind_tcp_udp_pair(IpAddr::V6(Ipv6Addr::LOCALHOST)).await;
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut query = [0; 512];
        let (length, peer) = udp.recv_from(&mut query).await.unwrap();
        let mut response = empty_response(&query[..length]);
        response[2] |= 2;
        udp.send_to(&response, peer).await.unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        let query = read_dot_query(&mut stream).await;
        write_dot_response(&mut stream, &query).await;
    });
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![address],
        use_system_resolvers: false,
        read_etc_hosts: false,
        ipv6: false,
        tfo_override: Some(true),
        ..Default::default()
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        let result = resolver
            .query_diagnostic_on_interface("answer.example.test", 1, "lo0")
            .await
            .unwrap();
        assert_eq!(
            result.addresses,
            vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
        );
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn policy_routed_doq_and_doh3_dials_keep_the_bound_tfo_override() {
    for forced in [Some(true), Some(false), None] {
        let resolver = DnsResolver::new(DnsConfig {
            ipv6: true,
            read_etc_hosts: false,
            tfo_override: forced,
            ..Default::default()
        });
        let options = resolver.policy_datagram_dial_options();
        assert_eq!(options.tfo_override, forced);
        assert!(options.ipv6 && !options.read_etc_hosts);
        // A UDP-over-TCP leaf keeps the override when it applies its own TFO.
        let leaf =
            crate::runtime::policy::LeafPolicy::from(crate::runtime::outbound::Outbound::Direct)
                .physical_dial_options(options);
        assert_eq!(leaf.tfo_override, forced);
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn direct_tcp_dns_and_dot_use_the_bound_tfo_override() {
    for use_tls in [false, true] {
        for forced in [Some(true), Some(false), None] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let acceptor = dot_test_acceptor();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                if use_tls {
                    let mut stream = acceptor.accept(stream).await.unwrap();
                    let query = read_dot_query(&mut stream).await;
                    write_dot_response(&mut stream, &query).await;
                } else {
                    let query = read_dot_query(&mut stream).await;
                    write_dot_response(&mut stream, &query).await;
                }
            });
            let upstream = if use_tls {
                EncryptedUpstream::Dot {
                    addr: address,
                    sni: "dot.example.test".into(),
                }
            } else {
                EncryptedUpstream::Tcp {
                    host: "127.0.0.1".into(),
                    port: address.port(),
                }
            };
            let resolver = DnsResolver::new(DnsConfig {
                encrypted: vec![upstream],
                encrypted_configured: true,
                skip_cert_verify: true,
                read_etc_hosts: false,
                tfo_override: forced,
                ..Default::default()
            });
            assert_eq!(
                resolver
                    .capture_direct_options("127.0.0.1")
                    .unwrap()
                    .tfo_override,
                forced
            );
            tokio::time::timeout(Duration::from_secs(2), async {
                let result = resolver
                    .query_diagnostic("answer.example.test", 1, false)
                    .await
                    .unwrap();
                assert_eq!(
                    result.addresses,
                    vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
                );
                server.await.unwrap();
            })
            .await
            .unwrap();
        }
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn dot_fast_open_reads_the_peer_after_tls_establishes_the_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = dot_test_acceptor();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        let query = read_dot_query(&mut stream).await;
        write_dot_response(&mut stream, &query).await;
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        let (peer, mut stream) = super::transports::dot_connect(
            "127.0.0.1",
            address.port(),
            "dot.example.test",
            true,
            DialOptions::default().with_tcp_settings(true, None),
            ResolvedAddresses::selected_endpoint(address.ip()),
        )
        .await
        .unwrap();
        assert_eq!(peer, address);
        let query = build_query("answer.example.test", 1).unwrap();
        let response = super::dns_tcp_exchange(&mut stream, &query).await.unwrap();
        assert!(validate_dns_response_for_relay(&query, &response, false).is_ok());
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn outbound_dns_pool_entries_are_isolated_by_policy_and_generation() {
    fn pooled_conn() -> OutboundDnsConn {
        let (local, _peer) = tokio::io::duplex(8);
        OutboundDnsConn::Dot(AnyStream::new(local))
    }
    let pool = OutboundDnsConnPool::default();
    // A routing change must not hand back a connection dialed through
    // the old outbound policy.
    pool.put("endpoint".into(), pooled_conn(), "PROXY-A".into(), 1);
    assert!(pool.take("endpoint", "PROXY-B", 1).is_none());
    // Same policy but bumped group state (member switch) is stale too.
    pool.put("endpoint".into(), pooled_conn(), "PROXY-A".into(), 1);
    assert!(pool.take("endpoint", "PROXY-A", 2).is_none());
    // Matching policy and generation reuses the connection.
    pool.put("endpoint".into(), pooled_conn(), "PROXY-A".into(), 1);
    assert!(pool.take("endpoint", "PROXY-A", 1).is_some());
}

#[tokio::test]
async fn ip_routed_doh_endpoint_reuses_the_pooled_connection() {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bootstrap_address = bootstrap.local_addr().unwrap();
    // Answers exactly one bootstrap: a redial would need a second one.
    let bootstrap_task = tokio::spawn(serve_bootstrap_query(bootstrap, "doh.test"));

    let certified = rcgen::generate_simple_self_signed(vec!["doh.test".into()]).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                .into(),
        )
        .unwrap();
    tls_config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));

    let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_port = doh.local_addr().unwrap().port();
    // A single connection serves both queries; a redial would hang on
    // the never-accepted second connection and trip the timeout below.
    let doh_task = tokio::spawn(async move {
        let (stream, _) = doh.accept().await.unwrap();
        let tls = acceptor.accept(stream).await.unwrap();
        let service = hyper::service::service_fn(
            |request: hyper::Request<hyper::body::Incoming>| async move {
                let query = request.into_body().collect().await.unwrap().to_bytes();
                let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 30));
                Ok::<_, std::convert::Infallible>(
                    hyper::Response::builder()
                        .status(hyper::StatusCode::OK)
                        .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                        .body(Full::new(Bytes::from(response)))
                        .unwrap(),
                )
            },
        );
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(tls), service)
            .await
    });

    // The endpoint is routed by an IP rule: the bootstrap-free pool
    // lookup must reuse the recorded bootstrap IP to land on the same
    // policy the connection was pooled under.
    let resolver = outbound_resolver(
        DnsConfig {
            read_etc_hosts: false,
            servers: vec![bootstrap_address],
            encrypted: vec![EncryptedUpstream::Doh {
                url: format!("https://doh.test:{doh_port}/dns-query"),
            }],
            follow_outbound: true,
            skip_cert_verify: true,
            ..Default::default()
        },
        "[Rule]\nIP-CIDR,127.0.0.0/8,DIRECT,no-resolve\nFINAL,REJECT\n",
        None,
    )
    .await;

    for name in ["ip-routed-first.test", "ip-routed-second.test"] {
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            resolver.query_diagnostic(name, 1, false),
        )
        .await
        .expect("IP-routed DoH query must reuse the pooled connection")
        .unwrap();
        assert_eq!(
            result.addresses,
            vec!["203.0.113.30".parse::<IpAddr>().unwrap()]
        );
    }
    assert_eq!(bootstrap_task.await.unwrap(), "doh.test");
    drop(resolver);
    doh_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn pooled_doh_outbound_stall_redials_a_fresh_connection() {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bootstrap_address = bootstrap.local_addr().unwrap();
    // One bootstrap answer per dial: initial dial plus the redial.
    let bootstrap_task = tokio::spawn(async move {
        let mut names = Vec::new();
        for _ in 0..2 {
            let mut request = [0u8; 512];
            let (length, peer) = bootstrap.recv_from(&mut request).await.unwrap();
            let question = parse_dns_question(&request[..length]).unwrap();
            let response = a_response(&request[..length], Ipv4Addr::LOCALHOST);
            bootstrap.send_to(&response, peer).await.unwrap();
            names.push(question.name);
        }
        names
    });

    let certified = rcgen::generate_simple_self_signed(vec!["doh.test".into()]).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                .into(),
        )
        .unwrap();
    tls_config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));

    let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_port = doh.local_addr().unwrap().port();
    let doh_task = tokio::spawn(async move {
        // First connection answers one request, then stalls: a half-open
        // pooled connection.
        let (stream, _) = doh.accept().await.unwrap();
        let tls = acceptor.accept(stream).await.unwrap();
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let service =
            hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                let seen = Arc::clone(&seen);
                async move {
                    if seen.fetch_add(1, Ordering::Relaxed) == 0 {
                        let query = request.into_body().collect().await.unwrap().to_bytes();
                        let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 20));
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(hyper::StatusCode::OK)
                                .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                                .body(Full::new(Bytes::from(response)))
                                .unwrap(),
                        )
                    } else {
                        std::future::pending().await
                    }
                }
            });
        drop(tokio::spawn(
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), service),
        ));

        // The redialed connection answers normally.
        let (stream, _) = doh.accept().await.unwrap();
        let tls = acceptor.accept(stream).await.unwrap();
        let service = hyper::service::service_fn(
            |request: hyper::Request<hyper::body::Incoming>| async move {
                let query = request.into_body().collect().await.unwrap().to_bytes();
                let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 21));
                Ok::<_, std::convert::Infallible>(
                    hyper::Response::builder()
                        .status(hyper::StatusCode::OK)
                        .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                        .body(Full::new(Bytes::from(response)))
                        .unwrap(),
                )
            },
        );
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(tls), service)
            .await
    });

    let resolver = outbound_resolver(
        DnsConfig {
            read_etc_hosts: false,
            servers: vec![bootstrap_address],
            encrypted: vec![EncryptedUpstream::Doh {
                url: format!("https://doh.test:{doh_port}/dns-query"),
            }],
            follow_outbound: true,
            skip_cert_verify: true,
            ..Default::default()
        },
        "[Rule]\nPROTOCOL,DOH,DIRECT\nFINAL,REJECT\n",
        None,
    )
    .await;

    let first = resolver
        .query_diagnostic("stall-first.test", 1, false)
        .await
        .unwrap();
    assert_eq!(
        first.addresses,
        vec!["203.0.113.20".parse::<IpAddr>().unwrap()]
    );
    // Different name (cache miss) reuses the pooled endpoint connection,
    // hits the stall, and must redial within the budget.
    let second = tokio::time::timeout(
        Duration::from_secs(10),
        resolver.query_diagnostic("stall-second.test", 1, false),
    )
    .await
    .expect("the stalled pooled DoH connection was not redialed in time")
    .unwrap();
    assert_eq!(
        second.addresses,
        vec!["203.0.113.21".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        bootstrap_task.await.unwrap(),
        vec!["doh.test".to_string(), "doh.test".to_string()],
        "bootstrap runs on the initial dial and the redial only"
    );
    drop(resolver);
    doh_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn dot_server_closing_the_connection_fails_the_query_without_waiting() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = dot_test_acceptor();
    let server = tokio::spawn(async move {
        // The pooled connection is closed after reading the reused query,
        // and so is the reconnection, without either being answered.
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        let first = read_dot_query(&mut stream).await;
        write_dot_response(&mut stream, &first).await;
        read_dot_query(&mut stream).await;
        drop(stream);
        let (retry, _) = listener.accept().await.unwrap();
        let mut retry = acceptor.accept(retry).await.unwrap();
        read_dot_query(&mut retry).await;
        retry.shutdown().await.ok();
    });

    let pool = DotPool::default();
    let first = build_query("first.test", 1).unwrap();
    query_dot(&pool, address, "dot.test", &first, true)
        .await
        .unwrap();
    let second = build_query("second.test", 1).unwrap();
    let started = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(4),
        query_dot(&pool, address, "dot.test", &second, true),
    )
    .await
    .expect("a closed DoT connection waited for the query timeout");
    assert!(result.is_err());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    server.await.unwrap();
}

#[tokio::test]
async fn dropping_dot_pool_closes_its_idle_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = dot_test_acceptor();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        let query = read_dot_query(&mut stream).await;
        write_dot_response(&mut stream, &query).await;
        let mut byte = [0u8; 1];
        stream.read(&mut byte).await
    });

    let pool = DotPool::default();
    let query = build_query("drop.test", 1).unwrap();
    query_dot(&pool, address, "dot.test", &query, true)
        .await
        .unwrap();
    drop(pool);

    let read = tokio::time::timeout(Duration::from_secs(1), server)
        .await
        .expect("dropping the DoT pool left its connection open")
        .unwrap();
    assert!(
        matches!(read, Ok(0))
            || read.is_err_and(|error| error.kind() == std::io::ErrorKind::UnexpectedEof)
    );
}

#[tokio::test]
async fn dot_endpoint_uses_dot_rule_without_recursive_dns_fallback() {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bootstrap_address = bootstrap.local_addr().unwrap();
    let bootstrap_task = tokio::spawn(serve_bootstrap_query(bootstrap, "dot.test"));

    let dot = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dot_port = dot.local_addr().unwrap().port();
    let dot_task = tokio::spawn(async move {
        let (mut stream, _) = dot.accept().await.unwrap();
        let mut first = [0u8; 1];
        stream.read_exact(&mut first).await.unwrap();
        stream.write_all(b"not tls").await.unwrap();
        first[0]
    });

    let resolver = outbound_resolver(
        DnsConfig {
            read_etc_hosts: false,
            servers: vec![bootstrap_address],
            encrypted: vec![EncryptedUpstream::Dot {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), dot_port),
                sni: "dot.test".into(),
            }],
            follow_outbound: true,
            skip_cert_verify: true,
            ..Default::default()
        },
        "[Rule]\nPROTOCOL,DOT,DIRECT\nFINAL,REJECT\n",
        None,
    )
    .await;
    let result = resolver
        .query_diagnostic("dot-answer.test", 1, false)
        .await
        .unwrap();

    assert!(result.addresses.is_empty());
    assert_eq!(bootstrap_task.await.unwrap(), "dot.test");
    assert_eq!(dot_task.await.unwrap(), 22, "expected a TLS ClientHello");
    for stage in ["plain", "system"] {
        assert!(
            result
                .steps
                .iter()
                .any(|step| { step.stage == stage && step.status == "blocked-encrypted" })
        );
    }
}

#[test]
fn hijack_true_binds_53() {
    let config = parse_hijack_config(Some("true"));
    assert_eq!(config.binds.len(), 1);
    assert_eq!(config.binds[0].port(), 53);
    assert!(config.rules[0].matches("8.8.8.8:53".parse().unwrap()));
    assert!(!config.rules[0].matches("8.8.8.8:853".parse().unwrap()));
}

#[test]
fn hijack_wildcard_and_exact_destinations_are_distinct() {
    let config = parse_hijack_config(Some("*:53,1.1.1.1:5353"));
    assert_eq!(config.binds.len(), 2);
    assert!(
        config
            .rules
            .iter()
            .any(|rule| rule.matches("9.9.9.9:53".parse().unwrap()))
    );
    assert!(
        config
            .rules
            .iter()
            .any(|rule| rule.matches("1.1.1.1:5353".parse().unwrap()))
    );
    assert!(
        !config
            .rules
            .iter()
            .any(|rule| rule.matches("9.9.9.9:5353".parse().unwrap()))
    );
}

#[test]
fn hijack_concurrency_slots_are_bounded_and_released() {
    let permits = Arc::new(Semaphore::new(1));
    let first = try_hijack_permit(&permits).unwrap();
    assert!(try_hijack_permit(&permits).is_none());
    drop(first);
    assert!(try_hijack_permit(&permits).is_some());
}

#[tokio::test]
async fn tcp_hijack_rejects_connections_at_the_limit_and_recovers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let permits = Arc::new(Semaphore::new(1));
    let mut config = DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "limit.test".into(),
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))],
    );
    let resolver = DnsResolver::new(config);
    let server = tokio::spawn(run_hijack_tcp(
        listener,
        Arc::clone(&resolver),
        Arc::clone(&permits),
    ));

    let first = tokio::net::TcpStream::connect(address).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while permits.available_permits() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let mut overflow = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut byte = [0u8; 1];
    let overflow_read = tokio::time::timeout(
        Duration::from_secs(1),
        AsyncReadExt::read(&mut overflow, &mut byte),
    )
    .await
    .expect("over-limit DNS connection remained open");
    assert!(
        matches!(overflow_read, Ok(0))
            || overflow_read.is_err_and(|error| {
                matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                )
            })
    );

    drop(first);
    tokio::time::timeout(Duration::from_secs(1), async {
        while permits.available_permits() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let mut recovered = tokio::net::TcpStream::connect(address).await.unwrap();
    let query = build_query("limit.test", 1).unwrap();
    recovered
        .write_all(&(query.len() as u16).to_be_bytes())
        .await
        .unwrap();
    recovered.write_all(&query).await.unwrap();
    let response_length = recovered.read_u16().await.unwrap() as usize;
    let mut response = vec![0u8; response_length];
    recovered.read_exact(&mut response).await.unwrap();
    assert_eq!(&response[response.len() - 4..], &[192, 0, 2, 9]);

    drop(recovered);
    server.abort();
    let _ = server.await;
}

#[test]
fn build_query_has_header() {
    let q = build_query("example.com", 1).unwrap();
    assert!(q.len() > 12);
    assert_eq!(&q[2..4], &0x0100u16.to_be_bytes());
}

fn large_static_resolver() -> Arc<DnsResolver> {
    let mut config = DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "large.test".into(),
        (1..=80)
            .map(|last| IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)))
            .collect(),
    );
    DnsResolver::new(config)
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

#[tokio::test]
async fn udp_hijack_truncates_large_legacy_answers_but_honors_edns() {
    let resolver = large_static_resolver();
    let query = build_query("large.test", 1).unwrap();
    let truncated = answer_udp_query(&resolver, &query, MAX_UDP_DNS_PAYLOAD)
        .await
        .unwrap()
        .unwrap();
    assert!(truncated.len() <= 512);
    assert_ne!(u16::from_be_bytes([truncated[2], truncated[3]]) & 0x0200, 0);
    assert_eq!(u16::from_be_bytes([truncated[6], truncated[7]]), 0);

    let edns = add_edns(query, MAX_UDP_DNS_PAYLOAD as u16);
    let full = answer_udp_query(&resolver, &edns, MAX_UDP_DNS_PAYLOAD)
        .await
        .unwrap()
        .unwrap();
    assert!(full.len() > 512);
    assert_eq!(u16::from_be_bytes([full[2], full[3]]) & 0x0200, 0);
    assert_eq!(u16::from_be_bytes([full[6], full[7]]), 80);
}

#[tokio::test]
async fn tcp_hijack_frames_large_responses_and_reuses_connection() {
    let resolver = large_static_resolver();
    let (mut client, server) = tokio::io::duplex(8192);
    let task = tokio::spawn(async move { serve_hijack_tcp_stream(server, &resolver).await });
    let query = build_query("large.test", 1).unwrap();
    for _ in 0..2 {
        client
            .write_all(&(query.len() as u16).to_be_bytes())
            .await
            .unwrap();
        client.write_all(&query).await.unwrap();
        let length = client.read_u16().await.unwrap() as usize;
        let mut response = vec![0u8; length];
        client.read_exact(&mut response).await.unwrap();
        assert!(response.len() > 512);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 80);
    }
    client.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn plain_dns_retries_truncated_udp_response_over_tcp() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(server).await.unwrap();
    let upstream = tokio::spawn(async move {
        let mut udp_query = [0_u8; 512];
        let (length, peer) = udp.recv_from(&mut udp_query).await.unwrap();
        let udp_query = udp_query[..length].to_vec();
        let mut truncated = empty_response(&udp_query);
        let flags = u16::from_be_bytes([truncated[2], truncated[3]]) | 0x0200;
        truncated[2..4].copy_from_slice(&flags.to_be_bytes());
        udp.send_to(&truncated, peer).await.unwrap();

        let (mut stream, _) = tcp.accept().await.unwrap();
        let tcp_length = stream.read_u16().await.unwrap() as usize;
        let mut tcp_query = vec![0_u8; tcp_length];
        stream.read_exact(&mut tcp_query).await.unwrap();
        assert_eq!(tcp_query, udp_query);
        let response = a_response(&tcp_query, Ipv4Addr::new(203, 0, 113, 64));
        stream.write_u16(response.len() as u16).await.unwrap();
        stream.write_all(&response).await.unwrap();
    });

    assert_eq!(
        query_udp(server, "fallback.test", false, None)
            .await
            .unwrap()
            .ips,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 64))]
    );
    upstream.await.unwrap();
}

#[tokio::test]
async fn plain_dns_retries_truncated_non_address_response_over_tcp() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(server).await.unwrap();
    let upstream = tokio::spawn(async move {
        let mut udp_query = [0_u8; 512];
        let (length, peer) = udp.recv_from(&mut udp_query).await.unwrap();
        let udp_query = udp_query[..length].to_vec();
        let mut truncated = empty_response(&udp_query);
        let flags = u16::from_be_bytes([truncated[2], truncated[3]]) | 0x0200;
        truncated[2..4].copy_from_slice(&flags.to_be_bytes());
        udp.send_to(&truncated, peer).await.unwrap();

        let (mut stream, _) = tcp.accept().await.unwrap();
        let tcp_length = stream.read_u16().await.unwrap() as usize;
        let mut tcp_query = vec![0_u8; tcp_length];
        stream.read_exact(&mut tcp_query).await.unwrap();
        assert_eq!(tcp_query, udp_query);
        let mut response = empty_response(&tcp_query);
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[
            0xc0, 0x0c, // question-name pointer
            0x00, 0x10, // TXT
            0x00, 0x01, // IN
            0x00, 0x00, 0x00, 0x3c, // 60s TTL
            0x00, 0x04, // RDLENGTH
            0x03, b'o', b'k', b'!',
        ]);
        stream.write_u16(response.len() as u16).await.unwrap();
        stream.write_all(&response).await.unwrap();
        response
    });

    let query = build_query("relay.test", 16).unwrap();
    let response = udp_exchange_message(server, &query, None).await.unwrap();
    assert_eq!(response, upstream.await.unwrap());
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
    assert_eq!(&response[response.len() - 4..], &[3, b'o', b'k', b'!']);
}

#[tokio::test]
async fn domain_server_overrides_normal_upstream_for_non_address_queries() {
    let domain = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let domain_address = domain.local_addr().unwrap();
    let domain_task = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        let (length, peer) = domain.recv_from(&mut query).await.unwrap();
        let response = txt_response(&query[..length], b"domain-server");
        domain.send_to(&response, peer).await.unwrap();
        response
    });
    let normal = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let normal_address = normal.local_addr().unwrap();
    let normal_task = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        tokio::time::timeout(Duration::from_millis(250), normal.recv_from(&mut query)).await
    });
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![normal_address],
        domain_servers: HashMap::from([("example.test".into(), vec![domain_address])]),
        read_etc_hosts: false,
        ..Default::default()
    });

    let query = build_query("child.example.test", 16).unwrap();
    let response = answer_query(&resolver, &query).await.unwrap().unwrap();
    assert_eq!(response, domain_task.await.unwrap());
    assert!(normal_task.await.unwrap().is_err());
}

#[tokio::test]
async fn address_query_transport_failure_returns_servfail() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        let (length, peer) = upstream.recv_from(&mut query).await.unwrap();
        let mut response = empty_response(&query[..length]);
        response[0] ^= 1;
        upstream.send_to(&response, peer).await.unwrap();
    });
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![upstream_address],
        fake_ip_enabled: false,
        read_etc_hosts: false,
        use_system_resolvers: false,
        ..Default::default()
    });

    let query = build_query("transport-failure.example.test", 1).unwrap();
    let response = answer_query(&resolver, &query).await.unwrap().unwrap();
    assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0xf, 2);
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    server.await.unwrap();
}

#[tokio::test]
async fn address_query_empty_upstream_answer_remains_nodata() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        let (length, peer) = upstream.recv_from(&mut query).await.unwrap();
        let response = empty_response(&query[..length]);
        upstream.send_to(&response, peer).await.unwrap();
    });
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![upstream_address],
        fake_ip_enabled: false,
        read_etc_hosts: false,
        use_system_resolvers: false,
        ..Default::default()
    });

    let mut query = build_query("nodata.example.test", 1).unwrap();
    query[3] |= 0x10; // CD
    let response = answer_query(&resolver, &query).await.unwrap().unwrap();
    assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0xf, 0);
    let ttl = assert_negative_answer(&query, &response, 0, 0);
    assert!(ttl <= 300, "negative TTL {ttl} must stay bounded");
    server.await.unwrap();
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

#[tokio::test]
async fn encrypted_upstream_preserves_non_address_rcode_and_sections() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let length = stream.read_u16().await.unwrap() as usize;
        let mut query = vec![0; length];
        stream.read_exact(&mut query).await.unwrap();
        let mut response = empty_response(&query);
        response[3] = (response[3] & 0xf0) | 3;
        response[8..10].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[
            0xc0, 0x0c, // question-name pointer
            0x00, 0x02, // NS
            0x00, 0x01, // IN
            0x00, 0x00, 0x00, 0x3c, // 60s TTL
            0x00, 0x02, // compressed owner target
            0xc0, 0x0c,
        ]);
        stream.write_u16(response.len() as u16).await.unwrap();
        stream.write_all(&response).await.unwrap();
        response
    });
    let resolver = DnsResolver::new(DnsConfig {
        encrypted: vec![EncryptedUpstream::Tcp {
            host: address.ip().to_string(),
            port: address.port(),
        }],
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    });

    let query = build_query("missing.example.test", 15).unwrap();
    let response = answer_query(&resolver, &query).await.unwrap().unwrap();
    assert_eq!(response, server.await.unwrap());
    assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0xf, 3);
    assert_eq!(u16::from_be_bytes([response[8], response[9]]), 1);
}

#[test]
fn validates_dns_response_identity_and_question() {
    let query = build_query("example.com", 1).unwrap();
    let response = empty_response(&query);
    assert!(validate_dns_response(&query, &response).is_ok());

    let mut wrong_id = response.clone();
    wrong_id[0] ^= 1;
    assert!(validate_dns_response(&query, &wrong_id).is_err());

    let mut not_a_response = response.clone();
    not_a_response[2] &= 0x7f;
    assert!(validate_dns_response(&query, &not_a_response).is_err());

    let mut server_error = response.clone();
    server_error[3] = (server_error[3] & 0xf0) | 2;
    assert!(validate_dns_response(&query, &server_error).is_err());

    let mut wrong_question = empty_response(&build_query("attacker.example", 1).unwrap());
    wrong_question[0..2].copy_from_slice(&query[0..2]);
    assert!(validate_dns_response(&query, &wrong_question).is_err());

    let mut truncated = response;
    truncated[2] |= 0x02;
    assert!(validate_dns_response(&query, &truncated).is_err());
    assert!(validate_dns_response_message(&query, &truncated, true).unwrap());
}

#[test]
fn malformed_dns_answers_are_rejected() {
    let query = build_query("example.com", 1).unwrap();
    let mut response = empty_response(&query);
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[0xc0, 0x0c, 0, 1]);
    assert!(parse_answers(&response, 1).is_err());
}

#[test]
fn address_answers_use_the_record_set_minimum_ttl() {
    let query = build_query("ttl.example", 1).unwrap();
    let mut response = empty_response(&query);
    response[6..8].copy_from_slice(&2u16.to_be_bytes());
    append_a_answer(&mut response, Ipv4Addr::new(203, 0, 113, 10), 120);
    append_a_answer(&mut response, Ipv4Addr::new(203, 0, 113, 11), 15);

    let answer = parse_answers(&response, 1).unwrap();
    assert_eq!(answer.ips.len(), 2);
    assert_eq!(answer.ttl, Some(Duration::from_secs(15)));
}

#[tokio::test]
async fn stale_dns_cache_returns_immediately_and_refreshes_once() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let queries = Arc::new(AtomicU64::new(0));
    let server_queries = Arc::clone(&queries);
    let server = tokio::spawn(async move {
        let mut request = [0_u8; 512];
        let (length, peer) = upstream.recv_from(&mut request).await.unwrap();
        server_queries.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let response = a_response_with_ttl(&request[..length], Ipv4Addr::new(203, 0, 113, 22), 30);
        upstream.send_to(&response, peer).await.unwrap();
    });
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![upstream_address],
        read_etc_hosts: false,
        ..Default::default()
    });
    resolver.cache.write().await.insert(
        "stale.example".into(),
        CacheEntry {
            ips: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 21))],
            expires: Instant::now() - Duration::from_secs(1),
            has_upstream_ttl: true,
            server: None,
            last_access: AtomicU64::new(1),
        },
    );

    let (first, second) = tokio::join!(
        resolver.query_diagnostic("stale.example", 1, false),
        resolver.query_diagnostic("stale.example", 1, false),
    );
    for result in [first.unwrap(), second.unwrap()] {
        assert_eq!(result.source, "cache-stale");
        assert_eq!(
            result.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 21))]
        );
    }
    assert_eq!(resolver.metrics().await.refreshing_entries, 1);
    server.await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if resolver.metrics().await.refresh_successes_total == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    assert_eq!(queries.load(Ordering::Relaxed), 1);
    let refreshed = resolver
        .query_diagnostic("stale.example", 1, false)
        .await
        .unwrap();
    assert_eq!(refreshed.source, "cache");
    assert_eq!(
        refreshed.addresses,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 22))]
    );
    let metrics = resolver.metrics().await;
    assert_eq!(metrics.stale_cache_entries, 0);
    assert_eq!(metrics.refreshing_entries, 0);
    assert_eq!(metrics.refresh_successes_total, 1);
    assert_eq!(metrics.refresh_failures_total, 0);
    let dumped = resolver.dump_cache(10).await;
    assert_eq!(
        dumped[0].server.as_deref(),
        Some(upstream_address.to_string().as_str())
    );
}

#[tokio::test]
async fn failed_dns_refresh_retains_the_stale_answer() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut request = [0_u8; 512];
        let (length, peer) = upstream.recv_from(&mut request).await.unwrap();
        upstream
            .send_to(&empty_response(&request[..length]), peer)
            .await
            .unwrap();
    });
    let resolver = DnsResolver::new(DnsConfig {
        domain_servers: HashMap::from([("failed-refresh.example".into(), vec![upstream_address])]),
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    });
    let stale_address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 23));
    resolver.cache.write().await.insert(
        "failed-refresh.example".into(),
        CacheEntry {
            ips: vec![stale_address],
            expires: Instant::now() - Duration::from_secs(1),
            has_upstream_ttl: true,
            server: None,
            last_access: AtomicU64::new(1),
        },
    );

    let stale = resolver
        .query_diagnostic("failed-refresh.example", 1, false)
        .await
        .unwrap();
    assert_eq!(stale.addresses, vec![stale_address]);
    server.await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if resolver.metrics().await.refresh_failures_total == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let retained = resolver.cache.read().await;
    assert_eq!(
        retained.get("failed-refresh.example").unwrap().ips,
        vec![stale_address]
    );
    drop(retained);
    let metrics = resolver.metrics().await;
    assert_eq!(metrics.stale_cache_entries, 1);
    assert_eq!(metrics.refreshing_entries, 0);
    assert_eq!(metrics.refresh_successes_total, 0);
    assert_eq!(metrics.refresh_failures_total, 1);
}

#[test]
fn fake_ip_pool_is_bounded_and_recycles_expired_leases() {
    let now = Instant::now();
    let lease = Duration::from_secs(60);
    let mut pool = FakeIpPool::with_limits(2, lease);
    let first = pool
        .alloc_at("one.example", FakeIpFamily::Ipv4, now)
        .unwrap();
    let first_again = pool
        .alloc_at("one.example", FakeIpFamily::Ipv4, now)
        .unwrap();
    let second = pool
        .alloc_at("two.example", FakeIpFamily::Ipv4, now)
        .unwrap();

    assert!(matches!(first, FakeIpAllocation::New(_)));
    assert!(matches!(first_again, FakeIpAllocation::Existing(_)));
    assert_eq!(
        match first {
            FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
        },
        match first_again {
            FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
        }
    );
    assert_ne!(first, second);
    assert!(
        pool.alloc_at("three.example", FakeIpFamily::Ipv4, now)
            .is_none()
    );
    assert_eq!(pool.active_len(), 2);

    let later = now + lease + Duration::from_secs(1);
    let third = pool
        .alloc_at("three.example", FakeIpFamily::Ipv4, later)
        .unwrap();
    assert_eq!(pool.active_len(), 1);
    let third = match third {
        FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
    };
    let first = match first {
        FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
    };
    assert_eq!(pool.lookup_domain(third, later).unwrap(), "three.example");
    assert!(pool.lookup_domain(first, later).is_none());
}

#[test]
fn fake_ip_pool_reallocates_expired_same_name_lease() {
    let now = Instant::now();
    let lease = Duration::from_secs(60);
    let mut pool = FakeIpPool::with_limits(2, lease);
    let first = pool
        .alloc_at("same.example.test", FakeIpFamily::Ipv4, now)
        .unwrap();
    let first = match first {
        FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
    };

    let later = now + lease + Duration::from_secs(1);
    let second = pool
        .alloc_at("same.example.test", FakeIpFamily::Ipv4, later)
        .unwrap();
    assert!(matches!(second, FakeIpAllocation::New(_)));
    let second = match second {
        FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
    };

    assert_ne!(first, second);
    assert!(pool.lookup_domain(first, later).is_none());
    assert_eq!(pool.lookup_domain(second, later), Some("same.example.test"));
    assert_eq!(pool.active_len(), 1);
    assert_eq!(pool.by_ip_len(), 1);
    assert_eq!(pool.expires_len(), 1);
}

#[test]
fn fake_ip_pool_keeps_independent_ipv4_and_ipv6_leases() {
    let now = Instant::now();
    let mut pool = FakeIpPool::with_limits(4, Duration::from_secs(60));
    let ipv4 = match pool
        .alloc_at("dual.example", FakeIpFamily::Ipv4, now)
        .unwrap()
    {
        FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
    };
    let ipv6 = match pool
        .alloc_at("dual.example", FakeIpFamily::Ipv6, now)
        .unwrap()
    {
        FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
    };
    assert_eq!(ipv4, "198.18.1.1".parse::<IpAddr>().unwrap());
    assert_eq!(ipv6, "fd00:6152::2".parse::<IpAddr>().unwrap());
    assert_eq!(pool.lookup_domain(ipv4, now), Some("dual.example"));
    assert_eq!(pool.lookup_domain(ipv6, now), Some("dual.example"));
    assert_eq!(pool.active_len(), 2);
}

#[test]
fn fake_ip_pool_restores_legacy_lease_without_reusing_reserved_range() {
    let now = Instant::now();
    let mut pool = FakeIpPool::with_limits(4, Duration::from_secs(60));
    let legacy = "198.18.0.2".parse::<IpAddr>().unwrap();
    let loopback_test = "198.18.0.201".parse::<IpAddr>().unwrap();
    pool.restore(
        vec![
            PersistedFakeIpLease {
                name: "legacy.example.test".into(),
                address: legacy,
                expires_at_unix: 160,
                retired: false,
            },
            PersistedFakeIpLease {
                name: "reserved.example.test".into(),
                address: loopback_test,
                expires_at_unix: 160,
                retired: false,
            },
        ],
        now,
        100,
    );
    assert_eq!(pool.lookup_domain(legacy, now), Some("legacy.example.test"));
    // The TUN loopback test address is never handed back to a domain.
    assert_eq!(pool.lookup_domain(loopback_test, now), None);

    let allocated = pool
        .alloc_at("fresh.example.test", FakeIpFamily::Ipv4, now)
        .unwrap();
    assert_eq!(
        allocated,
        FakeIpAllocation::New("198.18.1.1".parse().unwrap())
    );
}

#[tokio::test]
async fn fake_ip_answers_are_stable_per_query_family() {
    let resolver = DnsResolver::new(DnsConfig {
        ipv6: true,
        read_etc_hosts: false,
        fake_ip_enabled: true,
        ..Default::default()
    });
    let ipv4 = resolver.resolve_for_client("dual.example", 1).await;
    let ipv6 = resolver.resolve_for_client("dual.example", 28).await;
    assert_eq!(ipv4, vec!["198.18.1.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(ipv6, vec!["fd00:6152::2".parse::<IpAddr>().unwrap()]);
    assert_eq!(resolver.resolve_for_client("dual.example", 1).await, ipv4);
    assert_eq!(resolver.resolve_for_client("dual.example", 28).await, ipv6);
}

#[tokio::test]
async fn fake_ip_responder_limits_answers_to_client_transport_family() {
    let resolver = DnsResolver::new(DnsConfig {
        ipv6: true,
        read_etc_hosts: false,
        fake_ip_enabled: true,
        ..Default::default()
    });

    let a_query = build_query("family.example.test", 1).unwrap();
    let a_over_ipv6 = answer_query_for_family(&resolver, &a_query, Some(FakeIpFamily::Ipv6))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u16::from_be_bytes([a_over_ipv6[6], a_over_ipv6[7]]), 0);

    let a_over_ipv4 = answer_query_for_family(&resolver, &a_query, Some(FakeIpFamily::Ipv4))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u16::from_be_bytes([a_over_ipv4[6], a_over_ipv4[7]]), 1);
    let answer_offset = parse_dns_question(&a_over_ipv4).unwrap().end;
    assert_eq!(
        u32::from_be_bytes(
            a_over_ipv4[answer_offset + 6..answer_offset + 10]
                .try_into()
                .unwrap()
        ),
        30
    );

    let aaaa_query = build_query("family.example.test", 28).unwrap();
    let aaaa_over_ipv4 = answer_query_for_family(&resolver, &aaaa_query, Some(FakeIpFamily::Ipv4))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        u16::from_be_bytes([aaaa_over_ipv4[6], aaaa_over_ipv4[7]]),
        0
    );

    let aaaa_over_ipv6 = answer_query_for_family(&resolver, &aaaa_query, Some(FakeIpFamily::Ipv6))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        u16::from_be_bytes([aaaa_over_ipv6[6], aaaa_over_ipv6[7]]),
        1
    );
}

#[test]
fn dns_cache_evicts_least_recently_used_entries() {
    let now = Instant::now();
    let mut cache = HashMap::new();
    for (name, seconds, access) in [("one", 10, 1), ("two", 20, 2)] {
        insert_cache_entry(
            &mut cache,
            name.to_string(),
            CacheEntry {
                ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                expires: now + Duration::from_secs(seconds),
                has_upstream_ttl: true,
                server: None,
                last_access: AtomicU64::new(access),
            },
            2,
        );
    }
    for access in 3..100 {
        cache["one"].last_access.store(access, Ordering::Relaxed);
    }
    insert_cache_entry(
        &mut cache,
        "three".into(),
        CacheEntry {
            ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            expires: now + Duration::from_secs(30),
            has_upstream_ttl: true,
            server: None,
            last_access: AtomicU64::new(100),
        },
        2,
    );
    assert_eq!(cache.len(), 2);
    assert!(cache.contains_key("one"));
    assert!(!cache.contains_key("two"));
    assert!(cache.contains_key("three"));
}

#[tokio::test]
async fn diagnostic_reports_static_host_then_cache_without_upstream_details() {
    let mut config = DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config
        .static_hosts
        .insert("cached.test".into(), vec!["203.0.113.7".parse().unwrap()]);
    config.servers.push("192.0.2.53:53".parse().unwrap());
    let resolver = DnsResolver::new(config);

    let first = resolver
        .query_diagnostic("CACHED.TEST.", 1, false)
        .await
        .unwrap();
    assert_eq!(first.name, "cached.test");
    assert_eq!(first.source, "static-host");
    assert!(!first.cached);
    assert_eq!(first.server, None);
    assert_eq!(
        first.addresses,
        vec!["203.0.113.7".parse::<IpAddr>().unwrap()]
    );
    assert!(
        first
            .steps
            .iter()
            .any(|step| step.stage == "static-host" && step.status == "hit")
    );
    let serialized_steps = serde_json::to_string(&first.steps).unwrap();
    assert!(!serialized_steps.contains("192.0.2.53"));

    let second = resolver
        .query_diagnostic("cached.test", 1, false)
        .await
        .unwrap();
    assert_eq!(second.source, "cache");
    assert!(second.cached);
    assert_eq!(second.server, None);
    assert!(second.cache_ttl_secs.is_some());
    assert!(
        second
            .steps
            .iter()
            .any(|step| step.stage == "cache" && step.status == "hit")
    );
}

#[tokio::test]
async fn diagnostic_reports_remaining_cache_lifetime() {
    let resolver = DnsResolver::new(DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    });
    resolver.cache.write().await.insert(
        "ttl.test".into(),
        CacheEntry {
            ips: vec!["203.0.113.10".parse().unwrap()],
            expires: Instant::now() + Duration::from_secs(42),
            has_upstream_ttl: true,
            server: None,
            last_access: AtomicU64::new(1),
        },
    );

    let query = resolver
        .query_diagnostic("ttl.test", 1, false)
        .await
        .unwrap();
    assert!(query.cached);
    assert!(matches!(query.cache_ttl_secs, Some(40..=42)));
}

#[tokio::test]
async fn flush_clears_dns_cache_and_fake_ip_mappings() {
    let resolver = DnsResolver::new(DnsConfig {
        read_etc_hosts: false,
        fake_ip_enabled: true,
        ..Default::default()
    });
    resolver.cache.write().await.insert(
        "fake.test".into(),
        CacheEntry {
            ips: vec!["203.0.113.8".parse().unwrap()],
            expires: Instant::now() + DEFAULT_TTL,
            has_upstream_ttl: false,
            server: None,
            last_access: AtomicU64::new(1),
        },
    );

    let query = resolver
        .query_diagnostic("fake.test", 1, true)
        .await
        .unwrap();
    assert_eq!(query.source, "fake-ip");
    assert_eq!(
        query.addresses,
        vec!["198.18.1.1".parse::<IpAddr>().unwrap()]
    );
    let fake = query.addresses[0];
    assert_eq!(
        resolver.fake_ip_domain(fake).await.as_deref(),
        Some("fake.test")
    );

    let flushed = resolver.flush().await.expect("flush succeeds");
    assert_eq!(flushed.cache_entries_removed, 1);
    assert_eq!(flushed.fake_ip_entries_removed, 1);
    assert!(resolver.fake_ip_domain(fake).await.is_none());
    assert!(resolver.cache.read().await.is_empty());

    let aaaa = resolver
        .query_diagnostic("fake.test", 28, true)
        .await
        .unwrap();
    assert!(aaaa.addresses.is_empty());
    assert_eq!(aaaa.steps[0].stage, "fake-ip");
    assert_eq!(aaaa.steps[0].status, "aaaa-suppressed");
}

#[tokio::test]
async fn network_change_clears_real_cache_but_preserves_fake_ip_leases() {
    let resolver = DnsResolver::new(DnsConfig {
        read_etc_hosts: false,
        fake_ip_enabled: true,
        ..Default::default()
    });
    resolver.cache.write().await.insert(
        "cached.example.test".into(),
        CacheEntry {
            ips: vec!["203.0.113.1".parse().unwrap()],
            expires: Instant::now() + Duration::from_secs(60),
            has_upstream_ttl: true,
            server: None,
            last_access: AtomicU64::new(1),
        },
    );
    let fake = resolver
        .allocate_fake_ip("fake.example.test", FakeIpFamily::Ipv4)
        .await
        .unwrap();
    let removed = resolver.invalidate_network_state().await;

    assert_eq!(removed, 1);
    assert!(resolver.cache.read().await.is_empty());
    assert_eq!(
        resolver.fake_ip_domain(fake).await.as_deref(),
        Some("fake.example.test")
    );
}

#[tokio::test]
async fn fake_ip_answer_defers_upstream_until_real_resolution_is_needed() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let queries = Arc::new(AtomicU64::new(0));
    let server_queries = Arc::clone(&queries);
    let server = tokio::spawn(async move {
        let mut request = [0_u8; 512];
        let (length, peer) = upstream.recv_from(&mut request).await.unwrap();
        server_queries.fetch_add(1, Ordering::Relaxed);
        let response = a_response(&request[..length], Ipv4Addr::new(203, 0, 113, 41));
        upstream.send_to(&response, peer).await.unwrap();
    });
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![upstream_address],
        read_etc_hosts: false,
        fake_ip_enabled: true,
        ..Default::default()
    });

    let fake = resolver.resolve_for_client("deferred.example", 1).await;
    assert_eq!(fake, vec!["198.18.1.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(queries.load(Ordering::Relaxed), 0);
    assert!(resolver.cache.read().await.is_empty());
    assert_eq!(
        resolver.fake_ip_domain(fake[0]).await.as_deref(),
        Some("deferred.example")
    );

    let real = resolver.resolve("deferred.example").await;
    assert_eq!(real, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 41))]);
    assert_eq!(queries.load(Ordering::Relaxed), 1);
    server.await.unwrap();
}

#[tokio::test]
async fn fake_ip_mapping_survives_resolver_restart_and_flush_retires_addresses() {
    let root = std::env::temp_dir().join(format!(
        "spike-fake-ip-resolver-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let profile = root.join("profile.conf");
    let state_root = root.join("state");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let store = FakeIpStore::open(&profile, &state_root).await;
    let config = DnsConfig {
        ipv6: true,
        read_etc_hosts: false,
        fake_ip_enabled: true,
        ..Default::default()
    };
    let first =
        DnsResolver::new_inner_persistent(config.clone(), None, Arc::clone(&store), None).await;
    let allocated = first.resolve_for_client("persisted.example", 1).await;
    let allocated_ipv6 = first.resolve_for_client("persisted.example", 28).await;
    assert_eq!(allocated.len(), 1);
    assert_eq!(allocated_ipv6.len(), 1);
    drop(first);

    let restored = DnsResolver::new_inner_persistent(config, None, Arc::clone(&store), None).await;
    assert_eq!(
        restored.resolve_for_client("persisted.example", 1).await,
        allocated
    );
    assert_eq!(
        restored.resolve_for_client("persisted.example", 28).await,
        allocated_ipv6
    );
    assert_eq!(
        restored.fake_ip_domain(allocated[0]).await.as_deref(),
        Some("persisted.example")
    );
    assert_eq!(
        restored
            .flush()
            .await
            .expect("flush succeeds")
            .fake_ip_entries_removed,
        2
    );
    let reservations = store.snapshot().await;
    assert_eq!(reservations.len(), 2);
    assert!(
        reservations
            .iter()
            .all(|lease| lease.retired && lease.name.is_empty())
    );
    assert_eq!(restored.fake_ip_domain(allocated[0]).await, None);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn fake_ip_flush_reports_persistent_state_removal_failure() {
    let root = std::env::temp_dir().join(format!(
        "spike-fake-ip-flush-failure-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let profile = root.join("profile.conf");
    let state_root = root.join("state");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let store = FakeIpStore::open(&profile, &state_root).await;
    std::fs::create_dir_all(store.path().parent().unwrap()).unwrap();
    std::fs::create_dir(store.path()).unwrap();
    let resolver = DnsResolver::new_inner_persistent(
        DnsConfig {
            read_etc_hosts: false,
            fake_ip_enabled: true,
            ..Default::default()
        },
        None,
        Arc::clone(&store),
        None,
    )
    .await;

    let error = match resolver.flush().await {
        Ok(_) => panic!("persistent removal failure must be visible"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("clear persisted fake-IP state"));

    drop(resolver);
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn corrupt_fake_ip_state_is_discarded_safely() {
    let root = std::env::temp_dir().join(format!(
        "spike-fake-ip-corrupt-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let profile = root.join("profile.conf");
    let state_root = root.join("state");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let store = FakeIpStore::open(&profile, &state_root).await;
    std::fs::create_dir_all(store.path().parent().unwrap()).unwrap();
    std::fs::write(store.path(), b"corrupt").unwrap();
    let store = FakeIpStore::open(&profile, &state_root).await;

    let resolver = DnsResolver::new_inner_persistent(
        DnsConfig {
            read_etc_hosts: false,
            fake_ip_enabled: true,
            ..Default::default()
        },
        None,
        store,
        None,
    )
    .await;
    assert_eq!(resolver.metrics().await.fake_ip_entries, 0);
    assert_eq!(
        resolver.resolve_for_client("fresh.example", 1).await.len(),
        1
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn fake_ip_diagnostic_reports_deferred_resolution() {
    let resolver = DnsResolver::new(DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        fake_ip_enabled: true,
        ..Default::default()
    });

    let query = resolver
        .query_diagnostic("deferred.example", 1, true)
        .await
        .unwrap();
    assert_eq!(query.source, "fake-ip");
    assert_eq!(query.addresses, ["198.18.1.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(query.steps.len(), 1);
    assert_eq!(query.steps[0].stage, "fake-ip");
    assert_eq!(query.steps[0].status, "allocated-deferred");
    assert!(resolver.cache.read().await.is_empty());
}

#[tokio::test]
async fn concurrent_same_name_misses_share_one_upstream_flight() {
    let dns = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let dns_address = dns.local_addr().unwrap();
    let counter = Arc::new(AtomicU64::new(0));
    let server_counter = Arc::clone(&counter);
    let server = tokio::spawn(async move {
        let mut query = [0u8; 512];
        loop {
            let Ok((length, peer)) = dns.recv_from(&mut query).await else {
                break;
            };
            server_counter.fetch_add(1, Ordering::Relaxed);
            // Hold the flight open long enough for all concurrent resolvers
            // to join the single in-flight resolution.
            tokio::time::sleep(Duration::from_millis(150)).await;
            let response = a_response(&query[..length], Ipv4Addr::new(203, 0, 113, 9));
            dns.send_to(&response, peer).await.unwrap();
        }
    });
    let mut config = DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config
        .domain_servers
        .insert("shared.test".into(), vec![dns_address]);
    let resolver = DnsResolver::new(config);
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let resolver = Arc::clone(&resolver);
        tasks.push(tokio::spawn(async move {
            resolver.resolve("shared.test").await
        }));
    }
    for task in tasks {
        assert_eq!(
            task.await.unwrap(),
            vec!["203.0.113.9".parse::<IpAddr>().unwrap()]
        );
    }
    assert_eq!(counter.load(Ordering::Relaxed), 1);
    drop(resolver);
    server.abort();
}

#[tokio::test]
async fn cancelled_singleflight_leader_frees_its_inflight_entry() {
    // Socket stays open but nothing answers: the flight hangs until the
    // caller gives up.
    let dns = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let dns_address = dns.local_addr().unwrap();
    let mut config = DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config
        .domain_servers
        .insert("leak.test".into(), vec![dns_address]);
    let resolver = DnsResolver::new(config);

    let query = resolver.resolve("leak.test");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), query)
            .await
            .is_err(),
        "the silent upstream must keep the flight in progress"
    );
    // The drop guard cleans up asynchronously; a later query must be
    // able to start a fresh flight instead of joining a dead one.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(resolver.inflight.lock().await.is_empty());
    drop(resolver);
    drop(dns);
}

#[tokio::test]
async fn closed_singleflight_joiner_retries_under_flight_limit() {
    let resolver = DnsResolver::new(DnsConfig {
        read_etc_hosts: false,
        use_system_resolvers: false,
        ..Default::default()
    });
    let (sender, receiver) = tokio::sync::watch::channel(None);
    resolver.inflight.lock().await.insert(
        "closed-flight.test".into(),
        InflightEntry {
            slot: receiver,
            id: 11,
        },
    );
    drop(sender);

    let permits = Arc::clone(&resolver.inflight_permits)
        .acquire_many_owned(MAX_DISTINCT_UPSTREAM_FLIGHTS as u32)
        .await
        .unwrap();
    let task_resolver = Arc::clone(&resolver);
    let task = tokio::spawn(async move {
        task_resolver
            .resolve_singleflight("closed-flight.test")
            .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        !task.is_finished(),
        "a joiner recovering from a closed flight must reacquire a permit"
    );
    assert!(resolver.inflight.lock().await.is_empty());

    drop(permits);
    let (_, joined) = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("recovered flight should finish after admission")
        .unwrap();
    assert!(!joined);
}

#[tokio::test]
async fn stale_singleflight_cleanup_does_not_remove_a_successor_entry() {
    let config = DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    let resolver = DnsResolver::new(config);
    // A successor flight has already taken over the entry (id 7).
    let (sender, receiver) = tokio::sync::watch::channel(None);
    resolver.inflight.lock().await.insert(
        "successor.test".into(),
        InflightEntry {
            slot: receiver,
            id: 7,
        },
    );
    // A late cleanup from the replaced flight (id 6) must leave it alone.
    drop(InflightCleanup {
        inflight: Arc::clone(&resolver.inflight),
        host: "successor.test".into(),
        id: 6,
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        resolver
            .inflight
            .lock()
            .await
            .get("successor.test")
            .map(|entry| entry.id),
        Some(7),
        "a stale cleanup must not evict the successor flight"
    );
    // The successor's own cleanup still removes it.
    drop(InflightCleanup {
        inflight: Arc::clone(&resolver.inflight),
        host: "successor.test".into(),
        id: 7,
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(resolver.inflight.lock().await.is_empty());
    drop(sender);
}

#[tokio::test]
async fn query_started_before_flush_cannot_repopulate_real_ip_cache() {
    let dns = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let dns_address = dns.local_addr().unwrap();
    let (query_seen_tx, query_seen_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut query = [0u8; 512];
        let (length, peer) = dns.recv_from(&mut query).await.unwrap();
        query_seen_tx.send(()).unwrap();
        release_rx.await.unwrap();
        let response = a_response(&query[..length], Ipv4Addr::new(192, 0, 2, 77));
        dns.send_to(&response, peer).await.unwrap();
    });
    let mut config = DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    };
    config
        .domain_servers
        .insert("racing.test".into(), vec![dns_address]);
    let resolver = DnsResolver::new(config);
    let old_token = resolver.cache_token();
    let querying = {
        let resolver = Arc::clone(&resolver);
        tokio::spawn(async move { resolver.resolve("racing.test").await })
    };

    query_seen_rx.await.unwrap();
    resolver.flush().await.expect("flush succeeds");
    assert_ne!(resolver.cache_token(), old_token);
    release_tx.send(()).unwrap();
    assert_eq!(
        querying.await.unwrap(),
        vec!["192.0.2.77".parse::<IpAddr>().unwrap()]
    );
    assert!(resolver.cache.read().await.is_empty());
    server.await.unwrap();
}

#[test]
fn diagnostic_query_name_validation_is_bounded_and_single_line() {
    assert_eq!(
        validate_query_name(" Example.COM. ").unwrap(),
        "example.com"
    );
    assert_eq!(validate_query_name("[2001:db8::1]").unwrap(), "2001:db8::1");
    for invalid in [
        "",
        ".",
        "bad/name.test",
        "bad\nname.test",
        "-bad.test",
        "bad-.test",
    ] {
        assert!(
            validate_query_name(invalid).is_err(),
            "accepted {invalid:?}"
        );
    }
    assert!(validate_query_name(&format!("{}.test", "a".repeat(64))).is_err());
    assert!(validate_query_name(&format!("{}.test", "a".repeat(250))).is_err());
}

#[test]
fn special_system_hostnames_preserve_absolute_name_boundaries() {
    for host in ["printer", "service.local", "service.local."] {
        assert!(
            uses_system_hostname_resolver(host),
            "expected system resolution for {host:?}"
        );
    }
    for host in [
        "printer.",
        "service.example.test",
        "192.0.2.1",
        "2001:db8::1",
    ] {
        assert!(
            !uses_system_hostname_resolver(host),
            "unexpected system-only resolution for {host:?}"
        );
    }
}

#[tokio::test]
async fn simple_hostname_uses_system_resolver_before_explicit_upstream() {
    let trap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![trap.local_addr().unwrap()],
        use_system_resolvers: false,
        read_etc_hosts: false,
        fake_ip_enabled: true,
        ..Default::default()
    });

    let addresses = tokio::time::timeout(
        Duration::from_secs(2),
        resolver.resolve_for_client("localhost", 1),
    )
    .await
    .unwrap();
    assert!(addresses.iter().any(IpAddr::is_loopback));

    let mut query = [0_u8; 512];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), trap.recv_from(&mut query))
            .await
            .is_err(),
        "simple hostname leaked to the explicit upstream"
    );
}

#[tokio::test]
async fn trailing_dot_suppresses_simple_hostname_system_resolution() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = upstream.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        let (length, peer) = upstream.recv_from(&mut query).await.unwrap();
        assert_eq!(
            parse_dns_question(&query[..length]).unwrap().name,
            "single-label"
        );
        let response = a_response(&query[..length], Ipv4Addr::new(203, 0, 113, 61));
        upstream.send_to(&response, peer).await.unwrap();
    });
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![address],
        use_system_resolvers: false,
        read_etc_hosts: false,
        ..Default::default()
    });

    assert_eq!(
        resolver.resolve("single-label.").await,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 61))]
    );
    server.await.unwrap();
}

#[tokio::test]
async fn dual_stack_query_returns_partial_answer_after_family_grace() {
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        query_address_families(
            async {
                Ok(AddressAnswer {
                    ips: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 62))],
                    ttl: Some(Duration::from_secs(60)),
                    server: None,
                    nxdomain: false,
                })
            },
            std::future::pending::<Result<AddressAnswer>>(),
        ),
    )
    .await
    .expect("a successful family must not wait for the full query timeout")
    .unwrap();

    assert_eq!(result.ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 62))]);
    assert_eq!(result.ttl, Some(Duration::from_secs(60)));
}

#[tokio::test]
async fn dual_stack_query_keeps_success_when_other_family_fails() {
    let result = query_address_families(async { Err(anyhow::anyhow!("A lookup failed")) }, async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        Ok(AddressAnswer {
            ips: vec![IpAddr::V6("2001:db8::62".parse().unwrap())],
            ttl: Some(Duration::from_secs(30)),
            server: None,
            nxdomain: false,
        })
    })
    .await
    .unwrap();

    assert_eq!(result.ips, vec!["2001:db8::62".parse::<IpAddr>().unwrap()]);
}

#[tokio::test]
async fn hijack_non_address_failure_returns_servfail() {
    let resolver = DnsResolver::new(DnsConfig {
        encrypted_configured: true,
        ..Default::default()
    });
    let query = build_query("example.com", 15).unwrap();
    let response = answer_query(&resolver, &query).await.unwrap().unwrap();
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0xf, 2);
}

#[tokio::test]
async fn dns_guards_block_svcb_and_application_dns_canary_without_upstream() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        tokio::time::timeout(Duration::from_millis(250), upstream.recv_from(&mut query)).await
    });
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![upstream_address],
        read_etc_hosts: false,
        fake_ip_enabled: true,
        ..Default::default()
    });

    let svcb = build_query("service.example.test", 65).unwrap();
    let svcb_response = answer_query(&resolver, &svcb).await.unwrap().unwrap();
    assert_eq!(
        u16::from_be_bytes([svcb_response[2], svcb_response[3]]) & 0xf,
        4
    );
    assert_eq!(&svcb_response[6..12], &[0; 6]);

    for qtype in [1, 28, 65] {
        let canary = build_query("USE-APPLICATION-DNS.NET.", qtype).unwrap();
        let canary_response = answer_query(&resolver, &canary).await.unwrap().unwrap();
        assert_negative_answer(&canary, &canary_response, 3, 60);
    }
    assert!(upstream_task.await.unwrap().is_err());
}

#[tokio::test]
async fn allow_dns_svcb_relays_type_65_response() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        let (length, peer) = upstream.recv_from(&mut query).await.unwrap();
        let query = &query[..length];
        let mut response = empty_response(query);
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[
            0xc0, 0x0c, // question-name pointer
            0x00, 0x41, // HTTPS / type 65
            0x00, 0x01, // IN
            0x00, 0x00, 0x00, 0x3c, // 60s TTL
            0x00, 0x03, // priority + root target
            0x00, 0x01, 0x00,
        ]);
        upstream.send_to(&response, peer).await.unwrap();
        response
    });
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![upstream_address],
        read_etc_hosts: false,
        fake_ip_enabled: true,
        allow_svcb: true,
        ..Default::default()
    });

    let query = build_query("service.example.test", 65).unwrap();
    let response = answer_query(&resolver, &query).await.unwrap().unwrap();
    assert_eq!(response, server.await.unwrap());
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
}

#[tokio::test]
async fn dns_pre_matching_distinguishes_reject_drop_and_no_drop() {
    let rules = "[Rule]\nDOMAIN,no-record.example.test,REJECT,pre-matching\nDOMAIN,drop.example.test,REJECT-DROP,pre-matching\nDOMAIN,sink.example.test,REJECT-NO-DROP,pre-matching\nFINAL,DIRECT\n";
    let resolver = outbound_resolver(
        DnsConfig {
            read_etc_hosts: false,
            fake_ip_enabled: true,
            ..Default::default()
        },
        rules,
        None,
    )
    .await;

    let no_record = build_query("no-record.example.test", 1).unwrap();
    let response = answer_query(&resolver, &no_record).await.unwrap().unwrap();
    assert_negative_answer(&no_record, &response, 0, 60);

    let dropped = build_query("drop.example.test", 1).unwrap();
    assert!(answer_query(&resolver, &dropped).await.unwrap().is_none());

    let sink = build_query("sink.example.test", 1).unwrap();
    let response = answer_query(&resolver, &sink).await.unwrap().unwrap();
    assert_eq!(&response[response.len() - 4..], &[198, 18, 0, 244]);
    assert_eq!(resolver.fake.read().await.active_len(), 0);

    let sink_txt = build_query("sink.example.test", 16).unwrap();
    let response = answer_query(&resolver, &sink_txt).await.unwrap().unwrap();
    assert_negative_answer(&sink_txt, &response, 0, 60);
}

#[tokio::test]
async fn dns_pre_matching_receives_client_address_metadata() {
    let rules = "[Rule]\n\
                     AND,((DOMAIN,source.example.test),(SRC-IP,192.0.2.0/24)),REJECT,pre-matching\n\
                     AND,((DOMAIN,port.example.test),(SRC-PORT,53000)),REJECT,pre-matching\n\
                     FINAL,DIRECT\n";
    let resolver = outbound_resolver(
        DnsConfig {
            read_etc_hosts: false,
            fake_ip_enabled: true,
            ..Default::default()
        },
        rules,
        None,
    )
    .await;

    let source_query = build_query("source.example.test", 1).unwrap();
    let response = answer_udp_query_for_client(
        &resolver,
        &source_query,
        MAX_UDP_DNS_PAYLOAD,
        "192.0.2.55:5353".parse().unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);

    let allowed = answer_udp_query_for_client(
        &resolver,
        &source_query,
        MAX_UDP_DNS_PAYLOAD,
        "198.51.100.55:5353".parse().unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(u16::from_be_bytes([allowed[6], allowed[7]]), 1);

    let port_query = build_query("port.example.test", 1).unwrap();
    let response = answer_udp_query_for_client(
        &resolver,
        &port_query,
        MAX_UDP_DNS_PAYLOAD,
        "198.51.100.55:53000".parse().unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
}

#[tokio::test]
async fn dns_reject_storm_upgrades_to_silent_drop_but_no_drop_does_not() {
    let rules = "[Rule]\nDOMAIN,storm.example.test,REJECT,pre-matching\nDOMAIN,retry.example.test,REJECT-NO-DROP,pre-matching\nFINAL,DIRECT\n";
    let resolver = outbound_resolver(DnsConfig::default(), rules, None).await;

    let storm = build_query("storm.example.test", 1).unwrap();
    for _ in 0..49 {
        assert!(answer_query(&resolver, &storm).await.unwrap().is_some());
    }
    assert!(answer_query(&resolver, &storm).await.unwrap().is_none());

    let retry = build_query("retry.example.test", 1).unwrap();
    for _ in 0..100 {
        let response = answer_query(&resolver, &retry).await.unwrap().unwrap();
        assert_eq!(&response[response.len() - 4..], &[198, 18, 0, 244]);
    }
}

#[tokio::test]
async fn redir_host_answers_restore_real_targets_per_client() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 17));
    let client = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 10), 53000));
    let other_client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
    let resolver = DnsResolver::new(DnsConfig {
        read_etc_hosts: false,
        static_hosts: HashMap::from([("redir.example.test".into(), vec![address])]),
        ..Default::default()
    });
    let request = build_query("redir.example.test", 1).unwrap();
    let response =
        answer_query_for_client(&resolver, &request, Some(FakeIpFamily::Ipv4), Some(client))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(&response[response.len() - 4..], &[203, 0, 113, 17]);

    let target = resolver.transparent_target(client.ip(), address).await;
    assert_eq!(target.host, "redir.example.test");
    assert_eq!(target.ip, Some(address));
    let unrelated = resolver.transparent_target(other_client, address).await;
    assert_eq!(unrelated.host, address.to_string());
    assert_eq!(resolver.metrics().await.real_ip_mappings, 1);
    assert_eq!(resolver.flush().await.unwrap().real_ip_mappings_removed, 1);
}

#[test]
fn real_ip_domain_map_expires_and_evicts_oldest_entries() {
    let now = Instant::now();
    let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20));
    let mut mappings = RealIpDomainMap::default();
    let first = IpAddr::V6(Ipv6Addr::from(1_u128));
    mappings.remember(client, "first.example.test", &[first], now);
    assert_eq!(
        mappings.lookup(client, first, now).as_deref(),
        Some("first.example.test")
    );
    assert!(
        mappings
            .lookup(client, first, now + REAL_IP_MAPPING_TTL)
            .is_none()
    );

    for index in 1..=MAX_REAL_IP_MAPPINGS + 1 {
        mappings.remember(
            client,
            "bounded.example.test",
            &[IpAddr::V6(Ipv6Addr::from(index as u128))],
            now,
        );
    }
    assert_eq!(mappings.len(now), MAX_REAL_IP_MAPPINGS);
    assert!(
        mappings
            .lookup(client, IpAddr::V6(Ipv6Addr::from(1_u128)), now)
            .is_none()
    );
}

#[test]
fn always_real_ip_respected() {
    let p = parse_str(
        "[General]\nalways-real-ip = *.local, example.com\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let g = crate::runtime::general::GeneralSettings::from_profile(&p);
    let cfg = DnsConfig::from_general(&p, &g);
    let dns = DnsResolver::new(cfg);
    assert!(dns.must_real_ip("foo.local", 0));
    assert!(dns.must_real_ip("example.com", 443));
    assert!(!dns.must_real_ip("google.com", 443));

    let all = parse_str(
        "[General]\nhijack-dns = *:53\nalways-real-ip = *\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let general = crate::runtime::general::GeneralSettings::from_profile(&all);
    let config = DnsConfig::from_general(&all, &general);
    assert_eq!(config.enhanced_mode(), "redir-host");
    assert!(!config.fake_ip_enabled);
}

#[test]
fn domain_server_suffix_match() {
    let mut map = HashMap::new();
    map.insert(
        "corp.internal".into(),
        vec!["10.0.0.53:53".parse().unwrap()],
    );
    let s = domain_servers_for(&map, "app.svc.corp.internal").unwrap();
    assert_eq!(s[0].ip(), "10.0.0.53".parse::<IpAddr>().unwrap());
    assert!(domain_servers_for(&map, "example.com").is_none());
}

#[test]
fn from_general_wires_encrypted_and_hijack() {
    let p = parse_str(
        "[General]\n\
             encrypted-dns-server = https://dns.example/dns-query, tls://1.1.1.1\n\
             encrypted-dns-skip-cert-verification = true\n\
             always-real-ip = *.lan\n\
             hijack-dns = 127.0.0.1:5353\n\
             dns-server = 8.8.8.8\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let g = crate::runtime::general::GeneralSettings::from_profile(&p);
    assert!(g.encrypted_dns_skip_cert_verify);
    let cfg = DnsConfig::from_general(&p, &g);
    assert_eq!(cfg.encrypted.len(), 2);
    assert!(cfg.encrypted_configured);
    assert!(cfg.skip_cert_verify);
    assert_eq!(cfg.hijack_binds.len(), 1);
    assert_eq!(cfg.hijack_binds[0].port(), 5353);
    assert!(cfg.fake_ip_enabled);
    assert!(cfg.always_real_ip.matches("a.lan", 0));
}

#[tokio::test]
async fn failed_server_tcp_rejects_mismatched_question_and_servfail() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            // Case 1: matching transaction ID, valid A record, but wrong question name.
            let (mut stream, _) = listener.accept().await.unwrap();
            let query = read_dot_query(&mut stream).await;
            let spoofed_query = build_query("spoofed.example.test", 1).unwrap();
            let mut wrong_question = a_response(&spoofed_query, Ipv4Addr::new(203, 0, 113, 41));
            wrong_question[0..2].copy_from_slice(&query[0..2]);
            stream.write_u16(wrong_question.len() as u16).await.unwrap();
            stream.write_all(&wrong_question).await.unwrap();
            stream.flush().await.unwrap();

            // Case 2: RCODE 2 (SERVFAIL) carrying a forged A record.
            let query2 = read_dot_query(&mut stream).await;
            let mut servfail_with_ip = a_response(&query2, Ipv4Addr::new(203, 0, 113, 42));
            servfail_with_ip[3] = (servfail_with_ip[3] & 0xf0) | 2;
            stream
                .write_u16(servfail_with_ip.len() as u16)
                .await
                .unwrap();
            stream.write_all(&servfail_with_ip).await.unwrap();
            stream.flush().await.unwrap();
        });

        let resolver = DnsResolver::new(DnsConfig {
            failed_servers: vec![DnsFallbackUpstream::Tcp {
                host: "127.0.0.1".into(),
                port,
            }],
            fake_ip_enabled: false,
            read_etc_hosts: false,
            use_system_resolvers: false,
            ..Default::default()
        });

        let first_query = build_query("target-a.example.test", 1).unwrap();
        let first_response = answer_query(&resolver, &first_query)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            u16::from_be_bytes([first_response[2], first_response[3]]) & 0xf,
            2,
            "mismatched question on TCP fallback must be rejected as SERVFAIL"
        );
        assert_eq!(
            u16::from_be_bytes([first_response[6], first_response[7]]),
            0
        );

        let second_query = build_query("target-b.example.test", 1).unwrap();
        let second_response = answer_query(&resolver, &second_query)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            u16::from_be_bytes([second_response[2], second_response[3]]) & 0xf,
            2,
            "SERVFAIL with forged A record on TCP fallback must be rejected"
        );
        assert_eq!(
            u16::from_be_bytes([second_response[6], second_response[7]]),
            0
        );

        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn nxdomain_returns_rcode3_without_falling_through_to_fallback_servers() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let primary_address = primary.local_addr().unwrap();
        let primary_task = tokio::spawn(async move {
            let mut buffer = [0_u8; 512];
            for _ in 0..2 {
                let (length, peer) = primary.recv_from(&mut buffer).await.unwrap();
                let mut response = empty_response(&buffer[..length]);
                response[3] = (response[3] & 0xf0) | 3; // NXDOMAIN
                primary.send_to(&response, peer).await.unwrap();
            }
        });

        let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback_address = fallback.local_addr().unwrap();
        let fallback_task = tokio::spawn(async move {
            let mut buffer = [0_u8; 512];
            tokio::time::timeout(Duration::from_millis(200), fallback.recv_from(&mut buffer)).await
        });

        let resolver = DnsResolver::new(DnsConfig {
            servers: vec![primary_address],
            failed_servers: vec![DnsFallbackUpstream::Udp(fallback_address)],
            fake_ip_enabled: false,
            read_etc_hosts: false,
            use_system_resolvers: false,
            ..Default::default()
        });

        let query = build_query("missing.example.test", 1).unwrap();
        let response = answer_query(&resolver, &query).await.unwrap().unwrap();
        assert_negative_answer(&query, &response, 3, 60);

        let diagnostic = resolver
            .query_diagnostic("missing-diag.example.test", 1, false)
            .await
            .unwrap();
        assert!(diagnostic.addresses.is_empty());
        assert!(
            diagnostic
                .steps
                .iter()
                .any(|step| step.stage == "plain" && step.status == "nxdomain"),
            "steps: {:?}",
            diagnostic.steps
        );
        assert!(
            diagnostic
                .steps
                .iter()
                .any(|step| step.stage == "failed-server" && step.status == "skipped"),
            "steps: {:?}",
            diagnostic.steps
        );

        primary_task.await.unwrap();
        assert!(
            fallback_task.await.unwrap().is_err(),
            "authoritative NXDOMAIN must not fall through to failed-server"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn servfail_refused_and_formerr_remain_failures_unlike_nxdomain() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // SERVFAIL on primary falls through to fallback server.
        let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let primary_address = primary.local_addr().unwrap();
        let primary_task = tokio::spawn(async move {
            let mut buffer = [0_u8; 512];
            let (length, peer) = primary.recv_from(&mut buffer).await.unwrap();
            let mut response = empty_response(&buffer[..length]);
            response[3] = (response[3] & 0xf0) | 2; // SERVFAIL
            primary.send_to(&response, peer).await.unwrap();
        });
        let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback_address = fallback.local_addr().unwrap();
        let fallback_task = tokio::spawn(async move {
            let mut buffer = [0_u8; 512];
            let (length, peer) = fallback.recv_from(&mut buffer).await.unwrap();
            let response = a_response(&buffer[..length], Ipv4Addr::new(198, 51, 100, 7));
            fallback.send_to(&response, peer).await.unwrap();
        });
        let resolver = DnsResolver::new(DnsConfig {
            servers: vec![primary_address],
            failed_servers: vec![DnsFallbackUpstream::Udp(fallback_address)],
            fake_ip_enabled: false,
            read_etc_hosts: false,
            use_system_resolvers: false,
            ..Default::default()
        });
        assert_eq!(
            resolver.resolve("fallback-on-servfail.example.test").await,
            vec![IpAddr::from([198, 51, 100, 7])]
        );
        primary_task.await.unwrap();
        fallback_task.await.unwrap();

        // REFUSED (5) and FORMERR (1) without fallback emit SERVFAIL (2).
        for rcode in [1u8, 5u8] {
            let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let server_address = server.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let mut buffer = [0_u8; 512];
                let (length, peer) = server.recv_from(&mut buffer).await.unwrap();
                let mut response = empty_response(&buffer[..length]);
                response[3] = (response[3] & 0xf0) | rcode;
                server.send_to(&response, peer).await.unwrap();
            });
            let resolver = DnsResolver::new(DnsConfig {
                servers: vec![server_address],
                fake_ip_enabled: false,
                read_etc_hosts: false,
                use_system_resolvers: false,
                ..Default::default()
            });
            let query = build_query("error-rcode.example.test", 1).unwrap();
            let response = answer_query(&resolver, &query).await.unwrap().unwrap();
            assert_eq!(
                u16::from_be_bytes([response[2], response[3]]) & 0xf,
                2,
                "upstream rcode {rcode} must surface as SERVFAIL"
            );
            task.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn doq_cancelled_in_flight_query_keeps_pooled_quic_session() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let endpoint = encrypted_quic_test_endpoint("mock-doq.example.test", b"doq");
        let port = endpoint.local_addr().unwrap().port();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_connections = Arc::clone(&connections);
        let cancelled_started = Arc::new(tokio::sync::Notify::new());
        let server_notify = Arc::clone(&cancelled_started);
        let server = tokio::spawn(async move {
            let incoming = endpoint.accept().await.expect("DoQ client did not connect");
            server_connections.fetch_add(1, Ordering::SeqCst);
            let connection = incoming.await.expect("DoQ handshake failed");
            let mut served = Vec::new();
            let mut held_streams = Vec::new();
            while served.len() < 3 {
                let (mut send, mut receive) = connection.accept_bi().await.unwrap();
                let length = receive.read_u16().await.unwrap() as usize;
                let mut query = vec![0; length];
                receive.read_exact(&mut query).await.unwrap();
                let name = parse_dns_question(&query).unwrap().name;
                served.push(name.clone());
                if name == "slow-cancel.example.test" {
                    server_notify.notify_one();
                    // Hold stream open while continuing to serve later queries on this session.
                    held_streams.push((send, receive));
                    continue;
                }
                let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 54));
                send.write_all(&(response.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                send.write_all(&response).await.unwrap();
                send.finish().unwrap();
                let _ = send.stopped().await;
            }
            (served, endpoint, connection, held_streams)
        });

        let upstream = EncryptedUpstream::Doq {
            host: "mock-doq.example.test".into(),
            port,
        };
        let resolver = DnsResolver::new(DnsConfig {
            encrypted: vec![upstream.clone()],
            skip_cert_verify: true,
            read_etc_hosts: false,
            static_hosts: HashMap::from([(
                "mock-doq.example.test".into(),
                vec![Ipv4Addr::LOCALHOST.into()],
            )]),
            ..Default::default()
        });

        let warm = build_query("warm.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &warm, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 54])]);

        // Start a second query and drop it mid-flight (like family grace timeout).
        let slow = build_query("slow-cancel.example.test", 1).unwrap();
        {
            let slow_fut = resolver.exchange_validated(&upstream, &slow, 1);
            tokio::pin!(slow_fut);
            tokio::select! {
                _ = &mut slow_fut => panic!("slow query should not complete before cancellation"),
                _ = cancelled_started.notified() => {}
            }
        }

        // Next query must reuse the same pooled QUIC connection.
        let reuse = build_query("after-cancel.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &reuse, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 54])]);

        let (served, _endpoint, _connection, _held) = server.await.unwrap();
        assert_eq!(connections.load(Ordering::SeqCst), 1);
        assert_eq!(
            served,
            [
                "warm.example.test",
                "slow-cancel.example.test",
                "after-cancel.example.test"
            ]
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn doh3_cancel_and_http_error_keep_pooled_quic_session() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let endpoint = encrypted_quic_test_endpoint("mock-doh3.example.test", b"h3");
        let port = endpoint.local_addr().unwrap().port();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_connections = Arc::clone(&connections);
        let cancelled_started = Arc::new(tokio::sync::Notify::new());
        let server_notify = Arc::clone(&cancelled_started);
        let server = tokio::spawn(async move {
            let incoming = endpoint
                .accept()
                .await
                .expect("DoH3 client did not connect");
            server_connections.fetch_add(1, Ordering::SeqCst);
            let connection = incoming.await.expect("DoH3 handshake failed");
            let connection_guard = connection.clone();
            let mut h3 = h3::server::Connection::new(h3_quinn::Connection::new(connection))
                .await
                .unwrap();
            let mut served = Vec::new();
            let mut held_streams = Vec::new();
            while served.len() < 4 {
                let resolver = h3.accept().await.unwrap().expect("missing DoH3 request");
                let (_request, mut stream) = resolver.resolve_request().await.unwrap();
                let mut query = Vec::new();
                while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                    while chunk.has_remaining() {
                        let bytes = chunk.chunk();
                        query.extend_from_slice(bytes);
                        let length = bytes.len();
                        chunk.advance(length);
                    }
                }
                let name = parse_dns_question(&query).unwrap().name;
                served.push(name.clone());
                if name == "http-error.example.test" {
                    stream
                        .send_response(
                            http::Response::builder()
                                .status(http::StatusCode::INTERNAL_SERVER_ERROR)
                                .body(())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    stream.finish().await.unwrap();
                } else if name == "slow-cancel.example.test" {
                    server_notify.notify_one();
                    held_streams.push(stream);
                } else {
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
            }
            (served, endpoint, connection_guard, h3, held_streams)
        });

        let upstream = EncryptedUpstream::Doh3 {
            url: format!("h3://mock-doh3.example.test:{port}/dns-query"),
        };
        let resolver = DnsResolver::new(DnsConfig {
            encrypted: vec![upstream.clone()],
            skip_cert_verify: true,
            read_etc_hosts: false,
            static_hosts: HashMap::from([(
                "mock-doh3.example.test".into(),
                vec![Ipv4Addr::LOCALHOST.into()],
            )]),
            ..Default::default()
        });

        let warm = build_query("warm.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &warm, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 55])]);

        // HTTP 500 must fail the query without evicting or redialing the H3 session.
        let err_query = build_query("http-error.example.test", 1).unwrap();
        let error = resolver
            .exchange_validated(&upstream, &err_query, 1)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("500"), "{error:#}");

        // Cancelling an in-flight DoH3 query must also keep the pooled session intact.
        let slow = build_query("slow-cancel.example.test", 1).unwrap();
        {
            let slow_fut = resolver.exchange_validated(&upstream, &slow, 1);
            tokio::pin!(slow_fut);
            tokio::select! {
                _ = &mut slow_fut => panic!("slow DoH3 query should not complete before cancellation"),
                _ = cancelled_started.notified() => {}
            }
        }

        let reuse = build_query("after-cancel.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &reuse, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 55])]);

        let (served, _endpoint, _connection, _h3, _held) = server.await.unwrap();
        assert_eq!(connections.load(Ordering::SeqCst), 1);
        assert_eq!(
            served,
            [
                "warm.example.test",
                "http-error.example.test",
                "slow-cancel.example.test",
                "after-cancel.example.test",
            ]
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_doh_h2_releases_dial_lock_before_query_rtt() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let certified =
            rcgen::generate_simple_self_signed(vec!["mock-doh-h2.example.test".into()]).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().clone()],
                rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
        tls_config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Both concurrent queries must reach the single H2 connection before either finishes.
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let server_barrier = Arc::clone(&barrier);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(stream).await.unwrap();
            let service = hyper::service::service_fn(
                move |request: hyper::Request<hyper::body::Incoming>| {
                    let barrier = Arc::clone(&server_barrier);
                    async move {
                        let query = request.into_body().collect().await.unwrap().to_bytes();
                        barrier.wait().await;
                        let response = a_response(&query, Ipv4Addr::new(198, 51, 100, 31));
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(hyper::StatusCode::OK)
                                .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                                .body(Full::new(Bytes::from(response)))
                                .unwrap(),
                        )
                    }
                },
            );
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), service)
                .await
                .unwrap();
        });

        let url = format!("https://mock-doh-h2.example.test:{port}/dns-query");
        let upstream = EncryptedUpstream::Doh { url };
        let resolver = outbound_resolver(
            DnsConfig {
                read_etc_hosts: false,
                encrypted: vec![upstream.clone()],
                follow_outbound: true,
                skip_cert_verify: true,
                static_hosts: HashMap::from([(
                    "mock-doh-h2.example.test".into(),
                    vec![Ipv4Addr::LOCALHOST.into()],
                )]),
                ..Default::default()
            },
            "[Rule]\nPROTOCOL,DOH,DIRECT\nFINAL,REJECT\n",
            None,
        )
        .await;

        let q1 = build_query("first-h2.example.test", 1).unwrap();
        let q2 = build_query("second-h2.example.test", 1).unwrap();
        let (r1, r2) = tokio::join!(
            resolver.exchange_validated(&upstream, &q1, 1),
            resolver.exchange_validated(&upstream, &q2, 1),
        );
        assert_eq!(r1.unwrap().ips, vec![IpAddr::from([198, 51, 100, 31])]);
        assert_eq!(r2.unwrap().ips, vec![IpAddr::from([198, 51, 100, 31])]);

        drop(resolver);
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_doh_h1_releases_dial_lock_for_concurrent_queries() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Both concurrent HTTP/1.1 queries must arrive before either response is sent.
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let server_barrier = Arc::clone(&barrier);
        let server = tokio::spawn(async move {
            let mut conn_tasks = Vec::new();
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let barrier = Arc::clone(&server_barrier);
                conn_tasks.push(tokio::spawn(async move {
                    let service = hyper::service::service_fn(
                        move |request: hyper::Request<hyper::body::Incoming>| {
                            let barrier = Arc::clone(&barrier);
                            async move {
                                let query = request.into_body().collect().await.unwrap().to_bytes();
                                barrier.wait().await;
                                let response = a_response(&query, Ipv4Addr::new(198, 51, 100, 32));
                                Ok::<_, std::convert::Infallible>(
                                    hyper::Response::builder()
                                        .status(hyper::StatusCode::OK)
                                        .header(
                                            hyper::header::CONTENT_TYPE,
                                            "application/dns-message",
                                        )
                                        .body(Full::new(Bytes::from(response)))
                                        .unwrap(),
                                )
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                }));
            }
            for task in conn_tasks {
                task.await.unwrap();
            }
        });

        let url = format!("http://mock-doh-h1.example.test:{port}/dns-query");
        let upstream = EncryptedUpstream::Doh { url };
        let resolver = outbound_resolver(
            DnsConfig {
                read_etc_hosts: false,
                encrypted: vec![upstream.clone()],
                follow_outbound: true,
                static_hosts: HashMap::from([(
                    "mock-doh-h1.example.test".into(),
                    vec![Ipv4Addr::LOCALHOST.into()],
                )]),
                ..Default::default()
            },
            "[Rule]\nPROTOCOL,DOH,DIRECT\nFINAL,REJECT\n",
            None,
        )
        .await;

        let q1 = build_query("first-h1.example.test", 1).unwrap();
        let q2 = build_query("second-h1.example.test", 1).unwrap();
        let (r1, r2) = tokio::join!(
            resolver.exchange_validated(&upstream, &q1, 1),
            resolver.exchange_validated(&upstream, &q2, 1),
        );
        assert_eq!(r1.unwrap().ips, vec![IpAddr::from([198, 51, 100, 32])]);
        assert_eq!(r2.unwrap().ips, vec![IpAddr::from([198, 51, 100, 32])]);

        drop(resolver);
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pooled_tcp_and_dot_drop_mismatched_response_streams_and_reconnect() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // 1. Direct PlainTcpPool: pooled conn returns wrong ID on second query -> dropped & redialed.
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_listener.local_addr().unwrap().port();
        let tcp_server = tokio::spawn(async move {
            let (mut conn1, _) = tcp_listener.accept().await.unwrap();
            let q1 = read_dot_query(&mut conn1).await;
            let r1 = a_response(&q1, Ipv4Addr::new(198, 51, 100, 40));
            conn1.write_u16(r1.len() as u16).await.unwrap();
            conn1.write_all(&r1).await.unwrap();
            conn1.flush().await.unwrap();

            let q2_bad = read_dot_query(&mut conn1).await;
            let mut mismatched = a_response(&q2_bad, Ipv4Addr::new(198, 51, 100, 99));
            mismatched[0] ^= 0xff;
            conn1.write_u16(mismatched.len() as u16).await.unwrap();
            conn1.write_all(&mismatched).await.unwrap();
            conn1.flush().await.unwrap();

            let (mut conn2, _) = tcp_listener.accept().await.unwrap();
            let q2_retry = read_dot_query(&mut conn2).await;
            let r2 = a_response(&q2_retry, Ipv4Addr::new(198, 51, 100, 41));
            conn2.write_u16(r2.len() as u16).await.unwrap();
            conn2.write_all(&r2).await.unwrap();
            conn2.flush().await.unwrap();
        });

        let tcp_upstream = EncryptedUpstream::Tcp {
            host: "127.0.0.1".into(),
            port: tcp_port,
        };
        let resolver = DnsResolver::new(DnsConfig {
            encrypted: vec![tcp_upstream.clone()],
            read_etc_hosts: false,
            ..Default::default()
        });
        let q1 = build_query("tcp-warm.example.test", 1).unwrap();
        assert_eq!(
            resolver
                .exchange_validated(&tcp_upstream, &q1, 1)
                .await
                .unwrap()
                .ips,
            vec![IpAddr::from([198, 51, 100, 40])]
        );
        let q2 = build_query("tcp-mismatch.example.test", 1).unwrap();
        assert_eq!(
            resolver
                .exchange_validated(&tcp_upstream, &q2, 1)
                .await
                .unwrap()
                .ips,
            vec![IpAddr::from([198, 51, 100, 41])]
        );
        tcp_server.await.unwrap();

        // 2. Direct DotPool: pooled conn returns wrong ID on second query -> dropped & redialed;
        //    fresh conn returning short frame is rejected and never pooled.
        let dot_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dot_address = dot_listener.local_addr().unwrap();
        let acceptor = dot_test_acceptor();
        let dot_server = tokio::spawn(async move {
            let (stream1, _) = dot_listener.accept().await.unwrap();
            let mut tls1 = acceptor.accept(stream1).await.unwrap();
            let q1 = read_dot_query(&mut tls1).await;
            write_dot_response(&mut tls1, &q1).await;

            let q2 = read_dot_query(&mut tls1).await;
            let mut mismatched = a_response(&q2, Ipv4Addr::new(198, 51, 100, 99));
            mismatched[1] ^= 0xff;
            tls1.write_u16(mismatched.len() as u16).await.unwrap();
            tls1.write_all(&mismatched).await.unwrap();
            tls1.flush().await.unwrap();

            let (stream2, _) = dot_listener.accept().await.unwrap();
            let mut tls2 = acceptor.accept(stream2).await.unwrap();
            let q2_retry = read_dot_query(&mut tls2).await;
            write_dot_response(&mut tls2, &q2_retry).await;

            // Fresh connection returning a truncated (<12 byte) frame must not be pooled.
            let (stream3, _) = dot_listener.accept().await.unwrap();
            let mut tls3 = acceptor.accept(stream3).await.unwrap();
            let _q3 = read_dot_query(&mut tls3).await;
            tls3.write_u16(4).await.unwrap();
            tls3.write_all(&[0, 0, 0, 0]).await.unwrap();
            tls3.flush().await.unwrap();
        });

        let pool = DotPool::default();
        let dot_q1 = build_query("dot-warm.example.test", 1).unwrap();
        let dot_r1 = query_dot(&pool, dot_address, "dot.test", &dot_q1, true)
            .await
            .unwrap();
        validate_dns_response(&dot_q1, &dot_r1).unwrap();

        let dot_q2 = build_query("dot-mismatch.example.test", 1).unwrap();
        let dot_r2 = query_dot(&pool, dot_address, "dot.test", &dot_q2, true)
            .await
            .unwrap();
        validate_dns_response(&dot_q2, &dot_r2).unwrap();

        let fresh_pool = DotPool::default();
        let dot_q3 = build_query("dot-short.example.test", 1).unwrap();
        assert!(
            query_dot(&fresh_pool, dot_address, "dot.test", &dot_q3, true)
                .await
                .is_err()
        );
        assert!(
            fresh_pool
                .take(&(dot_address, "dot.test".to_string(), true))
                .is_none(),
            "short/mismatched fresh DoT stream must not enter pool"
        );
        dot_server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn quic_candidates_stagger_past_blackholed_ipv6_to_reachable_ipv4() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // Deterministic stagger unit check: unreachable IPv6 pending forever must not starve IPv4.
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let v4: IpAddr = "198.51.100.1".parse().unwrap();
        let started = Instant::now();
        let chosen = race_quic_candidates(
            &[v6, v4],
            Duration::from_millis(50),
            Duration::from_secs(2),
            |address| async move {
                if address.is_ipv6() {
                    std::future::pending::<Result<IpAddr>>().await
                } else {
                    Ok(address)
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(chosen, v4);
        assert!(started.elapsed() < Duration::from_secs(1));

        // All-pending candidates must still fail within the per-candidate bound.
        let bounded = race_quic_candidates(
            &[v6, v4],
            Duration::from_millis(20),
            Duration::from_millis(80),
            |_address| std::future::pending::<Result<IpAddr>>(),
        )
        .await;
        assert!(bounded.is_err());

        // End-to-end DoQ connect with a silent loopback IPv6 blackhole + working IPv4 server.
        let doq_endpoint = encrypted_quic_test_endpoint("mock-doq-stagger.example.test", b"doq");
        let doq_port = doq_endpoint.local_addr().unwrap().port();
        if let Ok(_blackhole_v6) =
            UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), doq_port)).await
        {
            let server = tokio::spawn(serve_doq_queries(doq_endpoint, 1));
            let session = connect_doq_direct(
                "mock-doq-stagger.example.test",
                doq_port,
                true,
                ResolvedAddresses::resolved([
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                ]),
                None,
            )
            .await
            .unwrap();
            let query = build_query("stagger-doq.example.test", 1).unwrap();
            let response = doq_exchange(&session.connection, &query).await.unwrap();
            validate_dns_response(&query, &response).unwrap();
            assert_eq!(server.await.unwrap(), ["stagger-doq.example.test"]);
        }

        // End-to-end DoH3 connect with a silent loopback IPv6 blackhole + working IPv4 server.
        let doh3_endpoint = encrypted_quic_test_endpoint("mock-doh3-stagger.example.test", b"h3");
        let doh3_port = doh3_endpoint.local_addr().unwrap().port();
        if let Ok(_blackhole_v6) =
            UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), doh3_port)).await
        {
            let server = tokio::spawn(serve_doh3_queries(doh3_endpoint, 1));
            let session = connect_doh3_direct(
                "mock-doh3-stagger.example.test",
                doh3_port,
                true,
                ResolvedAddresses::resolved([
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                ]),
                None,
            )
            .await
            .unwrap();
            let url = parse_doh3_url(&format!(
                "h3://mock-doh3-stagger.example.test:{doh3_port}/dns-query"
            ))
            .unwrap();
            let query = build_query("stagger-doh3.example.test", 1).unwrap();
            let response = doh3_exchange(&session.sender, &url, &query)
                .await
                .map_err(|error| match error {
                    Doh3ExchangeError::Application(err) | Doh3ExchangeError::Transport(err) => err,
                })
                .unwrap();
            validate_dns_response(&query, &response).unwrap();
            let (names, _ep, _conn, _h3) = server.await.unwrap();
            assert_eq!(names, ["stagger-doh3.example.test"]);
        }
    })
    .await
    .unwrap();
}

#[test]
fn dns_quic_transport_config_sets_liveness_bounds() {
    assert_eq!(DNS_QUIC_MAX_IDLE_TIMEOUT, Duration::from_secs(15));
    assert_eq!(DNS_QUIC_KEEP_ALIVE_INTERVAL, Duration::from_secs(5));
    assert_eq!(POOLED_QUIC_DNS_REUSE_TIMEOUT, Duration::from_millis(1500));
    let _config = dns_quic_transport_config();
}

#[tokio::test]
async fn doq_blackholed_pooled_session_evicts_and_redials_while_cancel_keeps_session() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let endpoint = encrypted_quic_test_endpoint("mock-doq-blackhole.example.test", b"doq");
        let port = endpoint.local_addr().unwrap().port();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_connections = Arc::clone(&connections);
        let cancelled_started = Arc::new(tokio::sync::Notify::new());
        let server_notify = Arc::clone(&cancelled_started);

        let server = tokio::spawn(async move {
            let incoming1 = endpoint.accept().await.expect("first DoQ client");
            server_connections.fetch_add(1, Ordering::SeqCst);
            let conn1 = incoming1.await.expect("first DoQ handshake");
            let mut held_streams = Vec::new();
            // Serve warm, hold cancelled, serve still-pooled, then blackhole blackholed.
            loop {
                let (mut send, mut receive) = conn1.accept_bi().await.unwrap();
                let length = receive.read_u16().await.unwrap() as usize;
                let mut query = vec![0; length];
                receive.read_exact(&mut query).await.unwrap();
                let name = parse_dns_question(&query).unwrap().name;
                if name == "cancelled.example.test" {
                    server_notify.notify_one();
                    held_streams.push((send, receive));
                    continue;
                }
                if name == "blackholed.example.test" {
                    // Simulate NAT-blackholed session: never respond on conn1.
                    held_streams.push((send, receive));
                    break;
                }
                let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 54));
                send.write_all(&(response.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                send.write_all(&response).await.unwrap();
                send.finish().unwrap();
                let _ = send.stopped().await;
            }

            // Fresh redialed connection serves the retried query immediately.
            let incoming2 = endpoint.accept().await.expect("second DoQ client");
            server_connections.fetch_add(1, Ordering::SeqCst);
            let conn2 = incoming2.await.expect("second DoQ handshake");
            let (mut send, mut receive) = conn2.accept_bi().await.unwrap();
            let length = receive.read_u16().await.unwrap() as usize;
            let mut query = vec![0; length];
            receive.read_exact(&mut query).await.unwrap();
            let retried_name = parse_dns_question(&query).unwrap().name;
            let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 64));
            send.write_all(&(response.len() as u16).to_be_bytes())
                .await
                .unwrap();
            send.write_all(&response).await.unwrap();
            send.finish().unwrap();
            let _ = send.stopped().await;
            (retried_name, endpoint, conn1, conn2, held_streams)
        });

        let upstream = EncryptedUpstream::Doq {
            host: "mock-doq-blackhole.example.test".into(),
            port,
        };
        let resolver = DnsResolver::new(DnsConfig {
            encrypted: vec![upstream.clone()],
            skip_cert_verify: true,
            read_etc_hosts: false,
            static_hosts: HashMap::from([(
                "mock-doq-blackhole.example.test".into(),
                vec![Ipv4Addr::LOCALHOST.into()],
            )]),
            ..Default::default()
        });

        // 1. Warm the pool.
        let warm = build_query("warm.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &warm, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 54])]);

        // 2. External cancellation before reuse timeout keeps healthy session pooled.
        let cancelled = build_query("cancelled.example.test", 1).unwrap();
        {
            let fut = resolver.exchange_validated(&upstream, &cancelled, 1);
            tokio::pin!(fut);
            tokio::select! {
                _ = &mut fut => panic!("cancelled query must not finish"),
                _ = cancelled_started.notified() => {}
            }
        }
        let still_pooled = build_query("still-pooled.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &still_pooled, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 54])]);
        assert_eq!(connections.load(Ordering::SeqCst), 1);

        // 3. Blackholed pooled session hits reuse timeout (~1.5s), evicts, and redials cleanly.
        let started = Instant::now();
        let blackholed = build_query("blackholed.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &blackholed, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 64])]);
        assert!(
            started.elapsed() < Duration::from_millis(3500),
            "blackholed DoQ reuse should recover quickly, took {:?}",
            started.elapsed()
        );
        let (retried_name, _ep, _c1, _c2, _held) = server.await.unwrap();
        assert_eq!(retried_name, "blackholed.example.test");
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn doh3_blackholed_pooled_session_evicts_and_redials_while_cancel_keeps_session() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let endpoint = encrypted_quic_test_endpoint("mock-doh3-blackhole.example.test", b"h3");
        let port = endpoint.local_addr().unwrap().port();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_connections = Arc::clone(&connections);
        let cancelled_started = Arc::new(tokio::sync::Notify::new());
        let server_notify = Arc::clone(&cancelled_started);

        let server = tokio::spawn(async move {
            let incoming1 = endpoint.accept().await.expect("first DoH3 client");
            server_connections.fetch_add(1, Ordering::SeqCst);
            let conn1 = incoming1.await.expect("first DoH3 handshake");
            let conn1_guard = conn1.clone();
            let mut h3_1 = h3::server::Connection::new(h3_quinn::Connection::new(conn1))
                .await
                .unwrap();
            let mut held_streams = Vec::new();
            loop {
                let resolver = h3_1.accept().await.unwrap().expect("missing DoH3 request");
                let (_request, mut stream) = resolver.resolve_request().await.unwrap();
                let mut query = Vec::new();
                while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                    while chunk.has_remaining() {
                        let bytes = chunk.chunk();
                        query.extend_from_slice(bytes);
                        let length = bytes.len();
                        chunk.advance(length);
                    }
                }
                let name = parse_dns_question(&query).unwrap().name;
                if name == "cancelled.example.test" {
                    server_notify.notify_one();
                    held_streams.push(stream);
                    continue;
                }
                if name == "blackholed.example.test" {
                    held_streams.push(stream);
                    break;
                }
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

            let incoming2 = endpoint.accept().await.expect("second DoH3 client");
            server_connections.fetch_add(1, Ordering::SeqCst);
            let conn2 = incoming2.await.expect("second DoH3 handshake");
            let conn2_guard = conn2.clone();
            let mut h3_2 = h3::server::Connection::new(h3_quinn::Connection::new(conn2))
                .await
                .unwrap();
            let resolver = h3_2.accept().await.unwrap().expect("retried DoH3 request");
            let (_request, mut stream) = resolver.resolve_request().await.unwrap();
            let mut query = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                while chunk.has_remaining() {
                    let bytes = chunk.chunk();
                    query.extend_from_slice(bytes);
                    let length = bytes.len();
                    chunk.advance(length);
                }
            }
            let retried_name = parse_dns_question(&query).unwrap().name;
            let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 65));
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
            (
                retried_name,
                endpoint,
                conn1_guard,
                h3_1,
                conn2_guard,
                h3_2,
                held_streams,
            )
        });

        let upstream = EncryptedUpstream::Doh3 {
            url: format!("h3://mock-doh3-blackhole.example.test:{port}/dns-query"),
        };
        let resolver = DnsResolver::new(DnsConfig {
            encrypted: vec![upstream.clone()],
            skip_cert_verify: true,
            read_etc_hosts: false,
            static_hosts: HashMap::from([(
                "mock-doh3-blackhole.example.test".into(),
                vec![Ipv4Addr::LOCALHOST.into()],
            )]),
            ..Default::default()
        });

        // 1. Warm the pool.
        let warm = build_query("warm.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &warm, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 55])]);

        // 2. External cancellation before reuse timeout keeps healthy session pooled.
        let cancelled = build_query("cancelled.example.test", 1).unwrap();
        {
            let fut = resolver.exchange_validated(&upstream, &cancelled, 1);
            tokio::pin!(fut);
            tokio::select! {
                _ = &mut fut => panic!("cancelled DoH3 query must not finish"),
                _ = cancelled_started.notified() => {}
            }
        }
        let still_pooled = build_query("still-pooled.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &still_pooled, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 55])]);
        assert_eq!(connections.load(Ordering::SeqCst), 1);

        // 3. Blackholed pooled session hits reuse timeout (~1.5s), evicts, and redials cleanly.
        let started = Instant::now();
        let blackholed = build_query("blackholed.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &blackholed, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 65])]);
        assert!(
            started.elapsed() < Duration::from_millis(3500),
            "blackholed DoH3 reuse should recover quickly, took {:?}",
            started.elapsed()
        );
        let (retried_name, _ep, _c1, _h1, _c2, _h2, _held) = server.await.unwrap();
        assert_eq!(retried_name, "blackholed.example.test");
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_pooled_doq_and_doh3_evict_blackholed_sessions_and_redial() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let doq_test = async {
            let endpoint = encrypted_quic_test_endpoint("mock-outbound-doq.example.test", b"doq");
            let port = endpoint.local_addr().unwrap().port();
            let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let server_connections = Arc::clone(&connections);
            let server = tokio::spawn(async move {
                let incoming1 = endpoint.accept().await.expect("first outbound DoQ");
                server_connections.fetch_add(1, Ordering::SeqCst);
                let conn1 = incoming1.await.unwrap();
                let (mut send1, mut recv1) = conn1.accept_bi().await.unwrap();
                let len1 = recv1.read_u16().await.unwrap() as usize;
                let mut q1 = vec![0; len1];
                recv1.read_exact(&mut q1).await.unwrap();
                let r1 = a_response(&q1, Ipv4Addr::new(198, 51, 100, 71));
                send1
                    .write_all(&(r1.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                send1.write_all(&r1).await.unwrap();
                send1.finish().unwrap();
                let _ = send1.stopped().await;

                // Accept second query on conn1 and hold it silently (blackhole).
                let held = conn1.accept_bi().await.unwrap();

                let incoming2 = endpoint.accept().await.expect("second outbound DoQ");
                server_connections.fetch_add(1, Ordering::SeqCst);
                let conn2 = incoming2.await.unwrap();
                let (mut send2, mut recv2) = conn2.accept_bi().await.unwrap();
                let len2 = recv2.read_u16().await.unwrap() as usize;
                let mut q2 = vec![0; len2];
                recv2.read_exact(&mut q2).await.unwrap();
                let r2 = a_response(&q2, Ipv4Addr::new(198, 51, 100, 72));
                send2
                    .write_all(&(r2.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                send2.write_all(&r2).await.unwrap();
                send2.finish().unwrap();
                let _ = send2.stopped().await;
                (endpoint, conn1, conn2, held)
            });

            let upstream = EncryptedUpstream::Doq {
                host: "mock-outbound-doq.example.test".into(),
                port,
            };
            let resolver = outbound_resolver(
                DnsConfig {
                    read_etc_hosts: false,
                    encrypted: vec![upstream.clone()],
                    follow_outbound: true,
                    skip_cert_verify: true,
                    static_hosts: HashMap::from([(
                        "mock-outbound-doq.example.test".into(),
                        vec![Ipv4Addr::LOCALHOST.into()],
                    )]),
                    ..Default::default()
                },
                "[Rule]\nPROTOCOL,DOQ,DIRECT\nFINAL,REJECT\n",
                None,
            )
            .await;

            let q1 = build_query("outbound-doq-warm.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q1, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([198, 51, 100, 71])]
            );
            let q2 = build_query("outbound-doq-blackhole.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q2, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([198, 51, 100, 72])]
            );
            let _keep = server.await.unwrap();
            assert_eq!(connections.load(Ordering::SeqCst), 2);
        };

        let doh3_test = async {
            let endpoint = encrypted_quic_test_endpoint("mock-outbound-doh3.example.test", b"h3");
            let port = endpoint.local_addr().unwrap().port();
            let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let server_connections = Arc::clone(&connections);
            let server = tokio::spawn(async move {
                let incoming1 = endpoint.accept().await.expect("first outbound DoH3");
                server_connections.fetch_add(1, Ordering::SeqCst);
                let conn1 = incoming1.await.unwrap();
                let conn1_guard = conn1.clone();
                let mut h3_1 = h3::server::Connection::new(h3_quinn::Connection::new(conn1))
                    .await
                    .unwrap();
                let req1 = h3_1.accept().await.unwrap().unwrap();
                let (_r, mut s1) = req1.resolve_request().await.unwrap();
                let mut q1 = Vec::new();
                while let Some(mut chunk) = s1.recv_data().await.unwrap() {
                    while chunk.has_remaining() {
                        let bytes = chunk.chunk();
                        q1.extend_from_slice(bytes);
                        let len = bytes.len();
                        chunk.advance(len);
                    }
                }
                let r1 = a_response(&q1, Ipv4Addr::new(198, 51, 100, 81));
                s1.send_response(
                    http::Response::builder()
                        .status(http::StatusCode::OK)
                        .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
                s1.send_data(Bytes::from(r1)).await.unwrap();
                s1.finish().await.unwrap();

                // Accept second query on conn1 and hold it silently (blackhole).
                let held = h3_1.accept().await.unwrap().unwrap();
                let (_r2, held_stream) = held.resolve_request().await.unwrap();

                let incoming2 = endpoint.accept().await.expect("second outbound DoH3");
                server_connections.fetch_add(1, Ordering::SeqCst);
                let conn2 = incoming2.await.unwrap();
                let conn2_guard = conn2.clone();
                let mut h3_2 = h3::server::Connection::new(h3_quinn::Connection::new(conn2))
                    .await
                    .unwrap();
                let req2 = h3_2.accept().await.unwrap().unwrap();
                let (_r3, mut s2) = req2.resolve_request().await.unwrap();
                let mut q2 = Vec::new();
                while let Some(mut chunk) = s2.recv_data().await.unwrap() {
                    while chunk.has_remaining() {
                        let bytes = chunk.chunk();
                        q2.extend_from_slice(bytes);
                        let len = bytes.len();
                        chunk.advance(len);
                    }
                }
                let r2 = a_response(&q2, Ipv4Addr::new(198, 51, 100, 82));
                s2.send_response(
                    http::Response::builder()
                        .status(http::StatusCode::OK)
                        .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
                s2.send_data(Bytes::from(r2)).await.unwrap();
                s2.finish().await.unwrap();
                (endpoint, conn1_guard, h3_1, conn2_guard, h3_2, held_stream)
            });

            let upstream = EncryptedUpstream::Doh3 {
                url: format!("h3://mock-outbound-doh3.example.test:{port}/dns-query"),
            };
            let resolver = outbound_resolver(
                DnsConfig {
                    read_etc_hosts: false,
                    encrypted: vec![upstream.clone()],
                    follow_outbound: true,
                    skip_cert_verify: true,
                    static_hosts: HashMap::from([(
                        "mock-outbound-doh3.example.test".into(),
                        vec![Ipv4Addr::LOCALHOST.into()],
                    )]),
                    ..Default::default()
                },
                "[Rule]\nPROTOCOL,DOH3,DIRECT\nFINAL,REJECT\n",
                None,
            )
            .await;

            let q1 = build_query("outbound-doh3-warm.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q1, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([198, 51, 100, 81])]
            );
            let q2 = build_query("outbound-doh3-blackhole.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q2, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([198, 51, 100, 82])]
            );
            let _keep = server.await.unwrap();
            assert_eq!(connections.load(Ordering::SeqCst), 2);
        };

        tokio::join!(doq_test, doh3_test);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pooled_doq_and_doh3_sessions_close_and_evict_when_idle() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let doq_test = async {
            let endpoint = encrypted_quic_test_endpoint("mock-doq-idle.example.test", b"doq");
            let port = endpoint.local_addr().unwrap().port();
            let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let server_connections = Arc::clone(&connections);
            let conn1_closed = Arc::new(tokio::sync::Notify::new());
            let server_conn1_closed = Arc::clone(&conn1_closed);

            let server = tokio::spawn(async move {
                let incoming1 = endpoint.accept().await.expect("first DoQ client");
                server_connections.fetch_add(1, Ordering::SeqCst);
                let conn1 = incoming1.await.expect("first DoQ handshake");
                for _ in 0..2 {
                    let (mut send, mut recv) = conn1.accept_bi().await.unwrap();
                    let len = recv.read_u16().await.unwrap() as usize;
                    let mut q = vec![0; len];
                    recv.read_exact(&mut q).await.unwrap();
                    let resp = a_response(&q, Ipv4Addr::new(192, 0, 2, 11));
                    send.write_all(&(resp.len() as u16).to_be_bytes())
                        .await
                        .unwrap();
                    send.write_all(&resp).await.unwrap();
                    send.finish().unwrap();
                    let _ = send.stopped().await;
                }
                // Wait for the client's idle reaper to close conn1 with no further queries.
                let close_err = conn1.closed().await;
                assert!(
                    matches!(
                        close_err,
                        quinn::ConnectionError::ApplicationClosed(ref frame)
                            if frame.reason.as_ref() == b"idle"
                    ),
                    "expected idle close on DoQ conn1, got {close_err:?}"
                );
                server_conn1_closed.notify_one();

                let incoming2 = endpoint.accept().await.expect("second DoQ client");
                server_connections.fetch_add(1, Ordering::SeqCst);
                let conn2 = incoming2.await.expect("second DoQ handshake");
                let (mut send, mut recv) = conn2.accept_bi().await.unwrap();
                let len = recv.read_u16().await.unwrap() as usize;
                let mut q = vec![0; len];
                recv.read_exact(&mut q).await.unwrap();
                let resp = a_response(&q, Ipv4Addr::new(192, 0, 2, 12));
                send.write_all(&(resp.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                send.write_all(&resp).await.unwrap();
                send.finish().unwrap();
                let _ = send.stopped().await;
                // Dropping the resolver must also close conn2 promptly.
                let _ = conn2.closed().await;
                endpoint
            });

            let upstream = EncryptedUpstream::Doq {
                host: "mock-doq-idle.example.test".into(),
                port,
            };
            let resolver = DnsResolver::new(DnsConfig {
                encrypted: vec![upstream.clone()],
                skip_cert_verify: true,
                read_etc_hosts: false,
                static_hosts: HashMap::from([(
                    "mock-doq-idle.example.test".into(),
                    vec![Ipv4Addr::LOCALHOST.into()],
                )]),
                ..Default::default()
            });
            assert_eq!(resolver.quic_pool_idle_ttl(), Duration::from_secs(90));
            resolver.set_quic_pool_idle_ttl(Duration::from_millis(80));

            let q1 = build_query("doq-idle-1.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q1, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([192, 0, 2, 11])]
            );
            assert_eq!(resolver.quic_pool_tracked_counts(), (1, 0));

            // A query before the idle TTL refreshes last_used and reuses conn1.
            tokio::time::sleep(Duration::from_millis(35)).await;
            let q2 = build_query("doq-idle-2.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q2, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([192, 0, 2, 11])]
            );
            assert_eq!(connections.load(Ordering::SeqCst), 1);

            // With no further queries, the active reaper closes and evicts conn1.
            conn1_closed.notified().await;
            while resolver.quic_pool_tracked_counts().0 != 0 || resolver.quic_pool_reaper_running()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            // A new query after idle eviction dials a fresh DoQ connection.
            resolver.set_quic_pool_idle_ttl(Duration::from_secs(90));
            let q3 = build_query("doq-idle-3.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q3, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([192, 0, 2, 12])]
            );
            assert_eq!(connections.load(Ordering::SeqCst), 2);
            assert_eq!(Arc::strong_count(&resolver), 1);
            drop(resolver);
            let _ep = server.await.unwrap();
        };

        let doh3_test = async {
            let endpoint = encrypted_quic_test_endpoint("mock-doh3-idle.example.test", b"h3");
            let port = endpoint.local_addr().unwrap().port();
            let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let server_connections = Arc::clone(&connections);
            let conn1_closed = Arc::new(tokio::sync::Notify::new());
            let server_conn1_closed = Arc::clone(&conn1_closed);

            let server = tokio::spawn(async move {
                let incoming1 = endpoint.accept().await.expect("first DoH3 client");
                server_connections.fetch_add(1, Ordering::SeqCst);
                let conn1 = incoming1.await.expect("first DoH3 handshake");
                let conn1_guard = conn1.clone();
                let mut h3_1 = h3::server::Connection::new(h3_quinn::Connection::new(conn1))
                    .await
                    .unwrap();
                for _ in 0..2 {
                    let req = h3_1.accept().await.unwrap().expect("DoH3 request");
                    let (_r, mut stream) = req.resolve_request().await.unwrap();
                    let mut q = Vec::new();
                    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                        while chunk.has_remaining() {
                            let bytes = chunk.chunk();
                            q.extend_from_slice(bytes);
                            let len = bytes.len();
                            chunk.advance(len);
                        }
                    }
                    let resp = a_response(&q, Ipv4Addr::new(192, 0, 2, 21));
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
                    stream.send_data(Bytes::from(resp)).await.unwrap();
                    stream.finish().await.unwrap();
                }
                let close_err = conn1_guard.closed().await;
                assert!(
                    matches!(
                        close_err,
                        quinn::ConnectionError::ApplicationClosed(ref frame)
                            if frame.reason.as_ref() == b"idle"
                    ),
                    "expected idle close on DoH3 conn1, got {close_err:?}"
                );
                server_conn1_closed.notify_one();

                let incoming2 = endpoint.accept().await.expect("second DoH3 client");
                server_connections.fetch_add(1, Ordering::SeqCst);
                let conn2 = incoming2.await.expect("second DoH3 handshake");
                let conn2_guard = conn2.clone();
                let mut h3_2 = h3::server::Connection::new(h3_quinn::Connection::new(conn2))
                    .await
                    .unwrap();
                let req = h3_2.accept().await.unwrap().expect("second DoH3 request");
                let (_r, mut stream) = req.resolve_request().await.unwrap();
                let mut q = Vec::new();
                while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                    while chunk.has_remaining() {
                        let bytes = chunk.chunk();
                        q.extend_from_slice(bytes);
                        let len = bytes.len();
                        chunk.advance(len);
                    }
                }
                let resp = a_response(&q, Ipv4Addr::new(192, 0, 2, 22));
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
                stream.send_data(Bytes::from(resp)).await.unwrap();
                stream.finish().await.unwrap();
                let _ = conn2_guard.closed().await;
                (endpoint, h3_1, h3_2)
            });

            let upstream = EncryptedUpstream::Doh3 {
                url: format!("h3://mock-doh3-idle.example.test:{port}/dns-query"),
            };
            let resolver = DnsResolver::new(DnsConfig {
                encrypted: vec![upstream.clone()],
                skip_cert_verify: true,
                read_etc_hosts: false,
                static_hosts: HashMap::from([(
                    "mock-doh3-idle.example.test".into(),
                    vec![Ipv4Addr::LOCALHOST.into()],
                )]),
                ..Default::default()
            });
            assert_eq!(resolver.quic_pool_idle_ttl(), Duration::from_secs(90));
            resolver.set_quic_pool_idle_ttl(Duration::from_millis(80));

            let q1 = build_query("doh3-idle-1.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q1, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([192, 0, 2, 21])]
            );
            assert_eq!(resolver.quic_pool_tracked_counts(), (0, 1));

            tokio::time::sleep(Duration::from_millis(35)).await;
            let q2 = build_query("doh3-idle-2.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q2, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([192, 0, 2, 21])]
            );
            assert_eq!(connections.load(Ordering::SeqCst), 1);

            conn1_closed.notified().await;
            while resolver.quic_pool_tracked_counts().1 != 0 || resolver.quic_pool_reaper_running()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            resolver.set_quic_pool_idle_ttl(Duration::from_secs(90));
            let q3 = build_query("doh3-idle-3.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q3, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([192, 0, 2, 22])]
            );
            assert_eq!(connections.load(Ordering::SeqCst), 2);
            assert_eq!(Arc::strong_count(&resolver), 1);
            drop(resolver);
            let _keep = server.await.unwrap();
        };

        tokio::join!(doq_test, doh3_test);
    })
    .await
    .unwrap();
}

struct WriteCountingStream<S> {
    inner: S,
    writes: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl<S> WriteCountingStream<S> {
    fn new(inner: S) -> (Self, Arc<std::sync::Mutex<Vec<Vec<u8>>>>) {
        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        (
            Self {
                inner,
                writes: Arc::clone(&writes),
            },
            writes,
        )
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WriteCountingStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WriteCountingStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(written)) = &result
            && *written > 0
        {
            self.writes.lock().unwrap().push(buf[..*written].to_vec());
        }
        result
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn tcp_dot_and_doq_send_length_and_query_in_single_write() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // 1. TCP: both stack fast path and >512B heap fallback write [len_be, query] in one call.
        let small_query = build_query("single-write.example.test", 1).unwrap();
        let mut large_query = build_query("large-frame.example.test", 1).unwrap();
        large_query[10..12].copy_from_slice(&1u16.to_be_bytes());
        large_query.push(0);
        large_query.extend_from_slice(&41u16.to_be_bytes());
        large_query.extend_from_slice(&EDNS0_UDP_PAYLOAD_SIZE.to_be_bytes());
        large_query.extend_from_slice(&0u32.to_be_bytes());
        large_query.extend_from_slice(&540u16.to_be_bytes());
        large_query.extend(std::iter::repeat_n(0u8, 540));
        assert!(large_query.len() > 512);

        for query in [&small_query, &large_query] {
            let (client_io, mut server_io) = tokio::io::duplex(4096);
            let (mut counted, writes) = WriteCountingStream::new(client_io);
            let server = tokio::spawn(async move {
                let wire = read_dot_query(&mut server_io).await;
                let reply = a_response(&wire, Ipv4Addr::new(192, 0, 2, 60));
                server_io.write_u16(reply.len() as u16).await.unwrap();
                server_io.write_all(&reply).await.unwrap();
                server_io.flush().await.unwrap();
            });
            let reply = dns_tcp_exchange(&mut counted, query).await.unwrap();
            validate_dns_response(query, &reply).unwrap();
            server.await.unwrap();

            let recorded = writes.lock().unwrap();
            assert_eq!(
                recorded.len(),
                1,
                "TCP DNS must coalesce length prefix and query into one write"
            );
            assert_eq!(&recorded[0][..2], &(query.len() as u16).to_be_bytes());
            assert_eq!(&recorded[0][2..], query.as_slice());
        }

        // 2. DoT: one TLS record / one underlying transport write after handshake.
        let (client_io, server_io) = tokio::io::duplex(8192);
        let (counted_client, dot_writes) = WriteCountingStream::new(client_io);
        let acceptor = dot_test_acceptor();
        let connector = tokio_rustls::TlsConnector::from(build_tls_client(true).unwrap());
        let server_name = rustls_pki_types::ServerName::try_from("dot.test".to_string()).unwrap();
        let (client_tls, server_tls) = tokio::join!(
            connector.connect(server_name, counted_client),
            acceptor.accept(server_io),
        );
        let mut client_tls = client_tls.unwrap();
        let mut server_tls = server_tls.unwrap();
        dot_writes.lock().unwrap().clear();

        let expected_dot_len = small_query.len() + 2;
        let dot_server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let read = server_tls.read(&mut buf).await.unwrap();
            assert_eq!(
                read, expected_dot_len,
                "DoT peer must receive [len_be, query] in a single TLS record"
            );
            let reply = a_response(&buf[2..read], Ipv4Addr::new(192, 0, 2, 61));
            server_tls.write_u16(reply.len() as u16).await.unwrap();
            server_tls.write_all(&reply).await.unwrap();
            server_tls.flush().await.unwrap();
        });
        let dot_reply = dns_tcp_exchange(&mut client_tls, &small_query)
            .await
            .unwrap();
        validate_dns_response(&small_query, &dot_reply).unwrap();
        dot_server.await.unwrap();
        assert_eq!(
            dot_writes.lock().unwrap().len(),
            1,
            "DoT query must emit a single underlying TLS record write"
        );

        // 3. DoQ: single write with zeroed TXID (stack & heap) and single QUIC stream chunk.
        for query in [&small_query, &large_query] {
            let (client_io, mut server_io) = tokio::io::duplex(4096);
            let (mut counted, writes) = WriteCountingStream::new(client_io);
            let reader = tokio::spawn(async move {
                let mut buf = Vec::new();
                server_io.read_to_end(&mut buf).await.unwrap();
                buf
            });
            write_doq_query_frame(&mut counted, query).await.unwrap();
            counted.shutdown().await.unwrap();
            let received = reader.await.unwrap();
            let recorded = writes.lock().unwrap();
            assert_eq!(
                recorded.len(),
                1,
                "DoQ framing must send length and query in one write"
            );
            assert_eq!(recorded[0], received);
            assert_eq!(&recorded[0][..2], &(query.len() as u16).to_be_bytes());
            assert_eq!(&recorded[0][2..4], &[0, 0]);
            assert_eq!(&recorded[0][4..], &query[2..]);
        }

        let endpoint = encrypted_quic_test_endpoint("mock-doq-single.example.test", b"doq");
        let port = endpoint.local_addr().unwrap().port();
        let expected_doq_query = small_query.clone();
        let doq_server = tokio::spawn(async move {
            let incoming = endpoint.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let first_chunk = recv
                .read_chunk(usize::MAX, true)
                .await
                .unwrap()
                .expect("missing DoQ query chunk");
            assert_eq!(first_chunk.bytes.len(), expected_doq_query.len() + 2);
            assert_eq!(
                &first_chunk.bytes[..2],
                &(expected_doq_query.len() as u16).to_be_bytes()
            );
            assert_eq!(&first_chunk.bytes[2..4], &[0, 0]);
            assert_eq!(&first_chunk.bytes[4..], &expected_doq_query[2..]);
            assert!(recv.read_chunk(16, true).await.unwrap().is_none());

            let mut reply = a_response(&first_chunk.bytes[2..], Ipv4Addr::new(192, 0, 2, 62));
            reply[0..2].fill(0);
            let mut framed = Vec::with_capacity(reply.len() + 2);
            framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
            framed.extend_from_slice(&reply);
            send.write_all(&framed).await.unwrap();
            send.finish().unwrap();
            let _ = conn.closed().await;
            endpoint
        });
        let session = connect_doq_direct(
            "mock-doq-single.example.test",
            port,
            true,
            ResolvedAddresses::resolved([IpAddr::V4(Ipv4Addr::LOCALHOST)]),
            None,
        )
        .await
        .unwrap();
        let doq_reply = doq_exchange(&session.connection, &small_query)
            .await
            .unwrap();
        validate_dns_response(&small_query, &doq_reply).unwrap();
        assert_eq!(
            parse_answers(&doq_reply, 1).unwrap().ips,
            vec![IpAddr::from([192, 0, 2, 62])]
        );
        session.connection.close(0u32.into(), b"done");
        let _endpoint = doq_server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_dns_appends_edns0_1232_accepts_large_replies_and_retries_on_formerr_or_badvers() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // 1. Helper appends a single 1232B OPT RR and does not duplicate an existing OPT.
        let base_query = build_query("edns-helper.example.test", 1).unwrap();
        let edns_query = append_edns0_opt(&base_query).expect("appends OPT");
        assert_eq!(edns_query.len(), base_query.len() + 11);
        assert_eq!(u16::from_be_bytes([edns_query[10], edns_query[11]]), 1);
        assert_eq!(
            &edns_query[base_query.len()..],
            &[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(dns_udp_payload_limit(&edns_query).unwrap(), 1232);
        assert!(append_edns0_opt(&edns_query).is_none());

        // 2. Outbound UDP advertises EDNS0 1232B and accepts >512B response without truncation.
        let large_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let large_addr = large_server.local_addr().unwrap();
        let large_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = large_server.recv_from(&mut buf).await.unwrap();
            let req = &buf[..len];
            assert_eq!(u16::from_be_bytes([req[10], req[11]]), 1);
            assert_eq!(dns_udp_payload_limit(req).unwrap(), 1232);

            let mut reply = empty_response(req);
            reply[6..8].copy_from_slice(&60u16.to_be_bytes());
            reply[10..12].copy_from_slice(&1u16.to_be_bytes());
            for last in 1..=60u8 {
                append_a_answer(&mut reply, Ipv4Addr::new(198, 51, 100, last), 60);
            }
            // Append matching OPT RR in AR section.
            reply.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
            assert!(reply.len() > 950);
            large_server.send_to(&reply, peer).await.unwrap();
        });
        let large_answer = query_udp(large_addr, "large-edns.example.test", false, None)
            .await
            .unwrap();
        assert_eq!(large_answer.ips.len(), 60);
        assert_eq!(large_answer.ips[0], IpAddr::from([198, 51, 100, 1]));
        assert_eq!(large_answer.ips[59], IpAddr::from([198, 51, 100, 60]));
        large_task.await.unwrap();

        // 3. FORMERR (RCODE=1, even with QDCOUNT=0) triggers a single non-EDNS0 retry.
        let formerr_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let formerr_addr = formerr_server.local_addr().unwrap();
        let formerr_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len1, peer1) = formerr_server.recv_from(&mut buf).await.unwrap();
            assert_eq!(u16::from_be_bytes([buf[10], buf[11]]), 1);
            let txid = [buf[0], buf[1]];
            let mut formerr = [0u8; 12];
            formerr[0..2].copy_from_slice(&txid);
            formerr[2..4].copy_from_slice(&0x8181u16.to_be_bytes()); // QR=1, RCODE=1 (FORMERR)
            formerr_server.send_to(&formerr, peer1).await.unwrap();

            let (len2, peer2) = formerr_server.recv_from(&mut buf).await.unwrap();
            assert_eq!(len2 + 11, len1);
            assert_eq!(u16::from_be_bytes([buf[10], buf[11]]), 0);
            assert_eq!(&buf[0..2], &txid);
            let reply = a_response(&buf[..len2], Ipv4Addr::new(198, 51, 100, 71));
            formerr_server.send_to(&reply, peer2).await.unwrap();
        });
        let formerr_answer = query_udp(formerr_addr, "formerr.example.test", false, None)
            .await
            .unwrap();
        assert_eq!(formerr_answer.ips, vec![IpAddr::from([198, 51, 100, 71])]);
        formerr_task.await.unwrap();

        // 4. BADVERS (extended RCODE=16 via OPT TTL upper byte = 1) triggers a single retry.
        let badvers_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let badvers_addr = badvers_server.local_addr().unwrap();
        let badvers_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len1, peer1) = badvers_server.recv_from(&mut buf).await.unwrap();
            assert_eq!(u16::from_be_bytes([buf[10], buf[11]]), 1);
            let mut badvers = empty_response(&buf[..len1]);
            badvers[10..12].copy_from_slice(&1u16.to_be_bytes());
            // OPT RR with EXTENDED-RCODE=1 (TTL upper 8 bits => (1<<4)|0 = 16 = BADVERS).
            badvers.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0x01, 0, 0, 0, 0, 0]);
            assert_eq!(dns_response_extended_rcode(&badvers), 16);
            assert!(validate_dns_response(&buf[..len1], &badvers).is_err());
            badvers_server.send_to(&badvers, peer1).await.unwrap();

            let (len2, peer2) = badvers_server.recv_from(&mut buf).await.unwrap();
            assert_eq!(len2 + 11, len1);
            assert_eq!(u16::from_be_bytes([buf[10], buf[11]]), 0);
            let reply = a_response(&buf[..len2], Ipv4Addr::new(198, 51, 100, 72));
            badvers_server.send_to(&reply, peer2).await.unwrap();
        });
        let badvers_answer = query_udp(badvers_addr, "badvers.example.test", false, None)
            .await
            .unwrap();
        assert_eq!(badvers_answer.ips, vec![IpAddr::from([198, 51, 100, 72])]);
        badvers_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn truncated_udp_tcp_fallback_reuses_plain_tcp_pool_and_validates_responses() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut pair = None;
        for _ in 0..32 {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
                pair = Some((tcp, udp));
                break;
            }
        }
        let (tcp, udp) = pair.expect("bind shared TCP/UDP loopback port");
        let server_addr = tcp.local_addr().unwrap();
        let tcp_accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepts = Arc::clone(&tcp_accepts);

        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..5 {
                let (len, peer) = udp.recv_from(&mut buf).await.unwrap();
                let mut truncated = empty_response(&buf[..len]);
                truncated[2] |= 0x02; // TC=1
                udp.send_to(&truncated, peer).await.unwrap();
            }
        });

        let tcp_task = tokio::spawn(async move {
            // Connection 1: serves two truncated queries on one pooled stream,
            // then returns a mismatched TXID on the third so the pool redials.
            let (mut conn1, _) = tcp.accept().await.unwrap();
            accepts.fetch_add(1, Ordering::SeqCst);
            for ip_last in [81u8, 82] {
                let query = read_dot_query(&mut conn1).await;
                let reply = a_response(&query, Ipv4Addr::new(192, 0, 2, ip_last));
                conn1.write_u16(reply.len() as u16).await.unwrap();
                conn1.write_all(&reply).await.unwrap();
                conn1.flush().await.unwrap();
            }
            let bad_query = read_dot_query(&mut conn1).await;
            let mut mismatched = a_response(&bad_query, Ipv4Addr::new(192, 0, 2, 99));
            mismatched[0] ^= 0xff;
            conn1.write_u16(mismatched.len() as u16).await.unwrap();
            conn1.write_all(&mismatched).await.unwrap();
            conn1.flush().await.unwrap();
            drop(conn1);

            // Connection 2: serves the retry, then sends an invalid TC=1 TCP reply
            // which validate_dns_response must reject without pooling conn2 back.
            let (mut conn2, _) = tcp.accept().await.unwrap();
            accepts.fetch_add(1, Ordering::SeqCst);
            let retry_query = read_dot_query(&mut conn2).await;
            let retry_reply = a_response(&retry_query, Ipv4Addr::new(192, 0, 2, 83));
            conn2.write_u16(retry_reply.len() as u16).await.unwrap();
            conn2.write_all(&retry_reply).await.unwrap();
            conn2.flush().await.unwrap();

            let invalid_query = read_dot_query(&mut conn2).await;
            let mut tc_on_tcp = a_response(&invalid_query, Ipv4Addr::new(192, 0, 2, 84));
            tc_on_tcp[2] |= 0x02;
            conn2.write_u16(tc_on_tcp.len() as u16).await.unwrap();
            conn2.write_all(&tc_on_tcp).await.unwrap();
            conn2.flush().await.unwrap();

            // Connection 3: proves conn2 was evicted after validation failure.
            let (mut conn3, _) = tcp.accept().await.unwrap();
            accepts.fetch_add(1, Ordering::SeqCst);
            let final_query = read_dot_query(&mut conn3).await;
            let final_reply = a_response(&final_query, Ipv4Addr::new(192, 0, 2, 85));
            conn3.write_u16(final_reply.len() as u16).await.unwrap();
            conn3.write_all(&final_reply).await.unwrap();
            conn3.flush().await.unwrap();
            drop(conn2);
        });

        let resolver = DnsResolver::new(DnsConfig {
            servers: vec![server_addr],
            ipv6: false,
            read_etc_hosts: false,
            use_system_resolvers: false,
            ..Default::default()
        });

        assert_eq!(
            resolver.resolve("first-tc.example.test").await,
            vec![IpAddr::from([192, 0, 2, 81])]
        );
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 1);

        assert_eq!(
            resolver.resolve("second-tc.example.test").await,
            vec![IpAddr::from([192, 0, 2, 82])]
        );
        assert_eq!(
            tcp_accepts.load(Ordering::SeqCst),
            1,
            "second TC=1 fallback must reuse pooled PlainTcpPool stream"
        );

        assert_eq!(
            resolver.resolve("reconnect-tc.example.test").await,
            vec![IpAddr::from([192, 0, 2, 83])]
        );
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 2);

        assert!(resolver.resolve("bad-tcp.example.test").await.is_empty());
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 2);

        assert_eq!(
            resolver.resolve("after-evict.example.test").await,
            vec![IpAddr::from([192, 0, 2, 85])]
        );
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 3);

        udp_task.await.unwrap();
        tcp_task.await.unwrap();
    })
    .await
    .unwrap();
}

fn large_txt_response(query: &[u8], record_count: u16, chunk_len: u8) -> Vec<u8> {
    let mut response = empty_response(query);
    response[6..8].copy_from_slice(&record_count.to_be_bytes());
    let rdlength = u16::from(chunk_len) + 1;
    for index in 0..record_count {
        response.extend_from_slice(&[
            0xc0, 0x0c, // question-name pointer
            0x00, 0x10, // TXT
            0x00, 0x01, // IN
            0x00, 0x00, 0x00, 0x3c, // 60s TTL
        ]);
        response.extend_from_slice(&rdlength.to_be_bytes());
        response.push(chunk_len);
        let fill = b'a' + (index % 26) as u8;
        response.extend(std::iter::repeat_n(fill, usize::from(chunk_len)));
    }
    response
}

#[tokio::test]
async fn udp_relay_edns0_over_4096_receives_large_non_tc_reply() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let base_query = build_query("large-edns-relay.example.test", 16).unwrap();
        assert_eq!(edns0_udp_payload_size(&base_query), None);
        assert_eq!(edns0_udp_payload_size(&base_query[..8]), None);
        assert_eq!(
            edns0_udp_payload_size(&add_edns(base_query.clone(), 4096)),
            Some(4096)
        );
        // OPT after a non-OPT additional record is still discovered.
        let mut with_extra_ar = base_query.clone();
        with_extra_ar[10..12].copy_from_slice(&2u16.to_be_bytes());
        append_a_answer(&mut with_extra_ar, Ipv4Addr::new(192, 0, 2, 10), 60);
        with_extra_ar.extend_from_slice(&[0, 0, 41, 0x20, 0x00, 0, 0, 0, 0, 0, 0]);
        assert_eq!(edns0_udp_payload_size(&with_extra_ar), Some(8192));

        let query = add_edns(base_query, 8192);
        assert_eq!(edns0_udp_payload_size(&query), Some(8192));

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = upstream.local_addr().unwrap();
        let expected_query = query.clone();
        let server_task = tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            let (len, peer) = upstream.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..len], expected_query.as_slice());
            let reply = large_txt_response(&buf[..len], 24, 200);
            assert!(reply.len() > 5000, "reply length was {}", reply.len());
            assert_eq!(u16::from_be_bytes([reply[2], reply[3]]) & 0x0200, 0);
            upstream.send_to(&reply, peer).await.unwrap();
            reply
        });

        let response = udp_exchange_message(server_addr, &query, None)
            .await
            .unwrap();
        let expected_reply = server_task.await.unwrap();
        assert_eq!(response, expected_reply);
        assert!(response.len() > 5000);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 24);
        assert!(!validate_dns_response_for_relay(&query, &response, false).unwrap());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_relay_without_large_edns0_falls_back_to_tcp_on_truncated_4096_datagram() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut pair = None;
        for _ in 0..32 {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
                pair = Some((tcp, udp));
                break;
            }
        }
        let (tcp, udp) = pair.expect("bind shared TCP/UDP loopback port");
        let server_addr = tcp.local_addr().unwrap();
        let tcp_accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_accepts = Arc::clone(&tcp_accepts);

        let plain_query = build_query("overflow-plain.example.test", 16).unwrap();
        let edns_4096_query = add_edns(
            build_query("truncated-4096.example.test", 16).unwrap(),
            MAX_UDP_DNS_PAYLOAD as u16,
        );
        let short_malformed_query = build_query("short-malformed.example.test", 16).unwrap();

        let expected_plain_reply = large_txt_response(&plain_query, 24, 200);
        let expected_4096_reply = large_txt_response(&edns_4096_query, 24, 200);
        assert!(expected_plain_reply.len() > 5000);
        assert!(expected_4096_reply.len() > 5000);

        let udp_plain_reply = expected_plain_reply.clone();
        let udp_4096_reply = expected_4096_reply.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            // 1. No OPT: upstream overflows >4096 B UDP without TC; kernel truncates at 4096 B.
            let (len1, peer1) = udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(edns0_udp_payload_size(&buf[..len1]), None);
            udp.send_to(&udp_plain_reply, peer1).await.unwrap();

            // 2. OPT=4096: upstream sends a literal 4096 B truncated non-TC datagram.
            let (len2, peer2) = udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(
                edns0_udp_payload_size(&buf[..len2]),
                Some(MAX_UDP_DNS_PAYLOAD as u16)
            );
            udp.send_to(&udp_4096_reply[..MAX_UDP_DNS_PAYLOAD], peer2)
                .await
                .unwrap();

            // 3. No OPT + short (<4096 B) malformed datagram: must fail without TCP retry.
            let (len3, peer3) = udp.recv_from(&mut buf).await.unwrap();
            let short_corrupt = large_txt_response(&buf[..len3], 4, 40);
            udp.send_to(&short_corrupt[..100], peer3).await.unwrap();
        });

        let tcp_plain_reply = expected_plain_reply.clone();
        let tcp_4096_reply = expected_4096_reply.clone();
        let tcp_plain_query = plain_query.clone();
        let tcp_4096_query = edns_4096_query.clone();
        let tcp_task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = tcp.accept().await.unwrap();
                let count = server_accepts.fetch_add(1, Ordering::SeqCst);
                let wire_query = read_dot_query(&mut stream).await;
                let reply = if count == 0 {
                    assert_eq!(wire_query, tcp_plain_query);
                    &tcp_plain_reply
                } else {
                    assert_eq!(wire_query, tcp_4096_query);
                    &tcp_4096_reply
                };
                stream.write_u16(reply.len() as u16).await.unwrap();
                stream.write_all(reply).await.unwrap();
                stream.flush().await.unwrap();
            }
        });

        let plain_response = udp_exchange_message(server_addr, &plain_query, None)
            .await
            .unwrap();
        assert_eq!(plain_response, expected_plain_reply);
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 1);

        let edns_4096_response = udp_exchange_message(server_addr, &edns_4096_query, None)
            .await
            .unwrap();
        assert_eq!(edns_4096_response, expected_4096_reply);
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 2);

        assert!(
            udp_exchange_message(server_addr, &short_malformed_query, None)
                .await
                .is_err()
        );
        assert_eq!(
            tcp_accepts.load(Ordering::SeqCst),
            2,
            "short malformed UDP reply must not trigger TCP fallback"
        );

        udp_task.await.unwrap();
        tcp_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_relay_4096_mismatched_txid_or_query_bit_fails_without_tcp_fallback() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut pair = None;
        for _ in 0..32 {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
                pair = Some((tcp, udp));
                break;
            }
        }
        let (tcp, udp) = pair.expect("bind shared TCP/UDP loopback port");
        let server_addr = tcp.local_addr().unwrap();
        let tcp_connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_connections = Arc::clone(&tcp_connections);

        let mismatched_txid_query = build_query("stale-txid-4096.example.test", 16).unwrap();
        let qr_zero_query = build_query("qr-zero-4096.example.test", 16).unwrap();

        let udp_task = tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            // 1. 4096 B reply with QR=1 but mismatched TXID must not trigger TCP fallback.
            let (len1, peer1) = udp.recv_from(&mut buf).await.unwrap();
            let mut bad_txid_reply = large_txt_response(&buf[..len1], 24, 200);
            bad_txid_reply.truncate(MAX_UDP_DNS_PAYLOAD);
            bad_txid_reply[0] ^= 0xff;
            assert_eq!(bad_txid_reply.len(), MAX_UDP_DNS_PAYLOAD);
            udp.send_to(&bad_txid_reply, peer1).await.unwrap();

            // 2. 4096 B packet with matching TXID but QR=0 must not trigger TCP fallback.
            let (len2, peer2) = udp.recv_from(&mut buf).await.unwrap();
            let mut qr_zero_reply = large_txt_response(&buf[..len2], 24, 200);
            qr_zero_reply.truncate(MAX_UDP_DNS_PAYLOAD);
            qr_zero_reply[2] &= !0x80;
            assert_eq!(qr_zero_reply.len(), MAX_UDP_DNS_PAYLOAD);
            udp.send_to(&qr_zero_reply, peer2).await.unwrap();
        });

        let tcp_task = tokio::spawn(async move {
            loop {
                let Ok((_stream, _)) = tcp.accept().await else {
                    break;
                };
                server_connections.fetch_add(1, Ordering::SeqCst);
            }
        });

        let err1 = udp_exchange_message(server_addr, &mismatched_txid_query, None)
            .await
            .expect_err("4096 B reply with mismatched TXID must fail");
        assert!(
            err1.to_string().contains("transaction ID mismatch"),
            "unexpected error for mismatched TXID: {err1:#}"
        );
        assert_eq!(
            tcp_connections.load(Ordering::SeqCst),
            0,
            "mismatched-TXID 4096 B UDP reply must not trigger TCP fallback"
        );

        let err2 = udp_exchange_message(server_addr, &qr_zero_query, None)
            .await
            .expect_err("4096 B packet with QR=0 must fail");
        assert!(
            err2.to_string().contains("missing the response bit"),
            "unexpected error for QR=0 packet: {err2:#}"
        );
        assert_eq!(
            tcp_connections.load(Ordering::SeqCst),
            0,
            "QR=0 4096 B UDP packet must not trigger TCP fallback"
        );

        udp_task.await.unwrap();
        tcp_task.abort();
    })
    .await
    .unwrap();
}
