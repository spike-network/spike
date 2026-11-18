use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn resolver_for(source: &str) -> Arc<DnsResolver> {
    let profile = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut cfg = DnsConfig::from_profile(&profile, false, false, None);
    cfg.read_etc_hosts = false;
    cfg.use_system_resolvers = false;
    cfg.encrypted_configured = true;
    DnsResolver::new(cfg)
}

async fn endpoint_dns() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let task = tokio::spawn(async move {
        let mut buffer = [0u8; 1024];
        loop {
            let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let question = parse_dns_question(&buffer[..length]).unwrap();
            assert_eq!(question.name, "entry.proxy.example.test");
            seen.fetch_add(1, Ordering::Relaxed);
            let response = a_response(&buffer[..length], Ipv4Addr::LOCALHOST);
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    (address, count, task)
}

#[tokio::test]
async fn proxy_endpoint_host_dns_reaches_connect_and_forward_paths_and_caches() {
    let (dns, queries, server) = endpoint_dns().await;
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = proxy.local_addr().unwrap().port();
    let proxy_server = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await.unwrap());
        }
        assert!(request.starts_with(b"CONNECT origin.example.test:443 HTTP/1.1\r\n"));
        stream
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .unwrap();
        let (_forward, _) = proxy.accept().await.unwrap();
    });
    let source = format!(
        "[Host]\n*.proxy.example.test = server:{dns}\n[Proxy]\nMock = http, entry.proxy.example.test, {port}\n"
    );
    let profile = parse_str(&source, &ParseOptions::default()).unwrap();
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    let resolver = resolver_for(&source);
    let stream = engine
        .dial_with_resolution(
            "Mock",
            "origin.example.test",
            443,
            ResolvedAddresses::Unresolved,
            Some(resolver.clone()),
            None,
        )
        .await
        .unwrap();
    drop(stream);
    let forward = engine
        .dial_http_with_resolution(
            "Mock",
            "origin.example.test",
            80,
            ResolvedAddresses::Unresolved,
            Some(resolver),
            None,
        )
        .await
        .unwrap();
    assert!(forward.forward.is_some());
    proxy_server.await.unwrap();
    assert_eq!(
        queries.load(Ordering::Relaxed),
        1,
        "The configured endpoint answer retains its TTL"
    );
    server.abort();
}

#[tokio::test]
async fn proxy_endpoint_honors_static_order_and_family_without_system_fallback() {
    let first = resolver_for(
        "[Host]\nentry.proxy.example.test = 192.0.2.12, 2001:db8::12\nentry.proxy.example.test = 192.0.2.14\n",
    );
    let second = resolver_for("[Host]\nentry.proxy.example.test = 192.0.2.13\n");
    for (resolver, expected) in [(first, "192.0.2.12"), (second, "192.0.2.13")] {
        let addresses = ConnectorDnsContext::scope_proxy_resolver(
            Some(resolver),
            crate::runtime::outbound::resolve_addresses(
                "entry.proxy.example.test",
                443,
                DialOptions::default(),
            ),
        )
        .await
        .unwrap();
        assert_eq!(addresses, vec![format!("{expected}:443").parse().unwrap()]);
    }
    // An alias target is not matched against `[Host]` again; with dedicated
    // DNS configured but unavailable it fails closed instead of using either
    // the target's own item or the system resolver.
    for source in [
        "[Host]\nentry.proxy.example.test = alias.example.test\nalias.example.test = 192.0.2.12\n",
        "[Host]\nentry.proxy.example.test = loop.example.test\nloop.example.test = entry.proxy.example.test\n",
    ] {
        let error = ConnectorDnsContext::scope_proxy_resolver(
            Some(resolver_for(source)),
            crate::runtime::outbound::resolve_addresses(
                "entry.proxy.example.test",
                443,
                DialOptions::default(),
            ),
        )
        .await
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("configured proxy DNS returned no usable addresses")
        );
    }
}

#[tokio::test]
async fn proxy_endpoint_worker_inherits_snapshot_but_bootstrap_shadows_it() {
    let resolver = resolver_for("[Host]\nentry.proxy.example.test = 192.0.2.15\n");
    ConnectorDnsContext::scope_proxy_resolver(Some(resolver), async {
        let parent = ConnectorDnsContext::current().unwrap();
        let worker = spawn_connector_task(inherit_connector_dns(async {
            crate::runtime::outbound::resolve_addresses(
                "entry.proxy.example.test",
                443,
                DialOptions::default(),
            )
            .await
            .unwrap()
        }));
        assert_eq!(
            worker.await.unwrap(),
            vec!["192.0.2.15:443".parse().unwrap()]
        );
        ConnectorDnsContext::scope_proxy_resolver(None, async {
            let bootstrap = ConnectorDnsContext::current().unwrap();
            assert!(bootstrap.proxy_resolver.is_none());
            assert!(Arc::ptr_eq(&bootstrap.tasks, &parent.tasks));
            assert!(Arc::ptr_eq(&bootstrap.children, &parent.children));
        })
        .await;
        assert!(Arc::ptr_eq(
            &ConnectorDnsContext::current().unwrap(),
            &parent
        ));
    })
    .await;
    assert!(ConnectorDnsContext::current().is_none());
}

#[tokio::test]
async fn proxy_endpoint_host_doh_uses_the_existing_wire_exchange() {
    let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = doh.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = doh.accept().await.unwrap();
        let query = read_http_request(&mut stream).await;
        assert_eq!(
            parse_dns_question(&query).unwrap().name,
            "entry.proxy.example.test"
        );
        let response = a_response(&query, Ipv4Addr::new(192, 0, 2, 16));
        stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", response.len()).as_bytes()).await.unwrap();
        stream.write_all(&response).await.unwrap();
    });
    let resolver = resolver_for(&format!(
        "[Host]\n*.proxy.example.test = server:http://{address}/dns-query\n"
    ));
    let result = ConnectorDnsContext::scope_proxy_resolver(
        Some(resolver),
        crate::runtime::outbound::resolve_addresses(
            "entry.proxy.example.test",
            443,
            DialOptions::default(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(result, vec!["192.0.2.16:443".parse().unwrap()]);
    task.await.unwrap();
}

#[tokio::test]
async fn proxy_endpoint_fresh_lookup_bypasses_cache_and_keeps_host_dns() {
    let (dns, queries, server) = endpoint_dns().await;
    let resolver = resolver_for(&format!(
        "[Host]\nentry.proxy.example.test = server:{dns}\n"
    ));
    assert_eq!(
        resolver
            .resolve_proxy_server("entry.proxy.example.test")
            .await,
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
    );
    assert_eq!(
        resolver.resolve_fresh("entry.proxy.example.test").await,
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
    );
    assert_eq!(queries.load(Ordering::Relaxed), 2);
    server.abort();
}

#[tokio::test]
async fn proxy_endpoint_udp_connector_uses_host_dns_without_resolving_remote_destination() {
    let (dns, queries, server) = endpoint_dns().await;
    let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = proxy.local_addr().unwrap().port();
    let source = format!(
        "[Host]\n*.proxy.example.test = server:{dns}\n[Proxy]\nMock = ss, entry.proxy.example.test, {port}, encrypt-method=aes-128-gcm, password=mock-secret, udp-relay=true\n"
    );
    let profile = parse_str(&source, &ParseOptions::default()).unwrap();
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    let resolver = resolver_for(&source);
    let mut datagram = open_policy_datagram(
        &engine,
        "Mock",
        "origin.example.test",
        Vec::new(),
        Duration::from_secs(2),
        DialOptions::default(),
        Some(resolver.clone()),
    )
    .await
    .unwrap();
    datagram
        .send(
            "origin.example.test".into(),
            53,
            b"mock-dns-payload".to_vec(),
        )
        .await
        .unwrap();
    let mut buffer = [0u8; 2048];
    let (length, _) = tokio::time::timeout(Duration::from_secs(1), proxy.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert!(length > 0);
    assert_eq!(queries.load(Ordering::Relaxed), 1);
    drop(datagram);
    server.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn proxy_endpoint_host_dns_keeps_dns_follow_interface_binding() {
    let (dns, queries, server) = endpoint_dns().await;
    let resolver = resolver_for(&format!("[Host]\n*.proxy.example.test = server:{dns}\n"));
    let interface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let binding = crate::runtime::outbound::InterfaceBinding::new(interface, false, true).unwrap();
    let options = DialOptions {
        interface: Some(binding),
        ..Default::default()
    };
    for _ in 0..2 {
        let result = ConnectorDnsContext::scope_proxy_resolver(
            Some(resolver.clone()),
            crate::runtime::outbound::resolve_addresses("entry.proxy.example.test", 443, options),
        )
        .await
        .unwrap();
        assert_eq!(result, vec!["127.0.0.1:443".parse().unwrap()]);
    }
    assert_eq!(
        queries.load(Ordering::Relaxed),
        1,
        "Interface-scoped endpoint answers are reused across dials"
    );
    server.abort();
}

#[tokio::test]
async fn proxy_endpoint_ip_version_enables_ipv6_when_global_ipv6_is_off() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns = upstream.local_addr().unwrap();
    let queries = Arc::new(AtomicUsize::new(0));
    let seen = queries.clone();
    let server = tokio::spawn(async move {
        let mut buffer = [0u8; 1024];
        loop {
            let (length, peer) = upstream.recv_from(&mut buffer).await.unwrap();
            let query = &buffer[..length];
            seen.fetch_add(1, Ordering::Relaxed);
            let response = match parse_dns_question(query).unwrap().qtype {
                1 => a_response(query, Ipv4Addr::new(192, 0, 2, 21)),
                28 => aaaa_response(query, "2001:db8::21".parse().unwrap()),
                other => panic!("unexpected DNS query type {other}"),
            };
            upstream.send_to(&response, peer).await.unwrap();
        }
    });
    let resolver = resolver_for(&format!(
        "[Host]\n*.proxy.example.test = server:{dns}\nstatic.example.test = 2001:db8::22\n"
    ));
    assert!(!resolver.config().ipv6);
    let options = DialOptions {
        ip_version: crate::runtime::outbound::IpVersion::V6Only,
        ..Default::default()
    };
    for (host, expected) in [
        ("entry.proxy.example.test", "[2001:db8::21]:443"),
        ("entry.proxy.example.test", "[2001:db8::21]:443"),
        ("static.example.test", "[2001:db8::22]:443"),
    ] {
        let result = ConnectorDnsContext::scope_proxy_resolver(
            Some(resolver.clone()),
            crate::runtime::outbound::resolve_addresses(host, 443, options),
        )
        .await
        .unwrap();
        assert_eq!(result, vec![expected.parse().unwrap()]);
    }
    assert_eq!(
        queries.load(Ordering::Relaxed),
        2,
        "One A and one AAAA lookup, then the scoped cache answers"
    );
    let default = ConnectorDnsContext::scope_proxy_resolver(
        Some(resolver),
        crate::runtime::outbound::resolve_addresses(
            "static.example.test",
            443,
            DialOptions::default(),
        ),
    )
    .await;
    assert!(default.is_err(), "Global IPv6 off still drops IPv6 answers");
    server.abort();
}

#[tokio::test]
async fn proxy_endpoint_global_doh_is_used_when_no_host_mapping_matches() {
    let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = doh.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = doh.accept().await.unwrap();
        let query = read_http_request(&mut stream).await;
        assert_eq!(
            parse_dns_question(&query).unwrap().name,
            "entry.proxy.example.test"
        );
        let response = a_response(&query, Ipv4Addr::new(192, 0, 2, 17));
        stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", response.len()).as_bytes()).await.unwrap();
        stream.write_all(&response).await.unwrap();
    });
    let resolver = DnsResolver::new(DnsConfig {
        encrypted: vec![EncryptedUpstream::Doh {
            url: format!("http://{address}/dns-query"),
        }],
        encrypted_configured: true,
        read_etc_hosts: false,
        use_system_resolvers: false,
        ..Default::default()
    });
    let result = ConnectorDnsContext::scope_proxy_resolver(
        Some(resolver),
        crate::runtime::outbound::resolve_addresses(
            "entry.proxy.example.test",
            443,
            DialOptions::default(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(result, vec!["192.0.2.17:443".parse().unwrap()]);
    task.await.unwrap();
}
