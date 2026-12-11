use super::super::*;
use crate::runtime::stats::RuntimeMetrics;
use spike_transport::PhysicalTrafficSnapshot;

fn session(address: SocketAddr, custom_dns: Vec<SocketAddr>) -> Arc<TailscaleSession> {
    let mut command = Command::new("/bin/sleep");
    command
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    Arc::new(TailscaleSession {
        socks_address: address,
        child: Mutex::new(Some(ManagedChild::spawn(&mut command, false).unwrap())),
        binaries: Binaries {
            tailscaled: "/bin/false".into(),
            tailscale: "/bin/false".into(),
        },
        runtime_socket: RuntimeSocket::new(
            std::env::temp_dir().join(format!(
                "spike-ts-traffic-{:016x}.sock",
                rand::random::<u64>()
            )),
            None,
        ),
        activity: Arc::new(SessionActivity::new()),
        _policy_proxy: None,
        _dynamic_route_sink: None,
        magic_dns: Arc::new(RwLock::new(MagicDnsRecords::default())),
        split_dns: Arc::new(RwLock::new(Vec::new())),
        dns_reachability: Arc::new(super::super::dns_reachability::DnsReachability::new(
            custom_dns.clone(),
        )),
        custom_dns,
        prefer_ipv6: false,
        dns_cache: Mutex::new(HashMap::new()),
        host_resolver: arc_swap::ArcSwapOption::empty(),
    })
}

async fn stop(session: &TailscaleSession) {
    let mut child = session.child.lock().unwrap().take().unwrap();
    child.kill().await.unwrap();
    child.wait().await.unwrap();
}

fn assert_wire(metrics: &RuntimeMetrics, sent: usize, received: usize) {
    let actual = metrics.interface_traffic_snapshot();
    assert_eq!(
        actual.interfaces,
        vec![(
            "lo0".into(),
            PhysicalTrafficSnapshot {
                sent_bytes: sent as u64,
                received_bytes: received as u64,
            }
        )]
    );
    assert_eq!(actual.unattributed, Default::default());
    assert_eq!(actual.udp_unattributed, Default::default());
}

async fn greeting(socket: &mut TcpStream) {
    let mut bytes = [0; 3];
    socket.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, [5, 1, 0]);
    socket.write_all(&[5, 0]).await.unwrap();
}

#[tokio::test]
async fn tcp_forward_keeps_counter_owner_and_session_lease_after_dial() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let session = session(listener.local_addr().unwrap(), Vec::new());
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            greeting(&mut socket).await;
            let mut request = [0; 10];
            socket.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [5, 1, 0, 1, 203, 0, 113, 7, 1, 187]);
            socket
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let mut body = Vec::new();
            socket.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"request");
            socket.write_all(b"reply").await.unwrap();
        });
        let owner = RuntimeMetrics::new();
        let other = RuntimeMetrics::new();
        let mut stream = owner
            .outbound_traffic_context()
            .scope(session.connect("203.0.113.7", 443, Duration::from_secs(1)))
            .await
            .unwrap();
        assert_eq!(session.activity.active.load(Ordering::Acquire), 1);
        assert_wire(&owner, 13, 12);
        other
            .outbound_traffic_context()
            .scope(async {
                stream.write_all(b"request").await.unwrap();
                stream.shutdown().await.unwrap();
                let mut body = Vec::new();
                stream.read_to_end(&mut body).await.unwrap();
                assert_eq!(body, b"reply");
            })
            .await;
        task.await.unwrap();
        assert_wire(&owner, 20, 17);
        assert_eq!(other.interface_traffic_snapshot(), Default::default());
        drop(stream);
        assert_eq!(session.activity.active.load(Ordering::Acquire), 0);
        stop(&session).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejected_tcp_handshake_retains_bytes_and_releases_session_lease() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let session = session(listener.local_addr().unwrap(), Vec::new());
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 3];
            socket.read_exact(&mut request).await.unwrap();
            socket.write_all(&[5, 255]).await.unwrap();
        });
        let owner = RuntimeMetrics::new();
        assert!(
            owner
                .outbound_traffic_context()
                .scope(session.connect("203.0.113.7", 443, Duration::from_secs(1)))
                .await
                .is_err()
        );
        task.await.unwrap();
        assert_wire(&owner, 3, 2);
        assert_eq!(session.activity.active.load(Ordering::Acquire), 0);
        stop(&session).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_daemon_dials_reject_the_target_not_the_tailnet() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let session = session(listener.local_addr().unwrap(), Vec::new());
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            greeting(&mut socket).await;
            let mut request = [0; 10];
            socket.read_exact(&mut request).await.unwrap();
            // The daemon's reply to any dial failure: general failure.
            socket
                .write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });
        let error = session
            .connect("203.0.113.7", 443, Duration::from_secs(1))
            .await
            .err()
            .expect("a failed daemon dial must fail");
        task.await.unwrap();
        assert!(
            crate::runtime::outbound::is_target_dial_rejection(&error),
            "{error:#}"
        );
        stop(&session).await;
    })
    .await
    .unwrap();
}

/// Without `dns-server` the daemon resolves names, so the error names the key.
#[tokio::test]
async fn failed_daemon_resolution_names_dns_server() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let session = session(listener.local_addr().unwrap(), Vec::new());
        let task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                greeting(&mut socket).await;
                let mut header = [0; 5];
                socket.read_exact(&mut header).await.unwrap();
                // A domain carries its length; an IPv4 address has 3 bytes left.
                let left = if header[3] == 3 { header[4].into() } else { 3 };
                let mut rest = vec![0; left + 2];
                socket.read_exact(&mut rest).await.unwrap();
                socket
                    .write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
            }
        });
        let error = session
            .connect("mock-host.example.test", 443, Duration::from_secs(1))
            .await
            .err()
            .expect("a failed daemon dial must fail");
        assert!(format!("{error:#}").contains("no dns-server"), "{error:#}");
        let error = session
            .connect("203.0.113.7", 443, Duration::from_secs(1))
            .await
            .err()
            .expect("a failed daemon dial must fail");
        assert!(!format!("{error:#}").contains("dns-server"), "{error:#}");
        task.await.unwrap();
        stop(&session).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unreachable_daemon_fails_the_tailnet() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let session = session(address, Vec::new());
        let error = session
            .connect("203.0.113.7", 443, Duration::from_secs(1))
            .await
            .err()
            .expect("a closed daemon port must fail");
        assert!(
            !crate::runtime::outbound::is_target_dial_rejection(&error),
            "{error:#}"
        );
        stop(&session).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn policy_bridge_counts_each_socket_once_with_original_owner() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            for (host, connect) in [
                ("control.example.test", true),
                ("derp.example.test", true),
                ("control.example.test", false),
                ("derp.example.test", false),
            ] {
                let owner = RuntimeMetrics::new();
                let other = RuntimeMetrics::new();
                let context = crate::runtime::dns::ConnectorDnsContext::new(None);
                let remote = TcpListener::bind(address).await.unwrap();
                let remote_address = remote.local_addr().unwrap();
                let control_calls = Arc::new(AtomicUsize::new(0));
                let derp_calls = Arc::new(AtomicUsize::new(0));
                let dial = |calls: Arc<AtomicUsize>| {
                    let expected = Arc::clone(&context);
                    Arc::new(move |_: String, _: u16| {
                        assert!(Arc::ptr_eq(
                            &crate::runtime::dns::ConnectorDnsContext::current().unwrap(),
                            &expected,
                        ));
                        calls.fetch_add(1, Ordering::AcqRel);
                        Box::pin(async move {
                            let socket = TcpStream::connect(remote_address).await?;
                            Ok(AnyStream::new(
                                spike_transport::TcpTrafficContext::capture().meter(socket),
                            ))
                        }) as Pin<Box<dyn Future<Output = Result<AnyStream>> + Send>>
                    }) as UnderlyingDial
                };
                let proxy = context
                    .scope(owner.outbound_traffic_context().scope(PolicyHttpProxy::start(
                        dial(Arc::clone(&derp_calls)),
                        dial(Arc::clone(&control_calls)),
                        "control.example.test".into(),
                    )))
                    .await
                    .unwrap();
                let auth = proxy.proxy_authorization_header();
                let request = if connect {
                    format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}\r\n{auth}\r\nrequest")
                } else {
                    format!(
                        "POST http://{host}/test HTTP/1.1\r\nHost: {host}\r\n{auth}Proxy-Connection: keep-alive\r\nContent-Length: 7\r\n\r\nrequest"
                    )
                };
                let forwarded = if connect {
                    "request".into()
                } else {
                    format!(
                        "POST /test HTTP/1.1\r\nHost: {host}\r\nContent-Length: 7\r\nConnection: close\r\n\r\nrequest"
                    )
                };
                let forwarded_len = forwarded.len();
                let peer = tokio::spawn(async move {
                    let (mut socket, _) = remote.accept().await.unwrap();
                    let mut body = Vec::new();
                    socket.read_to_end(&mut body).await.unwrap();
                    assert_eq!(body, forwarded.as_bytes());
                    socket.write_all(b"reply").await.unwrap();
                });
                other.outbound_traffic_context().scope(async {
                    let mut client = TcpStream::connect(proxy.address).await.unwrap();
                    client.write_all(request.as_bytes()).await.unwrap();
                    client.shutdown().await.unwrap();
                    let mut body = Vec::new();
                    client.read_to_end(&mut body).await.unwrap();
                    let expected: &[u8] = if connect {
                        b"HTTP/1.1 200 Connection Established\r\n\r\nreply"
                    } else {
                        b"reply"
                    };
                    assert_eq!(body, expected);
                }).await;
                peer.await.unwrap();
                let response_len = if connect {
                    b"HTTP/1.1 200 Connection Established\r\n\r\nreply".len()
                } else { 5 };
                assert_wire(&owner, forwarded_len + response_len, request.len() + 5);
                assert_eq!(other.interface_traffic_snapshot(), Default::default());
                assert_eq!(control_calls.load(Ordering::Acquire), usize::from(host.starts_with("control")));
                assert_eq!(derp_calls.load(Ordering::Acquire), usize::from(host.starts_with("derp")));
                context.retire_tasks(Duration::from_secs(1)).await.unwrap();
                assert!(proxy.task.is_finished());
            }
        }
    }).await.unwrap();
}

#[tokio::test]
async fn policy_bridge_retains_rejected_bytes_and_retires_live_connections() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let owner = RuntimeMetrics::new();
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        let fail_dial: UnderlyingDial =
            Arc::new(|_, _| Box::pin(async { bail!("malformed fixture must not dial") }));
        let proxy = context
            .scope(
                owner
                    .outbound_traffic_context()
                    .scope(PolicyHttpProxy::start(
                        Arc::clone(&fail_dial),
                        fail_dial,
                        "control.example.test".into(),
                    )),
            )
            .await
            .unwrap();
        let mut client = TcpStream::connect(proxy.address).await.unwrap();
        let auth = proxy.proxy_authorization_header();
        let invalid = format!("CONNECT [invalid HTTP/1.1\r\n{auth}\r\n");
        let invalid = invalid.as_bytes();
        client.write_all(invalid).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(response.is_empty());
        assert_wire(&owner, 0, invalid.len());

        let mut client = TcpStream::connect(proxy.address).await.unwrap();
        client.write_all(b"CONNECT ").await.unwrap();
        // Wait until the accepted worker has consumed the incomplete header.
        while owner.interface_traffic_snapshot().interfaces[0]
            .1
            .received_bytes
            != (invalid.len() + b"CONNECT ".len()) as u64
        {
            tokio::task::yield_now().await;
        }
        context.retire_tasks(Duration::from_secs(1)).await.unwrap();
        assert!(proxy.task.is_finished());
        assert_eq!(
            client.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_wire(&owner, 0, invalid.len() + b"CONNECT ".len());
    })
    .await
    .unwrap();
}

#[derive(Clone, Copy)]
enum Reply {
    Answer,
    Truncated,
    Invalid,
}

fn dns_response(query: &[u8], truncated: bool) -> Vec<u8> {
    let mut reply = query.to_vec();
    reply[2..4].copy_from_slice(&(if truncated { 0x8380u16 } else { 0x8180u16 }).to_be_bytes());
    reply[6..8].copy_from_slice(&(if truncated { 0u16 } else { 1u16 }).to_be_bytes());
    if !truncated {
        let query_type = u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]);
        reply.extend_from_slice(&[0xc0, 0x0c]);
        reply.extend_from_slice(&query_type.to_be_bytes());
        reply.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        let address = if query_type == 1 {
            vec![203, 0, 113, 7]
        } else {
            "2001:db8::7"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
                .to_vec()
        };
        reply.extend_from_slice(&(address.len() as u16).to_be_bytes());
        reply.extend_from_slice(&address);
    }
    reply
}

async fn dns_peer(
    listener: &TcpListener,
    udp: &UdpSocket,
    server: SocketAddr,
    mode: Reply,
) -> (usize, usize) {
    let (mut control, _) = listener.accept().await.unwrap();
    greeting(&mut control).await;
    let mut associate = [0; 10];
    control.read_exact(&mut associate).await.unwrap();
    assert_eq!(associate, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
    let mut bind_reply = vec![5, 0, 0];
    bind_reply.extend_from_slice(&encode_socks5_udp(udp.local_addr().unwrap(), &[])[3..]);
    control.write_all(&bind_reply).await.unwrap();
    let mut buffer = [0; 512];
    let (length, peer) = udp.recv_from(&mut buffer).await.unwrap();
    let (destination, query) = parse_socks5_udp(&buffer[..length]).unwrap();
    assert_eq!(destination, server);
    let packet = match mode {
        Reply::Invalid => vec![0, 0, 0],
        _ => encode_socks5_udp(
            server,
            &dns_response(query, matches!(mode, Reply::Truncated)),
        ),
    };
    udp.send_to(&packet, peer).await.unwrap();
    let mut sent = 13 + length;
    let mut received = 2 + bind_reply.len() + packet.len();
    if matches!(mode, Reply::Truncated) {
        let (mut stream, _) = listener.accept().await.unwrap();
        greeting(&mut stream).await;
        let mut connect = [0; 10];
        stream.read_exact(&mut connect).await.unwrap();
        assert_eq!(connect, [5, 1, 0, 1, 203, 0, 113, 53, 0, 53]);
        stream
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        let length = stream.read_u16().await.unwrap();
        let mut tcp_query = vec![0; usize::from(length)];
        stream.read_exact(&mut tcp_query).await.unwrap();
        assert_eq!(tcp_query, query);
        let answer = dns_response(&tcp_query, false);
        stream
            .write_all(&(answer.len() as u16).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&answer).await.unwrap();
        sent += 13 + 2 + tcp_query.len();
        received += 12 + 2 + answer.len();
    }
    let mut trailing = Vec::new();
    if let Err(error) = control.read_to_end(&mut trailing).await {
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }
    assert!(trailing.is_empty());
    (sent, received)
}

#[tokio::test]
async fn custom_dns_counts_socks_udp_and_tcp_retry_for_both_relay_families() {
    tokio::time::timeout(Duration::from_secs(8), async {
        for relay in ["127.0.0.1", "::1"] {
            for mode in [Reply::Answer, Reply::Truncated] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let udp = UdpSocket::bind((relay, 0)).await.unwrap();
                let server: SocketAddr = "203.0.113.53:53".parse().unwrap();
                let session = session(listener.local_addr().unwrap(), vec![server]);
                let task =
                    tokio::spawn(async move { dns_peer(&listener, &udp, server, mode).await });
                let owner = RuntimeMetrics::new();
                assert_eq!(
                    owner
                        .outbound_traffic_context()
                        .scope(session.query_custom_dns(server, "wire.example.test", 1))
                        .await
                        .unwrap()
                        .addresses,
                    vec!["203.0.113.7".parse::<IpAddr>().unwrap()]
                );
                let (sent, received) = task.await.unwrap();
                assert_wire(&owner, sent, received);
                stop(&session).await;
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn custom_dns_cache_hits_do_not_add_physical_bytes() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server: SocketAddr = "203.0.113.53:53".parse().unwrap();
        let session = session(listener.local_addr().unwrap(), vec![server]);
        let task = tokio::spawn(async move {
            let first = dns_peer(&listener, &udp, server, Reply::Answer).await;
            let second = dns_peer(&listener, &udp, server, Reply::Answer).await;
            (first.0 + second.0, first.1 + second.1)
        });
        let owner = RuntimeMetrics::new();
        let expected = vec!["203.0.113.7".to_string(), "2001:db8::7".to_string()];
        assert_eq!(
            owner
                .outbound_traffic_context()
                .scope(session.resolve_target("wire.example.test"))
                .await
                .unwrap(),
            expected
        );
        let (sent, received) = task.await.unwrap();
        assert_wire(&owner, sent, received);
        let before = owner.interface_traffic_snapshot();
        assert_eq!(
            owner
                .outbound_traffic_context()
                .scope(session.resolve_target("WIRE.EXAMPLE.TEST."))
                .await
                .unwrap(),
            expected
        );
        assert_eq!(owner.interface_traffic_snapshot(), before);
        stop(&session).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn split_dns_route_resolves_through_its_restricted_nameserver() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server: SocketAddr = "100.64.0.53:53".parse().unwrap();
        let session = session(listener.local_addr().unwrap(), Vec::new());
        *session.split_dns.write().unwrap() = vec![SplitDnsRoute {
            domain: "corp.example.test".into(),
            resolvers: vec!["100.64.0.53".into()],
        }];
        let task = tokio::spawn(async move {
            dns_peer(&listener, &udp, server, Reply::Answer).await;
            dns_peer(&listener, &udp, server, Reply::Answer).await;
        });
        let owner = RuntimeMetrics::new();
        assert_eq!(
            owner
                .outbound_traffic_context()
                .scope(session.resolve_target("wiki.corp.example.test"))
                .await
                .unwrap(),
            vec!["203.0.113.7".to_string(), "2001:db8::7".to_string()]
        );
        task.await.unwrap();
        // Outside the route and without dns-server the host is left to the daemon.
        assert!(
            session
                .resolve_target("other.example.test")
                .await
                .unwrap()
                .is_empty()
        );
        stop(&session).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn split_dns_route_without_plain_ip_resolver_is_left_to_the_daemon() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // Nothing answers on this listener, so any query through the policy
        // (split route or dns-server) would hang until the timeout.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let custom: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let session = session(listener.local_addr().unwrap(), vec![custom]);
        // Routes reach the session through the daemon status parser, which
        // keeps only routes with at least one resolver address.
        let routes = split_dns_routes_from_status(&serde_json::json!({
            "SplitDNSRoutes": {
                "connector.example.test.": [{ "Addr": "https://100.64.0.53/dns-query" }],
            }
        }));
        assert_eq!(routes.len(), 1);
        *session.split_dns.write().unwrap() = routes;
        for host in ["app.connector.example.test", "App.Connector.Example.Test."] {
            assert!(
                session.resolve_target(host).await.unwrap().is_empty(),
                "{host}"
            );
        }
        session.host_resolver.store(Some(host_resolver(
            "alias.example.test = app.connector.example.test",
        )));
        assert_eq!(
            session.resolve_target("alias.example.test").await.unwrap(),
            vec!["app.connector.example.test".to_string()]
        );
        stop(&session).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_custom_dns_datagram_retains_consumed_wire_bytes() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server: SocketAddr = "203.0.113.53:53".parse().unwrap();
        let session = session(listener.local_addr().unwrap(), vec![server]);
        let task =
            tokio::spawn(async move { dns_peer(&listener, &udp, server, Reply::Invalid).await });
        let owner = RuntimeMetrics::new();
        assert!(
            owner
                .outbound_traffic_context()
                .scope(session.query_custom_dns(server, "wire.example.test", 1))
                .await
                .is_err()
        );
        let (sent, received) = task.await.unwrap();
        assert_wire(&owner, sent, received);
        stop(&session).await;
    })
    .await
    .unwrap();
}

fn host_resolver(host_section: &str) -> Arc<crate::runtime::dns::DnsResolver> {
    let profile = crate::profile::parse_str(
        &format!("[Host]\n{host_section}\n"),
        &crate::profile::ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut config = crate::runtime::dns::DnsConfig::from_profile(&profile, false, false, None);
    config.use_system_resolvers = false;
    crate::runtime::dns::DnsResolver::new(config)
}

#[tokio::test]
async fn host_items_apply_before_magic_and_split_dns() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let session = session(listener.local_addr().unwrap(), Vec::new());
    session.magic_dns.write().unwrap().hosts.insert(
        "node.example.test".into(),
        vec!["100.64.0.9".parse().unwrap()],
    );
    *session.split_dns.write().unwrap() = vec![SplitDnsRoute {
        domain: "corp.example.test".into(),
        resolvers: vec!["100.64.0.53".into()],
    }];
    // Without a [Host] resolver the existing behaviour is unchanged.
    assert_eq!(
        session.resolve_target("node.example.test").await.unwrap(),
        vec!["100.64.0.9".to_string()]
    );
    session.host_resolver.store(Some(host_resolver(
        "node.example.test = 203.0.113.9\n\
         wiki.corp.example.test = 198.51.100.4\n\
         alias.example.test = target.example.test\n\
         target.example.test = 192.0.2.99\n\
         broken.example.test = bad alias",
    )));
    assert_eq!(
        session.resolve_target("Node.Example.Test.").await.unwrap(),
        vec!["203.0.113.9".to_string()]
    );
    assert_eq!(
        session
            .resolve_target("wiki.corp.example.test")
            .await
            .unwrap(),
        vec!["198.51.100.4".to_string()],
        "a [Host] address wins over the split DNS route without any query"
    );
    // One hop: the daemon is handed the target, whose own item is not applied.
    assert_eq!(
        session.resolve_target("alias.example.test").await.unwrap(),
        vec!["target.example.test".to_string()]
    );
    assert!(session.resolve_target("broken.example.test").await.is_err());
    // Unmapped names keep the session behaviour: left to the daemon.
    assert!(
        session
            .resolve_target("other.example.test")
            .await
            .unwrap()
            .is_empty()
    );
    stop(&session).await;
}

#[tokio::test]
async fn host_alias_target_is_resolved_by_the_session_dns() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server: SocketAddr = "203.0.113.53:53".parse().unwrap();
        let session = session(listener.local_addr().unwrap(), vec![server]);
        session.host_resolver.store(Some(host_resolver(
            "alias.example.test = wire.example.test",
        )));
        let task = tokio::spawn(async move {
            dns_peer(&listener, &udp, server, Reply::Answer).await;
            dns_peer(&listener, &udp, server, Reply::Answer).await;
        });
        assert_eq!(
            session.resolve_target("alias.example.test").await.unwrap(),
            vec!["203.0.113.7".to_string(), "2001:db8::7".to_string()]
        );
        task.await.unwrap();
        stop(&session).await;
    })
    .await
    .unwrap();
}
