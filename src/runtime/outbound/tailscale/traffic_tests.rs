use super::*;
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
        custom_dns,
        prefer_ipv6: false,
        dns_cache: Mutex::new(HashMap::new()),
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
                        .unwrap(),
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
