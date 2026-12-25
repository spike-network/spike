use super::*;
use crate::gecko::{self, GeckoReassembler};
use quinn::AsyncUdpSocket as _;
use std::collections::VecDeque;
use std::io;
use std::sync::Mutex;
use std::task::{Context as StdContext, Waker};
use std::time::Duration;

struct MockUdpState {
    send_budget: usize,
    writable: bool,
    may_fragment: bool,
    waker: Option<Waker>,
    sent: Vec<Vec<u8>>,
    recv_batches: VecDeque<Vec<(Vec<u8>, quinn::udp::RecvMeta)>>,
}

#[derive(Clone)]
struct MockUdpSocket {
    state: Arc<Mutex<MockUdpState>>,
}

impl MockUdpSocket {
    fn new(send_budget: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Arc::new(Mutex::new(MockUdpState {
                send_budget,
                writable: send_budget > 0,
                may_fragment: true,
                waker: None,
                sent: Vec::new(),
                recv_batches: VecDeque::new(),
            })),
        })
    }

    fn set_may_fragment(&self, may_fragment: bool) {
        self.state.lock().unwrap().may_fragment = may_fragment;
    }

    fn set_writable(&self, send_budget: usize) {
        let waker = {
            let mut state = self.state.lock().unwrap();
            state.send_budget = send_budget;
            state.writable = send_budget > 0;
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn push_recv_batch(&self, batch: Vec<(Vec<u8>, quinn::udp::RecvMeta)>) {
        self.state.lock().unwrap().recv_batches.push_back(batch);
    }

    fn sent_packets(&self) -> Vec<Vec<u8>> {
        self.state.lock().unwrap().sent.clone()
    }
}

impl std::fmt::Debug for MockUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockUdpSocket").finish_non_exhaustive()
    }
}

struct MockUdpPoller {
    state: Arc<Mutex<MockUdpState>>,
}

impl std::fmt::Debug for MockUdpPoller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockUdpPoller").finish_non_exhaustive()
    }
}

impl quinn::UdpPoller for MockUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut StdContext<'_>) -> Poll<io::Result<()>> {
        let mut state = self.state.lock().unwrap();
        if state.writable {
            Poll::Ready(Ok(()))
        } else {
            state.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

impl quinn::AsyncUdpSocket for MockUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(MockUdpPoller {
            state: Arc::clone(&self.state),
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        if state.send_budget == 0 {
            state.writable = false;
            return Err(io::ErrorKind::WouldBlock.into());
        }
        state.send_budget -= 1;
        state.sent.push(transmit.contents.to_vec());
        Ok(())
    }

    fn poll_recv(
        &self,
        _cx: &mut StdContext<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.state.lock().unwrap();
        let Some(batch) = state.recv_batches.pop_front() else {
            return Poll::Pending;
        };
        let count = batch.len().min(bufs.len()).min(meta.len());
        for (idx, (bytes, mut m)) in batch.into_iter().take(count).enumerate() {
            let n = bytes.len().min(bufs[idx].len());
            bufs[idx][..n].copy_from_slice(&bytes[..n]);
            m.len = n;
            meta[idx] = m;
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok("192.0.2.1:50000".parse().unwrap())
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        self.state.lock().unwrap().may_fragment
    }
}

#[tokio::test]
async fn shared_udp_router_isolates_logical_sessions() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let router = Hy2UdpRouter::default();
        let (first_tx, mut first_rx) = mpsc::channel(1);
        let (second_tx, mut second_rx) = mpsc::channel(1);
        let first = router.register(first_tx);
        let second = router.register(second_tx);
        assert_ne!(first, second);

        assert!(router.dispatch(first, ("first.example.test".to_string(), 53, vec![1])));
        assert!(router.dispatch(second, ("second.example.test".to_string(), 443, vec![2])));
        assert_eq!(
            first_rx.recv().await.unwrap(),
            ("first.example.test".to_string(), 53, vec![1])
        );
        assert_eq!(
            second_rx.recv().await.unwrap(),
            ("second.example.test".to_string(), 443, vec![2])
        );

        router.unregister(first);
        assert!(!router.dispatch(first, ("stale.example.test".to_string(), 53, vec![3])));
    })
    .await
    .unwrap();
}

#[test]
fn udp_packets_fragment_to_datagram_limit_and_reassemble() {
    let payload: Vec<u8> = (0..1300_u16).map(|i| i as u8).collect();
    let datagrams = hy2_udp_datagrams(7, 9, "2001:db8::1", 443, &payload, 600).unwrap();
    assert_eq!(datagrams.len(), 3);
    assert!(datagrams.iter().all(|datagram| datagram.len() <= 600));
    assert_eq!(&datagrams[1][6..8], &[1, 3]);
    assert_eq!(
        hy2_udp_datagrams(7, 9, "192.0.2.1", 443, b"ok", 600)
            .unwrap()
            .len(),
        1
    );
    assert!(hy2_udp_datagrams(7, 9, "192.0.2.1", 443, &payload, 20).is_err());

    let mut defragmenter = Defragmenter::default();
    let mut joined = None;
    for datagram in datagrams.iter().rev() {
        joined = defragmenter
            .push(parse_hy2_udp_message(datagram).unwrap())
            .unwrap();
    }
    assert_eq!(joined, Some((("2001:db8::1".to_string(), 443), payload)));
}

#[test]
fn obfs_try_send_propagates_would_block_without_buffering_single_packet() {
    let mock = MockUdpSocket::new(0);
    let obfs = Arc::new(ObfsUdp::new(mock.clone(), b"mock-psk-1234".to_vec(), false));
    let transmit = quinn::udp::Transmit {
        destination: "198.51.100.1:443".parse().unwrap(),
        ecn: None,
        contents: b"hello-quic",
        segment_size: None,
        src_ip: None,
    };
    let err = obfs.try_send(&transmit).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    assert!(
        !obfs.has_queued_writes().unwrap(),
        "single-packet WouldBlock must not buffer into write_q"
    );
    assert!(mock.sent_packets().is_empty());

    mock.set_writable(1);
    obfs.try_send(&transmit).unwrap();
    assert_eq!(mock.sent_packets().len(), 1);
}

#[tokio::test]
async fn obfs_gecko_partial_would_block_drains_via_poller() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // Allow only the first Gecko fragment through initially; remaining fragments block.
        let mock = MockUdpSocket::new(1);
        let psk = b"mock-gecko-psk".to_vec();
        let obfs = Arc::new(ObfsUdp::new(mock.clone(), psk.clone(), true));
        let mut long_header = vec![0xc0; 256];
        long_header[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        let transmit = quinn::udp::Transmit {
            destination: "198.51.100.2:443".parse().unwrap(),
            ecn: None,
            contents: &long_header,
            segment_size: None,
            src_ip: None,
        };

        // Fragment 0 already succeeded on the wire, so try_send must return Ok(())
        // rather than WouldBlock (which would make Quinn duplicate-transmit fragment 0).
        obfs.try_send(&transmit).unwrap();
        assert_eq!(mock.sent_packets().len(), 1);
        assert!(obfs.has_queued_writes().unwrap());

        // A subsequent transmit while write_q is blocked must propagate WouldBlock
        // before sending anything from the new packet.
        let followup = quinn::udp::Transmit {
            destination: "198.51.100.2:443".parse().unwrap(),
            ecn: None,
            contents: b"mock-followup",
            segment_size: None,
            src_ip: None,
        };
        assert_eq!(
            obfs.try_send(&followup).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(mock.sent_packets().len(), 1);

        let mut poller = Arc::clone(&obfs).create_io_poller();
        let mut cx = StdContext::from_waker(Waker::noop());
        assert!(poller.as_mut().poll_writable(&mut cx).is_pending());

        // Making the inner socket writable must drain queued fragments inside poll_writable.
        let mock_wake = mock.clone();
        tokio::spawn(async move {
            tokio::task::yield_now().await;
            mock_wake.set_writable(16);
        });
        std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
            .await
            .unwrap();
        assert!(!obfs.has_queued_writes().unwrap());

        let sent = mock.sent_packets();
        assert!(sent.len() >= 2, "expected multiple Gecko fragments");
        let mut reasm = GeckoReassembler::new();
        let mut reassembled = None;
        for wire in sent {
            let mut plain = vec![0u8; wire.len()];
            let n = crate::salamander::deobfuscate(&psk, &wire, &mut plain).unwrap();
            if let gecko::GeckoIn::Complete(pkt) = reasm.push(&plain[..n]).unwrap() {
                reassembled = Some(pkt);
            }
        }
        assert_eq!(reassembled.unwrap(), long_header);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn obfs_multi_segment_partial_would_block_swallows_error_without_duplicating_segment_zero() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // Budget allows segment 0 through, then segment 1 hits WouldBlock.
        let mock = MockUdpSocket::new(1);
        let psk = b"mock-salamander-seg-psk".to_vec();
        let obfs = Arc::new(ObfsUdp::new(mock.clone(), psk.clone(), false));
        let combined = b"segment-00segment-01";
        let transmit = quinn::udp::Transmit {
            destination: "198.51.100.3:443".parse().unwrap(),
            ecn: None,
            contents: combined,
            segment_size: Some(10),
            src_ip: None,
        };

        // Must swallow trailing WouldBlock after segment 0 already succeeded.
        obfs.try_send(&transmit).unwrap();
        assert_eq!(mock.sent_packets().len(), 1);
        assert!(obfs.has_queued_writes().unwrap());

        // Drain queued segment 1 once writable; segment 0 must appear exactly once.
        mock.set_writable(4);
        let mut poller = Arc::clone(&obfs).create_io_poller();
        std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
            .await
            .unwrap();
        assert!(!obfs.has_queued_writes().unwrap());

        let sent = mock.sent_packets();
        assert_eq!(sent.len(), 2);
        let decoded: Vec<Vec<u8>> = sent
            .iter()
            .map(|wire| {
                let mut plain = vec![0u8; wire.len()];
                let n = crate::salamander::deobfuscate(&psk, wire, &mut plain).unwrap();
                plain.truncate(n);
                plain
            })
            .collect();
        assert_eq!(
            decoded,
            vec![b"segment-00".to_vec(), b"segment-01".to_vec()]
        );
    })
    .await
    .unwrap();
}

#[test]
fn obfs_poll_recv_splits_gro_stride_sets_meta_stride_and_fills_batch() {
    let mock = MockUdpSocket::new(1);
    let psk = b"mock-salamander-psk".to_vec();
    let obfs = ObfsUdp::new(mock.clone(), psk.clone(), false);

    // Two equal-sized obfuscated datagrams coalesced into one GRO buffer.
    let seg1 = crate::salamander::obfuscate(&psk, b"packet-one!!").unwrap();
    let seg2 = crate::salamander::obfuscate(&psk, b"packet-two!!").unwrap();
    assert_eq!(seg1.len(), seg2.len());
    let stride = seg1.len();
    let mut coalesced = Vec::with_capacity(seg1.len() + seg2.len());
    coalesced.extend_from_slice(&seg1);
    coalesced.extend_from_slice(&seg2);

    // A third packet from another peer in the second inner slot.
    let pkt3 = crate::salamander::obfuscate(&psk, b"third-pkt").unwrap();
    let peer_a: SocketAddr = "198.51.100.10:443".parse().unwrap();
    let peer_b: SocketAddr = "198.51.100.20:8443".parse().unwrap();

    // First inner slot is corrupt (skipped), second has coalesced GRO segments,
    // third has another peer's packet.
    mock.push_recv_batch(vec![
        (
            vec![0u8; 4],
            quinn::udp::RecvMeta {
                addr: "203.0.113.1:9".parse().unwrap(),
                len: 4,
                stride: 0,
                ecn: None,
                dst_ip: None,
            },
        ),
        (
            coalesced,
            quinn::udp::RecvMeta {
                addr: peer_a,
                len: stride * 2,
                stride,
                ecn: Some(quinn::udp::EcnCodepoint::Ect0),
                dst_ip: Some("192.0.2.5".parse().unwrap()),
            },
        ),
        (
            pkt3,
            quinn::udp::RecvMeta {
                addr: peer_b,
                len: 0, // filled by MockUdpSocket
                stride: 0,
                ecn: Some(quinn::udp::EcnCodepoint::Ce),
                dst_ip: Some("192.0.2.6".parse().unwrap()),
            },
        ),
    ]);

    let mut b0 = [0u8; 64];
    let mut b1 = [0u8; 64];
    let mut b2 = [0u8; 64];
    let mut cx = StdContext::from_waker(Waker::noop());
    {
        let mut bufs3 = [
            io::IoSliceMut::new(&mut b0),
            io::IoSliceMut::new(&mut b1),
            io::IoSliceMut::new(&mut b2),
        ];
        let mut meta3 = [quinn::udp::RecvMeta::default(); 3];
        let Poll::Ready(Ok(delivered)) = obfs.poll_recv(&mut cx, &mut bufs3, &mut meta3) else {
            panic!("expected Ready(Ok(_))");
        };
        assert_eq!(delivered, 3);
        assert_eq!(&bufs3[0][..meta3[0].len], b"packet-one!!");
        assert_eq!(meta3[0].stride, b"packet-one!!".len());
        assert_eq!(meta3[0].addr, peer_a);
        assert_eq!(meta3[0].ecn, Some(quinn::udp::EcnCodepoint::Ect0));
        assert_eq!(&bufs3[1][..meta3[1].len], b"packet-two!!");
        assert_eq!(meta3[1].stride, b"packet-two!!".len());
        assert_eq!(meta3[1].addr, peer_a);
        assert_eq!(&bufs3[2][..meta3[2].len], b"third-pkt");
        assert_eq!(meta3[2].stride, b"third-pkt".len());
        assert_eq!(meta3[2].addr, peer_b);
        assert_eq!(meta3[2].ecn, Some(quinn::udp::EcnCodepoint::Ce));
    }

    // Now test GRO overflow into `ready` when caller passes only 1 slot.
    let mut coalesced2 = Vec::new();
    coalesced2.extend_from_slice(&seg1);
    coalesced2.extend_from_slice(&seg2);
    mock.push_recv_batch(vec![(
        coalesced2,
        quinn::udp::RecvMeta {
            addr: peer_a,
            len: stride * 2,
            stride,
            ecn: None,
            dst_ip: None,
        },
    )]);
    let mut bufs = [io::IoSliceMut::new(&mut b0)];
    let mut meta = [quinn::udp::RecvMeta::default()];
    let Poll::Ready(Ok(n1)) = obfs.poll_recv(&mut cx, &mut bufs, &mut meta) else {
        panic!("expected first packet");
    };
    assert_eq!(n1, 1);
    assert_eq!(&bufs[0][..meta[0].len], b"packet-one!!");
    assert_eq!(meta[0].stride, b"packet-one!!".len());

    // Second packet comes from `ready` with matching len and stride.
    meta[0] = quinn::udp::RecvMeta::default();
    let Poll::Ready(Ok(n2)) = obfs.poll_recv(&mut cx, &mut bufs, &mut meta) else {
        panic!("expected queued second packet");
    };
    assert_eq!(n2, 1);
    assert_eq!(&bufs[0][..meta[0].len], b"packet-two!!");
    assert_eq!(meta[0].stride, b"packet-two!!".len());
    assert_eq!(meta[0].addr, peer_a);
}

#[test]
fn obfs_gecko_poll_recv_sets_reassembled_stride_not_fragment_stride() {
    let mock = MockUdpSocket::new(1);
    let psk = b"mock-gecko-recv-psk".to_vec();
    let obfs = ObfsUdp::new(mock.clone(), psk.clone(), true);

    let mut long_header = vec![0xc0; 400];
    long_header[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    let frames = gecko::fragment(&long_header, 64, 128).unwrap();
    assert!(frames.len() >= 2);
    let peer: SocketAddr = "198.51.100.30:443".parse().unwrap();

    // Feed fragments one by one; final fragment is smaller than reassembled 400 bytes.
    for frame in frames {
        let wire = crate::salamander::obfuscate(&psk, &frame).unwrap();
        let len = wire.len();
        mock.push_recv_batch(vec![(
            wire,
            quinn::udp::RecvMeta {
                addr: peer,
                len,
                stride: len,
                ecn: Some(quinn::udp::EcnCodepoint::Ect1),
                dst_ip: None,
            },
        )]);
    }

    let mut buf = [0u8; 1024];
    let mut bufs = [io::IoSliceMut::new(&mut buf)];
    let mut meta = [quinn::udp::RecvMeta::default()];
    let mut cx = StdContext::from_waker(Waker::noop());
    let Poll::Ready(Ok(delivered)) = obfs.poll_recv(&mut cx, &mut bufs, &mut meta) else {
        panic!("expected reassembled Gecko packet");
    };
    assert_eq!(delivered, 1);
    assert_eq!(meta[0].len, long_header.len());
    assert_eq!(meta[0].stride, long_header.len());
    assert_eq!(meta[0].addr, peer);
    assert_eq!(meta[0].ecn, Some(quinn::udp::EcnCodepoint::Ect1));
    assert_eq!(&buf[..meta[0].len], long_header.as_slice());
}

#[tokio::test(start_paused = true)]
async fn a_silent_server_fails_the_handshake_after_three_seconds() {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let (client_cfg, _) =
        make_client_config(true, None, &[], None, false, None, None, false, 0, None).unwrap();
    endpoint.set_default_client_config(client_cfg);
    // Nothing ever answers, so the paused clock jumps straight between the
    // handshake's probe timers.
    let started = tokio::time::Instant::now();
    let error = endpoint
        .connect(silent.local_addr().unwrap(), "example.test")
        .unwrap()
        .await
        .unwrap_err();
    let elapsed = started.elapsed();
    assert!(matches!(error, quinn::ConnectionError::TimedOut), "{error}");
    assert!(
        elapsed >= std::time::Duration::from_millis(2_500)
            && elapsed < std::time::Duration::from_millis(3_700),
        "{elapsed:?}"
    );
}

#[test]
fn varint_roundtrip_small() {
    let mut buf = Vec::new();
    put_varint(&mut buf, 0x401);
    // 0x401 = 1025 > 63, <= 16383 → 2-byte form
    assert_eq!(buf.len(), 2);
    assert_eq!(buf[0] & 0xc0, 0x40);
}

#[test]
fn tcp_request_starts_with_frame_type() {
    let enc = encode_tcp_request("example.test:443");
    // first varint is 0x401
    assert_eq!(enc[0] & 0xc0, 0x40);
}

#[tokio::test]
async fn injected_resolver_forwards_arguments_and_selects_first_address() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let seen = Arc::new(std::sync::Mutex::new(None));
        let resolver: Resolver = {
            let seen = Arc::clone(&seen);
            Arc::new(move |host, port, opts| {
                let seen = Arc::clone(&seen);
                Box::pin(async move {
                    *seen.lock().unwrap() = Some((host, port, opts.ipv6));
                    Ok(vec![
                        "127.0.0.1:443".parse().unwrap(),
                        "127.0.0.2:443".parse().unwrap(),
                    ])
                })
            })
        };
        let addr = resolve_udp_addr(
            &resolver,
            "origin.example.test",
            443,
            DialOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(addr, "127.0.0.1:443".parse().unwrap());
        assert_eq!(
            seen.lock().unwrap().as_ref().unwrap(),
            &("origin.example.test".to_string(), 443, false)
        );

        let empty: Resolver = Arc::new(|_host, _port, _opts| Box::pin(async { Ok(Vec::new()) }));
        let error = resolve_udp_addr(&empty, "empty.example.test", 8443, DialOptions::default())
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "no usable address for empty.example.test:8443"
        );
    })
    .await
    .unwrap();
}

#[test]
fn ipv6_hosts_are_bracketed_on_tcp_and_udp_wire_formats() {
    assert_eq!(format_host_port("2001:db8::1", 443), "[2001:db8::1]:443");
    assert_eq!(format_host_port("[2001:db8::1]", 443), "[2001:db8::1]:443");
    assert_eq!(format_host_port("192.0.2.1", 443), "192.0.2.1:443");
    assert_eq!(
        format_host_port("target.example.test", 443),
        "target.example.test:443"
    );

    let tcp_req = encode_tcp_request(&format_host_port("2001:db8::1", 443));
    let expected = b"[2001:db8::1]:443";
    assert!(
        tcp_req.windows(expected.len()).any(|w| w == expected),
        "TCPRequest must encode bracketed IPv6 address"
    );

    let udp_datagrams = hy2_udp_datagrams(1, 2, "2001:db8::1", 53, b"dns", 600).unwrap();
    let expected_udp = b"[2001:db8::1]:53";
    assert!(
        udp_datagrams[0]
            .windows(expected_udp.len())
            .any(|w| w == expected_udp),
        "UDP datagram must encode bracketed IPv6 address"
    );
    let parsed = parse_hy2_udp_message(&udp_datagrams[0]).unwrap();
    assert_eq!(parsed.address, Some(("2001:db8::1".to_string(), 53)));
}

fn hy2_test_endpoint() -> quinn::Endpoint {
    let certified = rcgen::generate_simple_self_signed(vec!["proxy.example.test".into()]).unwrap();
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
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let server = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ));
    quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap()
}

fn hy2_test_config(port: u16) -> Hy2Config {
    Hy2Config {
        server: "127.0.0.1".into(),
        port,
        password: "mock-password".into(),
        sni: Some("proxy.example.test".into()),
        skip_cert_verify: true,
        server_cert_fingerprint_sha256: None,
        alpn: Vec::new(),
        client_identity: None,
        server_cert_verify_name: None,
        port_hopping: None,
        salamander: None,
        gecko: None,
        download_bandwidth_bps: None,
        upload_bandwidth_bps: None,
    }
}

fn hy2_test_client() -> Hy2Client {
    let tcp_metrics: &'static PoolTelemetry =
        Box::leak(Box::new(PoolTelemetry::new("hy2-tcp-test", 16, 1, false)));
    let udp_metrics: &'static PoolTelemetry =
        Box::leak(Box::new(PoolTelemetry::new("hy2-udp-test", 16, 1, false)));
    let resolver: Resolver = Arc::new(|host, port, _opts| {
        Box::pin(async move {
            let ip: std::net::IpAddr = host.parse()?;
            Ok(vec![SocketAddr::new(ip, port)])
        })
    });
    Hy2Client::new(tcp_metrics, udp_metrics, resolver)
}

#[tokio::test(start_paused = true)]
async fn dial_tcp_does_not_evict_concurrently_replaced_healthy_session() {
    let _clock = spike_transport::test_clock::hold_paused_clock();
    tokio::time::timeout(Duration::from_secs(5), async {
        let server_ep = hy2_test_endpoint();
        let addr = server_ep.local_addr().unwrap();
        let (stale_opened_tx, stale_opened_rx) = tokio::sync::oneshot::channel();
        let (release_stale_tx, release_stale_rx) = tokio::sync::oneshot::channel();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted_server = Arc::clone(&accepted);

        let server = tokio::spawn(async move {
            let c1 = server_ep.accept().await.unwrap().await.unwrap();
            accepted_server.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let c1_h3_conn = c1.clone();
            let h3_1 = tokio::spawn(async move {
                let mut h3 = h3::server::Connection::<_, bytes::Bytes>::new(
                    h3_quinn::Connection::new(c1_h3_conn),
                )
                .await
                .unwrap();
                let resolver = h3.accept().await.unwrap().unwrap();
                let (_, mut stream) = resolver.resolve_request().await.unwrap();
                stream
                    .send_response(
                        http::Response::builder()
                            .status(AUTH_STATUS_OK)
                            .body(())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
                h3
            });

            let c2 = server_ep.accept().await.unwrap().await.unwrap();
            accepted_server.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let c2_h3_conn = c2.clone();
            let h3_2 = tokio::spawn(async move {
                let mut h3 = h3::server::Connection::<_, bytes::Bytes>::new(
                    h3_quinn::Connection::new(c2_h3_conn),
                )
                .await
                .unwrap();
                let resolver = h3.accept().await.unwrap().unwrap();
                let (_, mut stream) = resolver.resolve_request().await.unwrap();
                stream
                    .send_response(
                        http::Response::builder()
                            .status(AUTH_STATUS_OK)
                            .body(())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
                h3
            });

            let (_c1_send, _c1_recv) = c1.accept_bi().await.unwrap();
            let _ = stale_opened_tx.send(());

            let (mut c2_send, mut c2_recv) = c2.accept_bi().await.unwrap();
            let mut req_buf = [0u8; 64];
            let _ = c2_recv.read(&mut req_buf).await.unwrap();
            c2_send.write_all(&[0, 0, 0]).await.unwrap();
            c2_send.finish().unwrap();

            let _ = release_stale_rx.await;
            (server_ep, c1, c2, h3_1.await.unwrap(), h3_2.await.unwrap())
        });

        let client = Arc::new(hy2_test_client());
        let cfg = hy2_test_config(addr.port());
        let opts = DialOptions {
            timeout: Duration::from_millis(600),
            ..DialOptions::default()
        };
        let key = session_key(&cfg, opts, "hy2-cache-race", false);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);

        let (cell1, _s1) = client
            .sessions
            .get_or_try_init(key.clone(), || async {
                connect_session(&cfg, opts, None, &client.resolver, deadline)
                    .await
                    .map(Arc::new)
            })
            .await
            .unwrap();

        let s2 = Arc::new(
            connect_session(&cfg, opts, None, &client.resolver, deadline)
                .await
                .unwrap(),
        );

        let client_a = Arc::clone(&client);
        let cfg_a = cfg.clone();
        let dial_a = tokio::spawn(async move {
            client_a
                .dial_tcp(
                    &cfg_a,
                    "target.example.test",
                    443,
                    opts,
                    "hy2-cache-race",
                    None,
                )
                .await
        });

        stale_opened_rx.await.unwrap();
        client.sessions.remove_if(&key, &cell1);
        let (cell2, _) = client
            .sessions
            .get_or_try_init(key.clone(), || async move { Ok::<_, anyhow::Error>(s2) })
            .await
            .unwrap();
        // Let the stale session's share of the dial budget run out.
        tokio::time::advance(opts.timeout / 2).await;

        let _stream = dial_a.await.unwrap().unwrap();
        let (after_cell, _) = client
            .sessions
            .get(&key)
            .expect("healthy cell2 was evicted");
        assert!(Arc::ptr_eq(&after_cell, &cell2));
        assert_eq!(
            accepted.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "must not dial a third QUIC connection"
        );
        let _ = release_stale_tx.send(());
        server.await.unwrap();
    })
    .await
    .expect("hy2 cache race test timed out");
}

#[tokio::test]
async fn dial_tcp_enforces_dial_timeout_when_resolver_hangs() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let tcp_metrics: &'static PoolTelemetry =
            Box::leak(Box::new(PoolTelemetry::new("hy2-timeout-tcp", 4, 1, false)));
        let udp_metrics: &'static PoolTelemetry =
            Box::leak(Box::new(PoolTelemetry::new("hy2-timeout-udp", 4, 1, false)));
        let resolver: Resolver = Arc::new(|_host, _port, _opts| Box::pin(std::future::pending()));
        let client = Hy2Client::new(tcp_metrics, udp_metrics, resolver);
        let cfg = hy2_test_config(443);
        let opts = DialOptions {
            timeout: Duration::from_millis(80),
            ..DialOptions::default()
        };
        let err = client
            .dial_tcp(&cfg, "target.example.test", 443, opts, "hy2-timeout", None)
            .await
            .err()
            .expect("hung resolver must time out");
        assert!(err.to_string().contains("timed out"), "{err}");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn one_way_udp_lease_does_not_evict_shared_session_and_reuses_session_id() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let server_ep = hy2_test_endpoint();
        let addr = server_ep.local_addr().unwrap();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted_server = Arc::clone(&accepted);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let (sids_tx, sids_rx) = tokio::sync::oneshot::channel();

        let server = tokio::spawn(async move {
            let conn = server_ep.accept().await.unwrap().await.unwrap();
            accepted_server.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let h3_conn = conn.clone();
            let h3_task = tokio::spawn(async move {
                let mut h3 = h3::server::Connection::<_, bytes::Bytes>::new(
                    h3_quinn::Connection::new(h3_conn),
                )
                .await
                .unwrap();
                let resolver = h3.accept().await.unwrap().unwrap();
                let (_, mut stream) = resolver.resolve_request().await.unwrap();
                stream
                    .send_response(
                        http::Response::builder()
                            .status(AUTH_STATUS_OK)
                            .body(())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
                h3
            });

            // Read 3 datagrams: two from lease 1 to different destinations (must share
            // one session_id), then one from lease 2 (different session_id on same QUIC conn).
            let mut sids = Vec::new();
            for _ in 0..3 {
                let dgram = conn.read_datagram().await.unwrap();
                let parsed = parse_hy2_udp_message(&dgram).unwrap();
                sids.push((parsed.session, parsed.address.unwrap()));
            }
            let _ = sids_tx.send(sids);
            let _ = done_rx.await;
            (server_ep, conn, h3_task.await.unwrap())
        });

        let client = hy2_test_client();
        let cfg = hy2_test_config(addr.port());
        let opts = DialOptions::default();

        // Lease 1 sends one-way datagrams to two destinations without receiving any reply.
        let mut lease1 = client
            .lease_udp(&cfg, opts, "hy2-udp-oneway", None)
            .await
            .unwrap();
        lease1.send("192.0.2.1", 53, b"one-way-a").await.unwrap();
        lease1
            .send("198.51.100.2", 123, b"one-way-b")
            .await
            .unwrap();
        lease1.release();

        // Lease 2 must reuse the same shared QUIC session instead of evicting it.
        let mut lease2 = client
            .lease_udp(&cfg, opts, "hy2-udp-oneway", None)
            .await
            .unwrap();
        lease2.send("203.0.113.3", 53, b"reuse-ok").await.unwrap();

        let sids = sids_rx.await.unwrap();
        assert_eq!(sids.len(), 3);
        assert_eq!(
            sids[0].0, sids[1].0,
            "one Hy2UdpConn must reuse one session_id across destinations"
        );
        assert_ne!(sids[0].0, 0);
        assert_eq!(sids[0].1, ("192.0.2.1".to_string(), 53));
        assert_eq!(sids[1].1, ("198.51.100.2".to_string(), 123));
        assert_eq!(sids[2].1, ("203.0.113.3".to_string(), 53));
        assert_eq!(
            accepted.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "one-way UDP lease must not evict shared QUIC session"
        );
        lease2.release();
        let _ = done_tx.send(());
        server.await.unwrap();
    })
    .await
    .expect("hy2 one-way udp reuse test timed out");
}

#[test]
fn transport_config_applies_high_bdp_windows_client_bidi_limit_and_obfs_mtud() {
    let (plain, no_brutal) = build_transport_config(None, false, 0, None);
    assert!(no_brutal.is_none());
    let plain_dbg = format!("{plain:?}");
    assert!(
        plain_dbg.contains("stream_receive_window: 8388608"),
        "{plain_dbg}"
    );
    assert!(
        plain_dbg.contains("receive_window: 33554432"),
        "{plain_dbg}"
    );
    assert!(plain_dbg.contains("send_window: 33554432"), "{plain_dbg}");
    assert!(
        plain_dbg.contains("max_concurrent_bidi_streams: 0"),
        "{plain_dbg}"
    );
    assert!(
        plain_dbg.contains("max_concurrent_uni_streams: 100"),
        "{plain_dbg}"
    );
    assert!(plain_dbg.contains("upper_bound: 1452"), "{plain_dbg}");

    let (sal, brutal_handle) = build_transport_config(
        Some(100_000_000),
        false,
        obfs_mtu_overhead(Some("mock-psk"), None),
        None,
    );
    assert_eq!(
        brutal_handle.unwrap().mode(),
        crate::brutal::BrutalMode::Brutal {
            target_bps: 100_000_000,
        }
    );
    let sal_dbg = format!("{sal:?}");
    assert!(sal_dbg.contains("upper_bound: 1444"), "{sal_dbg}");

    let (gecko, _) = build_transport_config(
        None,
        false,
        obfs_mtu_overhead(None, Some("mock-gecko")),
        None,
    );
    let gecko_dbg = format!("{gecko:?}");
    assert!(gecko_dbg.contains("upper_bound: 1439"), "{gecko_dbg}");

    let (policy, _) = build_transport_config(None, true, SALAMANDER_OVERHEAD, None);
    let policy_dbg = format!("{policy:?}");
    assert!(
        policy_dbg.contains("mtu_discovery_config: None"),
        "{policy_dbg}"
    );
}

#[test]
fn obfs_udp_forwards_may_fragment_and_reuses_recv_and_send_scratch() {
    let mock = MockUdpSocket::new(4);
    mock.set_may_fragment(false);
    let psk = b"mock-scratch-psk".to_vec();
    let obfs = ObfsUdp::new(mock.clone(), psk.clone(), false);
    assert!(!obfs.may_fragment());
    mock.set_may_fragment(true);
    assert!(obfs.may_fragment());

    // Repeated single-packet sends reuse send_scratch capacity without reallocating.
    let transmit = quinn::udp::Transmit {
        destination: "198.51.100.40:443".parse().unwrap(),
        ecn: None,
        contents: b"short-header-payload",
        segment_size: None,
        src_ip: None,
    };
    obfs.try_send(&transmit).unwrap();
    let send_ptr = obfs.send_scratch.lock().unwrap().as_ptr();
    obfs.try_send(&transmit).unwrap();
    assert_eq!(obfs.send_scratch.lock().unwrap().as_ptr(), send_ptr);

    // Verify wire packets produced by salamander_obfuscate_into decode identically.
    for wire in mock.sent_packets() {
        let mut plain = vec![0u8; wire.len()];
        let n = crate::salamander::deobfuscate(&psk, &wire, &mut plain).unwrap();
        assert_eq!(&plain[..n], b"short-header-payload");
    }

    // Repeated poll_recv calls (including Pending) reuse persistent scratch buffers.
    let mut b0 = [0u8; 64];
    let mut b1 = [0u8; 64];
    let mut cx = StdContext::from_waker(Waker::noop());
    {
        let mut bufs = [io::IoSliceMut::new(&mut b0), io::IoSliceMut::new(&mut b1)];
        let mut meta = [quinn::udp::RecvMeta::default(); 2];
        assert!(obfs.poll_recv(&mut cx, &mut bufs, &mut meta).is_pending());
    }
    let recv_ptr0 = obfs.recv.lock().unwrap().scratch_bufs[0].as_ptr();
    let recv_ptr1 = obfs.recv.lock().unwrap().scratch_bufs[1].as_ptr();

    let pkt_a = crate::salamander::obfuscate(&psk, b"batch-alpha").unwrap();
    let pkt_b = crate::salamander::obfuscate(&psk, b"batch-beta").unwrap();
    let peer: SocketAddr = "198.51.100.41:443".parse().unwrap();
    mock.push_recv_batch(vec![
        (
            pkt_a,
            quinn::udp::RecvMeta {
                addr: peer,
                len: 0,
                stride: 0,
                ecn: None,
                dst_ip: None,
            },
        ),
        (
            pkt_b,
            quinn::udp::RecvMeta {
                addr: peer,
                len: 0,
                stride: 0,
                ecn: None,
                dst_ip: None,
            },
        ),
    ]);
    {
        let mut bufs = [io::IoSliceMut::new(&mut b0), io::IoSliceMut::new(&mut b1)];
        let mut meta = [quinn::udp::RecvMeta::default(); 2];
        let Poll::Ready(Ok(delivered)) = obfs.poll_recv(&mut cx, &mut bufs, &mut meta) else {
            panic!("expected batched datagrams");
        };
        assert_eq!(delivered, 2);
        assert_eq!(&bufs[0][..meta[0].len], b"batch-alpha");
        assert_eq!(meta[0].stride, b"batch-alpha".len());
        assert_eq!(&bufs[1][..meta[1].len], b"batch-beta");
        assert_eq!(meta[1].stride, b"batch-beta".len());
    }
    assert_eq!(
        obfs.recv.lock().unwrap().scratch_bufs[0].as_ptr(),
        recv_ptr0
    );
    assert_eq!(
        obfs.recv.lock().unwrap().scratch_bufs[1].as_ptr(),
        recv_ptr1
    );
}

#[test]
fn parse_auth_headers_handles_cc_rx_and_udp_modes() {
    use crate::brutal::{BrutalControl, BrutalMode};

    let mut headers = http::HeaderMap::new();
    headers.insert("Hysteria-CC-RX", http::HeaderValue::from_static("6250000"));
    headers.insert("Hysteria-UDP", http::HeaderValue::from_static("true"));
    let info = parse_auth_response_headers(&headers);
    assert_eq!(info.server_cc_rx, Some(ServerCcRx::MaxBps(50_000_000)));
    assert_eq!(info.udp_enabled, Some(true));

    let control = BrutalControl::new(100_000_000);
    apply_server_cc_rx(&control, info.server_cc_rx);
    assert_eq!(
        control.mode(),
        BrutalMode::Brutal {
            target_bps: 50_000_000,
        }
    );

    // Higher server RX must not raise client TX above configured upload rate.
    let lower_client = BrutalControl::new(20_000_000);
    apply_server_cc_rx(&lower_client, info.server_cc_rx);
    assert_eq!(
        lower_client.mode(),
        BrutalMode::Brutal {
            target_bps: 20_000_000,
        }
    );

    // "0" (Unlimited) keeps the configured Brutal rate untouched.
    headers.insert("Hysteria-CC-RX", http::HeaderValue::from_static("0"));
    headers.remove("Hysteria-UDP");
    let unlimited = parse_auth_response_headers(&headers);
    assert_eq!(unlimited.server_cc_rx, Some(ServerCcRx::Unlimited));
    assert_eq!(unlimited.udp_enabled, None);
    apply_server_cc_rx(&lower_client, unlimited.server_cc_rx);
    assert_eq!(
        lower_client.mode(),
        BrutalMode::Brutal {
            target_bps: 20_000_000,
        }
    );

    // "auto" switches the controller out of Brutal into standard congestion control.
    headers.insert("Hysteria-CC-RX", http::HeaderValue::from_static("auto"));
    headers.insert("Hysteria-UDP", http::HeaderValue::from_static("false"));
    let auto_info = parse_auth_response_headers(&headers);
    assert_eq!(auto_info.server_cc_rx, Some(ServerCcRx::Auto));
    assert_eq!(auto_info.udp_enabled, Some(false));
    apply_server_cc_rx(&lower_client, auto_info.server_cc_rx);
    assert_eq!(lower_client.mode(), BrutalMode::Auto);
}

#[tokio::test(start_paused = true)]
async fn auth_cc_rx_clamps_live_brutal_rate_and_udp_false_fails_fast() {
    let _clock = spike_transport::test_clock::hold_paused_clock();
    tokio::time::timeout(Duration::from_secs(5), async {
        let server_ep = hy2_test_endpoint();
        let addr = server_ep.local_addr().unwrap();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();

        let server = tokio::spawn(async move {
            let mut guards = Vec::new();
            for udp_flag in ["false", "false", "true"] {
                let conn = server_ep.accept().await.unwrap().await.unwrap();
                let h3_conn = conn.clone();
                let h3_task = tokio::spawn(async move {
                    let mut h3 = h3::server::Connection::<_, bytes::Bytes>::new(
                        h3_quinn::Connection::new(h3_conn),
                    )
                    .await
                    .unwrap();
                    let resolver = h3.accept().await.unwrap().unwrap();
                    let (_, mut stream) = resolver.resolve_request().await.unwrap();
                    stream
                        .send_response(
                            http::Response::builder()
                                .status(AUTH_STATUS_OK)
                                .header("Hysteria-CC-RX", "6250000") // 50 Mbps in bytes/s
                                .header("Hysteria-UDP", udp_flag)
                                .body(())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    stream.finish().await.unwrap();
                    h3
                });
                guards.push((conn, h3_task.await.unwrap()));
            }
            let _ = done_rx.await;
            (server_ep, guards)
        });

        let client = hy2_test_client();
        let mut cfg = hy2_test_config(addr.port());
        cfg.upload_bandwidth_bps = Some(100_000_000); // 100 Mbps
        let opts = DialOptions::default();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);

        // TCP session handshake clamps Brutal target_bps from 100 Mbps -> 50 Mbps.
        let session = connect_session(&cfg, opts, None, &client.resolver, deadline)
            .await
            .unwrap();
        assert_eq!(
            session.brutal_control.as_ref().unwrap().mode(),
            crate::brutal::BrutalMode::Brutal {
                target_bps: 50_000_000,
            }
        );
        drop(session);

        // UDP session fails fast when server advertises Hysteria-UDP: false.
        let err = client
            .lease_udp(&cfg, opts, "hy2-udp-disabled", None)
            .await
            .err()
            .expect("Hysteria-UDP: false must reject UDP relay");
        assert!(err.to_string().contains("Hysteria-UDP: false"), "{err:#}");

        // UDP session succeeds when Hysteria-UDP: true and clamps Brutal rate.
        let udp_session = Hy2UdpSession::connect(&cfg, opts, None, &client.resolver, deadline)
            .await
            .unwrap();
        assert_eq!(
            udp_session.brutal_control.as_ref().unwrap().mode(),
            crate::brutal::BrutalMode::Brutal {
                target_bps: 50_000_000,
            }
        );
        drop(udp_session);

        let _ = done_tx.send(());
        server.await.unwrap();
    })
    .await
    .expect("hy2 auth header negotiation test timed out");
}

#[tokio::test(start_paused = true)]
async fn auth_cc_rx_auto_switches_live_controller_to_standard_cc() {
    let _clock = spike_transport::test_clock::hold_paused_clock();
    tokio::time::timeout(Duration::from_secs(5), async {
        let server_ep = hy2_test_endpoint();
        let addr = server_ep.local_addr().unwrap();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();

        let server = tokio::spawn(async move {
            let mut guards = Vec::new();
            for idx in 0..2 {
                let conn = server_ep.accept().await.unwrap().await.unwrap();
                let h3_conn = conn.clone();
                let h3_task = tokio::spawn(async move {
                    let mut h3 = h3::server::Connection::<_, bytes::Bytes>::new(
                        h3_quinn::Connection::new(h3_conn),
                    )
                    .await
                    .unwrap();
                    let resolver = h3.accept().await.unwrap().unwrap();
                    let (_, mut stream) = resolver.resolve_request().await.unwrap();
                    stream
                        .send_response(
                            http::Response::builder()
                                .status(AUTH_STATUS_OK)
                                .header("Hysteria-CC-RX", "auto")
                                .header("Hysteria-UDP", "true")
                                .body(())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    stream.finish().await.unwrap();
                    h3
                });
                let h3 = h3_task.await.unwrap();
                if idx == 0 {
                    // Echo one post-auth bi-stream so Quinn drives on_sent/on_ack/on_end_acks
                    // through the switched standard CC controller.
                    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                    let payload = recv.read_to_end(16 * 1024).await.unwrap();
                    send.write_all(&payload).await.unwrap();
                    send.finish().unwrap();
                }
                guards.push((conn, h3));
            }
            let _ = done_rx.await;
            (server_ep, guards)
        });

        let client = hy2_test_client();
        let mut cfg = hy2_test_config(addr.port());
        // Use MIN_BPS so Brutal cwnd would stay floored at 4 * MTU (~4.8-5.8 KiB),
        // making the switch to standard BBR (~240 KiB initial window) observable on
        // the live QUIC connection's cwnd stat.
        cfg.upload_bandwidth_bps = Some(crate::brutal::MIN_BPS);
        let opts = DialOptions::default();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);

        let session = connect_session(&cfg, opts, None, &client.resolver, deadline)
            .await
            .unwrap();
        assert_eq!(
            session.brutal_control.as_ref().unwrap().mode(),
            crate::brutal::BrutalMode::Auto
        );
        let (mut send, mut recv) = session.conn.open_bi().await.unwrap();
        send.write_all(&[0x5a; 4096]).await.unwrap();
        send.finish().unwrap();
        let echoed = recv.read_to_end(16 * 1024).await.unwrap();
        assert_eq!(echoed.len(), 4096);
        let tcp_cwnd = session.conn.stats().path.cwnd;
        assert!(
            tcp_cwnd >= 100_000,
            "expected standard CC window after Hysteria-CC-RX: auto, got {tcp_cwnd}"
        );
        drop(session);

        let udp_session = Hy2UdpSession::connect(&cfg, opts, None, &client.resolver, deadline)
            .await
            .unwrap();
        assert_eq!(
            udp_session.brutal_control.as_ref().unwrap().mode(),
            crate::brutal::BrutalMode::Auto
        );
        let udp_cwnd = udp_session.conn.stats().path.cwnd;
        assert!(
            udp_cwnd >= 100_000,
            "expected standard CC window on UDP session after Hysteria-CC-RX: auto, got {udp_cwnd}"
        );
        drop(udp_session);

        let _ = done_tx.send(());
        server.await.unwrap();
    })
    .await
    .expect("hy2 auth auto CC test timed out");
}

#[test]
fn obfs_gecko_short_header_uses_fast_send_and_recv_paths() {
    let mock = MockUdpSocket::new(4);
    let psk = b"mock-gecko-short-psk".to_vec();
    let obfs = ObfsUdp::new(mock.clone(), psk.clone(), true);

    // Short-header QUIC packet (high bit 0) must pass through in 1 datagram and reuse scratch.
    let short_pkt = [0x40, 0x01, 0x02, 0x03, 0x04, 0x05];
    let transmit = quinn::udp::Transmit {
        destination: "198.51.100.42:443".parse().unwrap(),
        ecn: None,
        contents: &short_pkt,
        segment_size: None,
        src_ip: None,
    };
    obfs.try_send(&transmit).unwrap();
    let ptr = obfs.send_scratch.lock().unwrap().as_ptr();
    obfs.try_send(&transmit).unwrap();
    assert_eq!(obfs.send_scratch.lock().unwrap().as_ptr(), ptr);
    let sent = mock.sent_packets();
    assert_eq!(sent.len(), 2);

    // Receive the obfuscated short-header packet back through Gecko ObfsUdp.
    let peer: SocketAddr = "198.51.100.42:443".parse().unwrap();
    mock.push_recv_batch(vec![(
        sent[0].clone(),
        quinn::udp::RecvMeta {
            addr: peer,
            len: 0,
            stride: 0,
            ecn: None,
            dst_ip: None,
        },
    )]);
    let mut dst = [0u8; 64];
    let mut bufs = [io::IoSliceMut::new(&mut dst)];
    let mut meta = [quinn::udp::RecvMeta::default()];
    let mut cx = StdContext::from_waker(Waker::noop());
    let Poll::Ready(Ok(delivered)) = obfs.poll_recv(&mut cx, &mut bufs, &mut meta) else {
        panic!("expected short-header Gecko packet");
    };
    assert_eq!(delivered, 1);
    assert_eq!(&bufs[0][..meta[0].len], &short_pkt);
    assert_eq!(meta[0].stride, short_pkt.len());
}
