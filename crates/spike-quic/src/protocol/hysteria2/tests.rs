use super::*;
use quinn::AsyncUdpSocket as _;
use std::io;
use std::sync::Mutex;
use std::task::{Context as StdContext, Waker};
use std::time::Duration;

struct MockUdpState {
    send_budget: usize,
    writable: bool,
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
                waker: None,
                sent: Vec::new(),
                recv_batches: VecDeque::new(),
            })),
        })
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

        let err = obfs.try_send(&transmit).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(mock.sent_packets().len(), 1);
        assert!(obfs.has_queued_writes().unwrap());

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

#[tokio::test]
async fn a_silent_server_fails_the_handshake_after_three_seconds() {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(
        make_client_config(true, None, &[], None, false, None, None).unwrap(),
    );
    let started = std::time::Instant::now();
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
