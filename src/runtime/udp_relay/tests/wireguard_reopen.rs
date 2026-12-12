use super::*;

/// After a reload the kept WireGuard session reopens its peers' transports
/// through the new underlying selection. The peers share that policy, so
/// once the first one fails at once the others are not dialed.
#[tokio::test]
async fn reload_stops_reopening_wireguard_peers_after_the_first_failure() {
    use boringtun::x25519::{PublicKey, StaticSecret};
    use std::sync::atomic::AtomicUsize;

    struct ScopeCleanup(Vec<String>);
    impl Drop for ScopeCleanup {
        fn drop(&mut self) {
            for prefix in &self.0 {
                crate::runtime::outbound::wireguard::clear_session_scopes(prefix);
            }
        }
    }

    tokio::time::timeout(Duration::from_secs(10), async {
        // The relay under `Hop` drops each connection at once, so opening
        // `Bad` fails while it dials its control connection.
        let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay.local_addr().unwrap().port();
        let dials = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&dials);
        let accepter = tokio::spawn(async move {
            loop {
                let (stream, _) = relay.accept().await.unwrap();
                counted.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });
        let mut peer_sockets = Vec::new();
        let mut peers = Vec::new();
        for index in 0..3u8 {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let public = PublicKey::from(&StaticSecret::from([10 + index; 32]));
            peers.push(format!(
                "(public-key = {}, allowed-ips = 192.0.2.{}/26, endpoint = {})",
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    public.as_bytes()
                ),
                u32::from(index) * 64,
                socket.local_addr().unwrap(),
            ));
            peer_sockets.push(socket);
        }
        let source = format!(
            "[WireGuard Mock]\nprivate-key = {}\nself-ip = 192.0.2.2\npeer = {}\n\
             [Proxy]\nHop = socks5, 127.0.0.1, {relay_port}\nBad = socks5, 198.51.100.1, 1080, udp-relay=true, underlying-proxy=Hop\n\
             Leaf = wireguard, section-name=Mock, underlying-proxy=Relay\n\
             [Proxy Group]\nRelay = select, DIRECT, Bad\n",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [5; 32]),
            peers.join(", "),
        );
        let first = engine_from_profile(&source);
        let next = engine_from_profile(&source);
        let _cleanup = ScopeCleanup(
            [&first, &next]
                .map(|engine| format!("{:p}:", Arc::as_ptr(engine)))
                .to_vec(),
        );
        let _datagram = open_policy_datagram(
            &first,
            "Leaf",
            "192.0.2.9",
            Vec::new(),
            Duration::from_secs(2),
            first.dial_options(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(dials.load(Ordering::SeqCst), 0);

        let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig::default());
        next.adopt_tunnel_sessions(&first, &resolver);
        next.select_member("Relay", "Bad").await.unwrap();
        next.activate_adopted_sessions(&resolver);
        while dials.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        accepter.abort();
    })
    .await
    .unwrap();
}
