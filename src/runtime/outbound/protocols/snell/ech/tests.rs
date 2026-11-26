use super::*;

fn config() -> Config {
    Config {
        encoded: include_str!("../../../../../../testdata/mock-snell-ech-config.txt")
            .trim()
            .into(),
        skip_verify: false,
        fingerprint: None,
    }
}
fn options<'a>(scope: &'a str, config: &'a Config) -> Options<'a> {
    Options {
        scope,
        server: "example.test",
        port: 443,
        psk: "mock-secret",
        sni: "front.example.test",
        config,
        reuse: true,
        physical: crate::runtime::outbound::DialOptions::default().physical_identity(),
        timeout: Duration::from_secs(2),
    }
}

struct Memory;
impl AsyncRead for Memory {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}
impl AsyncWrite for Memory {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
async fn idle(uses: usize) -> Idle {
    Idle {
        conn: EchConn::connect(
            AnyStream::new(Memory),
            b"mock-secret",
            &[0; 32],
            "example.test",
            443,
            true,
        )
        .await
        .unwrap(),
        uses,
        since: Instant::now(),
        route: vec![],
    }
}

#[test]
fn pool_identity_covers_transport_verification_and_route_configuration() {
    let config = config();
    let baseline = options("mock-ech-identity", &config);
    for changed in [
        Options {
            scope: "other-scope",
            ..baseline.clone()
        },
        Options {
            sni: "other.example.test",
            ..baseline.clone()
        },
        Options {
            psk: "mock-other-secret",
            ..baseline.clone()
        },
        Options {
            port: 444,
            ..baseline.clone()
        },
        Options {
            reuse: false,
            ..baseline.clone()
        },
    ] {
        assert!(changed.key() != baseline.key());
    }
    let mut verifier = config.clone();
    verifier.skip_verify = true;
    assert!(options("mock-ech-identity", &verifier).key() != baseline.key());
    verifier.skip_verify = false;
    verifier.fingerprint = Some([0; 32]);
    assert!(options("mock-ech-identity", &verifier).key() != baseline.key());
}

#[tokio::test]
async fn idle_capacity_use_limit_and_retirement_are_enforced() {
    let config = config();
    let opts = options("mock-ech-capacity", &config);
    let node = node(opts.key(), &config).unwrap();
    node.store(idle(MAX_USES).await);
    assert!(node.take().is_none());
    for _ in 0..20 {
        node.store(idle(1).await);
    }
    assert_eq!(node.idle.lock().unwrap().len(), MAX_IDLE);
    node.retire();
    assert!(node.take().is_none());
    node.store(idle(1).await);
    assert!(node.take().is_none());
    clear_scope("mock-ech-capacity");
}

#[tokio::test]
async fn idle_expiry_and_scope_clear_never_reactivate_old_nodes() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let config = config();
        let opts = options("mock-ech-expiry:node", &config);
        let old = node(opts.key(), &config).unwrap();
        old.store(idle(1).await);
        assert!(
            old.take_at(Instant::now() + Duration::from_secs(91))
                .is_none()
        );
        let sibling = node(options("mock-ech-unrelated", &config).key(), &config).unwrap();
        clear_scope("mock-ech-expiry:");
        assert!(old.retired.load(Ordering::Acquire));
        assert!(!sibling.retired.load(Ordering::Acquire));
        let fresh = node(opts.key(), &config).unwrap();
        assert!(!Arc::ptr_eq(&fresh, &old));
        old.store(idle(1).await);
        assert!(old.take().is_none());
        fresh.store(idle(1).await);
        assert!(fresh.take().is_some());
        clear_scope("mock-ech-expiry:");
        clear_scope("mock-ech-unrelated");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn retired_lookup_does_not_insert_stored_scope_node() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let config = config();
        let lookup_opts = options("mock-ech-retired:lookup", &config);
        let stored_opts = options("mock-ech-retired:stored", &config);
        let lookup = node(lookup_opts.key(), &config).unwrap();
        clear_scope("mock-ech-retired:");
        let stored_key = stored_opts.key();
        assert!(
            node_for_stored_scope(&lookup, stored_key.clone(), &config)
                .unwrap()
                .is_none()
        );
        assert!(!nodes().lock().unwrap().contains_key(&stored_key));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn non_reuse_and_udp_do_not_register_nodes_and_drop_fast_paths() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let config = config();
        let non_reuse_scope = "mock-ech-no-reuse";
        let mut non_reuse_opts = options(non_reuse_scope, &config);
        non_reuse_opts.reuse = false;
        let non_reuse_key = non_reuse_opts.key();
        let _ = dial(
            non_reuse_opts,
            "example.test",
            443,
            |_| None,
            || async { Err(anyhow::anyhow!("mock dial failure")) },
        )
        .await;
        assert!(!nodes().lock().unwrap().contains_key(&non_reuse_key));

        let udp_scope = "mock-ech-udp-only";
        let udp_opts = options(udp_scope, &config);
        let udp_key = udp_opts.key();
        let _ = udp(udp_opts, || async {
            Err(anyhow::anyhow!("mock udp dial failure"))
        })
        .await;
        assert!(!nodes().lock().unwrap().contains_key(&udp_key));

        // Dropping a reusable connection that was never write-closed must not store it
        // or spawn a reuse reaper.
        let fast_opts = options("mock-ech-drop-fast", &config);
        let pool_node = node(fast_opts.key(), &config).unwrap();
        let unclosed = Connection {
            idle: Some(idle(1).await),
            node: Arc::clone(&pool_node),
            reusable: true,
        };
        drop(unclosed);
        assert!(pool_node.idle.lock().unwrap().is_empty());
        assert!(!pool_node.reaper_running.load(Ordering::Acquire));
        clear_scope(non_reuse_scope);
        clear_scope(udp_scope);
        clear_scope("mock-ech-drop-fast");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn non_reuse_and_udp_cache_ech_client_with_ttl_and_bounded_capacity() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let config = config();
        let scope = "mock-ech-client-cache:primary";
        let unrelated_scope = "mock-ech-client-cache:other";
        clear_scope("mock-ech-client-cache:");

        let mut non_reuse_opts = options(scope, &config);
        non_reuse_opts.reuse = false;
        let reuse_opts = options(scope, &config);
        let udp_opts = options(scope, &config);
        assert!(non_reuse_opts.client_key() == reuse_opts.client_key());
        assert!(non_reuse_opts.client_key() == udp_opts.client_key());

        let _ = dial(
            non_reuse_opts.clone(),
            "example.test",
            443,
            |_| None,
            || async { Err(anyhow::anyhow!("mock dial failure")) },
        )
        .await;
        assert!(!nodes().lock().unwrap().contains_key(&non_reuse_opts.key()));

        let cached_after_dial = ech_client(non_reuse_opts.client_key(), &config).unwrap();
        let _ = udp(udp_opts.clone(), || async {
            Err(anyhow::anyhow!("mock udp dial failure"))
        })
        .await;
        let cached_after_udp = ech_client(udp_opts.client_key(), &config).unwrap();
        assert!(
            Arc::ptr_eq(&cached_after_dial, &cached_after_udp),
            "non-reused TCP and UDP dials must share the cached EchClient retry state"
        );

        // Distinct verification / SNI settings never share the cached EchClient.
        let mut other_sni = non_reuse_opts.clone();
        other_sni.sni = "other.example.test";
        let other_client = ech_client(other_sni.client_key(), &config).unwrap();
        assert!(!Arc::ptr_eq(&cached_after_dial, &other_client));

        // Expired entries are replaced lazily after CLIENT_TTL without spawning reapers.
        let expired_now = Instant::now() + CLIENT_TTL + Duration::from_secs(1);
        let refreshed = ech_client_at(non_reuse_opts.client_key(), &config, expired_now).unwrap();
        assert!(!Arc::ptr_eq(&cached_after_dial, &refreshed));

        // Clear scope removes only matching prefix entries.
        let unrelated =
            ech_client(options(unrelated_scope, &config).client_key(), &config).unwrap();
        clear_scope("mock-ech-client-cache:primary");
        assert!(
            !clients()
                .lock()
                .unwrap()
                .contains_key(&non_reuse_opts.client_key())
        );
        let still_unrelated =
            ech_client(options(unrelated_scope, &config).client_key(), &config).unwrap();
        assert!(Arc::ptr_eq(&unrelated, &still_unrelated));

        // Bounded capacity evicts oldest entries cleanly.
        let base = Instant::now();
        for idx in 0..(MAX_CLIENTS + 4) {
            let mut opts = options("mock-ech-client-cache:cap", &config);
            opts.port = 10_000 + idx as u16;
            let _ = ech_client_at(
                opts.client_key(),
                &config,
                base + Duration::from_millis(idx as u64),
            )
            .unwrap();
        }
        assert!(clients().lock().unwrap().len() <= MAX_CLIENTS);
        clear_scope("mock-ech-client-cache:");
    })
    .await
    .unwrap();
}
