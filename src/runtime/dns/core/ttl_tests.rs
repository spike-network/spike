use super::*;

fn resolver(servers: Vec<SocketAddr>, fake_ip_enabled: bool) -> Arc<DnsResolver> {
    DnsResolver::new(DnsConfig {
        servers,
        fake_ip_enabled,
        ipv6: false,
        read_etc_hosts: false,
        use_system_resolvers: false,
        ..Default::default()
    })
}

fn response(query: &[u8], ttl: u32) -> Vec<u8> {
    let question = parse_dns_question(query).unwrap();
    let mut message = dns_error_response(query, &question, 0).unwrap();
    message[6..8].copy_from_slice(&1u16.to_be_bytes());
    message.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
    message.extend_from_slice(&ttl.to_be_bytes());
    message.extend_from_slice(&[0, 4, 203, 0, 113, 1]);
    message
}

async fn answer_ttl(resolver: &DnsResolver, host: &str) -> u64 {
    let query = build_query(host, 1).unwrap();
    let answer = answer_query(resolver, &query).await.unwrap().unwrap();
    parse_answers(&answer, 1).unwrap().ttl.unwrap().as_secs()
}

#[tokio::test]
async fn client_ttl_tracks_remaining_cache_lifetime_and_stale_has_zero_ttl() {
    let resolver = resolver(Vec::new(), false);
    let host = "ttl.example.test";
    resolver.cache.write().await.insert(
        host.into(),
        CacheEntry {
            ips: vec![IpAddr::from([203, 0, 113, 1])],
            expires: Instant::now() + Duration::from_secs(4),
            has_upstream_ttl: true,
            server: None,
            last_access: AtomicU64::new(1),
        },
    );
    assert!(answer_ttl(&resolver, host).await <= 4);
    resolver.cache.write().await.get_mut(host).unwrap().expires =
        Instant::now() - Duration::from_secs(1);
    assert_eq!(answer_ttl(&resolver, host).await, 0);
}

#[tokio::test]
async fn fake_ip_keeps_its_synthetic_ttl() {
    let resolver = resolver(Vec::new(), true);
    assert_eq!(answer_ttl(&resolver, "synthetic.example.test").await, 30);
}

#[tokio::test]
async fn literal_answers_keep_the_existing_default_ttl() {
    let resolver = resolver(Vec::new(), false);
    assert_eq!(answer_ttl(&resolver, "203.0.113.1").await, 60);
}

#[tokio::test]
async fn cached_default_ttl_does_not_cap_explicit_upstream_ttl() {
    let resolver = resolver(Vec::new(), false);
    let host = "default-ttl.example.test";
    let expires = Instant::now() + Duration::from_secs(300);
    resolver.cache.write().await.insert(
        host.to_owned(),
        CacheEntry {
            ips: vec![IpAddr::from([203, 0, 113, 1])],
            expires,
            has_upstream_ttl: true,
            server: None,
            last_access: AtomicU64::new(1),
        },
    );
    let upstream_ttl = answer_ttl(&resolver, host).await;
    assert!(upstream_ttl > 60 && upstream_ttl <= 300);

    resolver
        .cache
        .write()
        .await
        .get_mut(host)
        .unwrap()
        .has_upstream_ttl = false;
    let default_ttl = answer_ttl(&resolver, host).await;
    assert!(default_ttl > 0 && default_ttl <= 60);
    assert_eq!(
        resolver.cache.read().await.get(host).unwrap().expires,
        expires
    );
}

#[tokio::test]
async fn fresh_answers_use_short_and_long_upstream_ttls() {
    let upstream = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let resolver = resolver(vec![upstream.local_addr().unwrap()], false);
    let server = tokio::spawn(async move {
        let mut request = [0; 512];
        for ttl in [5, 300] {
            let (size, client) = upstream.recv_from(&mut request).await.unwrap();
            upstream
                .send_to(&response(&request[..size], ttl), client)
                .await
                .unwrap();
        }
    });
    let short = answer_ttl(&resolver, "short.example.test").await;
    assert!(short > 0 && short <= 5);
    let long = answer_ttl(&resolver, "long.example.test").await;
    assert!(long > 60 && long <= 300);
    server.await.unwrap();
}

// The upstream answers from a blocking task. While it is alive the paused
// clock cannot advance on its own, so only the explicit latency below passes.
#[tokio::test(start_paused = true)]
async fn upstream_query_latency_does_not_consume_the_returned_ttl() {
    let upstream = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let resolver = resolver(vec![upstream.local_addr().unwrap()], false);
    let (query_seen, seen) = tokio::sync::oneshot::channel();
    let (reply, replied) = std::sync::mpsc::channel::<()>();
    let (done, finished) = std::sync::mpsc::channel::<()>();
    let server = tokio::task::spawn_blocking(move || {
        let mut request = [0; 512];
        let (size, client) = upstream.recv_from(&mut request).unwrap();
        query_seen.send(()).unwrap();
        replied.recv().unwrap();
        upstream
            .send_to(&response(&request[..size], 2), client)
            .unwrap();
        let _ = finished.recv();
    });
    let latency = async {
        seen.await.unwrap();
        tokio::time::advance(Duration::from_millis(1_100)).await;
        reply.send(()).unwrap();
    };
    let (ttl, ()) = tokio::join!(answer_ttl(&resolver, "delayed.example.test"), latency);
    // Counted from the answer's arrival, the full lifetime is still left.
    assert_eq!(ttl, 2);
    done.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn zero_ttl_is_returned_but_never_becomes_a_stale_cache_entry() {
    let upstream = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let resolver = resolver(vec![upstream.local_addr().unwrap()], false);
    let server = tokio::spawn(async move {
        let mut request = [0; 512];
        for _ in 0..2 {
            let (size, client) = upstream.recv_from(&mut request).await.unwrap();
            upstream
                .send_to(&response(&request[..size], 0), client)
                .await
                .unwrap();
        }
    });
    for _ in 0..2 {
        assert_eq!(answer_ttl(&resolver, "zero.example.test").await, 0);
        assert!(
            !resolver
                .cache
                .read()
                .await
                .contains_key("zero.example.test")
        );
    }
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn zero_ttl_refresh_removes_an_older_stale_answer() {
    let upstream = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let resolver = resolver(vec![upstream.local_addr().unwrap()], false);
    let host = "refresh.example.test";
    resolver.cache.write().await.insert(
        host.into(),
        CacheEntry {
            ips: vec![IpAddr::from([203, 0, 113, 2])],
            expires: Instant::now() - Duration::from_secs(1),
            has_upstream_ttl: true,
            server: None,
            last_access: AtomicU64::new(1),
        },
    );
    let server = tokio::spawn(async move {
        let mut request = [0; 512];
        let (size, client) = upstream.recv_from(&mut request).await.unwrap();
        upstream
            .send_to(&response(&request[..size], 0), client)
            .await
            .unwrap();
    });
    assert_eq!(answer_ttl(&resolver, host).await, 0);
    tokio::time::timeout(Duration::from_secs(2), async {
        while resolver.cache.read().await.contains_key(host) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    server.await.unwrap();
}
