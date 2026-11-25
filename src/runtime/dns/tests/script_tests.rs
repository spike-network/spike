use super::*;
use crate::runtime::provider::remote_cache::{RemoteCacheOptions, RemoteFetchPolicy};
use crate::runtime::script::{ScriptRuntime, ScriptStore};
use std::time::{SystemTime, UNIX_EPOCH};

struct DnsScriptFixture {
    _directory: DnsScriptDirectory,
    resolver: Arc<DnsResolver>,
    store: Arc<ScriptStore>,
    upstream_queries: Arc<AtomicU64>,
    upstream: tokio::task::JoinHandle<()>,
}

struct DnsScriptDirectory(PathBuf);

impl DnsScriptDirectory {
    fn new(script: &str) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "spike-dns-script-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let directory = Self(dir);
        std::fs::write(
            directory.0.join("dns.js"),
            format!(
                "const count = Number($persistentStore.read('calls') || 0) + 1;\n\
                 $persistentStore.write(String(count), 'calls');\n\
                 $persistentStore.write($domain, 'domain');\n{script}"
            ),
        )
        .unwrap();
        directory
    }
}

impl Drop for DnsScriptDirectory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn script_directory_is_removed_when_fixture_initialization_panics() {
    let mut path = None;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let directory = DnsScriptDirectory::new("$done({});");
        path = Some(directory.0.clone());
        assert!(directory.0.join("dns.js").is_file());
        panic!("synthetic fixture initialization failure");
    }));
    assert!(result.is_err());
    assert!(!path.unwrap().exists());
}

impl DnsScriptFixture {
    async fn new(script: &str, ipv6: bool) -> Self {
        let directory = DnsScriptDirectory::new(script);
        let dir = directory.0.clone();
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let upstream_queries = Arc::new(AtomicU64::new(0));
        let queries = Arc::clone(&upstream_queries);
        let upstream = tokio::spawn(async move {
            let mut query = [0_u8; 512];
            loop {
                let (length, peer) = socket.recv_from(&mut query).await.unwrap();
                queries.fetch_add(1, Ordering::Relaxed);
                let response = a_response(&query[..length], Ipv4Addr::new(203, 0, 113, 99));
                socket.send_to(&response, peer).await.unwrap();
            }
        });
        let profile = parse_str(
            &format!(
                "[General]\ndns-server = {address}\nread-etc-hosts = false\nipv6 = {ipv6}\n\
                 [Host]\nstatic.example.test = 203.0.113.42\n\
                 alias.example.test = target.example.test\n\
                 *.example.test = script:lookup\n\
                 [Script]\nlookup = type=dns,script-path=dns.js,timeout=1\n\
                 [Rule]\nFINAL,DIRECT\n"
            ),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let store = ScriptStore::open(&dir).unwrap();
        let runtime = ScriptRuntime::load(
            &profile,
            &dir,
            Arc::clone(&store),
            &RemoteCacheOptions {
                cache_writes: false,
                ..Default::default()
            },
            &RemoteFetchPolicy::default(),
            1,
        )
        .await
        .unwrap();
        let router = Arc::new(Router::from_profile(&profile, dir.clone()));
        router.attach_scripts(runtime);
        let resolver = crate::runtime::snapshot::new_dns_with_outbound(
            DnsConfig::from_general(&profile, &GeneralSettings::from_profile(&profile)),
            router,
            PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap()),
            GeoDb::empty(),
        );
        Self {
            _directory: directory,
            resolver,
            store,
            upstream_queries,
            upstream,
        }
    }

    fn calls(&self) -> u64 {
        self.store
            .read("calls")
            .map(|value| value.parse().unwrap())
            .unwrap_or(0)
    }

    async fn expire(&self, host: &str) {
        self.resolver
            .cache
            .write()
            .await
            .get_mut(host)
            .unwrap()
            .expires = Instant::now() - Duration::from_secs(1);
    }

    async fn wait_refresh(&self, successes: u64) {
        tokio::time::timeout(Duration::from_secs(3), async {
            while self.resolver.metrics().await.refresh_successes_total < successes {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}

impl Drop for DnsScriptFixture {
    fn drop(&mut self) {
        self.upstream.abort();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_script_runs_on_cold_flush_and_stale_queries() {
    let fixture =
        DnsScriptFixture::new("$done({address: '203.0.113.' + count, ttl: 60});", false).await;
    let resolver = &fixture.resolver;
    let first = resolver
        .query_diagnostic("target.example.test", 1, false)
        .await
        .unwrap();
    assert_eq!(first.source, "script");
    assert_eq!(
        first.addresses,
        vec!["203.0.113.1".parse::<IpAddr>().unwrap()]
    );
    assert!(
        first
            .steps
            .iter()
            .any(|step| step.stage == "script" && step.status == "success")
    );
    assert_eq!(fixture.calls(), 1);
    assert_eq!(
        resolver
            .query_diagnostic("target.example.test", 1, false)
            .await
            .unwrap()
            .source,
        "cache"
    );
    assert_eq!(fixture.calls(), 1);

    resolver.flush().await.unwrap();
    assert_eq!(
        resolver.resolve("target.example.test").await,
        vec!["203.0.113.2".parse::<IpAddr>().unwrap()]
    );
    fixture.expire("target.example.test").await;
    let stale = resolver
        .query_diagnostic("target.example.test", 1, false)
        .await
        .unwrap();
    assert_eq!(stale.source, "cache-stale");
    assert_eq!(
        stale.addresses,
        vec!["203.0.113.2".parse::<IpAddr>().unwrap()]
    );
    fixture.wait_refresh(1).await;
    assert_eq!(
        resolver.resolve("target.example.test").await,
        vec!["203.0.113.3".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(fixture.calls(), 3);
    assert_eq!(fixture.upstream_queries.load(Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_script_follows_item_order_and_filters_ipv6_on_refresh() {
    let fixture = DnsScriptFixture::new(
        "$done({addresses: ['203.0.113.4', '2001:db8::4'], ttl: 60});",
        false,
    )
    .await;
    assert_eq!(
        fixture.resolver.resolve("static.example.test").await,
        vec!["203.0.113.42".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(fixture.calls(), 0);
    for refresh in 0..=1 {
        assert_eq!(
            fixture.resolver.resolve("target.example.test").await,
            vec!["203.0.113.4".parse::<IpAddr>().unwrap()]
        );
        if refresh == 0 {
            fixture.expire("target.example.test").await;
            fixture.resolver.resolve("target.example.test").await;
            fixture.wait_refresh(1).await;
        }
    }
    assert_eq!(
        fixture.store.read("domain").as_deref(),
        Some("target.example.test")
    );
    assert_eq!(fixture.calls(), 2);
    assert_eq!(fixture.upstream_queries.load(Ordering::Relaxed), 0);
    assert_eq!(
        fixture.resolver.resolve("alias.example.test").await,
        vec!["203.0.113.99".parse::<IpAddr>().unwrap()],
        "an alias target goes upstream without running the wildcard script"
    );
    assert_eq!(fixture.calls(), 2);
    assert_eq!(fixture.upstream_queries.load(Ordering::Relaxed), 1);
    let dual = DnsScriptFixture::new(
        "$done({addresses: ['203.0.113.4', '2001:db8::4'], ttl: 60});",
        true,
    )
    .await;
    assert_eq!(dual.resolver.resolve("target.example.test").await.len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_script_servers_use_the_delegated_upstream_on_cold_and_refresh() {
    let delegated = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let fixture = DnsScriptFixture::new(
        &format!(
            "$done({{servers: ['{}']}});",
            delegated.local_addr().unwrap()
        ),
        false,
    )
    .await;
    let server = async {
        let mut query = [0_u8; 512];
        for _ in 0..2 {
            let (length, peer) = delegated.recv_from(&mut query).await.unwrap();
            assert_eq!(
                parse_dns_question(&query[..length]).unwrap().name,
                "target.example.test"
            );
            delegated
                .send_to(
                    &a_response(&query[..length], Ipv4Addr::new(203, 0, 113, 5)),
                    peer,
                )
                .await
                .unwrap();
        }
    };
    let client = async {
        let result = fixture
            .resolver
            .query_diagnostic("target.example.test", 1, false)
            .await
            .unwrap();
        assert_eq!(result.source, "script-server");
        assert_eq!(
            result.addresses,
            vec!["203.0.113.5".parse::<IpAddr>().unwrap()]
        );
        fixture.expire("target.example.test").await;
        fixture.resolver.resolve("target.example.test").await;
        fixture.wait_refresh(1).await;
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
    assert_eq!(fixture.calls(), 2);
    assert_eq!(fixture.upstream_queries.load(Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_script_fallback_and_errors_are_consistent_and_visible() {
    for (script, status) in [
        ("$done({});", "fallback"),
        ("throw new Error('synthetic failure');", "failed"),
        ("$done({address: 'not-an-address'});", "failed"),
        ("$done({servers: ['invalid server']});", "failed"),
        ("while (true) {}", "failed"),
    ] {
        let fixture = DnsScriptFixture::new(script, false).await;
        let result = fixture
            .resolver
            .query_diagnostic("target.example.test", 1, false)
            .await
            .unwrap();
        assert_eq!(
            result.addresses,
            vec!["203.0.113.99".parse::<IpAddr>().unwrap()]
        );
        assert!(
            result
                .steps
                .iter()
                .any(|step| step.stage == "script" && step.status == status)
        );
        fixture.expire("target.example.test").await;
        fixture.resolver.resolve("target.example.test").await;
        fixture.wait_refresh(1).await;
        assert_eq!(fixture.calls(), 2);
        assert_eq!(fixture.upstream_queries.load(Ordering::Relaxed), 2);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_script_concurrent_misses_share_execution_and_flush_rejects_late_cache() {
    let fixture = DnsScriptFixture::new(
        "function finish() {\n\
           if ($persistentStore.read('release')) $done({address: '203.0.113.6', ttl: 60});\n\
           else setTimeout(finish, 5);\n\
         }\nfinish();",
        false,
    )
    .await;
    let mut queries = (0..16)
        .map(|_| Box::pin(fixture.resolver.resolve("target.example.test")))
        .collect::<Vec<_>>();
    for query in &mut queries {
        assert!(futures_util::poll!(query.as_mut()).is_pending());
    }
    assert_eq!(fixture.resolver.inflight.lock().await.len(), 1);
    // The old flight can finish for its callers, but may not refill a flushed cache.
    fixture.resolver.flush().await.unwrap();
    fixture.store.write("release", Some("yes")).unwrap();
    let results = tokio::time::timeout(
        Duration::from_secs(3),
        futures_util::future::join_all(queries),
    )
    .await
    .unwrap();
    for result in results {
        assert_eq!(result, vec!["203.0.113.6".parse::<IpAddr>().unwrap()]);
    }
    assert_eq!(fixture.calls(), 1);
    assert!(fixture.resolver.cache.read().await.is_empty());
    fixture.resolver.resolve("target.example.test").await;
    assert_eq!(fixture.calls(), 2);
    assert_eq!(fixture.upstream_queries.load(Ordering::Relaxed), 0);
}
