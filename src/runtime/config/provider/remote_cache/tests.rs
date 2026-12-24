use super::*;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

#[tokio::test]
async fn rule_resource_budget_is_larger_without_relaxing_other_resource_types() {
    let root = temp_dir("mock-large-ruleset");
    fs::create_dir_all(&root).unwrap();
    let path = root.join("mock-list");
    fs::write(&path, "x".repeat(DEFAULT_MAX_BYTES + 1)).unwrap();
    let options = RemoteCacheOptions::default();
    let policy = RemoteFetchPolicy::default();
    for (kind, allowed) in [("ruleset", true), ("script", false), ("include", false)] {
        assert_eq!(
            load_text_with_policy(
                "mock-list",
                &root,
                kind,
                kind,
                Duration::MAX,
                &options,
                &policy
            )
            .await
            .is_ok(),
            allowed
        );
    }
    let options = RemoteCacheOptions {
        max_bytes: 10,
        ..options
    };
    assert!(
        load_text_with_policy(
            "mock-list",
            &root,
            "ruleset",
            "ruleset",
            Duration::MAX,
            &options,
            &policy
        )
        .await
        .is_err()
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn cancelled_cache_writes_keep_staging_owned_until_blocking_io_finishes() {
    struct Root(PathBuf);
    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let root = Root(temp_dir("cancelled-generation"));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        for create_directory in [true, false] {
            let generation = Arc::new(CacheGeneration::begin(&root.0).await.unwrap());
            let weak = Arc::downgrade(&generation);
            let directory = generation.directory().to_path_buf();
            let target = if create_directory {
                directory.join("include")
            } else {
                directory.join("body.txt")
            };
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            });
            entered_rx.await.unwrap();
            let mut operation: std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>>>> =
                if create_directory {
                    Box::pin(ensure_cache_directory(
                        &target,
                        Some(Arc::clone(&generation)),
                    ))
                } else {
                    Box::pin(write_cache_atomic_async(
                        &target,
                        b"candidate",
                        Some(Arc::clone(&generation)),
                    ))
                };
            // Poll through spawn_blocking, then cancel while the only
            // blocking worker is occupied. Its queued write must own staging.
            assert!(futures_util::poll!(operation.as_mut()).is_pending());
            drop(operation);
            drop(generation);
            assert!(weak.upgrade().is_some());
            assert!(directory.exists());
            release_tx.send(()).unwrap();
            blocker.await.unwrap();
            // The single blocking worker reaches a later task only after the
            // queued write has run and dropped its generation.
            tokio::time::timeout(Duration::from_secs(3), async {
                while weak.upgrade().is_some() || directory.exists() {
                    tokio::task::spawn_blocking(|| ()).await.unwrap();
                }
            })
            .await
            .expect("cancelled I/O kept its generation");
            assert!(
                !directory.exists(),
                "cancelled I/O recreated discarded staging"
            );
        }
    });
}

fn temp_dir(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "spike-remote-cache-{label}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn remote_url_policy_requires_https_or_private_http() {
    let check = |url| validate_remote_url(url, "include");
    assert!(check("https://example.com/list").is_ok());
    assert!(check("http://127.0.0.1/list").is_ok());
    assert!(check("http://10.0.0.2/list").is_ok());
    assert!(check("http://[::1]/list").is_ok());
    assert!(check("http://example.com/list").is_err());
    assert!(check("http://169.254.169.254/latest").is_err());
    assert!(check("https://user:pass@example.com/list").is_err());
    assert!(check("https://example.com/list#fragment").is_err());
}

#[test]
fn rule_sets_accept_public_http_but_not_metadata_hosts() {
    for kind in ["ruleset", "policy-path"] {
        let check = |url| validate_remote_url(url, kind);
        assert!(check("http://example.com/list").is_ok());
        assert!(check("http://192.0.2.10/list").is_ok());
        assert!(check("http://10.0.0.2/list").is_ok());
        assert!(check("http://169.254.169.254/latest").is_err());
        assert!(check("http://user:pass@example.com/list").is_err());
        assert!(check("ftp://example.com/list").is_err());
    }
    for kind in ["include", "script", "module", "managed-profile"] {
        assert!(validate_remote_url("http://example.com/list", kind).is_err());
    }
}

#[test]
fn remote_url_redaction_hides_credentials_and_query() {
    let display =
        redact_remote_url("https://user:pass@example.com/subscription-secret?token=secret");
    assert!(!display.contains("user"));
    assert!(!display.contains("pass"));
    assert!(!display.contains("secret"));
    assert!(display.contains("example.com"));
    assert_eq!(display, "https://example.com/REDACTED?REDACTED");
    assert!(!display.contains('%'));
}

#[test]
fn resource_display_preserves_path_and_query() {
    let source = "https://provider.example.test/private/list?token=resource-identity";
    assert_eq!(display_remote_resource(source), source);
}

#[test]
fn policy_name_display_keeps_emoji_variation_selectors() {
    let name = "🏘️ Home";
    assert!(
        format!("{name:?}").contains("\\u{fe0f}"),
        "Debug escapes U+FE0F and must not be used for policy log fields"
    );
    assert_eq!(name.to_string(), name);
    assert!(
        !name.contains("\\u{"),
        "Display must keep emoji presentation selectors intact"
    );
}

#[tokio::test]
async fn redirects_are_matched_against_the_active_policy() {
    let first = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let first_port = first.local_addr().unwrap().port();
    let blocked = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let blocked_port = blocked.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = first.accept().await.unwrap();
        let mut request = [0_u8; 1024];
        let _ = socket.read(&mut request).await;
        socket
            .write_all(
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://localhost:{blocked_port}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    });
    let profile = crate::profile::parse_str(
        "[Rule]\nDOMAIN,localhost,REJECT\nFINAL,DIRECT\n",
        &crate::profile::ParseOptions::default(),
    )
    .unwrap();
    let fetch_policy = crate::runtime::snapshot::active_remote_fetch_policy(
        Arc::new(crate::runtime::router::Router::from_profile(
            &profile,
            PathBuf::from("."),
        )),
        crate::runtime::group::PolicyEngine::new(
            crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
        ),
        crate::runtime::geoip::GeoDb::empty(),
    );
    let opts = RemoteCacheOptions {
        cache_dir: temp_dir("redirect-policy"),
        cache_writes: false,
        allow_stale_on_error: false,
        ..Default::default()
    };
    let url = format!("http://127.0.0.1:{first_port}/start");

    let error = load_text_with_policy(
        &url,
        Path::new("."),
        "test",
        "test",
        Duration::ZERO,
        &opts,
        &fetch_policy,
    )
    .await
    .unwrap_err();

    assert!(format!("{error:#}").contains("blocked by policy `REJECT`"));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), blocked.accept())
            .await
            .is_err()
    );
    server.await.unwrap();
}

#[tokio::test]
async fn active_policy_can_fetch_through_a_proxy_leaf() {
    let proxy = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let target_port = 54321;
    let proxy_server = tokio::spawn(async move {
        let (mut socket, _) = proxy.accept().await.unwrap();
        let mut handshake = Vec::new();
        loop {
            let mut chunk = [0_u8; 1024];
            let read = socket.read(&mut chunk).await.unwrap();
            assert_ne!(read, 0);
            handshake.extend_from_slice(&chunk[..read]);
            if handshake.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let handshake = String::from_utf8(handshake).unwrap();
        assert!(handshake.starts_with(&format!("CONNECT 127.0.0.1:{target_port} ")));
        socket
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();

        let mut request = Vec::new();
        loop {
            let mut chunk = [0_u8; 1024];
            let read = socket.read(&mut chunk).await.unwrap();
            assert_ne!(read, 0);
            request.extend_from_slice(&chunk[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        assert!(
            String::from_utf8(request)
                .unwrap()
                .starts_with("GET /provider ")
        );
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nvia-proxy",
            )
            .await
            .unwrap();
    });
    let profile = crate::profile::parse_str(
        &format!(
            "[Proxy]\nFetch Proxy = http, 127.0.0.1, {proxy_port}\n[Rule]\nFINAL,Fetch Proxy\n"
        ),
        &crate::profile::ParseOptions::default(),
    )
    .unwrap();
    let fetch_policy = crate::runtime::snapshot::active_remote_fetch_policy(
        Arc::new(crate::runtime::router::Router::from_profile(
            &profile,
            PathBuf::from("."),
        )),
        crate::runtime::group::PolicyEngine::new(
            crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
        ),
        crate::runtime::geoip::GeoDb::empty(),
    );
    let opts = RemoteCacheOptions {
        cache_dir: temp_dir("proxy-policy"),
        cache_writes: false,
        allow_stale_on_error: false,
        ..Default::default()
    };
    let url = format!("http://127.0.0.1:{target_port}/provider");

    let (text, _) = load_text_with_policy(
        &url,
        Path::new("."),
        "test",
        "test",
        Duration::ZERO,
        &opts,
        &fetch_policy,
    )
    .await
    .unwrap();

    assert_eq!(text, "via-proxy");
    proxy_server.await.unwrap();
}

#[tokio::test]
async fn policy_path_refresh_uses_its_current_active_group() {
    let proxy = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let unused_target = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let target_port = unused_target.local_addr().unwrap().port();
    drop(unused_target);
    let proxy_server = tokio::spawn(async move {
        let (mut socket, _) = proxy.accept().await.unwrap();
        let mut handshake = Vec::new();
        loop {
            let mut chunk = [0_u8; 1024];
            let read = socket.read(&mut chunk).await.unwrap();
            assert_ne!(read, 0);
            handshake.extend_from_slice(&chunk[..read]);
            if handshake.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        assert!(
            String::from_utf8(handshake)
                .unwrap()
                .starts_with(&format!("CONNECT 127.0.0.1:{target_port} "))
        );
        socket
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();

        let mut request = Vec::new();
        loop {
            let mut chunk = [0_u8; 1024];
            let read = socket.read(&mut chunk).await.unwrap();
            assert_ne!(read, 0);
            request.extend_from_slice(&chunk[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        assert!(
            String::from_utf8(request)
                .unwrap()
                .starts_with("GET /provider ")
        );
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\nvia-current-group",
            )
            .await
            .unwrap();
    });
    let url = format!("http://127.0.0.1:{target_port}/provider");
    let profile = crate::profile::parse_str(
        &format!(
            "[Proxy]\nFetch Proxy = http, 127.0.0.1, {proxy_port}\n\
             [Proxy Group]\nRemote = select, Fetch Proxy, policy-path={url}\n\
             [Rule]\nFINAL,Remote\n"
        ),
        &crate::profile::ParseOptions::default(),
    )
    .unwrap();
    let fetch_policy = crate::runtime::snapshot::active_remote_fetch_policy(
        Arc::new(crate::runtime::router::Router::from_profile(
            &profile,
            PathBuf::from("."),
        )),
        crate::runtime::group::PolicyEngine::new(
            crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
        ),
        crate::runtime::geoip::GeoDb::empty(),
    );
    let opts = RemoteCacheOptions {
        cache_dir: temp_dir("current-group-policy-path"),
        cache_writes: false,
        allow_stale_on_error: false,
        timeout: Duration::from_secs(2),
        ..Default::default()
    };

    let (text, _) = load_text_with_policy(
        &url,
        Path::new("."),
        "test",
        "policy-path",
        Duration::ZERO,
        &opts,
        &fetch_policy,
    )
    .await
    .unwrap();

    assert_eq!(text, "via-current-group");
    proxy_server.await.unwrap();
}

#[tokio::test]
async fn unreachable_proxy_policy_does_not_fall_back_to_direct() {
    let dead_proxy = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let proxy_port = dead_proxy.local_addr().unwrap().port();
    let target = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let target_port = target.local_addr().unwrap().port();
    drop(dead_proxy);
    let profile = crate::profile::parse_str(
        &format!("[Proxy]\nDead Proxy = http, 127.0.0.1, {proxy_port}\n[Rule]\nFINAL,Dead Proxy\n"),
        &crate::profile::ParseOptions::default(),
    )
    .unwrap();
    let fetch_policy = crate::runtime::snapshot::active_remote_fetch_policy(
        Arc::new(crate::runtime::router::Router::from_profile(
            &profile,
            PathBuf::from("."),
        )),
        crate::runtime::group::PolicyEngine::new(
            crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
        ),
        crate::runtime::geoip::GeoDb::empty(),
    );
    let opts = RemoteCacheOptions {
        cache_dir: temp_dir("no-direct-fallback"),
        cache_writes: false,
        allow_stale_on_error: false,
        timeout: Duration::from_secs(1),
        ..Default::default()
    };

    load_text_with_policy(
        &format!("http://127.0.0.1:{target_port}/provider"),
        Path::new("."),
        "test",
        "test",
        Duration::ZERO,
        &opts,
        &fetch_policy,
    )
    .await
    .unwrap_err();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn empty_provider_group_uses_direct_bootstrap() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0_u8; 1024];
        let _ = socket.read(&mut request).await;
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nbootstrap",
            )
            .await
            .unwrap();
    });
    let profile = crate::profile::parse_str(
        "[Proxy Group]\nRemote = select, policy-path=http://127.0.0.1:9/policies\n[Rule]\nFINAL,Remote\n",
        &crate::profile::ParseOptions::default(),
    )
    .unwrap();
    let fetch_policy = crate::runtime::snapshot::active_remote_fetch_policy(
        Arc::new(crate::runtime::router::Router::from_profile(
            &profile,
            PathBuf::from("."),
        )),
        crate::runtime::group::PolicyEngine::new(
            crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
        ),
        crate::runtime::geoip::GeoDb::empty(),
    );
    let opts = RemoteCacheOptions {
        cache_dir: temp_dir("empty-group-bootstrap"),
        cache_writes: false,
        allow_stale_on_error: false,
        ..Default::default()
    };

    let (text, _) = load_text_with_policy(
        &format!("http://127.0.0.1:{port}/provider"),
        Path::new("."),
        "test",
        "test",
        Duration::ZERO,
        &opts,
        &fetch_policy,
    )
    .await
    .unwrap();

    assert_eq!(text, "bootstrap");
    server.await.unwrap();
}

#[tokio::test]
async fn cold_start_bootstrap_dials_with_the_network_tfo_override() {
    for forced in [None, Some(true), Some(false)] {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = socket.read(&mut request).await;
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nbootstrap",
                )
                .await
                .unwrap();
        });
        let mut fetch_policy =
            RemoteFetchPolicy::bootstrap(crate::runtime::stats::RuntimeMetrics::new());
        fetch_policy.bootstrap_tfo_override = forced;
        let options = fetch_policy.bootstrap_dial_options(Duration::from_secs(3));
        assert_eq!(options.tfo_override, forced);
        assert!(options.ipv6 && options.read_etc_hosts);
        let opts = RemoteCacheOptions {
            cache_dir: temp_dir("bootstrap-tfo"),
            cache_writes: false,
            allow_stale_on_error: false,
            ..Default::default()
        };

        let (text, _) = load_text_with_policy(
            &format!("http://127.0.0.1:{port}/provider"),
            Path::new("."),
            "test",
            "test",
            Duration::ZERO,
            &opts,
            &fetch_policy,
        )
        .await
        .unwrap();

        assert_eq!(text, "bootstrap", "override {forced:?}");
        server.await.unwrap();
    }
}

#[tokio::test]
async fn gzip_body_is_decoded_and_bounded() {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(b"provider-data").unwrap();
    let compressed = encoder.finish().unwrap();

    assert_eq!(
        decode_response_body(compressed.clone(), Some("gzip"), 13, "test")
            .await
            .unwrap(),
        b"provider-data"
    );
    assert!(
        decode_response_body(compressed, Some("gzip"), 12, "test")
            .await
            .unwrap_err()
            .to_string()
            .contains("after decompression")
    );
}

#[tokio::test]
async fn network_failure_uses_bounded_stale_cache() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let url = format!("http://127.0.0.1:{port}/list");
    let cache_dir = temp_dir("stale");
    let cache_path = cache_file(&cache_dir, "test", &url);
    fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
    write_cache_atomic(&cache_path, b"stale-safe").unwrap();
    let opts = RemoteCacheOptions {
        cache_dir,
        force_refresh: true,
        timeout: Duration::from_millis(200),
        max_bytes: 32,
        ..Default::default()
    };

    let (text, path) = load_text(&url, Path::new("."), "test", Duration::ZERO, &opts)
        .await
        .unwrap();
    assert_eq!(text, "stale-safe");
    assert_eq!(path, cache_path);

    let strict = RemoteCacheOptions {
        allow_stale_on_error: false,
        ..opts
    };
    let error = load_text(&url, Path::new("."), "test", Duration::ZERO, &strict)
        .await
        .unwrap_err();
    assert!(!format!("{error:#}").contains("stale-safe"));
}

#[tokio::test]
async fn cache_only_reads_stale_data_without_connecting() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}/list");
    let cache_dir = temp_dir("cache-only");
    let cache_path = cache_file(&cache_dir, "test", &url);
    fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
    write_cache_atomic(&cache_path, b"cached-safe").unwrap();
    let opts = RemoteCacheOptions {
        cache_dir,
        cache_only: true,
        force_refresh: true,
        max_bytes: 32,
        ..Default::default()
    };

    let (text, path) = load_text(&url, Path::new("."), "test", Duration::ZERO, &opts)
        .await
        .unwrap();
    assert_eq!(text, "cached-safe");
    assert_eq!(path, cache_path);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );

    fs::remove_file(&cache_path).unwrap();
    let error = load_text(&url, Path::new("."), "test", Duration::ZERO, &opts)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("no usable cached remote resource"));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn preferred_stale_cache_returns_before_network_revalidation() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}/list");
    let cache_dir = temp_dir("prefer-stale");
    let cache_path = cache_file(&cache_dir, "test", &url);
    fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
    write_cache_atomic(&cache_path, b"stale-safe").unwrap();
    let opts = RemoteCacheOptions {
        cache_dir: cache_dir.clone(),
        prefer_stale_cache: true,
        max_bytes: 32,
        ..Default::default()
    };

    let (text, path) = load_text(&url, Path::new("."), "test", Duration::ZERO, &opts)
        .await
        .unwrap();
    assert_eq!(text, "stale-safe");
    assert_eq!(path, cache_path);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
    fs::remove_dir_all(cache_dir).unwrap();
}

#[tokio::test]
async fn no_store_fetch_does_not_create_or_replace_cache() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0_u8; 1024];
        let _ = socket.read(&mut request).await;
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\ncandidate",
            )
            .await
            .unwrap();
    });
    let url = format!("http://127.0.0.1:{port}/preview");
    let cache_dir = temp_dir("no-store");
    let opts = RemoteCacheOptions {
        cache_dir: cache_dir.clone(),
        cache_writes: false,
        ..Default::default()
    };

    let (text, cache_path) = load_text(&url, Path::new("."), "preview", Duration::ZERO, &opts)
        .await
        .unwrap();
    assert_eq!(text, "candidate");
    assert!(!cache_path.exists());
    assert!(!cache_dir.exists());
    server.await.unwrap();
}

#[test]
fn missing_cache_is_due_for_immediate_refresh() {
    let cache_dir = temp_dir("missing-refresh");
    assert_eq!(
        next_refresh_after(
            &cache_dir,
            "test",
            "https://example.test/list",
            Duration::from_secs(3600),
        ),
        Duration::ZERO
    );
}

#[tokio::test]
async fn oversized_remote_body_is_rejected_before_caching() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 1024];
        let _ = socket.read(&mut request).await;
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\nxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            )
            .await
            .unwrap();
    });
    let url = format!("http://127.0.0.1:{port}/large");
    let opts = RemoteCacheOptions {
        cache_dir: temp_dir("large"),
        max_bytes: 8,
        ..Default::default()
    };

    let error = load_text(&url, Path::new("."), "test", Duration::ZERO, &opts)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("response exceeds 8 bytes"));
    server.await.unwrap();
}

#[test]
fn cache_replacement_is_atomic_and_bounded() {
    let dir = temp_dir("atomic");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("cache.txt");
    fs::write(&path, "old").unwrap();
    write_cache_atomic(&path, b"new").unwrap();
    assert_eq!(read_bounded_text(&path, 3, true).unwrap(), "new");
    assert!(read_bounded_text(&path, 2, true).is_err());
}

#[test]
fn identical_remote_fetches_share_one_live_flight() {
    let key = RemoteFetchFlightKey {
        cache_path: PathBuf::from("/tmp/spike-example-cache"),
        resource_kind: "ruleset".into(),
        timeout: Duration::from_secs(1),
        user_agent: "spike-test".into(),
        max_bytes: 1024,
        cache_writes: true,
        redact_resource_urls: false,
        require_cache_writes: false,
        policy_engine: None,
        traffic_owner: None,
    };
    let first = remote_fetch_flight(&key);
    let second = remote_fetch_flight(&key);
    assert!(Arc::ptr_eq(&first, &second));

    let mut different = key.clone();
    different.max_bytes += 1;
    assert!(!Arc::ptr_eq(&first, &remote_fetch_flight(&different)));
    different = key.clone();
    different.traffic_owner = Some(1);
    assert!(!Arc::ptr_eq(&first, &remote_fetch_flight(&different)));
}

struct MacosLanCurlGuard;

impl Drop for MacosLanCurlGuard {
    fn drop(&mut self) {
        MACOS_LAN_CURL_TEST_HOOKS
            .with(|hooks| *hooks.borrow_mut() = MacosLanCurlTestHooks::default());
    }
}

fn enable_macos_lan_curl_test(program: Option<PathBuf>, fail_native: bool) -> MacosLanCurlGuard {
    MACOS_LAN_CURL_TEST_HOOKS.with(|hooks| {
        *hooks.borrow_mut() = MacosLanCurlTestHooks {
            treat_as_macos: true,
            fail_native,
            program,
        };
    });
    MacosLanCurlGuard
}

fn write_fake_curl(dir: &Path, body: &str, marker: &Path) -> PathBuf {
    let path = dir.join("fake-curl");
    let script = format!(
        r#"#!/bin/sh
printf invoked > '{marker}'
header=""
output=""
while [ "$#" -gt 0 ]; do
  case "$1" in
--dump-header) header=$2; shift 2 ;;
--output) output=$2; shift 2 ;;
*) shift ;;
  esac
done
[ -n "$header" ] && printf 'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len}\r\n\r\n' > "$header"
[ -n "$output" ] && printf '%s' '{body}' > "$output"
"#,
        marker = marker.display(),
        len = body.len(),
        body = body
    );
    fs::write(&path, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&path, permissions).unwrap();
    }
    path
}

#[test]
fn lan_curl_fallback_is_macos_direct_and_private_only() {
    let lan: IpAddr = "10.0.0.10".parse().unwrap();
    let public: IpAddr = "203.0.113.10".parse().unwrap();
    let metadata: IpAddr = "169.254.169.254".parse().unwrap();
    let cgnat: IpAddr = "100.64.1.2".parse().unwrap();

    assert!(is_macos_lan_fetch_address(lan));
    assert!(is_macos_lan_fetch_address("127.0.0.1".parse().unwrap()));
    assert!(is_macos_lan_fetch_address(cgnat));
    assert!(is_macos_lan_fetch_address("fd00::1".parse().unwrap()));
    assert!(!is_macos_lan_fetch_address(public));
    assert!(!is_macos_lan_fetch_address(metadata));

    assert!(macos_lan_curl_fallback_eligible(true, true, &[lan]));
    assert!(!macos_lan_curl_fallback_eligible(false, true, &[lan]));
    assert!(!macos_lan_curl_fallback_eligible(true, false, &[lan]));
    assert!(!macos_lan_curl_fallback_eligible(true, true, &[public]));
    assert!(!macos_lan_curl_fallback_eligible(true, true, &[metadata]));
    assert!(macos_lan_curl_fallback_eligible(true, true, &[cgnat]));
}

fn macos_lan_curl_fallback_eligible(
    is_macos: bool,
    uses_direct: bool,
    addresses: &[IpAddr],
) -> bool {
    is_macos && uses_direct && addresses.iter().copied().any(is_macos_lan_fetch_address)
}

#[test]
fn system_curl_args_disable_proxy_and_pin_lan_resolve() {
    let url = reqwest::Url::parse("https://provider.example.test/list?token=secret").unwrap();
    let opts = RemoteCacheOptions {
        user_agent: "spike-test".into(),
        timeout: Duration::from_millis(1500),
        max_bytes: 4096,
        ..Default::default()
    };
    let args = macos_system_curl_args(
        &url,
        &opts,
        &["10.0.0.10".parse().unwrap()],
        true,
        Path::new("/tmp/headers"),
        Path::new("/tmp/body"),
    );
    assert!(args.windows(2).any(|pair| pair == ["--noproxy", "*"]));
    assert!(
        args.windows(2)
            .any(|pair| pair[0] == "--proxy" && pair[1].is_empty())
    );
    assert!(
        args.windows(2)
            .any(|pair| { pair == ["--resolve", "provider.example.test:443:10.0.0.10"] })
    );
    assert!(args.windows(2).any(|pair| pair == ["--url", url.as_str()]));
    assert!(args.contains(&"--ipv4".to_string()));
    assert_eq!(args.first().map(String::as_str), Some("-q"));
    assert!(
        !args
            .iter()
            .any(|arg| arg.contains("token=secret") && arg != url.as_str())
    );
}

#[test]
fn curl_dump_headers_parse_last_http_block() {
    let (status, headers) = parse_curl_dump_headers(
        "HTTP/1.1 301 Moved\r\nLocation: /old\r\n\r\nHTTP/2 200\r\nContent-Type: text/plain\r\n\r\n",
    )
    .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(hyper::header::CONTENT_TYPE).unwrap(),
        "text/plain"
    );
    assert!(headers.get(hyper::header::LOCATION).is_none());
}

// The fake curl is a shell script.
#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn macos_lan_direct_fetch_retries_with_system_curl() {
    let dir = temp_dir("macos-curl-ok");
    fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("invoked");
    let fake = write_fake_curl(&dir, "via-curl", &marker);
    let _guard = enable_macos_lan_curl_test(Some(fake), true);
    let url = "http://127.0.0.1:9/list";
    let opts = RemoteCacheOptions {
        cache_dir: dir.join("cache"),
        cache_writes: false,
        allow_stale_on_error: false,
        timeout: Duration::from_secs(2),
        ..Default::default()
    };

    let (text, _) = load_text(url, Path::new("."), "test", Duration::ZERO, &opts)
        .await
        .unwrap();
    assert_eq!(text, "via-curl");
    assert_eq!(fs::read_to_string(&marker).unwrap(), "invoked");
}

#[tokio::test(flavor = "current_thread")]
async fn macos_lan_proxy_fetch_does_not_retry_with_system_curl() {
    let dir = temp_dir("macos-curl-no-bypass");
    fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("invoked");
    let fake = write_fake_curl(&dir, "via-curl", &marker);
    let _guard = enable_macos_lan_curl_test(Some(fake), true);
    let profile = crate::profile::parse_str(
        "[Proxy]\nDead Proxy = http, 127.0.0.1, 9\n[Rule]\nFINAL,Dead Proxy\n",
        &crate::profile::ParseOptions::default(),
    )
    .unwrap();
    let fetch_policy = crate::runtime::snapshot::active_remote_fetch_policy(
        Arc::new(crate::runtime::router::Router::from_profile(
            &profile,
            PathBuf::from("."),
        )),
        crate::runtime::group::PolicyEngine::new(
            crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
        ),
        crate::runtime::geoip::GeoDb::empty(),
    );
    let opts = RemoteCacheOptions {
        cache_dir: dir.join("cache"),
        cache_writes: false,
        allow_stale_on_error: false,
        timeout: Duration::from_secs(1),
        ..Default::default()
    };

    load_text_with_policy(
        "http://127.0.0.1:9/provider",
        Path::new("."),
        "test",
        "test",
        Duration::ZERO,
        &opts,
        &fetch_policy,
    )
    .await
    .unwrap_err();
    assert!(!marker.exists());
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_system_curl_fetches_loopback_http() {
    if !Path::new(MACOS_SYSTEM_CURL).is_file() {
        return;
    }
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0_u8; 1024];
        let _ = socket.read(&mut request).await;
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nfrom-curl",
            )
            .await
            .unwrap();
    });
    let url = reqwest::Url::parse(&format!("http://127.0.0.1:{port}/provider")).unwrap();
    let opts = RemoteCacheOptions {
        cache_dir: temp_dir("macos-real-curl"),
        cache_writes: false,
        timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let response = fetch_via_system_curl(
        &url,
        "http://127.0.0.1/REDACTED",
        "test",
        &opts,
        &["127.0.0.1".parse().unwrap()],
        false,
    )
    .await
    .unwrap();
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, b"from-curl");
    server.await.unwrap();
}
