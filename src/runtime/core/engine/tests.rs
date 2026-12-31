use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn active_capture_ipv6_uses_the_resolved_capture_family_with_dual_stack_admission() {
    assert_eq!(active_capture_ipv6(None, None), None);
    for (mode, enabled) in [("off", false), ("always", true)] {
        let profile = crate::profile::parse_str(
            &format!("[General]\nipv6-vif={mode}\n[Rule]\nFINAL,DIRECT\n"),
            &Default::default(),
        )
        .unwrap();
        let gateway = crate::runtime::GatewayPlan::compile(
            &profile,
            &GatewayConfig {
                interfaces: vec!["mock-lan".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            gateway
                .client_cidrs
                .iter()
                .any(|prefix| prefix.contains(':'))
        );
        assert_eq!(gateway.capture_ipv6_enabled, None);
        let tun = TunDeviceConfig::default()
            .resolve_profile_ipv6(&profile)
            .unwrap();
        let tproxy = compile_runtime_tproxy_plan(
            &profile,
            Path::new("mock.conf"),
            TproxyConfig::default(),
            &gateway,
            1000,
        )
        .unwrap();
        assert_eq!(active_capture_ipv6(Some(&tun), None), Some(enabled));
        assert_eq!(active_capture_ipv6(None, Some(&tproxy)), Some(enabled));
    }
}

#[test]
fn tun_stopped_error_keeps_the_driver_cause_and_says_how_to_recover() {
    let error = tun_stopped_error(Some(anyhow::anyhow!("write Linux TUN packet")));
    assert_eq!(
        format!("{error:#}"),
        "virtual network interface stopped accepting packets; restart Spike to recover: \
         write Linux TUN packet"
    );
    assert_eq!(
        tun_stopped_error(None).to_string(),
        "virtual network interface stopped accepting packets; restart Spike to recover"
    );
}

#[tokio::test]
async fn tun_loopback_test_address_relays_to_loopback_for_this_device_only() {
    use crate::runtime::capture::gateway::GatewayClientScope;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    assert!(is_tun_loopback_test_target(
        "198.18.0.201:5201".parse().unwrap()
    ));
    assert!(is_tun_loopback_test_target(
        "[::ffff:198.18.0.201]:5201".parse().unwrap()
    ));
    assert!(!is_tun_loopback_test_target(
        "198.18.0.2:5201".parse().unwrap()
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:19461")
        .await
        .unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 4];
        stream.read_exact(&mut request).await.unwrap();
        stream.write_all(b"pong").await.unwrap();
        request
    });
    let destination: SocketAddr = "198.18.0.201:19461".parse().unwrap();
    let (mut client, tunnel) = tokio::io::duplex(1024);
    let relay = tokio::spawn(relay_tun_loopback_test(
        tunnel,
        "198.18.0.1:50000".parse().unwrap(),
        destination,
        GatewayClientScope::Local,
        Duration::from_secs(30),
    ));
    client.write_all(b"ping").await.unwrap();
    let mut response = [0; 4];
    client.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"pong");
    assert_eq!(&server.await.unwrap(), b"ping");
    drop(client);
    relay.await.unwrap().unwrap();

    let (_client, tunnel) = tokio::io::duplex(1024);
    let error = relay_tun_loopback_test(
        tunnel,
        "192.0.2.10:50000".parse().unwrap(),
        destination,
        GatewayClientScope::Forwarded,
        Duration::from_secs(30),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "TUN loopback test address 198.18.0.201:19461 only accepts connections from this \
         device, not 192.0.2.10:50000"
    );
}

#[test]
fn sniffed_transparent_requests_drive_protocol_and_extended_rules() {
    use crate::runtime::http_inspect::InspectHint;
    let profile = crate::profile::parse_str(
        "[Rule]\n\
         DOMAIN,tls.example.test,SNI,extended-matching\n\
         URL-REGEX,^http://web\\.example\\.test/upload,URL,extended-matching\n\
         PROTOCOL,HTTPS,SECURE\n\
         PROTOCOL,TCP,RAW\n\
         FINAL,DIRECT\n",
        &crate::profile::ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let router =
        crate::runtime::router::Router::from_profile(&profile, std::path::PathBuf::from("."));
    let meta = |port| crate::runtime::router::RequestMeta {
        host: "192.0.2.10".into(),
        port,
        ..Default::default()
    };

    let mut tls = meta(443);
    let hint = InspectHint::Tls {
        sni: Some("tls.example.test".into()),
        prefix: Vec::new(),
    };
    assert_eq!(apply_sniffed_request(&mut tls, Some(&hint)), None);
    assert_eq!(tls.protocol.as_deref(), Some("HTTPS"));
    assert_eq!(router.match_policy(&tls), "SNI");
    tls.tls_sni = Some("other.example.test".into());
    assert_eq!(router.match_policy(&tls), "SECURE");

    let mut http = meta(80);
    let hint = InspectHint::Http {
        host: Some("web.example.test".into()),
        prefix: b"POST /upload HTTP/1.1\r\nHost: web.example.test\r\n\r\n".to_vec(),
    };
    assert_eq!(
        apply_sniffed_request(&mut http, Some(&hint)),
        Some(("POST".into(), "http://web.example.test/upload".into()))
    );
    assert_eq!(http.protocol.as_deref(), Some("HTTP"));
    assert_eq!(router.match_policy(&http), "URL");

    let mut raw = meta(8443);
    assert_eq!(apply_sniffed_request(&mut raw, None), None);
    assert_eq!(raw.protocol.as_deref(), Some("TCP"));
    assert_eq!(router.match_policy(&raw), "RAW");
}

#[test]
fn dashboard_plan_requires_assets_when_enabled() {
    let error = dashboard_assets_for_plan(Some(6170), true, None).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("no application dashboard assets were provided")
    );
    assert!(
        dashboard_assets_for_plan(Some(6170), false, None)
            .unwrap()
            .is_none()
    );
    assert!(
        dashboard_assets_for_plan(None, true, None)
            .unwrap()
            .is_none()
    );
}

#[test]
fn rollback_lock_recovers_poisoned_manager_state() {
    let manager = Arc::new(StdMutex::new(0usize));
    let poison_target = Arc::clone(&manager);
    assert!(
        std::thread::spawn(move || {
            let _guard = poison_target.lock().unwrap();
            panic!("poison rollback test mutex");
        })
        .join()
        .is_err()
    );

    *lock_for_rollback(&manager, "test") += 1;
    assert_eq!(*lock_for_rollback(&manager, "test"), 1);
}

struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[test]
fn profile_watcher_ignores_rewrites_with_identical_content() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("Active.conf");
    let list = dir.path().join("local.list");
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let mut contents = WatchedContents::default();
    assert!(contents.observe([profile.as_path()]));

    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    assert!(!contents.observe([profile.as_path()]));
    std::fs::write(&profile, "[Rule]\nFINAL,REJECT\n").unwrap();
    assert!(contents.observe([profile.as_path()]));

    // A file seen for the first time, then rewritten unchanged.
    std::fs::write(&list, "DOMAIN,a.example.test\n").unwrap();
    assert!(contents.observe([list.as_path(), profile.as_path()]));
    std::fs::write(&list, "DOMAIN,a.example.test\n").unwrap();
    assert!(!contents.observe([list.as_path(), profile.as_path()]));
    // Removing and recreating a file are both changes.
    std::fs::remove_file(&list).unwrap();
    assert!(contents.observe([list.as_path()]));
    std::fs::write(&list, "DOMAIN,a.example.test\n").unwrap();
    assert!(contents.observe([list.as_path()]));
}

#[cfg(unix)]
#[test]
fn profile_watcher_follows_symlink_target_and_retargets() {
    use notify::{RecommendedWatcher, RecursiveMode, Watcher};
    use std::os::unix::fs::symlink;

    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().canonicalize().unwrap();
    let entry_directory = root.join("entry");
    let first_directory = root.join("first");
    let second_directory = root.join("second");
    for directory in [&entry_directory, &first_directory, &second_directory] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let first_target = first_directory.join("profile.data");
    let second_target = second_directory.join("profile.data");
    std::fs::write(&first_target, "[Rule]\nFINAL,DIRECT\n").unwrap();
    std::fs::write(&second_target, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let entry = entry_directory.join("active.conf");
    symlink(&first_target, &entry).unwrap();

    let mut paths = ProfileWatchPaths::resolve(&entry).unwrap();
    assert_eq!(paths.entry, entry);
    assert_eq!(paths.target, first_target);
    assert!(paths.directories.contains(&entry_directory));
    assert!(paths.directories.contains(&first_directory));
    assert!(paths.is_relevant_path(&first_target));

    let (sender, receiver) = std::sync::mpsc::channel();
    let mut watcher = RecommendedWatcher::new(
        move |event| {
            let _ = sender.send(event);
        },
        notify::Config::default(),
    )
    .unwrap();
    for directory in &paths.directories {
        watcher
            .watch(directory, RecursiveMode::NonRecursive)
            .unwrap();
    }

    std::fs::write(&first_target, "[Rule]\nFINAL,REJECT\n").unwrap();
    wait_for_watch_event(&receiver, &first_target);

    std::fs::remove_file(&entry).unwrap();
    symlink(&second_target, &entry).unwrap();
    assert!(update_profile_watch_paths(&mut watcher, &mut paths).unwrap());
    assert_eq!(paths.target, second_target);
    assert!(paths.directories.contains(&entry_directory));
    assert!(paths.directories.contains(&second_directory));
    assert!(!paths.directories.contains(&first_directory));
    while receiver.try_recv().is_ok() {}

    std::fs::write(&second_target, "[Rule]\nFINAL,REJECT-DROP\n").unwrap();
    wait_for_watch_event(&receiver, &second_target);
}

#[cfg(unix)]
fn wait_for_watch_event(
    receiver: &std::sync::mpsc::Receiver<notify::Result<notify::Event>>,
    expected_path: &Path,
) {
    loop {
        let event = receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("profile watcher did not report the target change")
            .expect("profile watcher reported an error");
        if event.paths.iter().any(|path| path == expected_path) {
            return;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn drain_waits_for_connections_that_finish_before_deadline() {
    let mut tasks = JoinSet::new();
    tasks.spawn(async {});
    tasks.spawn(async {
        tokio::time::sleep(Duration::from_millis(10)).await;
    });

    let stats = drain_connection_tasks(&mut tasks, Duration::from_secs(1), std::future::pending())
        .await
        .unwrap();

    assert_eq!(
        stats,
        DrainStats {
            drained: 2,
            aborted: 0,
            forced_by: None,
        }
    );
    assert!(tasks.is_empty());
}

#[tokio::test(start_paused = true)]
async fn shutdown_cancels_idle_connections_without_waiting_for_the_deadline() {
    let conn_log = ConnectionLog::new(16);
    let mut idle = conn_log
        .start(
            "127.0.0.1:1000".into(),
            "idle.example".into(),
            443,
            "DIRECT".into(),
            "connect",
        )
        .await;
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let _ = idle.run(std::future::pending::<Result<()>>()).await;
    });
    // Quiet for exactly the shutdown threshold: idle, not recently active.
    tokio::time::advance(SHUTDOWN_IDLE_THRESHOLD).await;

    let stats = shutdown_connections(
        &mut tasks,
        &conn_log,
        ShutdownSignal::Sigterm.as_str(),
        Duration::from_secs(30),
        std::future::pending(),
    )
    .await
    .unwrap();

    // Aborted at the deadline it would count as aborted, not drained.
    assert_eq!(
        stats,
        DrainStats {
            drained: 1,
            aborted: 0,
            forced_by: None,
        }
    );
    assert!(tasks.is_empty());
}

#[tokio::test(start_paused = true)]
async fn shutdown_lets_recently_active_connections_run_until_the_deadline() {
    let conn_log = ConnectionLog::new(16);
    let mut active = conn_log
        .start(
            "127.0.0.1:1001".into(),
            "active.example".into(),
            443,
            "DIRECT".into(),
            "connect",
        )
        .await;
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let _ = active.run(std::future::pending::<Result<()>>()).await;
    });

    let stats = shutdown_connections(
        &mut tasks,
        &conn_log,
        ShutdownSignal::Sigterm.as_str(),
        Duration::from_secs(30),
        std::future::pending(),
    )
    .await
    .unwrap();

    assert_eq!(
        stats,
        DrainStats {
            drained: 0,
            aborted: 1,
            forced_by: None,
        }
    );
    assert!(tasks.is_empty());
}

#[tokio::test]
async fn drain_aborts_connections_left_at_deadline() {
    let mut tasks = JoinSet::new();
    let dropped = Arc::new(AtomicBool::new(false));
    let task_dropped = Arc::clone(&dropped);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    tasks.spawn(async move {
        let _drop_flag = DropFlag(task_dropped);
        let _ = started_tx.send(());
        std::future::pending::<()>().await;
    });
    started_rx.await.unwrap();

    let stats = drain_connection_tasks(
        &mut tasks,
        Duration::from_millis(10),
        std::future::pending(),
    )
    .await
    .unwrap();

    assert_eq!(
        stats,
        DrainStats {
            drained: 0,
            aborted: 1,
            forced_by: None,
        }
    );
    assert!(tasks.is_empty());
    assert!(dropped.load(Ordering::SeqCst));
}

#[tokio::test]
async fn second_signal_aborts_connections_before_deadline() {
    let mut tasks = JoinSet::new();
    tasks.spawn(std::future::pending::<()>());
    let (force_tx, force_rx) = tokio::sync::oneshot::channel();
    force_tx.send(()).unwrap();

    let stats = drain_connection_tasks(&mut tasks, Duration::from_secs(30), async move {
        force_rx.await.unwrap();
        Ok(ShutdownSignal::Sigint)
    })
    .await
    .unwrap();

    assert_eq!(
        stats,
        DrainStats {
            drained: 0,
            aborted: 1,
            forced_by: Some(ShutdownSignal::Sigint),
        }
    );
    assert!(tasks.is_empty());
}

#[tokio::test]
async fn embedded_runtime_uses_host_shutdown_requests() {
    let control = RuntimeControl::new();
    let mut source = ShutdownSource::Embedded(control.clone());
    control.shutdown();

    assert_eq!(source.recv().await.unwrap(), ShutdownSignal::Requested);

    let pending_force = tokio::time::timeout(Duration::from_millis(10), source.recv_force());
    assert!(pending_force.await.is_err());
    control.force_shutdown();
    assert_eq!(
        source.recv_force().await.unwrap(),
        ShutdownSignal::Requested
    );
}

#[tokio::test]
async fn force_shutdown_also_starts_embedded_shutdown() {
    let control = RuntimeControl::new();
    let mut source = ShutdownSource::Embedded(control.clone());
    control.force_shutdown();

    assert_eq!(source.recv().await.unwrap(), ShutdownSignal::Requested);
    assert_eq!(
        source.recv_force().await.unwrap(),
        ShutdownSignal::Requested
    );
}

#[tokio::test]
async fn embedded_runtime_reports_startup_failure_to_host() {
    let control = RuntimeControl::new();
    let waiting = {
        let control = control.clone();
        tokio::spawn(async move { control.wait_until_ready().await })
    };
    control.mark_stopped(Some("fixture failure".into()));

    let error = match waiting.await.unwrap() {
        Ok(_) => panic!("runtime unexpectedly became ready"),
        Err(error) => error,
    };
    assert_eq!(error.to_string(), "engine failed to start: fixture failure");
    assert!(control.control_plane().is_none());
}

#[tokio::test]
async fn stopped_engine_reports_readiness_without_implementation_terms() {
    let control = RuntimeControl::new();
    control.mark_stopped(None);
    let error = match control.wait_until_ready().await {
        Ok(_) => panic!("stopped engine unexpectedly became ready"),
        Err(error) => error,
    };
    assert_eq!(error.to_string(), "engine stopped before becoming ready");
}

#[tokio::test]
async fn host_shutdown_cancels_embedded_startup_before_readiness() {
    let control = RuntimeControl::new();
    let shutdown = control.clone();
    tokio::spawn(async move {
        tokio::task::yield_now().await;
        shutdown.shutdown();
    });

    let result = tokio::time::timeout(
        Duration::from_secs(1),
        supervise_embedded_startup(&control, std::future::pending()),
    )
    .await
    .expect("startup cancellation timed out");

    assert!(result.is_ok());
}
