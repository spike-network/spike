use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn start(
    log: &Arc<ConnectionLog>,
    host: &str,
    policy: &str,
    kind: &str,
) -> TrackedConnection {
    log.start(
        "127.0.0.1:1000".into(),
        host.into(),
        443,
        policy.into(),
        kind,
    )
    .await
}

#[tokio::test]
async fn system_wake_cancels_old_tcp_and_udp_but_preserves_new_connections() {
    let log = ConnectionLog::new(16);
    let mut tcp = start(&log, "example.test", "Proxy", "mtproto").await;
    let mut udp = start(&log, "example.test", "Proxy", "socks5-udp").await;
    let cutoff = log.sleep_connection_cutoff();
    let mut fresh = start(&log, "example.test", "Proxy", "mtproto").await;
    assert_eq!(log.cancel_before_system_wake(cutoff).await, 2);
    assert_eq!(log.cancel_before_system_wake(cutoff).await, 0);
    for connection in [&mut tcp, &mut udp] {
        let error = connection
            .run(std::future::pending::<Result<()>>())
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), CONNECTION_SYSTEM_WAKE_ERROR);
        assert!(connection.system_wake_requested());
    }
    assert!(!fresh.kill_requested());
    assert_eq!(fresh.run(async { Ok(42) }).await.unwrap(), 42);
    log.finish(tcp.id(), false, Some(CONNECTION_SYSTEM_WAKE_ERROR.into()))
        .await;
    let (_, recent) = log.snapshot_recent().await;
    assert_eq!(recent[0].end_reason.as_deref(), Some("system_wake"));
    assert!(recent[0].ok);
    assert!(recent[0].error.is_none());
    assert_eq!(log.metrics().await.failed_total, 0);
}

#[tokio::test]
async fn system_wake_drops_tcp_stream_promptly_without_network_response() {
    let log = ConnectionLog::new(16);
    let mut connection = start(&log, "example.test", "Proxy", "mtproto").await;
    let (mut peer, mut relay) = tokio::io::duplex(16);
    let (started, ready) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        connection
            .run(async move {
                relay.write_all(b"x").await?;
                let _ = started.send(());
                relay.read_u8().await?;
                Ok(())
            })
            .await
    });
    ready.await.unwrap();
    assert_eq!(peer.read_u8().await.unwrap(), b'x');
    log.cancel_before_system_wake(log.sleep_connection_cutoff())
        .await;
    tokio::time::timeout(Duration::from_secs(1), async {
        assert!(task.await.unwrap().is_err());
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn system_wake_preserves_direct_loopback_and_existing_cancellation_reason() {
    let log = ConnectionLog::new(16);
    let ipv4 = start(&log, "127.0.0.1", "DIRECT", "http").await;
    let ipv6 = start(&log, "::1", "DIRECT", "socks5").await;
    let group = start(&log, "localhost", "Local", "http").await;
    log.record_resolved_route(
        group.id(),
        ResolvedRouteIdentity {
            policy_chain: vec!["Local".into(), "DIRECT".into()],
            node: "DIRECT".into(),
        },
        "Local -> DIRECT".into(),
        None,
    )
    .await;
    let proxy_loopback = start(&log, "127.0.0.1", "Proxy", "http").await;
    let direct_remote = start(&log, "203.0.113.1", "DIRECT", "socks5").await;
    let manual = start(&log, "example.test", "Proxy", "http").await;
    log.kill(manual.id()).await;
    assert_eq!(
        log.cancel_before_system_wake(log.sleep_connection_cutoff())
            .await,
        2
    );
    for local in [ipv4, ipv6, group] {
        assert!(!local.kill_requested());
    }
    assert!(proxy_loopback.system_wake_requested());
    assert!(direct_remote.system_wake_requested());
    assert!(!manual.system_wake_requested());
    assert!(manual.kill_requested());
}

#[tokio::test]
async fn system_wake_cutoff_also_covers_late_connection_admission() {
    let log = ConnectionLog::new(16);
    // Simulate cleanup publishing a cutoff before a reserved ID is inserted.
    log.cancel_before_system_wake(2).await;
    let late = start(&log, "example.test", "Proxy", "mtproto").await;
    let fresh = start(&log, "example.test", "Proxy", "mtproto").await;
    assert_eq!(late.id(), 1);
    assert!(late.system_wake_requested());
    assert!(!fresh.kill_requested());
    log.cancel_before_system_wake(1).await;
    assert!(!fresh.kill_requested());
}
