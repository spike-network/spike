use super::*;
use crate::runtime::outbound::snell::v6::{CMD_CONNECT_V2, REPLY_TUNNEL, REQUEST_VERSION};
use spike_snell::test_support::{RawReader, RawWriter, serve_reuse_session};
use std::result::Result;
use tokio::io::AsyncWriteExt;

const PSK: &str = "snell-rc-test-psk";

async fn complete_logical(
    conn: &mut AnyStream,
    payload: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    conn.write_all(payload).await?;
    let mut got = vec![0u8; payload.len()];
    conn.read_exact(&mut got).await?;
    assert_eq!(got, payload);
    conn.shutdown().await?;
    let mut tail = Vec::new();
    let _ = conn.read_to_end(&mut tail).await;
    Ok(())
}

#[tokio::test]
async fn reuse_writes_survive_transport_backpressure() {
    for (mode, scope) in [
        (Mode::Default, "backpressure-default"),
        (Mode::Unshaped, "backpressure-unshaped"),
        (Mode::UnsafeRaw, "backpressure-raw"),
    ] {
        let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
        let (a, b) = tokio::io::duplex(16);
        let server = tokio::spawn(async move {
            spike_snell::test_support::collect_backpressured_write(
                AnyStream::new(b),
                PSK.as_bytes(),
                mode,
            )
            .await
        });
        let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        let mut conn = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client,
            scope,
            "snell-v6.example.test",
            4400,
            crate::runtime::outbound::snell::v6::reuse::V6Target {
                host: "example.test",
                port: 443,
                deadline: std::time::Duration::from_secs(5),
            },
            |_| None,
            || async { Ok(AnyStream::new(a)) },
        )
        .await
        .unwrap();

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            conn.write_all(&payload).await.unwrap();
            conn.shutdown().await.unwrap();
        })
        .await
        .unwrap_or_else(|_| panic!("backpressured reuse write timed out in {mode:?}"));

        let got = server.await.unwrap().unwrap();
        assert_eq!(
            got, payload,
            "backpressured reuse write mismatch in {mode:?}"
        );
        crate::runtime::outbound::snell::v6::reuse::clear_scope(scope);
    }
}

#[tokio::test]
async fn reuse_reuses_one_tcp_for_two_logical_connections() {
    let mode = Mode::Default;
    let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
    let (a, b) = tokio::io::duplex(1 << 20);
    let server = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(b), PSK.as_bytes(), mode, 2)
            .await
            .unwrap()
    });
    let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client.clone(),
        "test-scope",
        "snell-v6.example.test",
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "example.test",
            port: 443,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async { Ok(AnyStream::new(a)) },
    )
    .await
    .unwrap();
    let payload: Vec<u8> = (0..512).map(|i| (i % 251) as u8).collect();
    complete_logical(&mut conn1, &payload).await.unwrap();
    drop(conn1);

    let mut conn2 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client,
        "test-scope",
        "snell-v6.example.test",
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "other.example.test",
            port: 80,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async { panic!("pool hit must not rebuild the physical transport") },
    )
    .await
    .unwrap();
    complete_logical(&mut conn2, &payload).await.unwrap();

    let connections = tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .expect("server timeout")
        .unwrap();
    assert!(
        connections >= 2,
        "expected >= 2 logical connections on one TCP, got {connections}"
    );
    crate::runtime::outbound::snell::v6::reuse::clear_scope("test-scope");
}

#[tokio::test]
async fn reuse_pool_hit_skips_transport_factory() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mode = Mode::Default;
    let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
    let (a, b) = tokio::io::duplex(1 << 20);
    let server = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(b), PSK.as_bytes(), mode, 2)
            .await
            .unwrap()
    });
    let builds = std::sync::Arc::new(AtomicUsize::new(0));
    let payload: Vec<u8> = (0..128).map(|i| (i % 251) as u8).collect();

    let first_builds = std::sync::Arc::clone(&builds);
    let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client.clone(),
        "factory-scope",
        "snell-v6.example.test",
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "alpha.example.test",
            port: 443,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async move {
            first_builds.fetch_add(1, Ordering::SeqCst);
            Ok(AnyStream::new(a))
        },
    )
    .await
    .unwrap();
    complete_logical(&mut conn1, &payload).await.unwrap();
    drop(conn1);

    let second_builds = std::sync::Arc::clone(&builds);
    let mut conn2 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client,
        "factory-scope",
        "snell-v6.example.test",
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "beta.example.test",
            port: 80,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async move {
            second_builds.fetch_add(1, Ordering::SeqCst);
            panic!("pool hit must not rebuild the physical transport");
        },
    )
    .await
    .unwrap();
    complete_logical(&mut conn2, &payload).await.unwrap();
    drop(conn2);

    assert_eq!(
        builds.load(Ordering::SeqCst),
        1,
        "pool hit must not invoke the transport factory"
    );
    let connections = tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .expect("server timeout")
        .unwrap();
    assert_eq!(connections, 2);
    crate::runtime::outbound::snell::v6::reuse::clear_scope("factory-scope");
}

#[tokio::test]
async fn reuse_clear_scope_matches_prefix() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mode = Mode::Default;
    let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
    let (a, b) = tokio::io::duplex(1 << 20);
    let first_server = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(b), PSK.as_bytes(), mode, 1)
            .await
            .unwrap()
    });
    let builds = std::sync::Arc::new(AtomicUsize::new(0));
    let payload: Vec<u8> = (0..64).map(|i| (i % 251) as u8).collect();

    let first_builds = std::sync::Arc::clone(&builds);
    let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client.clone(),
        "engine-prefix:Proxy:Relay::HopA",
        "snell-v6.example.test",
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "alpha.example.test",
            port: 443,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async move {
            first_builds.fetch_add(1, Ordering::SeqCst);
            Ok(AnyStream::new(a))
        },
    )
    .await
    .unwrap();
    complete_logical(&mut conn1, &payload).await.unwrap();
    drop(conn1);

    // Selection/route changes clear with the engine prefix only; the
    // pooled session under the full scope must be dropped.
    crate::runtime::outbound::snell::v6::reuse::clear_scope("engine-prefix:");
    let _ = first_server.await.unwrap();

    let (a2, b2) = tokio::io::duplex(1 << 20);
    let second_server = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(b2), PSK.as_bytes(), mode, 1)
            .await
            .unwrap()
    });
    let second_builds = std::sync::Arc::clone(&builds);
    let mut conn2 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client,
        "engine-prefix:Proxy:Relay::HopA",
        "snell-v6.example.test",
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "beta.example.test",
            port: 80,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async move {
            second_builds.fetch_add(1, Ordering::SeqCst);
            Ok(AnyStream::new(a2))
        },
    )
    .await
    .unwrap();
    complete_logical(&mut conn2, &payload).await.unwrap();
    drop(conn2);

    assert_eq!(
        builds.load(Ordering::SeqCst),
        2,
        "prefix clear must drop the pooled session and force a rebuild"
    );
    assert_eq!(second_server.await.unwrap(), 1);
    crate::runtime::outbound::snell::v6::reuse::clear_scope("engine-prefix:");
}

#[tokio::test]
async fn reuse_stale_session_rebuilds_transport_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mode = Mode::Default;
    let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
    let (a, b) = tokio::io::duplex(1 << 20);
    let first_server = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(b), PSK.as_bytes(), mode, 1)
            .await
            .unwrap()
    });
    let builds = std::sync::Arc::new(AtomicUsize::new(0));
    let payload: Vec<u8> = (0..64).map(|i| (i % 251) as u8).collect();

    let first_builds = std::sync::Arc::clone(&builds);
    let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client.clone(),
        "stale-scope",
        "snell-v6.example.test",
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "first.example.test",
            port: 443,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async move {
            first_builds.fetch_add(1, Ordering::SeqCst);
            Ok(AnyStream::new(a))
        },
    )
    .await
    .unwrap();
    complete_logical(&mut conn1, &payload).await.unwrap();
    drop(conn1);
    assert_eq!(first_server.await.unwrap(), 1);

    let (a2, b2) = tokio::io::duplex(1 << 20);
    let second_server = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(b2), PSK.as_bytes(), mode, 1)
            .await
            .unwrap()
    });
    let second_builds = std::sync::Arc::clone(&builds);
    let mut conn2 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client,
        "stale-scope",
        "snell-v6.example.test",
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "second.example.test",
            port: 80,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async move {
            second_builds.fetch_add(1, Ordering::SeqCst);
            Ok(AnyStream::new(a2))
        },
    )
    .await
    .unwrap();
    complete_logical(&mut conn2, &payload).await.unwrap();
    drop(conn2);

    assert_eq!(
        builds.load(Ordering::SeqCst),
        2,
        "stale pooled session must rebuild the physical transport once"
    );
    assert_eq!(second_server.await.unwrap(), 1);
    crate::runtime::outbound::snell::v6::reuse::clear_scope("stale-scope");
}

/// Serve one raw-mode logical connection, then keep the stream open and
/// swallow every later record without replying.
async fn serve_one_raw_then_stall(stream: AnyStream) {
    let (read, write) = tokio::io::split(stream);
    let mut reader = RawReader::new(read);
    let mut writer = RawWriter::new(write);
    let request = reader.read_record().await.unwrap().unwrap();
    assert_eq!(request[0], REQUEST_VERSION);
    assert_eq!(request[1], CMD_CONNECT_V2);
    writer.write_bytes(&[REPLY_TUNNEL]).await.unwrap();
    loop {
        match reader.read_record().await.unwrap() {
            Some(record) if record.is_empty() => break,
            Some(record) => writer.write_bytes(&record).await.unwrap(),
            None => return,
        }
    }
    writer.write_zero_chunk().await.unwrap();
    loop {
        match reader.read_record().await {
            Ok(Some(_)) => {}
            _ => return,
        }
    }
}

/// Serve two raw-mode logical connections, holding only the second
/// CONNECT reply until `second_reply` resolves while keeping the pooled
/// transport healthy.
async fn serve_two_raw_with_delayed_second_reply(
    stream: AnyStream,
    second_reply: impl std::future::Future<Output = ()>,
) {
    let mut second_reply = std::pin::pin!(second_reply);
    let (read, write) = tokio::io::split(stream);
    let mut reader = RawReader::new(read);
    let mut writer = RawWriter::new(write);
    for connection in 0..2 {
        let request = reader.read_record().await.unwrap().unwrap();
        assert_eq!(request[0], REQUEST_VERSION);
        assert_eq!(request[1], CMD_CONNECT_V2);
        if connection == 1 {
            second_reply.as_mut().await;
        }
        writer.write_bytes(&[REPLY_TUNNEL]).await.unwrap();
        loop {
            match reader.read_record().await.unwrap() {
                Some(record) if record.is_empty() => break,
                Some(record) => writer.write_bytes(&record).await.unwrap(),
                None => return,
            }
        }
        writer.write_zero_chunk().await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn reuse_healthy_delayed_reply_within_pool_timeout_stays_reused() {
    let mode = Mode::UnsafeRaw;
    let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
    let scope = "healthy-delayed-reuse-scope";
    let (a, b) = tokio::io::duplex(1 << 20);
    // The first logical connection takes no time on the paused clock, so the
    // second reply comes half way through the pooled open timeout.
    let server = tokio::spawn(serve_two_raw_with_delayed_second_reply(
        AnyStream::new(b),
        tokio::time::sleep(std::time::Duration::from_millis(500)),
    ));
    let payload: Vec<u8> = (0..64).map(|i| (i % 251) as u8).collect();
    let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client.clone(),
        scope,
        "snell-v6.example.test",
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "first.example.test",
            port: 443,
            deadline: std::time::Duration::from_secs(10),
        },
        |_| None,
        || async { Ok(AnyStream::new(a)) },
    )
    .await
    .unwrap();
    complete_logical(&mut conn1, &payload).await.unwrap();
    drop(conn1);

    let mut conn2 = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client,
            scope,
            "snell-v6.example.test",
            4400,
            crate::runtime::outbound::snell::v6::reuse::V6Target {
                host: "second.example.test",
                port: 443,
                deadline: std::time::Duration::from_secs(10),
            },
            |_| None,
            || async { panic!("healthy delayed pooled session must not rebuild transport") },
        ),
    )
    .await
    .expect("healthy delayed pooled open exceeded its deadline")
    .unwrap();
    complete_logical(&mut conn2, &payload).await.unwrap();
    drop(conn2);

    server.await.unwrap();
    crate::runtime::outbound::snell::v6::reuse::clear_scope(scope);
}

#[tokio::test]
async fn reuse_unresponsive_session_uses_short_pool_timeout_and_rebuilds() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mode = Mode::UnsafeRaw;
    let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
    let (a, b) = tokio::io::duplex(1 << 20);
    let stalled_server = tokio::spawn(serve_one_raw_then_stall(AnyStream::new(b)));
    let builds = std::sync::Arc::new(AtomicUsize::new(0));
    let payload: Vec<u8> = (0..64).map(|i| (i % 251) as u8).collect();

    let first_builds = std::sync::Arc::clone(&builds);
    let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client.clone(),
        "stall-scope",
        "snell-v6.example.test",
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "first.example.test",
            port: 443,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async move {
            first_builds.fetch_add(1, Ordering::SeqCst);
            Ok(AnyStream::new(a))
        },
    )
    .await
    .unwrap();
    complete_logical(&mut conn1, &payload).await.unwrap();
    drop(conn1);

    let (a2, b2) = tokio::io::duplex(1 << 20);
    let second_server = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(b2), PSK.as_bytes(), mode, 1)
            .await
            .unwrap()
    });
    let second_builds = std::sync::Arc::clone(&builds);
    let mut conn2 = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client,
            "stall-scope",
            "snell-v6.example.test",
            4400,
            crate::runtime::outbound::snell::v6::reuse::V6Target {
                host: "second.example.test",
                port: 80,
                deadline: std::time::Duration::from_secs(10),
            },
            |_| None,
            || async move {
                second_builds.fetch_add(1, Ordering::SeqCst);
                Ok(AnyStream::new(a2))
            },
        ),
    )
    .await
    .expect("dial must not hang on an unresponsive pooled session")
    .unwrap();
    complete_logical(&mut conn2, &payload).await.unwrap();
    drop(conn2);

    assert_eq!(
        builds.load(Ordering::SeqCst),
        2,
        "unresponsive pooled session must rebuild the physical transport once"
    );
    assert_eq!(second_server.await.unwrap(), 1);
    stalled_server.abort();
    crate::runtime::outbound::snell::v6::reuse::clear_scope("stall-scope");
}

#[tokio::test]
async fn reuse_failure_clears_other_ready_sessions_for_same_key() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mode = Mode::UnsafeRaw;
    let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
    let scope = "multi-stall-scope";
    let server_name = "snell-v6.example.test";
    crate::runtime::outbound::snell::v6::reuse::clear_scope(scope);
    let (a1, b1) = tokio::io::duplex(1 << 20);
    let (a2, b2) = tokio::io::duplex(1 << 20);
    let (a3, b3) = tokio::io::duplex(1 << 20);
    let stalled_servers = [
        tokio::spawn(serve_one_raw_then_stall(AnyStream::new(b1))),
        tokio::spawn(serve_one_raw_then_stall(AnyStream::new(b2))),
        tokio::spawn(serve_one_raw_then_stall(AnyStream::new(b3))),
    ];
    let builds = std::sync::Arc::new(AtomicUsize::new(0));
    let build1 = std::sync::Arc::clone(&builds);
    let build2 = std::sync::Arc::clone(&builds);
    let build3 = std::sync::Arc::clone(&builds);
    let dial1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client.clone(),
        scope,
        server_name,
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "first.example.test",
            port: 443,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async move {
            build1.fetch_add(1, Ordering::SeqCst);
            Ok(AnyStream::new(a1))
        },
    );
    let dial2 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client.clone(),
        scope,
        server_name,
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "second.example.test",
            port: 443,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async move {
            build2.fetch_add(1, Ordering::SeqCst);
            Ok(AnyStream::new(a2))
        },
    );
    let dial3 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client.clone(),
        scope,
        server_name,
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "third.example.test",
            port: 443,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async move {
            build3.fetch_add(1, Ordering::SeqCst);
            Ok(AnyStream::new(a3))
        },
    );
    let (conn1, conn2, conn3) = tokio::join!(dial1, dial2, dial3);
    let (mut conn1, mut conn2, mut conn3) = (conn1.unwrap(), conn2.unwrap(), conn3.unwrap());
    let payload: Vec<u8> = (0..64).map(|i| (i % 251) as u8).collect();
    let (done1, done2, done3) = tokio::join!(
        complete_logical(&mut conn1, &payload),
        complete_logical(&mut conn2, &payload),
        complete_logical(&mut conn3, &payload),
    );
    done1.unwrap();
    done2.unwrap();
    done3.unwrap();
    drop((conn1, conn2, conn3));
    assert_eq!(
        crate::runtime::outbound::snell::v6::reuse::ready_session_count(
            &client,
            scope,
            server_name,
            4400,
        ),
        3
    );

    let (fresh_client, fresh_server) = tokio::io::duplex(1 << 20);
    let fresh_task = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(fresh_server), PSK.as_bytes(), mode, 1)
            .await
            .unwrap()
    });
    let recovery_builds = std::sync::Arc::clone(&builds);
    let mut recovered = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client.clone(),
        scope,
        server_name,
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "recovery.example.test",
            port: 443,
            deadline: std::time::Duration::from_millis(200),
        },
        |_| None,
        || async move {
            recovery_builds.fetch_add(1, Ordering::SeqCst);
            Ok(AnyStream::new(fresh_client))
        },
    )
    .await
    .unwrap();

    assert_eq!(
        crate::runtime::outbound::snell::v6::reuse::ready_session_count(
            &client,
            scope,
            server_name,
            4400,
        ),
        0,
        "one failed pooled open must remove every other READY sibling"
    );
    assert_eq!(builds.load(Ordering::SeqCst), 4);
    complete_logical(&mut recovered, &payload).await.unwrap();
    drop(recovered);
    assert_eq!(fresh_task.await.unwrap(), 1);
    for server in stalled_servers {
        server.abort();
    }
    crate::runtime::outbound::snell::v6::reuse::clear_scope(scope);
}

#[tokio::test]
async fn reuse_copies_transport_route_onto_pooled_logical_streams() {
    let mode = Mode::Default;
    let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
    let (a, b) = tokio::io::duplex(1 << 20);
    let server = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(b), PSK.as_bytes(), mode, 2)
            .await
            .unwrap()
    });
    let hops = vec![
        "Proxy".into(),
        "Neo".into(),
        "Relay".into(),
        "OIXC".into(),
        "Fusion".into(),
    ];
    let payload: Vec<u8> = (0..64).map(|i| (i % 251) as u8).collect();
    let stored = hops.clone();
    let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client.clone(),
        "route-scope",
        "snell-v6.example.test",
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "alpha.example.test",
            port: 443,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async move {
            let mut transport = AnyStream::new(a);
            transport.set_outbound_route(stored, "Fusion".into());
            Ok(transport)
        },
    )
    .await
    .unwrap();
    assert_eq!(
        conn1
            .outbound_route()
            .map(|route| route.policy_chain().to_vec()),
        Some(hops.clone())
    );
    complete_logical(&mut conn1, &payload).await.unwrap();
    drop(conn1);

    let mut conn2 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client,
        "route-scope",
        "snell-v6.example.test",
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "beta.example.test",
            port: 80,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async { panic!("pool hit must not rebuild the physical transport") },
    )
    .await
    .unwrap();
    assert_eq!(
        conn2
            .outbound_route()
            .map(|route| route.policy_chain().to_vec()),
        Some(hops)
    );
    complete_logical(&mut conn2, &payload).await.unwrap();
    drop(conn2);
    assert_eq!(server.await.unwrap(), 2);
    crate::runtime::outbound::snell::v6::reuse::clear_scope("route-scope");
}

#[tokio::test]
async fn reuse_does_not_share_sessions_across_via_scopes() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mode = Mode::Default;
    let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
    let (a, b) = tokio::io::duplex(1 << 20);
    let first_server = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(b), PSK.as_bytes(), mode, 1)
            .await
            .unwrap()
    });
    let builds = std::sync::Arc::new(AtomicUsize::new(0));
    let payload: Vec<u8> = (0..32).map(|i| (i % 251) as u8).collect();
    let first_builds = std::sync::Arc::clone(&builds);
    let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client.clone(),
        "via:Relay::DMT",
        "snell-v6.example.test",
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "alpha.example.test",
            port: 443,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async move {
            first_builds.fetch_add(1, Ordering::SeqCst);
            Ok(AnyStream::new(a))
        },
    )
    .await
    .unwrap();
    complete_logical(&mut conn1, &payload).await.unwrap();
    drop(conn1);
    assert_eq!(first_server.await.unwrap(), 1);

    let (a2, b2) = tokio::io::duplex(1 << 20);
    let second_server = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(b2), PSK.as_bytes(), mode, 1)
            .await
            .unwrap()
    });
    let second_builds = std::sync::Arc::clone(&builds);
    let mut conn2 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client,
        "via:Relay::OIXC::Fusion",
        "snell-v6.example.test",
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "beta.example.test",
            port: 80,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async move {
            second_builds.fetch_add(1, Ordering::SeqCst);
            Ok(AnyStream::new(a2))
        },
    )
    .await
    .unwrap();
    complete_logical(&mut conn2, &payload).await.unwrap();
    drop(conn2);
    assert_eq!(
        builds.load(Ordering::SeqCst),
        2,
        "different via scopes must not share a physical session"
    );
    assert_eq!(second_server.await.unwrap(), 1);
    crate::runtime::outbound::snell::v6::reuse::clear_scope("via:Relay::DMT");
    crate::runtime::outbound::snell::v6::reuse::clear_scope("via:Relay::OIXC::Fusion");
}

#[tokio::test]
async fn reuse_stores_sessions_under_the_actual_route_scope() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mode = Mode::Default;
    let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
    let (a, b) = tokio::io::duplex(1 << 20);
    let server = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(b), PSK.as_bytes(), mode, 2)
            .await
            .unwrap()
    });
    let builds = std::sync::Arc::new(AtomicUsize::new(0));
    let payload: Vec<u8> = (0..32).map(|i| (i % 251) as u8).collect();

    // The lookup scope predicts one hop path but the transport actually
    // took another; the session must be pooled under the actual scope.
    let first_builds = std::sync::Arc::clone(&builds);
    let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client.clone(),
        "toctou:predicted",
        "snell-v6.example.test",
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "alpha.example.test",
            port: 443,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| Some("toctou:actual".to_string()),
        || async move {
            first_builds.fetch_add(1, Ordering::SeqCst);
            Ok(AnyStream::new(a))
        },
    )
    .await
    .unwrap();
    complete_logical(&mut conn1, &payload).await.unwrap();
    drop(conn1);

    let second_builds = std::sync::Arc::clone(&builds);
    let mut conn2 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client,
        "toctou:actual",
        "snell-v6.example.test",
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "beta.example.test",
            port: 80,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async move {
            second_builds.fetch_add(1, Ordering::SeqCst);
            panic!("actual-scope lookup must hit the pooled session");
        },
    )
    .await
    .unwrap();
    complete_logical(&mut conn2, &payload).await.unwrap();
    drop(conn2);

    assert_eq!(
        builds.load(Ordering::SeqCst),
        1,
        "the session must be stored under the actual route scope"
    );
    let connections = tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .expect("server timeout")
        .unwrap();
    assert_eq!(connections, 2);
    crate::runtime::outbound::snell::v6::reuse::clear_scope("toctou:");
}

#[tokio::test]
async fn invalidate_drops_nested_ready_sibling_without_reentering_pool() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt as _;

    if !reuse_test_support::in_isolated_process(
        module_path!(),
        "invalidate_drops_nested_ready_sibling_without_reentering_pool",
    ) {
        return;
    }
    let mode = Mode::UnsafeRaw;
    let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
    let scope = "nested-invalidate-scope";
    let physical_scope = "nested-invalidate-physical";
    let server_name = "snell-v6.example.test";
    crate::runtime::outbound::snell::v6::reuse::clear_scope(scope);
    crate::runtime::outbound::snell::v6::reuse::clear_scope(physical_scope);

    let payload: Vec<u8> = (0..32).map(|i| (i % 251) as u8).collect();
    let (selected_client, selected_server) = tokio::io::duplex(1 << 20);
    let selected = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(selected_server), PSK.as_bytes(), mode, 1)
            .await
            .unwrap()
    });
    let mut selected_conn = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client.clone(),
        scope,
        server_name,
        4400,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "selected.example.test",
            port: 443,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async move { Ok(AnyStream::new(selected_client)) },
    )
    .await
    .unwrap();
    complete_logical(&mut selected_conn, &payload)
        .await
        .unwrap();
    drop(selected_conn);

    let reentered = std::sync::Arc::new(AtomicBool::new(false));
    let sibling_drops = std::sync::Arc::new(AtomicUsize::new(0));
    let physical_drops = std::sync::Arc::new(AtomicUsize::new(0));
    let (nested_client, nested_server) = tokio::io::duplex(1 << 20);
    let nested = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(nested_server), PSK.as_bytes(), mode, 1)
            .await
            .unwrap()
    });
    let nested_transport = PoolLockProbe {
        reentered_while_locked: std::sync::Arc::clone(&reentered),
        drops: std::sync::Arc::clone(&physical_drops),
        inner: nested_client,
    };
    let mut sibling = crate::runtime::outbound::snell::v6::reuse::dial_reused(
        client.clone(),
        physical_scope,
        server_name,
        4500,
        crate::runtime::outbound::snell::v6::reuse::V6Target {
            host: "physical.example.test",
            port: 443,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async move { Ok(AnyStream::new(nested_transport)) },
    )
    .await
    .unwrap();
    // Exchange data without shutdown/read_to_end: completing the logical
    // connection would release its lease before the outer session is dropped.
    sibling.write_all(&payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    sibling.read_exact(&mut got).await.unwrap();
    assert_eq!(got, payload);
    assert_eq!(
        pool()
            .lock()
            .unwrap()
            .active_leases
            .get(physical_scope)
            .copied(),
        Some(1),
        "the nested connection must still own an active lease"
    );
    assert_eq!(
        ready_session_count(&client, physical_scope, server_name, 4500),
        0
    );
    assert_eq!(physical_drops.load(Ordering::Acquire), 0);

    // The outer pool becomes the sole owner of this ACTIVE V6ReuseConn.
    // Its destructor must really enter release_session(), not take the
    // already-released fast path that the old fixture accidentally tested.
    let sibling_transport = AnyStream::new(PoolLockProbe {
        reentered_while_locked: std::sync::Arc::clone(&reentered),
        drops: std::sync::Arc::clone(&sibling_drops),
        inner: sibling,
    });
    crate::runtime::outbound::snell::v6::reuse::park_ready_session_for_test(
        &client,
        scope,
        server_name,
        4400,
        sibling_transport,
    )
    .await;
    assert_eq!(
        crate::runtime::outbound::snell::v6::reuse::ready_session_count(
            &client,
            scope,
            server_name,
            4400,
        ),
        2
    );

    crate::runtime::outbound::snell::v6::reuse::invalidate_ready_sessions_for_test(
        &client,
        scope,
        server_name,
        4400,
    );

    assert_eq!(sibling_drops.load(Ordering::Acquire), 1);
    assert_eq!(physical_drops.load(Ordering::Acquire), 1);
    assert!(
        !reentered.load(Ordering::Acquire),
        "dropping the nested reuse sibling re-entered SESSION_POOL"
    );
    assert_eq!(
        crate::runtime::outbound::snell::v6::reuse::ready_session_count(
            &client,
            scope,
            server_name,
            4400,
        ),
        0,
        "invalidation must remove the nested sibling from this key"
    );
    assert_eq!(
        ready_session_count(&client, physical_scope, server_name, 4500),
        0,
        "an unfinished nested connection must close instead of returning READY"
    );
    assert!(
        !pool()
            .lock()
            .unwrap()
            .active_leases
            .contains_key(physical_scope),
        "nested Drop must finish the active lease"
    );
    nested.abort();
    let _ = nested.await;
    assert_eq!(selected.await.unwrap(), 1);
    crate::runtime::outbound::snell::v6::reuse::clear_scope(scope);
    crate::runtime::outbound::snell::v6::reuse::clear_scope(physical_scope);
}

struct PoolLockProbe<T> {
    reentered_while_locked: std::sync::Arc<std::sync::atomic::AtomicBool>,
    drops: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    inner: T,
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PoolLockProbe<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PoolLockProbe<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<T> Drop for PoolLockProbe<T> {
    fn drop(&mut self) {
        let locked = crate::runtime::outbound::snell::v6::reuse::pool_is_locked();
        self.reentered_while_locked
            .fetch_or(locked, std::sync::atomic::Ordering::AcqRel);
        self.drops
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }
}

#[tokio::test]
async fn reuse_server_rejection_surfaces_error_without_invalidating_siblings_or_redialing() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mode = Mode::UnsafeRaw;
    let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
    let scope = "reject-sibling-scope";
    let server_name = "snell-v6.example.test";
    clear_scope(scope);

    // Park a healthy sibling READY session first.
    let (sib_a, sib_b) = tokio::io::duplex(1 << 20);
    let sib_server = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(sib_b), PSK.as_bytes(), mode, 2)
            .await
            .unwrap()
    });
    let payload = b"mock-sibling";
    let mut sib_conn = dial_reused(
        client.clone(),
        scope,
        server_name,
        4400,
        V6Target {
            host: "first.example.test",
            port: 443,
            deadline: Duration::from_secs(5),
        },
        |_| None,
        || async { Ok(AnyStream::new(sib_a)) },
    )
    .await
    .unwrap();
    complete_logical(&mut sib_conn, payload).await.unwrap();
    drop(sib_conn);

    // Park a second READY session (LIFO: borrowed next) whose server rejects the 2nd CONNECT.
    let (rej_a, rej_b) = tokio::io::duplex(1 << 20);
    let rej_server = tokio::spawn(async move {
        let (read, write) = tokio::io::split(AnyStream::new(rej_b));
        let mut reader = RawReader::new(read);
        let mut writer = RawWriter::new(write);
        // 1st CONNECT succeeds.
        let _ = reader.read_record().await.unwrap().unwrap();
        writer.write_bytes(&[REPLY_TUNNEL]).await.unwrap();
        while let Some(rec) = reader.read_record().await.unwrap() {
            if rec.is_empty() {
                break;
            }
            writer.write_bytes(&rec).await.unwrap();
        }
        writer.write_zero_chunk().await.unwrap();
        // 2nd CONNECT is explicitly rejected with code 7.
        let _ = reader.read_record().await.unwrap().unwrap();
        writer
            .write_bytes(&[0x02, 7, 4, b'd', b'e', b'n', b'y'])
            .await
            .unwrap();
        writer.flush().await.unwrap();
    });
    let mut rej_conn = dial_reused(
        client.clone(),
        scope,
        server_name,
        4401,
        V6Target {
            host: "first.example.test",
            port: 443,
            deadline: Duration::from_secs(5),
        },
        |_| None,
        || async { Ok(AnyStream::new(rej_a)) },
    )
    .await
    .unwrap();
    complete_logical(&mut rej_conn, payload).await.unwrap();
    drop(rej_conn);
    // Move the rejecting session onto port 4400's pool so it sits on top of the sibling.
    let rej_key = pool_key(
        &client,
        scope,
        server_name,
        4401,
        crate::runtime::outbound::DialOptions::default().physical_identity(),
    );
    let shared_key = pool_key(
        &client,
        scope,
        server_name,
        4400,
        crate::runtime::outbound::DialOptions::default().physical_identity(),
    );
    {
        let mut guard = pool().lock().unwrap();
        let rej_entry = guard.sessions.remove(&rej_key).unwrap().pop().unwrap();
        guard
            .sessions
            .entry(shared_key)
            .or_default()
            .push(rej_entry);
    }
    assert_eq!(ready_session_count(&client, scope, server_name, 4400), 2);

    let redials = Arc::new(AtomicUsize::new(0));
    let redials_ref = Arc::clone(&redials);
    let err = match dial_reused(
        client.clone(),
        scope,
        server_name,
        4400,
        V6Target {
            host: "blocked.example.test",
            port: 443,
            deadline: Duration::from_secs(5),
        },
        |_| None,
        || async move {
            redials_ref.fetch_add(1, Ordering::SeqCst);
            panic!("explicit server rejection must not silently redial");
        },
    )
    .await
    {
        Ok(_) => panic!("expected server rejection error"),
        Err(error) => error,
    };
    assert!(is_rejected_with_code(&err), "{err:#}");
    assert_eq!(redials.load(Ordering::SeqCst), 0);
    assert_eq!(
        ready_session_count(&client, scope, server_name, 4400),
        1,
        "sibling READY session must remain pooled"
    );

    // The remaining sibling still serves a subsequent request without dialing.
    let mut reused = dial_reused(
        client.clone(),
        scope,
        server_name,
        4400,
        V6Target {
            host: "ok.example.test",
            port: 443,
            deadline: Duration::from_secs(5),
        },
        |_| None,
        || async { panic!("healthy sibling must still be reused") },
    )
    .await
    .unwrap();
    complete_logical(&mut reused, payload).await.unwrap();
    drop(reused);
    rej_server.await.unwrap();
    assert_eq!(sib_server.await.unwrap(), 2);
    clear_scope(scope);
}

#[tokio::test]
async fn reuse_idle_session_expires_after_ttl() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mode = Mode::UnsafeRaw;
    let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
    let scope = "idle-ttl-scope";
    let server_name = "snell-v6.example.test";
    clear_scope(scope);

    let (a1, b1) = tokio::io::duplex(1 << 20);
    let server1 = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(b1), PSK.as_bytes(), mode, 2)
            .await
            .unwrap()
    });
    let builds = Arc::new(AtomicUsize::new(0));
    let builds1 = Arc::clone(&builds);
    let mut conn1 = dial_reused(
        client.clone(),
        scope,
        server_name,
        4410,
        V6Target {
            host: "first.example.test",
            port: 443,
            deadline: Duration::from_secs(5),
        },
        |_| None,
        || async move {
            builds1.fetch_add(1, Ordering::SeqCst);
            Ok(AnyStream::new(a1))
        },
    )
    .await
    .unwrap();
    complete_logical(&mut conn1, b"mock-1").await.unwrap();
    drop(conn1);
    assert_eq!(ready_session_count(&client, scope, server_name, 4410), 1);

    // Age only this test's pooled entry past IDLE_SESSION_TTL so parallel tests
    // sharing the process-global pool are unaffected.
    let key = pool_key(
        &client,
        scope,
        server_name,
        4410,
        crate::runtime::outbound::DialOptions::default().physical_identity(),
    );
    {
        let mut guard = pool().lock().unwrap();
        let entry = guard
            .sessions
            .get_mut(&key)
            .and_then(|list| list.first_mut())
            .expect("pooled entry present");
        entry.idle_since = entry
            .idle_since
            .checked_sub(IDLE_SESSION_TTL + Duration::from_secs(1))
            .expect("monotonic clock supports TTL subtraction");
    }

    let (a2, b2) = tokio::io::duplex(1 << 20);
    let server2 = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(b2), PSK.as_bytes(), mode, 1)
            .await
            .unwrap()
    });
    let builds2 = Arc::clone(&builds);
    let mut conn2 = dial_reused(
        client.clone(),
        scope,
        server_name,
        4410,
        V6Target {
            host: "second.example.test",
            port: 443,
            deadline: Duration::from_secs(5),
        },
        |_| None,
        || async move {
            builds2.fetch_add(1, Ordering::SeqCst);
            Ok(AnyStream::new(a2))
        },
    )
    .await
    .unwrap();
    complete_logical(&mut conn2, b"mock-2").await.unwrap();
    drop(conn2);
    assert_eq!(builds.load(Ordering::SeqCst), 2);
    assert_eq!(server1.await.unwrap(), 1);
    assert_eq!(server2.await.unwrap(), 1);
    clear_scope(scope);
}

#[tokio::test]
async fn reuse_stored_scope_lease_tracks_clear_and_non_utf8_keys_do_not_collide() {
    let client_a = SnellV6Client::new(vec![0x80, 0x01], vec![0xfe], Mode::UnsafeRaw);
    let client_b = SnellV6Client::new(vec![0x81, 0x01], vec![0xff], Mode::UnsafeRaw);
    let phys = crate::runtime::outbound::DialOptions::default().physical_identity();
    assert!(
        pool_key(&client_a, "scope", "snell-v6.example.test", 4400, phys)
            != pool_key(&client_b, "scope", "snell-v6.example.test", 4400, phys),
        "distinct non-UTF-8 keys must not collide"
    );

    let mode = Mode::UnsafeRaw;
    let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
    let lookup_scope = "lease-split-lookup:A";
    let stored_scope = "lease-split-stored:B";
    clear_scope("lease-split-");

    let (a, b) = tokio::io::duplex(1 << 20);
    let server = tokio::spawn(async move {
        serve_reuse_session(AnyStream::new(b), PSK.as_bytes(), mode, 1)
            .await
            .unwrap()
    });
    let mut conn = dial_reused(
        client.clone(),
        lookup_scope,
        "snell-v6.example.test",
        4411,
        V6Target {
            host: "alpha.example.test",
            port: 443,
            deadline: Duration::from_secs(5),
        },
        |_| Some(stored_scope.to_string()),
        || async { Ok(AnyStream::new(a)) },
    )
    .await
    .unwrap();
    // Clearing the stored scope while the connection is active must stop it
    // from returning to the pool on close.
    clear_scope(stored_scope);
    complete_logical(&mut conn, b"mock-stored").await.unwrap();
    drop(conn);
    assert_eq!(
        ready_session_count(&client, stored_scope, "snell-v6.example.test", 4411),
        0
    );
    assert_eq!(server.await.unwrap(), 1);
    clear_scope("lease-split-");
}

#[tokio::test]
async fn reuse_conn_poll_write_rejects_changed_buffer_and_flushes_underlying() {
    use tokio::io::AsyncReadExt as _;

    let mode = Mode::UnsafeRaw;
    let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
    let scope = "reuse-cancel-write-scope";
    clear_scope(scope);

    let (a, mut b) = tokio::io::duplex(16);
    let read_connect = tokio::spawn(async move {
        let mut header = [0u8; 7];
        b.read_exact(&mut header).await.unwrap();
        let len = u16::from_be_bytes([header[5], header[6]]) as usize;
        let mut req = vec![0u8; len];
        b.read_exact(&mut req).await.unwrap();
        b
    });
    let mut conn = dial_reused(
        client.clone(),
        scope,
        "snell-v6.example.test",
        4412,
        V6Target {
            host: "example.test",
            port: 443,
            deadline: Duration::from_secs(5),
        },
        |_| None,
        || async { Ok(AnyStream::new(a)) },
    )
    .await
    .unwrap();
    let mut b = read_connect.await.unwrap();

    let original = vec![0x33u8; 64];
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(matches!(
        std::pin::Pin::new(&mut conn).poll_write(&mut cx, &original),
        std::task::Poll::Pending
    ));
    let drain = tokio::spawn(async move {
        let mut header = [0u8; 7];
        b.read_exact(&mut header).await.unwrap();
        let len = u16::from_be_bytes([header[5], header[6]]) as usize;
        let mut body = vec![0u8; len];
        b.read_exact(&mut body).await.unwrap();
        body
    });
    let write_bad = std::future::poll_fn(|cx| std::pin::Pin::new(&mut conn).poll_write(cx, b"bad"));
    let (drained, bad_result) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(drain, write_bad)
    })
    .await
    .expect("draining pending write must not hang");
    assert_eq!(drained.unwrap(), original);
    let err = bad_result.expect_err("expected InvalidInput on changed buffer");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    conn.flush().await.unwrap();
    drop(conn);
    clear_scope(scope);
}

#[tokio::test]
async fn reuse_conn_pending_flush_retry_same_buffer_sends_only_once() {
    use tokio::io::AsyncReadExt as _;

    tokio::time::timeout(Duration::from_secs(5), async {
        let mode = Mode::UnsafeRaw;
        let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
        let scope = "reuse-pending-flush-retry-scope";
        clear_scope(scope);

        let (a, mut b) = tokio::io::duplex(16);
        let read_connect = tokio::spawn(async move {
            let mut header = [0u8; 7];
            b.read_exact(&mut header).await.unwrap();
            let len = u16::from_be_bytes([header[5], header[6]]) as usize;
            let mut req = vec![0u8; len];
            b.read_exact(&mut req).await.unwrap();
            b
        });
        let mut conn = dial_reused(
            client.clone(),
            scope,
            "snell-v6.example.test",
            4413,
            V6Target {
                host: "example.test",
                port: 443,
                deadline: Duration::from_secs(5),
            },
            |_| None,
            || async { Ok(AnyStream::new(a)) },
        )
        .await
        .unwrap();
        let b = read_connect.await.unwrap();

        let payload = vec![0x55u8; 64];
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            std::pin::Pin::new(&mut conn).poll_write(&mut cx, &payload),
            std::task::Poll::Pending
        ));

        let reader = tokio::spawn(async move {
            let (read, _write) = tokio::io::split(AnyStream::new(b));
            let mut raw = RawReader::new(read);
            let mut records = Vec::new();
            while let Some(rec) = raw.read_record().await.unwrap() {
                if rec.is_empty() {
                    break;
                }
                records.push(rec);
            }
            records
        });

        conn.flush().await.unwrap();
        // Retrying poll_write with the same buffer must acknowledge it without duplicating wire bytes.
        assert!(matches!(
            std::pin::Pin::new(&mut conn).poll_write(&mut cx, &payload),
            std::task::Poll::Ready(Ok(64))
        ));
        conn.write_all(b"after").await.unwrap();
        conn.shutdown().await.unwrap();

        let records = reader.await.unwrap();
        assert_eq!(records, vec![payload, b"after".to_vec()]);
        drop(conn);
        clear_scope(scope);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reuse_conn_pending_flush_new_buffer_sends_both_cleanly() {
    use tokio::io::AsyncReadExt as _;

    tokio::time::timeout(Duration::from_secs(5), async {
        let mode = Mode::UnsafeRaw;
        let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
        let scope = "reuse-pending-flush-new-scope";
        clear_scope(scope);

        let (a, mut b) = tokio::io::duplex(16);
        let read_connect = tokio::spawn(async move {
            let mut header = [0u8; 7];
            b.read_exact(&mut header).await.unwrap();
            let len = u16::from_be_bytes([header[5], header[6]]) as usize;
            let mut req = vec![0u8; len];
            b.read_exact(&mut req).await.unwrap();
            b
        });
        let mut conn = dial_reused(
            client.clone(),
            scope,
            "snell-v6.example.test",
            4414,
            V6Target {
                host: "example.test",
                port: 443,
                deadline: Duration::from_secs(5),
            },
            |_| None,
            || async { Ok(AnyStream::new(a)) },
        )
        .await
        .unwrap();
        let b = read_connect.await.unwrap();

        let first = vec![0x55u8; 64];
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            std::pin::Pin::new(&mut conn).poll_write(&mut cx, &first),
            std::task::Poll::Pending
        ));

        let reader = tokio::spawn(async move {
            let (read, _write) = tokio::io::split(AnyStream::new(b));
            let mut raw = RawReader::new(read);
            let mut records = Vec::new();
            while let Some(rec) = raw.read_record().await.unwrap() {
                if rec.is_empty() {
                    break;
                }
                records.push(rec);
            }
            records
        });

        conn.flush().await.unwrap();
        conn.write_all(b"replacement").await.unwrap();
        conn.shutdown().await.unwrap();

        let records = reader.await.unwrap();
        assert_eq!(records, vec![first, b"replacement".to_vec()]);
        drop(conn);
        clear_scope(scope);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reuse_coalesces_multiple_buffered_records_across_logical_conns() {
    use tokio::io::AsyncReadExt as _;

    tokio::time::timeout(Duration::from_secs(5), async {
        // Part 1: verify multi-record RX coalescing in a single poll_read on
        // both the initial and the pooled logical connection without blocking.
        let scope = "reuse-rx-coalesce-scope";
        clear_scope(scope);
        let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), Mode::UnsafeRaw);
        let (a, b) = tokio::io::duplex(1 << 20);
        let (ready1_tx, ready1_rx) = tokio::sync::oneshot::channel();
        let (release1_tx, release1_rx) = tokio::sync::oneshot::channel();
        let (ready2_tx, ready2_rx) = tokio::sync::oneshot::channel();
        let (release2_tx, release2_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (read, write) = tokio::io::split(AnyStream::new(b));
            let mut reader = RawReader::new(read);
            let mut writer = RawWriter::new(write);
            for (ready_tx, release_rx) in [(ready1_tx, release1_rx), (ready2_tx, release2_rx)] {
                let req = reader.read_record().await.unwrap().unwrap();
                assert_eq!(req[..2], [REQUEST_VERSION, CMD_CONNECT_V2]);
                writer.write_bytes(&[REPLY_TUNNEL]).await.unwrap();
                writer.write_bytes(b"one-1111").await.unwrap();
                writer.write_bytes(b"two-2222").await.unwrap();
                writer.write_bytes(b"three-3333").await.unwrap();
                writer.flush().await.unwrap();
                let _ = ready_tx.send(());
                let _ = release_rx.await;
                let eof = reader.read_record().await.unwrap().unwrap();
                assert!(eof.is_empty());
                writer.write_zero_chunk().await.unwrap();
            }
        });

        let mut conn1 = dial_reused(
            client.clone(),
            scope,
            "snell-v6.example.test",
            4415,
            V6Target {
                host: "alpha.example.test",
                port: 443,
                deadline: Duration::from_secs(5),
            },
            |_| None,
            || async { Ok(AnyStream::new(a)) },
        )
        .await
        .unwrap();
        ready1_rx.await.unwrap();
        let mut buf = [0u8; 4096];
        let n = conn1.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"one-1111two-2222three-3333");
        let _ = release1_tx.send(());
        conn1.shutdown().await.unwrap();
        let mut tail = Vec::new();
        conn1.read_to_end(&mut tail).await.unwrap();
        assert!(tail.is_empty());
        drop(conn1);

        let mut conn2 = dial_reused(
            client.clone(),
            scope,
            "snell-v6.example.test",
            4415,
            V6Target {
                host: "beta.example.test",
                port: 443,
                deadline: Duration::from_secs(5),
            },
            |_| None,
            || async { panic!("pooled session must be reused without redialing") },
        )
        .await
        .unwrap();
        ready2_rx.await.unwrap();
        let n2 = conn2.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], b"one-1111two-2222three-3333");
        let _ = release2_tx.send(());
        conn2.shutdown().await.unwrap();
        conn2.read_to_end(&mut tail).await.unwrap();
        assert!(tail.is_empty());
        drop(conn2);
        server.await.unwrap();
        clear_scope(scope);

        // Part 2: verify 32 KiB steady-state transfers roundtrip cleanly across
        // reused logical connections in both Default (shaped) and Unshaped modes.
        for (mode, mode_scope, port) in [
            (Mode::Default, "reuse-32k-default", 4416),
            (Mode::Unshaped, "reuse-32k-unshaped", 4417),
        ] {
            clear_scope(mode_scope);
            let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
            let (a, b) = tokio::io::duplex(1 << 20);
            let server = tokio::spawn(async move {
                serve_reuse_session(AnyStream::new(b), PSK.as_bytes(), mode, 2)
                    .await
                    .unwrap()
            });
            let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
            let mut conn1 = dial_reused(
                client.clone(),
                mode_scope,
                "snell-v6.example.test",
                port,
                V6Target {
                    host: "first.example.test",
                    port: 443,
                    deadline: Duration::from_secs(5),
                },
                |_| None,
                || async { Ok(AnyStream::new(a)) },
            )
            .await
            .unwrap();
            complete_logical(&mut conn1, &payload).await.unwrap();
            drop(conn1);

            let mut conn2 = dial_reused(
                client.clone(),
                mode_scope,
                "snell-v6.example.test",
                port,
                V6Target {
                    host: "second.example.test",
                    port: 443,
                    deadline: Duration::from_secs(5),
                },
                |_| None,
                || async { panic!("pooled session must be reused in {mode:?}") },
            )
            .await
            .unwrap();
            complete_logical(&mut conn2, &payload).await.unwrap();
            drop(conn2);

            assert_eq!(server.await.unwrap(), 2, "{mode:?}");
            clear_scope(mode_scope);
        }
    })
    .await
    .unwrap();
}
