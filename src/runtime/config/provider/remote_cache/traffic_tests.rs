use super::*;
use crate::runtime::stats::RuntimeMetrics;
use spike_transport::PhysicalTrafficSnapshot;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn assert_wire(metrics: &RuntimeMetrics, sent: usize, received: usize) {
    let actual = metrics.interface_traffic_snapshot();
    assert_eq!(
        actual.interfaces,
        vec![(
            "lo0".into(),
            PhysicalTrafficSnapshot {
                sent_bytes: sent as u64,
                received_bytes: received as u64,
            }
        )]
    );
    assert_eq!(actual.unattributed, Default::default());
    assert_eq!(actual.udp_unattributed, Default::default());
}

async fn read_request(socket: &mut TcpStream) -> usize {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let byte = socket.read_u8().await.unwrap();
        request.push(byte);
        assert!(request.len() < 4096);
    }
    request.len()
}

fn response(body: &[u8], extra_headers: &str) -> Vec<u8> {
    let mut wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n{extra_headers}\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(body);
    wire
}

async fn peer(listener: TcpListener, response: Vec<u8>) -> (usize, usize) {
    let (mut socket, _) = listener.accept().await.unwrap();
    let sent = read_request(&mut socket).await;
    socket.write_all(&response).await.unwrap();
    (sent, response.len())
}

fn active_policy(empty_group: bool) -> (RemoteFetchPolicy, Arc<RuntimeMetrics>) {
    let text = if empty_group {
        "[Proxy Group]\nRemote=select,policy-path=http://127.0.0.1:9/policies\n[Rule]\nFINAL,Remote\n"
    } else {
        "[Rule]\nFINAL,DIRECT\n"
    };
    let profile = crate::profile::parse_str(text, &Default::default()).unwrap();
    let engine = crate::runtime::group::PolicyEngine::with_dial_opts(
        crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
        crate::runtime::outbound::DialOptions {
            ipv6: true,
            ..Default::default()
        },
    );
    let metrics = engine.runtime_metrics();
    let policy = crate::runtime::snapshot::active_remote_fetch_policy(
        Arc::new(crate::runtime::router::Router::from_profile(
            &profile,
            PathBuf::from("."),
        )),
        engine,
        crate::runtime::geoip::GeoDb::empty(),
    );
    (policy, metrics)
}

#[tokio::test]
async fn resource_connections_use_explicit_owner_not_ambient_engine() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for address in ["127.0.0.1", "::1"] {
            for mode in 0..4 {
                let (policy, owner) = match mode {
                    0 => {
                        let owner = RuntimeMetrics::new();
                        (RemoteFetchPolicy::bootstrap(owner.clone()), owner)
                    }
                    1 | 2 => active_policy(mode == 2),
                    _ => (RemoteFetchPolicy::default(), RuntimeMetrics::new()),
                };
                let listener = TcpListener::bind((address, 0)).await.unwrap();
                let url = format!("http://{}/list", listener.local_addr().unwrap());
                let task = tokio::spawn(peer(listener, response(b"resource", "")));
                let ambient = RuntimeMetrics::new();
                let bytes = ambient
                    .outbound_traffic_context()
                    .scope(fetch_bytes_with_policy(
                        &url,
                        "test",
                        &RemoteCacheOptions::default(),
                        &policy,
                    ))
                    .await
                    .unwrap();
                assert_eq!(bytes, b"resource");
                let (sent, received) = task.await.unwrap();
                if mode < 3 {
                    assert_wire(&owner, sent, received);
                } else {
                    assert_eq!(owner.interface_traffic_snapshot(), Default::default());
                }
                assert_eq!(ambient.interface_traffic_snapshot(), Default::default());
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn redirects_and_compressed_resources_count_physical_bytes() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/start", first.local_addr().unwrap());
        let redirect = format!("HTTP/1.1 302 Found\r\nLocation: http://{}/end\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", second.local_addr().unwrap()).into_bytes();
        let plain = vec![b'x'; 4096];
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&plain).unwrap();
        let wire = response(&encoder.finish().unwrap(), "Content-Encoding: gzip\r\n");
        assert!(wire.len() < plain.len());
        let tasks = (tokio::spawn(peer(first, redirect)), tokio::spawn(peer(second, wire)));
        let owner = RuntimeMetrics::new();
        let policy = RemoteFetchPolicy::bootstrap(owner.clone());
        assert_eq!(fetch_bytes_with_policy(&url, "test", &Default::default(), &policy).await.unwrap(), plain);
        let (sent1, received1) = tasks.0.await.unwrap();
        let (sent2, received2) = tasks.1.await.unwrap();
        assert_wire(&owner, sent1 + sent2, received1 + received2);
    }).await.unwrap();
}

#[tokio::test]
async fn failed_resource_retains_wire_counters() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/failure", listener.local_addr().unwrap());
        let wire =
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec();
        let task = tokio::spawn(peer(listener, wire));
        let owner = RuntimeMetrics::new();
        let policy = RemoteFetchPolicy::bootstrap(owner.clone());
        let error = fetch_bytes_with_policy(&url, "test", &Default::default(), &policy)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("HTTP 500"));
        let (sent, received) = task.await.unwrap();
        assert_wire(&owner, sent, received);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn concurrent_bootstrap_fetches_keep_separate_engine_owners() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/shared", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            let sent1 = read_request(&mut first).await;
            let (mut second, _) = listener.accept().await.unwrap();
            let sent2 = read_request(&mut second).await;
            let wire = response(b"resource", "");
            first.write_all(&wire).await.unwrap();
            second.write_all(&wire).await.unwrap();
            (sent1, sent2, wire.len())
        });
        let first = RuntimeMetrics::new();
        let second = RuntimeMetrics::new();
        let policies = (
            RemoteFetchPolicy::bootstrap(first.clone()),
            RemoteFetchPolicy::bootstrap(second.clone()),
        );
        let opts = RemoteCacheOptions {
            cache_writes: false,
            ..Default::default()
        };
        let results = tokio::join!(
            load_bytes_with_policy(
                &url,
                Path::new("."),
                "test",
                "test",
                Duration::ZERO,
                &opts,
                &policies.0
            ),
            load_bytes_with_policy(
                &url,
                Path::new("."),
                "test",
                "test",
                Duration::ZERO,
                &opts,
                &policies.1
            ),
        );
        assert_eq!(results.0.unwrap().0, b"resource");
        assert_eq!(results.1.unwrap().0, b"resource");
        let (sent1, sent2, received) = task.await.unwrap();
        assert_eq!(sent1, sent2);
        assert_wire(&first, sent1, received);
        assert_wire(&second, sent2, received);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn private_resource_connection_driver_retires_with_its_caller_scope() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/pending", listener.local_addr().unwrap());
        let (ready, arrived) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_request(&mut socket).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
                .await
                .unwrap();
            ready.send(()).unwrap();
            let mut remaining = Vec::new();
            if let Err(error) = socket.read_to_end(&mut remaining).await {
                assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
            }
            assert!(remaining.is_empty());
        });
        let owner = RuntimeMetrics::new();
        let policy = RemoteFetchPolicy::bootstrap(owner.clone());
        let options = RemoteCacheOptions::default();
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        let operation = context.scope(fetch_bytes_with_policy(&url, "test", &options, &policy));
        tokio::pin!(operation);
        tokio::select! {
            _ = operation.as_mut() => panic!("partial response completed before retirement"),
            result = arrived => result.unwrap(),
        }
        context.retire_tasks(Duration::from_secs(1)).await.unwrap();
        assert!(operation.await.is_err());
        task.await.unwrap();
        assert!(
            owner.interface_traffic_snapshot().interfaces[0]
                .1
                .sent_bytes
                > 0
        );
    })
    .await
    .unwrap();
}
