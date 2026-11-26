use super::*;
use crate::runtime::stats::RuntimeMetrics;
use spike_transport::PhysicalTrafficSnapshot;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn assert_wire(metrics: &RuntimeMetrics, sent: u64, received: u64) {
    let actual = metrics.interface_traffic_snapshot();
    assert_eq!(
        actual.interfaces,
        vec![(
            "lo0".into(),
            PhysicalTrafficSnapshot {
                sent_bytes: sent,
                received_bytes: received,
            }
        )]
    );
    assert_eq!(actual.unattributed, Default::default());
    assert_eq!(actual.udp_unattributed, Default::default());
}

#[tokio::test]
async fn plugin_stream_keeps_original_owner_and_instance_through_half_close() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut command = Command::new("/bin/sleep");
        command
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let instance = Arc::new(PluginInstance {
            local_addr: listener.local_addr().unwrap(),
            child: StdMutex::new(Some(ManagedChild::spawn(&mut command, false).unwrap())),
            bridge: None,
        });
        let key = PluginKey {
            scope: format!("traffic-{:016x}", rand::random::<u64>()),
            executable: "/bin/false".into(),
            options: None,
            remote_host: "plugin.example.test".into(),
            remote_port: 443,
            bridged: false,
        };
        PLUGINS
            .lock()
            .await
            .insert(key.clone(), Arc::downgrade(&instance));
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut body = Vec::new();
            socket.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"request");
            socket.write_all(b"reply").await.unwrap();
        });
        let owner = RuntimeMetrics::new();
        let other = RuntimeMetrics::new();
        let mut stream = owner
            .outbound_traffic_context()
            .scope(connect(
                &key.executable,
                None,
                &key.remote_host,
                key.remote_port,
                None,
                Duration::from_secs(1),
                &key.scope,
            ))
            .await
            .unwrap();
        assert_eq!(Arc::strong_count(&instance), 2);
        other
            .outbound_traffic_context()
            .scope(async {
                stream.write_all(b"request").await.unwrap();
                stream.shutdown().await.unwrap();
                let mut body = Vec::new();
                stream.read_to_end(&mut body).await.unwrap();
                assert_eq!(body, b"reply");
            })
            .await;
        peer.await.unwrap();
        assert_wire(&owner, 7, 5);
        assert_eq!(other.interface_traffic_snapshot(), Default::default());
        drop(stream);
        assert_eq!(Arc::strong_count(&instance), 1);
        evict(&key, &instance).await;
        let mut child = instance.child.lock().unwrap().take().unwrap();
        child.kill().await.unwrap();
        child.wait().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn bridge_counts_its_socket_and_does_not_remeter_the_underlying() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let plugin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plugin_address = plugin_listener.local_addr().unwrap();
        let remote_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote_address = remote_listener.local_addr().unwrap();
        let owner = RuntimeMetrics::new();
        let other = RuntimeMetrics::new();
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        let (streams, receiver) = mpsc::channel(1);
        let underlying = owner
            .outbound_traffic_context()
            .scope(async {
                let raw = TcpStream::connect(remote_address).await.unwrap();
                AnyStream::new(spike_transport::TcpTrafficContext::capture().meter(raw))
            })
            .await;
        let workers = context
            .scope(
                owner
                    .outbound_traffic_context()
                    .scope(async { spike_transport::tasks::WorkerContext::capture() }),
            )
            .await;
        let bridge = workers.spawn(run_bridge(plugin_listener, receiver));
        let bridge_owner = Arc::new(());
        streams
            .send(BridgedStream {
                stream: underlying,
                owner: Arc::downgrade(&bridge_owner),
            })
            .await
            .unwrap();
        let remote = tokio::spawn(async move {
            let (mut socket, _) = remote_listener.accept().await.unwrap();
            let mut body = Vec::new();
            socket.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"request");
            socket.write_all(b"reply").await.unwrap();
        });
        let mut plugin = TcpStream::connect(plugin_address).await.unwrap();
        other
            .outbound_traffic_context()
            .scope(async {
                plugin.write_all(b"request").await.unwrap();
                plugin.shutdown().await.unwrap();
                let mut body = Vec::new();
                plugin.read_to_end(&mut body).await.unwrap();
                assert_eq!(body, b"reply");
            })
            .await;
        remote.await.unwrap();
        // Core's accepted bridge and outbound are different physical sockets.
        assert_wire(&owner, 12, 12);
        assert_eq!(other.interface_traffic_snapshot(), Default::default());
        context.retire_tasks(Duration::from_secs(1)).await.unwrap();
        assert!(bridge.await.unwrap_err().is_cancelled());
    })
    .await
    .unwrap();
}
