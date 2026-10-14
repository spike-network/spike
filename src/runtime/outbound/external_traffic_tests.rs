use super::*;
use crate::runtime::stats::RuntimeMetrics;
use spike_transport::PhysicalTrafficSnapshot;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

fn process(address: SocketAddr) -> Arc<ExternalProcess> {
    let mut command = Command::new("/bin/sleep");
    command
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    Arc::new(ExternalProcess {
        local_address: address,
        child: Mutex::new(Some(ManagedChild::spawn(&mut command, false).unwrap())),
        log_path: std::env::temp_dir().join("spike-external-traffic-fixture.log"),
    })
}

async fn stop(process: &ExternalProcess) {
    let mut child = process.child.lock().unwrap().take().unwrap();
    child.kill().await.unwrap();
    child.wait().await.unwrap();
}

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
async fn tcp_stream_retains_its_counter_owner_after_dial_and_half_close() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let process = process(listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            socket.write_all(&[5, 0]).await.unwrap();
            let mut connect = [0; 10];
            socket.read_exact(&mut connect).await.unwrap();
            assert_eq!(connect, [5, 1, 0, 1, 203, 0, 113, 7, 1, 187]);
            socket
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let mut body = Vec::new();
            socket.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"request");
            socket.write_all(b"reply").await.unwrap();
        });
        let owner = RuntimeMetrics::new();
        let other = RuntimeMetrics::new();
        let mut stream = owner
            .outbound_traffic_context()
            .scope(dial_process(
                &process,
                "203.0.113.7",
                443,
                Duration::from_secs(1),
            ))
            .await
            .unwrap();
        assert_wire(&owner, 13, 12);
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
        task.await.unwrap();
        assert_wire(&owner, 20, 17);
        assert_eq!(other.interface_traffic_snapshot(), Default::default());
        drop(stream);
        stop(&process).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejected_socks_handshake_keeps_consumed_socket_bytes() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let process = process(listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            socket.write_all(&[5, 255]).await.unwrap();
        });
        let owner = RuntimeMetrics::new();
        assert!(
            owner
                .outbound_traffic_context()
                .scope(dial_process(
                    &process,
                    "203.0.113.7",
                    443,
                    Duration::from_secs(1),
                ))
                .await
                .is_err()
        );
        task.await.unwrap();
        assert_wire(&owner, 3, 2);
        stop(&process).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn preopened_udp_control_is_counted_once_by_the_original_owner() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let process = process(listener.local_addr().unwrap());
        let port = udp.local_addr().unwrap().port().to_be_bytes();
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            socket.write_all(&[5, 0]).await.unwrap();
            let mut associate = [0; 10];
            socket.read_exact(&mut associate).await.unwrap();
            assert_eq!(associate, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            socket
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, port[0], port[1]])
                .await
                .unwrap();
            let mut remaining = Vec::new();
            socket.read_to_end(&mut remaining).await.unwrap();
            assert!(remaining.is_empty());
        });
        let owner = RuntimeMetrics::new();
        let other = RuntimeMetrics::new();
        let control = owner
            .outbound_traffic_context()
            .scope(process.connect_local(Duration::from_secs(1)))
            .await
            .unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(tx);
        let (reply, _) = tokio::sync::mpsc::channel(1);
        other
            .outbound_traffic_context()
            .scope(crate::runtime::udp_relay::session_socks5(
                crate::runtime::udp_relay::UdpReplySink::Channel(reply),
                "127.0.0.1",
                0,
                None,
                None,
                false,
                None,
                false,
                None,
                &[],
                None,
                None,
                None,
                Some(control),
                None,
                None,
                super::super::DialOptions::default(),
                rx,
                Duration::from_secs(1),
                owner.clone(),
            ))
            .await
            .unwrap();
        task.await.unwrap();
        assert_wire(&owner, 13, 12);
        assert_eq!(other.interface_traffic_snapshot(), Default::default());
        stop(&process).await;
    })
    .await
    .unwrap();
}
