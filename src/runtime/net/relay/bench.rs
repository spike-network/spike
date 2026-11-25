//! Loopback bulk download through the production relay and its buffered baseline.
use super::{relay, relay_copy};
use crate::runtime::stats::ConnectionLog;
use crate::runtime::stats::activity::{ActivityStream, ConnectionActivity};
use anyhow::{Result, ensure};
use spike_transport::{AnyStream, MeteredStream, PhysicalTrafficCounters, TcpConnection};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub async fn pair() -> Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (first, second) = tokio::try_join!(TcpStream::connect(address), listener.accept())?;
    first.set_nodelay(true)?;
    second.0.set_nodelay(true)?;
    Ok((first, second.0))
}

pub async fn transfer(bytes: u64, force_copy: bool) -> Result<()> {
    let (mut consumer, client) = pair().await?;
    let (remote, mut producer) = pair().await?;
    let log = ConnectionLog::new(1);
    let connection = log
        .start(
            "192.0.2.1".into(),
            "example.test".into(),
            443,
            "DIRECT".into(),
            "mock-bench",
        )
        .await;
    let (activity, _idle) = ConnectionActivity::channel();
    activity.bind(connection.id(), connection.activity_marker());
    let inbound = Arc::new(PhysicalTrafficCounters::default());
    let outbound = Arc::new(PhysicalTrafficCounters::default());
    let client = ActivityStream::new(
        MeteredStream::new(client, inbound.clone()),
        activity.clone(),
    );
    let remote = ActivityStream::remote(
        AnyStream::new(MeteredStream::new(
            TcpConnection::from(remote),
            outbound.clone(),
        )),
        activity,
    );
    let send = tokio::spawn(async move {
        let buffer = vec![0xA5; 128 * 1024];
        let mut remaining = bytes;
        while remaining > 0 {
            let count = remaining.min(buffer.len() as u64) as usize;
            producer.write_all(&buffer[..count]).await?;
            remaining -= count as u64;
        }
        producer.shutdown().await
    });
    let receive = tokio::spawn(async move {
        consumer.shutdown().await?;
        let mut buffer = vec![0; 128 * 1024];
        let mut received = 0_u64;
        loop {
            let count = consumer.read(&mut buffer).await?;
            if count == 0 {
                break;
            }
            received += count as u64;
        }
        Ok::<_, std::io::Error>(received)
    });
    if force_copy {
        relay_copy(client, remote, Default::default()).await?;
    } else {
        relay(client, remote).await?;
    }
    send.await??;
    ensure!(
        receive.await?? == bytes,
        "bulk download byte count mismatch"
    );
    ensure!(
        inbound.snapshot().sent_bytes == bytes && outbound.snapshot().received_bytes == bytes,
        "physical accounting mismatch"
    );
    Ok(())
}
