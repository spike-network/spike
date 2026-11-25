//! Per-chunk traffic accounting of relayed connections.
//!
//! Like the engine's relay, every connection copies each direction on its own
//! thread: one reads from the client and writes to the remote, the other reads
//! from the remote and writes to the client. The streams are in-memory, so the
//! timings contain the accounting done for each chunk but no socket or copy
//! cost. All connections share one set of runtime metrics.

use super::*;
use crate::runtime::stats::activity::{ActivityStream, ConnectionActivity};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Size of one relayed chunk.
const CHUNK: usize = 16 * 1024;

pub struct TrafficAccountingFixture {
    metrics: Arc<RuntimeMetrics>,
}

impl Default for TrafficAccountingFixture {
    fn default() -> Self {
        Self {
            metrics: RuntimeMetrics::new(),
        }
    }
}

#[derive(Clone, Copy)]
enum Direction {
    Upload,
    Download,
}

impl TrafficAccountingFixture {
    /// Relays `chunks` chunks in both directions of `connections` connections
    /// at once and returns the mean time one direction took; thread startup is
    /// excluded.
    pub fn relay(&self, connections: usize, chunks: u64) -> Duration {
        let connections: Vec<_> = (1..=connections as u64)
            .map(|id| {
                let (activity, idle) = ConnectionActivity::channel();
                activity.bind(id, ConnectionActivityMarker::new(Arc::clone(&self.metrics)));
                (activity, idle)
            })
            .collect();
        let threads = connections.len() * 2;
        let barrier = std::sync::Barrier::new(threads);
        let total: Duration = std::thread::scope(|scope| {
            let mut workers = Vec::with_capacity(threads);
            for (activity, _idle) in &connections {
                for direction in [Direction::Upload, Direction::Download] {
                    let activity = activity.clone();
                    let barrier = &barrier;
                    workers.push(
                        scope.spawn(move || relay_direction(activity, direction, chunks, barrier)),
                    );
                }
            }
            workers
                .into_iter()
                .map(|worker| worker.join().expect("traffic accounting thread"))
                .sum()
        });
        total / u32::try_from(threads).expect("thread count fits u32")
    }
}

fn relay_direction(
    activity: ConnectionActivity,
    direction: Direction,
    chunks: u64,
    barrier: &std::sync::Barrier,
) -> Duration {
    let (mut source, mut sink) = match direction {
        Direction::Upload => (
            ActivityStream::new(MemoryIo, activity.clone()),
            ActivityStream::remote(MemoryIo, activity),
        ),
        Direction::Download => (
            ActivityStream::remote(MemoryIo, activity.clone()),
            ActivityStream::new(MemoryIo, activity),
        ),
    };
    let mut context = Context::from_waker(Waker::noop());
    let mut buffer = vec![0_u8; CHUNK];
    barrier.wait();
    let started = std::time::Instant::now();
    for _ in 0..chunks {
        let mut chunk = ReadBuf::new(&mut buffer);
        let _ = Pin::new(&mut source).poll_read(&mut context, &mut chunk);
        let _ = Pin::new(&mut sink).poll_write(&mut context, chunk.filled());
    }
    started.elapsed()
}

/// Reads fill the whole buffer and writes accept all of it, without copying.
struct MemoryIo;

impl AsyncRead for MemoryIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        buf.advance(buf.remaining());
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MemoryIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
