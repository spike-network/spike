//! Per-connection activity tracking and idle timeout wrappers.

use crate::runtime::stats::ConnectionActivityMarker;
use anyhow::Result;
use arc_swap::ArcSwapOption;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::time::Instant;

#[derive(Clone)]
pub struct ConnectionActivity {
    sender: watch::Sender<Instant>,
    connection_marker: Arc<ArcSwapOption<ConnectionActivityMarker>>,
    pending_upload_bytes: Arc<std::sync::atomic::AtomicU64>,
    pending_modified: Arc<std::sync::atomic::AtomicBool>,
    connection_id: Arc<std::sync::atomic::AtomicU64>,
    #[cfg(test)]
    pub(crate) epoch: Instant,
    #[cfg(not(test))]
    epoch: Instant,
    last_activity_us: Arc<std::sync::atomic::AtomicU64>,
    last_sent_us: Arc<std::sync::atomic::AtomicU64>,
}

/// Idle deadlines are computed from the exact atomic timestamp; the watch
/// channel only wakes `wait_for_idle`, so notifications can be coalesced.
const MARK_THROTTLE_US: u64 = 100_000;

/// Accurate idle signal: exact last-activity timestamp plus a (throttled)
/// watch used purely as a wakeup.
pub struct IdleSignal {
    receiver: watch::Receiver<Instant>,
    #[cfg(test)]
    pub(crate) epoch: Instant,
    #[cfg(not(test))]
    epoch: Instant,
    last_activity_us: Arc<std::sync::atomic::AtomicU64>,
}

impl IdleSignal {
    pub(crate) fn last_activity(&self) -> Instant {
        let elapsed = self
            .last_activity_us
            .load(std::sync::atomic::Ordering::Relaxed);
        self.epoch + Duration::from_micros(elapsed)
    }
}

impl ConnectionActivity {
    pub fn channel() -> (Self, IdleSignal) {
        let epoch = Instant::now();
        let (sender, receiver) = watch::channel(epoch);
        let last_activity_us = Arc::new(std::sync::atomic::AtomicU64::new(0));
        (
            Self {
                sender,
                connection_marker: Arc::new(ArcSwapOption::empty()),
                pending_upload_bytes: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                pending_modified: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                connection_id: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                epoch,
                last_activity_us: Arc::clone(&last_activity_us),
                last_sent_us: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            },
            IdleSignal {
                receiver,
                epoch,
                last_activity_us,
            },
        )
    }

    pub(crate) fn bind(&self, connection_id: u64, marker: ConnectionActivityMarker) {
        marker.mark();
        self.connection_marker.store(Some(Arc::new(marker)));
        self.flush_pending_upload_bytes();
        self.flush_pending_modified();
        self.connection_id
            .store(connection_id, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn clear_binding(&self) {
        self.connection_marker.store(None);
        self.pending_modified
            .store(false, std::sync::atomic::Ordering::Relaxed);
        self.connection_id
            .store(0, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn connection_id(&self) -> Option<u64> {
        match self
            .connection_id
            .load(std::sync::atomic::Ordering::Acquire)
        {
            0 => None,
            connection_id => Some(connection_id),
        }
    }

    pub(crate) fn mark(&self) {
        use std::sync::atomic::Ordering;
        let now = Instant::now();
        let elapsed_us = now.duration_since(self.epoch).as_micros() as u64;
        self.record_elapsed_us(elapsed_us);
        let marker = self.connection_marker.load();
        if let Some(marker) = marker.as_ref() {
            marker.mark();
        }
        let last_sent = self.last_sent_us.load(Ordering::Relaxed);
        if elapsed_us.saturating_sub(last_sent) >= MARK_THROTTLE_US
            && self
                .last_sent_us
                .compare_exchange(last_sent, elapsed_us, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.sender.send_replace(now);
        }
    }

    #[cfg(test)]
    pub(crate) fn record_elapsed_us(&self, elapsed_us: u64) {
        self.record_elapsed_us_inner(elapsed_us);
    }

    #[cfg(not(test))]
    fn record_elapsed_us(&self, elapsed_us: u64) {
        self.record_elapsed_us_inner(elapsed_us);
    }

    fn record_elapsed_us_inner(&self, elapsed_us: u64) {
        use std::sync::atomic::Ordering;
        // Client and remote halves mark the same connection concurrently. A
        // delayed older call must not overwrite a newer activity timestamp.
        // Reading first skips the write when the other half already stored a
        // time at least as new, so the halves don't pull the line from each
        // other on every chunk.
        if elapsed_us > self.last_activity_us.load(Ordering::Relaxed) {
            self.last_activity_us
                .fetch_max(elapsed_us, Ordering::Relaxed);
        }
    }

    pub(crate) fn add_upload_bytes(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let marker = self.connection_marker.load();
        if let Some(marker) = marker.as_ref() {
            marker.add_upload_bytes(bytes);
            return;
        }
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        let _ = self.pending_upload_bytes.try_update(
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
            |current| Some(current.saturating_add(bytes)),
        );
        self.flush_pending_upload_bytes();
    }

    /// Marks the bound connection as modified by a rewrite, map-local rule or
    /// script. A change made before the connection exists is kept until
    /// `bind`.
    pub(crate) fn mark_modified(&self) {
        self.pending_modified
            .store(true, std::sync::atomic::Ordering::Release);
        self.flush_pending_modified();
    }

    fn flush_pending_modified(&self) {
        let marker = self.connection_marker.load();
        let Some(marker) = marker.as_ref() else {
            return;
        };
        if self
            .pending_modified
            .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            marker.mark_modified();
        }
    }

    fn flush_pending_upload_bytes(&self) {
        let marker = self.connection_marker.load();
        let Some(marker) = marker.as_ref() else {
            return;
        };
        let pending = self
            .pending_upload_bytes
            .swap(0, std::sync::atomic::Ordering::AcqRel);
        if pending > 0 {
            marker.add_upload_bytes(usize::try_from(pending).unwrap_or(usize::MAX));
        }
    }
}

pub(crate) struct ActivityStream<S> {
    inner: S,
    activity: ConnectionActivity,
    role: ActivityStreamRole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActivityStreamRole {
    Client,
    Remote,
}

impl<S> ActivityStream<S> {
    pub(crate) fn new(inner: S, activity: ConnectionActivity) -> Self {
        Self {
            inner,
            activity,
            role: ActivityStreamRole::Client,
        }
    }

    pub(crate) fn remote(inner: S, activity: ConnectionActivity) -> Self {
        Self {
            inner,
            activity,
            role: ActivityStreamRole::Remote,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn get_ref(&self) -> &S {
        &self.inner
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    #[cfg(target_os = "linux")]
    /// Replace the wrapped stream while keeping its activity accounting.
    pub(crate) fn map_inner<T>(self, map: impl FnOnce(S) -> T) -> ActivityStream<T> {
        ActivityStream {
            inner: map(self.inner),
            activity: self.activity,
            role: self.role,
        }
    }

    pub(crate) fn record_read(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.activity.mark();
        match self.role {
            ActivityStreamRole::Client => self.activity.add_upload_bytes(bytes),
            ActivityStreamRole::Remote => {
                let marker = self.activity.connection_marker.load();
                if let Some(marker) = marker.as_ref() {
                    marker.record_first_remote_byte();
                }
            }
        }
    }

    pub(crate) fn record_write(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.activity.mark();
        if self.role == ActivityStreamRole::Client {
            let marker = self.activity.connection_marker.load();
            if let Some(marker) = marker.as_ref() {
                marker.add_download_bytes(bytes);
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let filled = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(&result, Poll::Ready(Ok(()))) && buf.filled().len() > filled {
            this.record_read(buf.filled().len() - filled);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = &result {
            this.record_write(*written);
        }
        result
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(written)) = &result {
            this.record_write(*written);
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(crate) async fn enforce_idle_timeout<F, T>(
    operation: F,
    activity: IdleSignal,
    timeout: Duration,
) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    tokio::select! {
        biased;
        result = operation => result,
        _ = wait_for_idle(activity, timeout) => {
            Err(TcpIdleTimeout { timeout }.into())
        }
    }
}

#[derive(Debug)]
struct TcpIdleTimeout {
    timeout: Duration,
}

impl fmt::Display for TcpIdleTimeout {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "TCP connection idle timeout after {} ms",
            self.timeout.as_millis()
        )
    }
}

impl std::error::Error for TcpIdleTimeout {}

pub(crate) fn idle_timeout_duration(error: &anyhow::Error) -> Option<Duration> {
    error
        .downcast_ref::<TcpIdleTimeout>()
        .map(|timeout| timeout.timeout)
}

async fn wait_for_idle(mut signal: IdleSignal, timeout: Duration) {
    loop {
        let deadline = signal
            .last_activity()
            .max(*signal.receiver.borrow_and_update())
            + timeout;
        match tokio::time::timeout_at(deadline, signal.receiver.changed()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => std::future::pending::<()>().await,
            Err(_) => {
                if Instant::now().saturating_duration_since(signal.last_activity()) >= timeout {
                    return;
                }
            }
        }
    }
}
