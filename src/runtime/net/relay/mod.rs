//! Bidirectional byte relay between an accepted client stream and an
//! outbound stream, shared by the HTTP, SOCKS5 and transparent inbounds.

#[cfg(all(target_os = "linux", feature = "bench-internals"))]
pub mod bench;
mod first_chunk;
#[cfg(target_os = "linux")]
mod splice;
#[cfg(test)]
pub(crate) mod tests;

use anyhow::{Context, Result};
#[cfg(target_os = "linux")]
use first_chunk::FirstChunk;
pub(crate) use first_chunk::RelayObservers;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

const INITIAL_RELAY_BUFFER_SIZE: usize = 8 * 1024;
/// Bytes the splice relay peeks for first-chunk observers; enough for a banner line.
#[cfg(target_os = "linux")]
const FIRST_CHUNK_PEEK: usize = 512;
const MAX_RELAY_BUFFER_SIZE: usize = 32 * 1024;
const SNELL_HALF_CLOSE_GRACE: std::time::Duration = std::time::Duration::from_millis(25);

/// Copy one direction until EOF, then signal EOF on the write side so the
/// peer observes a clean shutdown instead of hanging on an open connection.
async fn copy_then_shutdown<R, W>(read: &mut R, write: &mut W) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // Keep idle and low-volume connections cheap, while allowing sustained
    // transfers to grow to the larger throughput-oriented buffer.
    let mut buf = vec![0u8; INITIAL_RELAY_BUFFER_SIZE];
    let mut unflushed = false;
    loop {
        let n = match read_or_flush(read, write, &mut buf, &mut unflushed).await {
            Ok(n) => n,
            Err(error) => {
                if unflushed {
                    let _ = write.flush().await;
                }
                return Err(error);
            }
        };
        if n == 0 {
            break;
        }
        write
            .write_all(&buf[..n])
            .await
            .map_err(|error| relay_io_error("write", error))?;
        unflushed = true;
        if n == buf.len() && buf.len() < MAX_RELAY_BUFFER_SIZE {
            buf.resize((buf.len() * 2).min(MAX_RELAY_BUFFER_SIZE), 0);
        }
    }
    if unflushed {
        write
            .flush()
            .await
            .map_err(|error| relay_io_error("flush", error))?;
    }
    write
        .shutdown()
        .await
        .map_err(|error| relay_io_error("shutdown", error))
}

/// Read the next chunk, flushing `write` whenever the reader has nothing
/// ready. Writers such as TLS streams report bytes as written while they
/// still sit in a record buffer behind a full socket; without this flush
/// they would wait for the next chunk, which never comes while the peer
/// waits for a response.
async fn read_or_flush<R, W>(
    read: &mut R,
    write: &mut W,
    buf: &mut [u8],
    unflushed: &mut bool,
) -> std::io::Result<usize>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    std::future::poll_fn(|context| {
        let mut read_buf = ReadBuf::new(&mut *buf);
        match std::pin::Pin::new(&mut *read).poll_read(context, &mut read_buf) {
            std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Ok(read_buf.filled().len())),
            std::task::Poll::Ready(Err(error)) => {
                std::task::Poll::Ready(Err(relay_io_error("read", error)))
            }
            std::task::Poll::Pending => {
                if *unflushed {
                    match std::pin::Pin::new(&mut *write).poll_flush(context) {
                        std::task::Poll::Ready(Ok(())) => *unflushed = false,
                        std::task::Poll::Ready(Err(error)) => {
                            *unflushed = false;
                            return std::task::Poll::Ready(Err(relay_io_error("flush", error)));
                        }
                        std::task::Poll::Pending => {}
                    }
                }
                std::task::Poll::Pending
            }
        }
    })
    .await
}

fn relay_io_error(stage: &'static str, error: std::io::Error) -> std::io::Error {
    let kind = error.kind();
    std::io::Error::new(
        kind,
        RelayIoStageError {
            stage,
            source: error,
        },
    )
}

#[derive(Debug)]
struct RelayIoStageError {
    stage: &'static str,
    source: std::io::Error,
}

impl std::fmt::Display for RelayIoStageError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} failed: {}", self.stage, self.source)
    }
}

impl std::error::Error for RelayIoStageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

pub async fn relay<A, B>(a: A, b: B) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    relay_observing(a, b, RelayObservers::default()).await
}

/// [`relay`] that also shows the first chunk in each direction to `observers`.
pub(crate) async fn relay_observing<A, B>(a: A, b: B, observers: RelayObservers) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    #[cfg(target_os = "linux")]
    if let Some(pipes) = splice::prepare(&a, &b) {
        return finish_relay_tasks(splice::tasks(a, b, pipes, observers)).await;
    }
    relay_copy(a, b, observers).await
}

async fn relay_copy<A, B>(a: A, b: B, observers: RelayObservers) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Two independent tasks, one per direction. An outbound read can stay
    // pending until request bytes flow (e.g. a VMess/Hysteria2 response header
    // the server only sends after the first request data); each direction
    // makes progress on its own task while the other waits.
    let (a_read, mut a_write) = tokio::io::split(a);
    let mut a_read = first_chunk::ObserveFirst::new(a_read, observers.upload);
    let (b_read, mut b_write) = tokio::io::split(b);
    let mut b_read = first_chunk::ObserveFirst::new(b_read, observers.download);
    tracing::debug!("relay: spawning two copy tasks");
    let client_to_remote =
        tokio::spawn(async move { copy_then_shutdown(&mut a_read, &mut b_write).await });
    let remote_to_client =
        tokio::spawn(async move { copy_then_shutdown(&mut b_read, &mut a_write).await });
    finish_relay_tasks(RelayTasks {
        client_to_remote,
        remote_to_client,
    })
    .await
}

async fn finish_relay_tasks(mut tasks: RelayTasks) -> Result<()> {
    let first = tokio::select! {
        biased;
        result = &mut tasks.client_to_remote => FirstRelayTask::ClientToRemote(result),
        result = &mut tasks.remote_to_client => FirstRelayTask::RemoteToClient(result),
    };
    match first {
        FirstRelayTask::ClientToRemote(result) => {
            match finish_relay_task("client->remote", result, false) {
                Ok(RelayTaskCompletion::CleanEof) => {
                    let result = (&mut tasks.remote_to_client).await;
                    finish_relay_task("remote->client", result, true).map(|_| ())
                }
                Ok(RelayTaskCompletion::ExpectedDisconnect) => {
                    abort_relay_task(&mut tasks.remote_to_client).await;
                    Ok(())
                }
                Err(error) => {
                    abort_relay_task(&mut tasks.remote_to_client).await;
                    Err(error)
                }
            }
        }
        FirstRelayTask::RemoteToClient(result) => {
            let is_snell_reply_error = relay_task_has_snell_reply_error(&result);
            match finish_relay_task("remote->client", result, false) {
                Ok(RelayTaskCompletion::CleanEof) => {
                    let result = (&mut tasks.client_to_remote).await;
                    finish_relay_task("client->remote", result, false).map(|_| ())
                }
                Ok(RelayTaskCompletion::ExpectedDisconnect) => {
                    abort_relay_task(&mut tasks.client_to_remote).await;
                    Ok(())
                }
                Err(error) if is_snell_reply_error => {
                    finish_snell_reply_race(error, &mut tasks.client_to_remote).await
                }
                Err(error) => {
                    abort_relay_task(&mut tasks.client_to_remote).await;
                    Err(error)
                }
            }
        }
    }
}

enum FirstRelayTask {
    ClientToRemote(std::result::Result<std::io::Result<()>, tokio::task::JoinError>),
    RemoteToClient(std::result::Result<std::io::Result<()>, tokio::task::JoinError>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelayTaskCompletion {
    CleanEof,
    ExpectedDisconnect,
}

async fn abort_relay_task(task: &mut tokio::task::JoinHandle<std::io::Result<()>>) {
    task.abort();
    // Stream adapters return Pending instead of blocking inside a poll, so the
    // aborted task stops at its next scheduling point. Waiting for it means
    // the peer stream is dropped before the relay result is reported.
    let _ = task.await;
}

async fn finish_snell_reply_race(
    snell_error: anyhow::Error,
    client_to_remote: &mut tokio::task::JoinHandle<std::io::Result<()>>,
) -> Result<()> {
    let client_result =
        match tokio::time::timeout(SNELL_HALF_CLOSE_GRACE, &mut *client_to_remote).await {
            Ok(result) => result,
            Err(_) => {
                abort_relay_task(client_to_remote).await;
                return Err(snell_error);
            }
        };
    match finish_relay_task("client->remote", client_result, false) {
        Ok(RelayTaskCompletion::CleanEof) => Ok(()),
        Ok(RelayTaskCompletion::ExpectedDisconnect) => Err(snell_error),
        Err(client_error) => Err(client_error),
    }
}

fn relay_task_has_snell_reply_error(
    result: &std::result::Result<std::io::Result<()>, tokio::task::JoinError>,
) -> bool {
    matches!(result, Ok(Err(error)) if crate::runtime::outbound::snell::is_reply_error(error))
}

fn finish_relay_task(
    direction: &'static str,
    result: std::result::Result<std::io::Result<()>, tokio::task::JoinError>,
    peer_closed: bool,
) -> Result<RelayTaskCompletion> {
    let result = result.with_context(|| format!("relay {direction} task failed"))?;
    match result {
        Ok(()) => Ok(RelayTaskCompletion::CleanEof),
        Err(error) if is_expected_relay_close(&error) => {
            tracing::debug!(direction, error = %error, "relay peer closed");
            Ok(RelayTaskCompletion::ExpectedDisconnect)
        }
        Err(error) if peer_closed && crate::runtime::outbound::snell::is_reply_error(&error) => {
            tracing::debug!(direction, error = %error, "relay peer cancelled during Snell reply");
            Ok(RelayTaskCompletion::ExpectedDisconnect)
        }
        Err(error) => Err(error).with_context(|| format!("relay {direction} I/O failed")),
    }
}

fn is_expected_relay_close(error: &std::io::Error) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(source) = current {
        if let Some(io_error) = source.downcast_ref::<std::io::Error>() {
            if matches!(
                io_error.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::NotConnected
            ) {
                return true;
            }
            // Many peers (and middleboxes) drop TLS without a close_notify
            // alert. rustls surfaces that as UnexpectedEof with this text;
            // treat it as a normal peer hang-up, not a connection failure.
            if is_tls_abrupt_close(io_error) {
                return true;
            }
        }
        if is_tls_abrupt_close_message(&source.to_string()) {
            return true;
        }
        // `io::Error::source` skips the error an adapter wrapped with
        // `io::Error::other`, so a peer reset inside it would read as a failure.
        current = match source
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            Some(inner) => Some(inner),
            None => source.source(),
        };
    }
    false
}

fn is_tls_abrupt_close(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::UnexpectedEof
        && is_tls_abrupt_close_message(&error.to_string())
}

fn is_tls_abrupt_close_message(message: &str) -> bool {
    message.contains("close_notify") || message.contains("close notify")
}

struct RelayTasks {
    client_to_remote: tokio::task::JoinHandle<std::io::Result<()>>,
    remote_to_client: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Drop for RelayTasks {
    fn drop(&mut self) {
        self.client_to_remote.abort();
        self.remote_to_client.abort();
    }
}
