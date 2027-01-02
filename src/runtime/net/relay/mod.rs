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
use first_chunk::FirstChunk;
pub(crate) use first_chunk::RelayObservers;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
#[cfg(any(target_os = "linux", test))]
use tokio::io::AsyncWriteExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const INITIAL_RELAY_BUFFER_SIZE: usize = 8 * 1024;
/// Bytes the splice relay peeks for first-chunk observers; enough for a banner line.
#[cfg(target_os = "linux")]
const FIRST_CHUNK_PEEK: usize = 512;
const MAX_RELAY_BUFFER_SIZE: usize = 128 * 1024;
const MAX_WRITES_PER_TURN: usize = 16;
const SNELL_HALF_CLOSE_GRACE: std::time::Duration = std::time::Duration::from_millis(25);

/// Copy one direction until EOF, then signal EOF on the write side so the
/// peer observes a clean shutdown instead of hanging on an open connection.
#[cfg(any(target_os = "linux", test))]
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
#[cfg(any(target_os = "linux", test))]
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
        tracing::debug!("relay: starting bidirectional splice");
        return finish_relay_tasks(splice::tasks(a, b, pipes, observers)).await;
    }
    relay_copy(a, b, observers).await
}

async fn relay_copy<A, B>(a: A, b: B, observers: RelayObservers) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tracing::debug!("relay: starting single-task bidirectional copy");
    BidirectionalRelay::new(a, b, observers).await
}

struct CopyHalf {
    buf: Vec<u8>,
    pos: usize,
    cap: usize,
    full_read: bool,
    unflushed: bool,
    observer: Option<FirstChunk>,
    state: HalfState,
}

enum HalfState {
    Active,
    FlushingForShutdown,
    FlushingForError(Option<std::io::Error>),
    ShuttingDown,
    Done,
}

enum DirectionOutcome {
    CleanEof,
    IoError(std::io::Error),
    Panicked(String),
}

impl DirectionOutcome {
    fn is_snell_reply_error(&self) -> bool {
        matches!(self, Self::IoError(error) if crate::runtime::outbound::snell::is_reply_error(error))
    }
}

enum HalfStep {
    Yielded,
    Pending,
    CoopPending,
    Done(DirectionOutcome),
}

impl CopyHalf {
    fn new(observer: Option<FirstChunk>) -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
            cap: 0,
            full_read: false,
            unflushed: false,
            observer,
            state: HalfState::Active,
        }
    }

    fn poll_step<R, W>(&mut self, cx: &mut TaskContext<'_>, read: &mut R, write: &mut W) -> HalfStep
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.poll_step_inner(cx, read, write)
        })) {
            Ok(step) => step,
            Err(payload) => {
                self.state = HalfState::Done;
                self.observer = None;
                self.buf = Vec::new();
                HalfStep::Done(DirectionOutcome::Panicked(panic_message(payload)))
            }
        }
    }

    fn poll_step_inner<R, W>(
        &mut self,
        cx: &mut TaskContext<'_>,
        read: &mut R,
        write: &mut W,
    ) -> HalfStep
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut writes = 0usize;
        loop {
            if writes >= MAX_WRITES_PER_TURN && matches!(self.state, HalfState::Active) {
                return HalfStep::Yielded;
            }
            let coop = match tokio::task::coop::poll_proceed(cx) {
                Poll::Ready(coop) => coop,
                Poll::Pending => return HalfStep::CoopPending,
            };
            match &mut self.state {
                HalfState::Active => {
                    if self.pos < self.cap {
                        match Pin::new(&mut *write).poll_write(cx, &self.buf[self.pos..self.cap]) {
                            Poll::Ready(Ok(0)) => {
                                coop.made_progress();
                                self.state = HalfState::Done;
                                return HalfStep::Done(DirectionOutcome::IoError(relay_io_error(
                                    "write",
                                    std::io::ErrorKind::WriteZero.into(),
                                )));
                            }
                            Poll::Ready(Ok(written)) => {
                                coop.made_progress();
                                self.pos += written;
                                self.unflushed = true;
                                if self.pos == self.cap {
                                    self.pos = 0;
                                    self.cap = 0;
                                    if self.full_read && self.buf.len() < MAX_RELAY_BUFFER_SIZE {
                                        let next = (self.buf.len() * 2).min(MAX_RELAY_BUFFER_SIZE);
                                        self.buf.resize(next, 0);
                                    }
                                    self.full_read = false;
                                }
                                writes += 1;
                            }
                            Poll::Ready(Err(error)) => {
                                coop.made_progress();
                                self.state = HalfState::Done;
                                return HalfStep::Done(DirectionOutcome::IoError(relay_io_error(
                                    "write", error,
                                )));
                            }
                            Poll::Pending => return HalfStep::Pending,
                        }
                    } else {
                        if self.buf.is_empty() {
                            // Keep idle and low-volume connections cheap, while allowing
                            // sustained transfers to grow to MAX_RELAY_BUFFER_SIZE.
                            self.buf.resize(INITIAL_RELAY_BUFFER_SIZE, 0);
                        }
                        let mut read_buf = ReadBuf::new(&mut self.buf);
                        match Pin::new(&mut *read).poll_read(cx, &mut read_buf) {
                            Poll::Ready(Ok(())) => {
                                coop.made_progress();
                                let count = read_buf.filled().len();
                                if count == 0 {
                                    self.observer = None;
                                    self.buf = Vec::new();
                                    self.state = if self.unflushed {
                                        HalfState::FlushingForShutdown
                                    } else {
                                        HalfState::ShuttingDown
                                    };
                                } else {
                                    if let Some(observe) = self.observer.take() {
                                        observe(&self.buf[..count]);
                                    }
                                    self.pos = 0;
                                    self.cap = count;
                                    self.full_read = count == self.buf.len();
                                }
                            }
                            Poll::Ready(Err(error)) => {
                                coop.made_progress();
                                let error = relay_io_error("read", error);
                                self.observer = None;
                                self.buf = Vec::new();
                                if self.unflushed {
                                    self.state = HalfState::FlushingForError(Some(error));
                                } else {
                                    self.state = HalfState::Done;
                                    return HalfStep::Done(DirectionOutcome::IoError(error));
                                }
                            }
                            Poll::Pending => {
                                if self.unflushed {
                                    match Pin::new(&mut *write).poll_flush(cx) {
                                        Poll::Ready(Ok(())) => {
                                            self.unflushed = false;
                                        }
                                        Poll::Ready(Err(error)) => {
                                            coop.made_progress();
                                            self.unflushed = false;
                                            self.state = HalfState::Done;
                                            return HalfStep::Done(DirectionOutcome::IoError(
                                                relay_io_error("flush", error),
                                            ));
                                        }
                                        Poll::Pending => {}
                                    }
                                }
                                return HalfStep::Pending;
                            }
                        }
                    }
                }
                HalfState::FlushingForShutdown => match Pin::new(&mut *write).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        coop.made_progress();
                        self.unflushed = false;
                        self.state = HalfState::ShuttingDown;
                    }
                    Poll::Ready(Err(error)) => {
                        coop.made_progress();
                        self.unflushed = false;
                        self.state = HalfState::Done;
                        return HalfStep::Done(DirectionOutcome::IoError(relay_io_error(
                            "flush", error,
                        )));
                    }
                    Poll::Pending => return HalfStep::Pending,
                },
                HalfState::FlushingForError(error) => match Pin::new(&mut *write).poll_flush(cx) {
                    Poll::Ready(Ok(())) | Poll::Ready(Err(_)) => {
                        coop.made_progress();
                        self.unflushed = false;
                        let error = error
                            .take()
                            .expect("read error must be present while flushing");
                        self.state = HalfState::Done;
                        return HalfStep::Done(DirectionOutcome::IoError(error));
                    }
                    Poll::Pending => return HalfStep::Pending,
                },
                HalfState::ShuttingDown => match Pin::new(&mut *write).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => {
                        coop.made_progress();
                        self.state = HalfState::Done;
                        return HalfStep::Done(DirectionOutcome::CleanEof);
                    }
                    Poll::Ready(Err(error)) => {
                        coop.made_progress();
                        self.state = HalfState::Done;
                        return HalfStep::Done(DirectionOutcome::IoError(relay_io_error(
                            "shutdown", error,
                        )));
                    }
                    Poll::Pending => return HalfStep::Pending,
                },
                HalfState::Done => return HalfStep::Done(DirectionOutcome::CleanEof),
            }
        }
    }
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_owned()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "task panicked".to_owned()
    }
}

#[derive(Clone, Copy)]
enum Direction {
    ClientToRemote,
    RemoteToClient,
}

enum RelayPhase {
    BothActive,
    ClientDone,
    RemoteDone,
    SnellReplyGrace {
        snell_error: Option<anyhow::Error>,
        deadline: Pin<Box<tokio::time::Sleep>>,
    },
    Finished,
}

/// Single-task bidirectional relay over `&mut A` and `&mut B`, avoiding both
/// `tokio::io::split`'s `BiLock` contention and per-direction task spawns.
struct BidirectionalRelay<A, B> {
    a: A,
    b: B,
    client_to_remote: CopyHalf,
    remote_to_client: CopyHalf,
    phase: RelayPhase,
    client_first: bool,
}

impl<A, B> BidirectionalRelay<A, B> {
    fn new(a: A, b: B, observers: RelayObservers) -> Self {
        Self {
            a,
            b,
            client_to_remote: CopyHalf::new(observers.upload),
            remote_to_client: CopyHalf::new(observers.download),
            phase: RelayPhase::BothActive,
            client_first: true,
        }
    }
}

impl<A, B> Future for BidirectionalRelay<A, B>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut c2r_pending = false;
        let mut r2c_pending = false;
        loop {
            match &mut this.phase {
                RelayPhase::BothActive => {
                    let order = if this.client_first {
                        [Direction::ClientToRemote, Direction::RemoteToClient]
                    } else {
                        [Direction::RemoteToClient, Direction::ClientToRemote]
                    };
                    this.client_first = !this.client_first;

                    let mut phase_changed = false;
                    for direction in order {
                        match direction {
                            Direction::ClientToRemote => {
                                if c2r_pending {
                                    continue;
                                }
                                match this
                                    .client_to_remote
                                    .poll_step(cx, &mut this.a, &mut this.b)
                                {
                                    HalfStep::Yielded => {}
                                    HalfStep::Pending => c2r_pending = true,
                                    HalfStep::CoopPending => return Poll::Pending,
                                    HalfStep::Done(outcome) => {
                                        match classify_direction_outcome(
                                            "client->remote",
                                            outcome,
                                            false,
                                        ) {
                                            Ok(RelayTaskCompletion::CleanEof) => {
                                                this.phase = RelayPhase::ClientDone;
                                                phase_changed = true;
                                                break;
                                            }
                                            Ok(RelayTaskCompletion::ExpectedDisconnect) => {
                                                this.phase = RelayPhase::Finished;
                                                return Poll::Ready(Ok(()));
                                            }
                                            Err(error) => {
                                                this.phase = RelayPhase::Finished;
                                                return Poll::Ready(Err(error));
                                            }
                                        }
                                    }
                                }
                            }
                            Direction::RemoteToClient => {
                                if r2c_pending {
                                    continue;
                                }
                                match this
                                    .remote_to_client
                                    .poll_step(cx, &mut this.b, &mut this.a)
                                {
                                    HalfStep::Yielded => {}
                                    HalfStep::Pending => r2c_pending = true,
                                    HalfStep::CoopPending => return Poll::Pending,
                                    HalfStep::Done(outcome) => {
                                        let is_snell_reply = outcome.is_snell_reply_error();
                                        match classify_direction_outcome(
                                            "remote->client",
                                            outcome,
                                            false,
                                        ) {
                                            Ok(RelayTaskCompletion::CleanEof) => {
                                                this.phase = RelayPhase::RemoteDone;
                                                phase_changed = true;
                                                break;
                                            }
                                            Ok(RelayTaskCompletion::ExpectedDisconnect) => {
                                                this.phase = RelayPhase::Finished;
                                                return Poll::Ready(Ok(()));
                                            }
                                            Err(error) if is_snell_reply => {
                                                this.phase = RelayPhase::SnellReplyGrace {
                                                    snell_error: Some(error),
                                                    deadline: Box::pin(tokio::time::sleep(
                                                        SNELL_HALF_CLOSE_GRACE,
                                                    )),
                                                };
                                                phase_changed = true;
                                                break;
                                            }
                                            Err(error) => {
                                                this.phase = RelayPhase::Finished;
                                                return Poll::Ready(Err(error));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if phase_changed {
                        continue;
                    }
                    if c2r_pending && r2c_pending {
                        return Poll::Pending;
                    }
                }
                RelayPhase::ClientDone => {
                    match this
                        .remote_to_client
                        .poll_step(cx, &mut this.b, &mut this.a)
                    {
                        HalfStep::Yielded => {}
                        HalfStep::Pending | HalfStep::CoopPending => return Poll::Pending,
                        HalfStep::Done(outcome) => {
                            this.phase = RelayPhase::Finished;
                            return Poll::Ready(
                                classify_direction_outcome("remote->client", outcome, true)
                                    .map(|_| ()),
                            );
                        }
                    }
                }
                RelayPhase::RemoteDone => {
                    match this
                        .client_to_remote
                        .poll_step(cx, &mut this.a, &mut this.b)
                    {
                        HalfStep::Yielded => {}
                        HalfStep::Pending | HalfStep::CoopPending => return Poll::Pending,
                        HalfStep::Done(outcome) => {
                            this.phase = RelayPhase::Finished;
                            return Poll::Ready(
                                classify_direction_outcome("client->remote", outcome, false)
                                    .map(|_| ()),
                            );
                        }
                    }
                }
                RelayPhase::SnellReplyGrace {
                    snell_error,
                    deadline,
                } => match this
                    .client_to_remote
                    .poll_step(cx, &mut this.a, &mut this.b)
                {
                    HalfStep::Yielded => {
                        if deadline.as_mut().poll(cx).is_ready() {
                            let error = snell_error
                                .take()
                                .expect("snell error must be present during grace");
                            this.phase = RelayPhase::Finished;
                            return Poll::Ready(Err(error));
                        }
                    }
                    HalfStep::Pending => {
                        if deadline.as_mut().poll(cx).is_ready() {
                            let error = snell_error
                                .take()
                                .expect("snell error must be present during grace");
                            this.phase = RelayPhase::Finished;
                            return Poll::Ready(Err(error));
                        }
                        return Poll::Pending;
                    }
                    HalfStep::CoopPending => return Poll::Pending,
                    HalfStep::Done(outcome) => {
                        let snell_error = snell_error
                            .take()
                            .expect("snell error must be present during grace");
                        this.phase = RelayPhase::Finished;
                        let result =
                            match classify_direction_outcome("client->remote", outcome, false) {
                                Ok(RelayTaskCompletion::CleanEof) => Ok(()),
                                Ok(RelayTaskCompletion::ExpectedDisconnect) => Err(snell_error),
                                Err(client_error) => Err(client_error),
                            };
                        return Poll::Ready(result);
                    }
                },
                RelayPhase::Finished => return Poll::Ready(Ok(())),
            }
        }
    }
}

fn classify_direction_outcome(
    direction: &'static str,
    outcome: DirectionOutcome,
    peer_closed: bool,
) -> Result<RelayTaskCompletion> {
    match outcome {
        DirectionOutcome::CleanEof => Ok(RelayTaskCompletion::CleanEof),
        DirectionOutcome::IoError(error) => {
            classify_relay_io_result(direction, Err(error), peer_closed)
        }
        DirectionOutcome::Panicked(message) => Err(anyhow::anyhow!("{message}"))
            .with_context(|| format!("relay {direction} task failed")),
    }
}

#[cfg(any(target_os = "linux", test))]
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

#[cfg(any(target_os = "linux", test))]
enum FirstRelayTask {
    ClientToRemote(std::result::Result<std::io::Result<()>, tokio::task::JoinError>),
    RemoteToClient(std::result::Result<std::io::Result<()>, tokio::task::JoinError>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelayTaskCompletion {
    CleanEof,
    ExpectedDisconnect,
}

#[cfg(any(target_os = "linux", test))]
async fn abort_relay_task(task: &mut tokio::task::JoinHandle<std::io::Result<()>>) {
    task.abort();
    // Stream adapters return Pending instead of blocking inside a poll, so the
    // aborted task stops at its next scheduling point. Waiting for it means
    // the peer stream is dropped before the relay result is reported.
    let _ = task.await;
}

#[cfg(any(target_os = "linux", test))]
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

#[cfg(any(target_os = "linux", test))]
fn relay_task_has_snell_reply_error(
    result: &std::result::Result<std::io::Result<()>, tokio::task::JoinError>,
) -> bool {
    matches!(result, Ok(Err(error)) if crate::runtime::outbound::snell::is_reply_error(error))
}

#[cfg(any(target_os = "linux", test))]
fn finish_relay_task(
    direction: &'static str,
    result: std::result::Result<std::io::Result<()>, tokio::task::JoinError>,
    peer_closed: bool,
) -> Result<RelayTaskCompletion> {
    let result = result.with_context(|| format!("relay {direction} task failed"))?;
    classify_relay_io_result(direction, result, peer_closed)
}

fn classify_relay_io_result(
    direction: &'static str,
    result: std::io::Result<()>,
    peer_closed: bool,
) -> Result<RelayTaskCompletion> {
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

#[cfg(any(target_os = "linux", test))]
struct RelayTasks {
    client_to_remote: tokio::task::JoinHandle<std::io::Result<()>>,
    remote_to_client: tokio::task::JoinHandle<std::io::Result<()>>,
}

#[cfg(any(target_os = "linux", test))]
impl Drop for RelayTasks {
    fn drop(&mut self) {
        self.client_to_remote.abort();
        self.remote_to_client.abort();
    }
}
