//! Snell v6 connection reuse (Surge `reuse=true`).
//!
//! A reuse session is one established v6 TCP connection whose record stream
//! carries sequential logical connections: after a logical connection ends
//! (zero chunk / server EOF), the session returns to a pool and the next
//! CONNECT request is written on the same stream. Reference: sing-box
//! `sing-snell/internal/reuse`.

use super::client::{SnellV6Client, build_tcp_reader, parse_reply};
use super::record::{Reader, Writer};
use super::{CMD_CONNECT_V2, Mode};
use crate::runtime::outbound::AnyStream;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, split};

const POOL_SIZE_PER_KEY: usize = 8;
const ACTIVE: u8 = 0;
const READY: u8 = 1;
const CLOSED: u8 = 2;

// ---------------------------------------------------------------------------
// pool (strong refs: a pooled session must stay alive between uses)
// ---------------------------------------------------------------------------

#[derive(Clone, Hash, Eq, PartialEq)]
pub(crate) struct V6PoolKey {
    scope: String,
    server: String,
    port: u16,
    psk: String,
    user_key: String,
    mode: Mode,
}

static SESSION_POOL: OnceLock<StdMutex<HashMap<V6PoolKey, Vec<Arc<V6ReuseSession>>>>> =
    OnceLock::new();

fn pool() -> &'static StdMutex<HashMap<V6PoolKey, Vec<Arc<V6ReuseSession>>>> {
    SESSION_POOL.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn pool_key(client: &SnellV6Client, scope: &str, server: &str, port: u16) -> V6PoolKey {
    V6PoolKey {
        scope: scope.to_string(),
        server: server.to_string(),
        port,
        psk: String::from_utf8_lossy(&client.psk).into_owned(),
        user_key: String::from_utf8_lossy(&client.user_key).into_owned(),
        mode: client.mode,
    }
}

fn take_session(key: &V6PoolKey) -> Option<Arc<V6ReuseSession>> {
    let mut map = pool().lock().unwrap();
    let list = map.entry(key.clone()).or_default();
    for i in (0..list.len()).rev() {
        if list[i]
            .state
            .compare_exchange(READY, ACTIVE, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Some(list.swap_remove(i));
        }
    }
    None
}

fn store_session(key: V6PoolKey, session: &Arc<V6ReuseSession>) {
    let mut map = pool().lock().unwrap();
    let list = map.entry(key).or_default();
    if list.len() >= POOL_SIZE_PER_KEY {
        list.remove(0);
    }
    list.push(Arc::clone(session));
}

/// Drop all pooled sessions under a transport scope (policy reload/select).
pub(crate) fn clear_scope(scope: &str) {
    let mut map = pool().lock().unwrap();
    let keys: Vec<V6PoolKey> = map
        .keys()
        .filter(|key| key.scope == scope)
        .cloned()
        .collect();
    for key in keys {
        let list = map.get_mut(&key).unwrap();
        for session in list.drain(..) {
            session.close();
        }
        map.remove(&key);
    }
}

// ---------------------------------------------------------------------------
// reuse session: one established v6 TCP connection
// ---------------------------------------------------------------------------

pub(crate) struct V6ReuseSession {
    client: SnellV6Client,
    read: tokio::sync::Mutex<Option<tokio::io::ReadHalf<AnyStream>>>,
    write: tokio::sync::Mutex<Option<tokio::io::WriteHalf<AnyStream>>>,
    reader: tokio::sync::Mutex<Option<Reader>>,
    writer: tokio::sync::Mutex<Option<Writer>>,
    state: AtomicU8,
}

impl V6ReuseSession {
    fn new(
        client: SnellV6Client,
        read: tokio::io::ReadHalf<AnyStream>,
        write: tokio::io::WriteHalf<AnyStream>,
    ) -> Self {
        Self {
            client,
            read: tokio::sync::Mutex::new(Some(read)),
            write: tokio::sync::Mutex::new(Some(write)),
            reader: tokio::sync::Mutex::new(None),
            writer: tokio::sync::Mutex::new(None),
            state: AtomicU8::new(ACTIVE),
        }
    }

    pub(crate) fn close(&self) {
        self.state.store(CLOSED, Ordering::Release);
    }

    /// Transition Active -> Ready and return true if it was Active.
    fn mark_ready(&self) -> bool {
        self.state
            .compare_exchange(ACTIVE, READY, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

pub(crate) struct V6ReuseConn {
    session: Arc<V6ReuseSession>,
    key: V6PoolKey,
    reply_read: bool,
    read_closed: bool,
    write_closed: bool,
    released: bool,
    reply_future: Option<BoxFuture<io::Result<Vec<u8>>>>,
    read_future: Option<BoxFuture<io::Result<Option<Vec<u8>>>>>,
    write_future: Option<BoxFuture<io::Result<usize>>>,
    shutdown_future: Option<BoxFuture<io::Result<()>>>,
    pending: Vec<u8>,
    pending_pos: usize,
}

impl V6ReuseConn {
    /// Dial a logical connection: reuse a pooled session or open the caller's
    /// fresh TCP transport, then immediately write the CONNECT request.
    pub(crate) async fn dial(
        transport: AnyStream,
        client: SnellV6Client,
        scope: &str,
        host: &str,
        port: u16,
    ) -> Result<AnyStream> {
        let key = pool_key(&client, scope, host, port);
        let session = if let Some(session) = take_session(&key) {
            session
        } else {
            let (read, write) = split(transport);
            Arc::new(V6ReuseSession::new(client.clone(), read, write))
        };
        write_request(&session, host, port).await?;
        Ok(AnyStream::new(Self {
            session,
            key,
            reply_read: false,
            read_closed: false,
            write_closed: false,
            released: false,
            reply_future: None,
            read_future: None,
            write_future: None,
            shutdown_future: None,
            pending: Vec::new(),
            pending_pos: 0,
        }))
    }

    /// Return the session to the pool (or close it) after the logical
    /// connection ends cleanly on both sides.
    fn release(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let session = Arc::clone(&self.session);
        let key = self.key.clone();
        if self.read_closed && self.write_closed && session.mark_ready() {
            store_session(key, &session);
        } else {
            session.close();
        }
    }

    fn start_reply(&mut self) -> io::Result<()> {
        if self.reply_future.is_some() || self.reply_read {
            return Ok(());
        }
        let session = Arc::clone(&self.session);
        self.reply_future = Some(Box::pin(async move {
            if session.reader.lock().await.is_none() {
                let half = session
                    .read
                    .lock()
                    .await
                    .take()
                    .ok_or_else(|| io::Error::other("snell v6 read half taken"))?;
                let reader = build_tcp_reader(half, &session.client)
                    .await
                    .map_err(io::Error::other)?;
                *session.reader.lock().await = Some(reader);
            }
            let mut reader = session.reader.lock().await;
            let record = reader
                .as_mut()
                .unwrap()
                .read_record()
                .await
                .map_err(io::Error::other)?
                .ok_or_else(|| io::Error::other("snell v6 reply eof"))?;
            // The reply record carries the tunnel opcode plus any data the
            // server sent in the same frame; keep that data for the stream.
            Ok(parse_reply(Some(record))
                .map_err(io::Error::other)?
                .unwrap_or_default())
        }));
        Ok(())
    }

    fn start_read(&mut self) -> io::Result<()> {
        if self.read_future.is_some() || self.read_closed {
            return Ok(());
        }
        let session = Arc::clone(&self.session);
        self.read_future = Some(Box::pin(async move {
            let mut reader = session.reader.lock().await;
            let record = reader
                .as_mut()
                .ok_or_else(|| io::Error::other("snell v6 reader unavailable"))?
                .read_record()
                .await
                .map_err(io::Error::other)?;
            Ok(record)
        }));
        Ok(())
    }

    fn start_write(&mut self, buf: &[u8]) {
        if self.write_future.is_some() {
            return;
        }
        let session = Arc::clone(&self.session);
        let payload = buf.to_vec();
        let len = payload.len();
        self.write_future = Some(Box::pin(async move {
            let mut writer = session.writer.lock().await;
            writer
                .as_mut()
                .ok_or_else(|| io::Error::other("snell v6 writer unavailable"))?
                .write_bytes(&payload)
                .await
                .map_err(io::Error::other)?;
            Ok(len)
        }));
    }

    fn poll_write_operation(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<usize>> {
        let Some(future) = self.write_future.as_mut() else {
            return Poll::Ready(Err(io::Error::other(
                "snell v6 write operation unavailable",
            )));
        };
        match Pin::new(future).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                self.write_future = None;
                Poll::Ready(result)
            }
        }
    }
}

/// Write the CONNECT request on a session (first time builds the writer via
/// the handshake; later writes use the established record writer).
async fn write_request(session: &Arc<V6ReuseSession>, host: &str, port: u16) -> Result<()> {
    let mut request = Vec::with_capacity(host.len() + 8);
    session
        .client
        .encode_request(CMD_CONNECT_V2, host, port, &mut request)?;
    let mut writer_guard = session.writer.lock().await;
    if writer_guard.is_none() {
        let half = session
            .write
            .lock()
            .await
            .take()
            .ok_or_else(|| anyhow::anyhow!("snell v6 write half taken"))?;
        let writer = session
            .client
            .write_first_record_on(half, &request)
            .await
            .with_context(|| "snell v6 reuse request")?;
        *writer_guard = Some(writer);
    } else {
        writer_guard
            .as_mut()
            .unwrap()
            .write_bytes(&request)
            .await
            .with_context(|| "snell v6 reuse request")?;
    }
    Ok(())
}

impl AsyncRead for V6ReuseConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.pending_pos < self.pending.len() {
                let n = buf.remaining().min(self.pending.len() - self.pending_pos);
                buf.put_slice(&self.pending[self.pending_pos..self.pending_pos + n]);
                self.pending_pos += n;
                return Poll::Ready(Ok(()));
            }
            if self.read_closed {
                return Poll::Ready(Ok(()));
            }
            if !self.reply_read {
                if self.reply_future.is_none() {
                    self.start_reply()?;
                }
                let future = self.reply_future.as_mut().unwrap();
                match Pin::new(future).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(result) => {
                        self.reply_future = None;
                        let data = result?;
                        self.reply_read = true;
                        if !data.is_empty() {
                            self.pending = data;
                            self.pending_pos = 0;
                        }
                        continue;
                    }
                }
            }
            if self.read_future.is_none() {
                self.start_read()?;
            }
            let future = self.read_future.as_mut().unwrap();
            match Pin::new(future).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => {
                    self.read_future = None;
                    match result? {
                        Some(record) if record.is_empty() => {
                            // Zero chunk: server closed this logical connection.
                            self.read_closed = true;
                            if self.write_closed {
                                self.release();
                            }
                            return Poll::Ready(Ok(()));
                        }
                        Some(record) => {
                            self.pending = record;
                            self.pending_pos = 0;
                        }
                        None => {
                            self.read_closed = true;
                            self.release();
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
            }
        }
    }
}

impl AsyncWrite for V6ReuseConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "snell v6 stream is shut down",
            )));
        }
        if self.write_future.is_some() {
            return self.poll_write_operation(cx);
        }
        // The request was already written at dial time; data goes straight to
        // the session writer.
        self.start_write(buf);
        self.poll_write_operation(cx)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.write_future.is_some() {
            return match self.poll_write_operation(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(_)) => Poll::Ready(Ok(())),
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            };
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.write_closed {
            return Poll::Ready(Ok(()));
        }
        if self.write_future.is_some() {
            match self.poll_write_operation(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        if self.shutdown_future.is_none() {
            let session = Arc::clone(&self.session);
            self.shutdown_future = Some(Box::pin(async move {
                let mut writer = session.writer.lock().await;
                writer
                    .as_mut()
                    .ok_or_else(|| io::Error::other("snell v6 writer unavailable"))?
                    .write_zero_chunk()
                    .await
                    .map_err(io::Error::other)
            }));
        }
        let future = self.shutdown_future.as_mut().unwrap();
        match Pin::new(future).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                self.shutdown_future = None;
                result?;
                self.write_closed = true;
                if self.read_closed {
                    self.release();
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl Drop for V6ReuseConn {
    fn drop(&mut self) {
        self.release();
    }
}
