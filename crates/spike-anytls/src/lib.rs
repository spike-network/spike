//! AnyTLS multiplexed sessions and UDP-over-TCP framing.
//!
//! Spec: https://github.com/anytls/anytls-go/blob/main/docs/protocol.md

use anyhow::{Context, Result, bail};
use rand::Rng;
use sha2::{Digest, Sha256};
use spike_transport::AnyStream;
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tracing::debug;

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQ: u8 = 8;
const CMD_HEART_RESP: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;

const MAX_STREAMS_PER_SESSION: usize = 64;
/// Cap on queued wire frames per session. A slow upstream must not let a
/// fast client buffer without bound; data writers wait for permits while
/// control frames fall back to a non-blocking send.
const WRITE_QUEUE_FRAMES: u32 = 1024;
/// Bound remote data retained for one logical stream and for the complete
/// multiplexed session. AnyTLS has no per-stream receive window, so a full
/// logical stream applies backpressure to the shared TLS reader. This keeps
/// memory bounded and preserves bytes, at the cost of head-of-line blocking.
const READ_QUEUE_FRAMES_PER_STREAM: usize = 16;
const READ_QUEUE_FRAMES_PER_SESSION: usize = 256;
const UOT_V2_MAGIC_HOST: &str = "sp.v2.udp-over-tcp.arpa";

enum StreamMsg {
    Data(InboundFrame),
    Fin,
    Err(String),
}

struct InboundFrame {
    data: Vec<u8>,
    _session_permit: OwnedSemaphorePermit,
}

/// A logical stream capacity reservation owned by the session that issued it.
pub struct StreamReservation {
    active: Arc<AtomicUsize>,
    last_used: Arc<Mutex<Instant>>,
}

impl Drop for StreamReservation {
    fn drop(&mut self) {
        if let Ok(mut last_used) = self.last_used.lock() {
            *last_used = Instant::now();
        }
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

struct StreamEntry {
    tx: mpsc::Sender<StreamMsg>,
    close_reason: Arc<Mutex<Option<String>>>,
    _reservation: StreamReservation,
}

/// Failure opening a logical stream on an AnyTLS [`Session`].
#[derive(Debug)]
pub enum AnyTlsOpenError {
    /// Invalid stream request parameters (for example, an oversized hostname).
    /// The underlying session is unaffected.
    InvalidRequest(anyhow::Error),
    /// The server explicitly rejected or closed this stream before handshake
    /// completion (`CMD_SYNACK` error or `CMD_FIN` before `SYNACK`).
    /// The underlying session remains healthy for sibling and future streams.
    Rejected(String),
    /// A v2 peer did not send `CMD_SYNACK` within the open timeout.
    /// The session may still be healthy (for example, a slow remote target)
    /// and must be probed before eviction.
    SynAckTimeout,
    /// The underlying session transport died, received `CMD_ALERT`, or closed.
    Transport(anyhow::Error),
}

impl std::fmt::Display for AnyTlsOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRequest(err) | Self::Transport(err) => std::fmt::Display::fmt(err, f),
            Self::Rejected(msg) => f.write_str(msg),
            Self::SynAckTimeout => f.write_str("anytls v2 SYNACK timed out"),
        }
    }
}

impl std::error::Error for AnyTlsOpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidRequest(err) | Self::Transport(err) => err.source(),
            Self::Rejected(_) | Self::SynAckTimeout => None,
        }
    }
}

struct PendingOpen {
    tx: oneshot::Sender<std::result::Result<(), AnyTlsOpenError>>,
}

/// Serialised session write path with permit-based backpressure.
///
/// Every queued data frame carries its semaphore permit; the permit is only
/// released after the writer task has flushed the frame to the socket, so
/// at most `WRITE_QUEUE_FRAMES` data frames can be in flight or queued.
/// Control frames (`CMD_FIN`, `CMD_HEART_RESP`) bypass data permits while
/// staying in FIFO order on the same channel so `CMD_FIN` never overtakes
/// earlier `CMD_PSH` frames for the same stream.
#[derive(Clone)]
struct WritePipe {
    tx: mpsc::UnboundedSender<(Option<OwnedSemaphorePermit>, Vec<u8>)>,
    permits: Arc<Semaphore>,
    /// Wakers of streams parked on a full queue; the writer task wakes them
    /// whenever it flushes a frame and frees a permit.
    waiters: Arc<Mutex<Vec<Waker>>>,
    write_dead: Arc<AtomicBool>,
}

impl WritePipe {
    /// Queues a data frame, waiting for queue capacity so a slow upstream
    /// applies backpressure to the writers instead of growing memory.
    async fn send_frame(&self, cmd: u8, sid: u32, data: &[u8]) -> Result<()> {
        if self.write_dead.load(Ordering::Acquire) {
            bail!("anytls write closed");
        }
        if data.len() > u16::MAX as usize {
            bail!("anytls frame too large");
        }
        let permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow::anyhow!("anytls write closed"))?;
        if self.write_dead.load(Ordering::Acquire) {
            bail!("anytls write closed");
        }
        self.tx
            .send((Some(permit), build_frame(cmd, sid, data)))
            .map_err(|_| anyhow::anyhow!("anytls write closed"))?;
        Ok(())
    }

    /// Queue a control frame (`CMD_FIN`, `CMD_HEART_RESP`) without consuming
    /// data permits so control traffic is never dropped under data saturation.
    fn send_control_frame(&self, cmd: u8, sid: u32, data: &[u8]) -> Result<()> {
        if self.write_dead.load(Ordering::Acquire) {
            bail!("anytls write closed");
        }
        if data.len() > u16::MAX as usize {
            bail!("anytls frame too large");
        }
        self.tx
            .send((None, build_frame(cmd, sid, data)))
            .map_err(|_| anyhow::anyhow!("anytls write closed"))?;
        Ok(())
    }

    /// Register interest in freed permits, then re-check liveness and capacity.
    /// Registering before re-checking keeps a concurrent permit release or
    /// reader/writer exit from losing the wake-up.
    fn park(&self, cx: &TaskContext<'_>) {
        if let Ok(mut waiters) = self.waiters.lock()
            && !waiters
                .iter()
                .any(|existing| existing.will_wake(cx.waker()))
        {
            waiters.push(cx.waker().clone());
        }
    }

    fn wake_waiters(waiters: &Mutex<Vec<Waker>>) {
        if let Ok(mut waiters) = waiters.lock() {
            for waker in waiters.drain(..) {
                waker.wake();
            }
        }
    }
}

fn build_frame(cmd: u8, sid: u32, data: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(7 + data.len());
    frame.push(cmd);
    frame.extend_from_slice(&sid.to_be_bytes());
    frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
    frame.extend_from_slice(data);
    frame
}

/// An authenticated AnyTLS multiplexed session.
pub struct Session {
    /// Serialised write path with backpressure (full wire frames).
    write: WritePipe,
    next_sid: AtomicU32,
    active: Arc<AtomicUsize>,
    last_used: Arc<Mutex<Instant>>,
    rx_frames: Arc<AtomicU64>,
    dead: Arc<AtomicBool>,
    peer_v2: Arc<AtomicBool>,
    streams: Arc<Mutex<HashMap<u32, StreamEntry>>>,
    pending: Arc<Mutex<HashMap<u32, PendingOpen>>>,
    heartbeats: Arc<Mutex<Vec<oneshot::Sender<bool>>>>,
    reader: tokio::task::JoinHandle<()>,
    writer: tokio::task::JoinHandle<()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
    }
}

impl Session {
    /// Authenticate and start an AnyTLS session over an already TLS-wrapped stream.
    ///
    /// This boundary does not perform TLS; callers own the TCP and TLS setup.
    pub async fn from_raw(mut stream: AnyStream, password: &str) -> Result<Arc<Self>> {
        // Auth + settings on the still-unified stream
        auth_and_settings(&mut stream, password).await?;

        let (mut rd, mut wr) = tokio::io::split(stream);
        let (write_tx, mut write_rx) =
            mpsc::unbounded_channel::<(Option<OwnedSemaphorePermit>, Vec<u8>)>();
        let write_dead = Arc::new(AtomicBool::new(false));
        let write = WritePipe {
            tx: write_tx,
            permits: Arc::new(Semaphore::new(WRITE_QUEUE_FRAMES as usize)),
            waiters: Arc::new(Mutex::new(Vec::new())),
            write_dead: write_dead.clone(),
        };
        let heartbeats = Arc::new(Mutex::new(Vec::<oneshot::Sender<bool>>::new()));
        let write_dead_w = write_dead.clone();
        let write_permits_w = Arc::clone(&write.permits);
        let write_waiters = Arc::clone(&write.waiters);
        let heartbeats_w = Arc::clone(&heartbeats);

        let writer = spike_transport::tasks::spawn(async move {
            while let Some((permit, buf)) = write_rx.recv().await {
                let failed = match wr.write_all(&buf).await {
                    Ok(()) => wr.flush().await.is_err(),
                    Err(_) => true,
                };
                if failed {
                    drop(permit);
                    break;
                }
                // Release the queue slot only once the frame has reached the
                // socket, then let parked writers compete for the freed slot.
                if let Some(permit) = permit {
                    drop(permit);
                    WritePipe::wake_waiters(&write_waiters);
                }
            }
            write_dead_w.store(true, Ordering::Release);
            drop(write_rx);
            write_permits_w.close();
            WritePipe::wake_waiters(&write_waiters);
            if let Ok(mut waiters) = heartbeats_w.lock() {
                for tx in waiters.drain(..) {
                    let _ = tx.send(false);
                }
            }
            let _ = wr.shutdown().await;
        });

        let streams = Arc::new(Mutex::new(HashMap::new()));
        let pending = Arc::new(Mutex::new(HashMap::new()));
        let active = Arc::new(AtomicUsize::new(0));
        let last_used = Arc::new(Mutex::new(Instant::now()));
        let rx_frames = Arc::new(AtomicU64::new(0));
        let read_permits = Arc::new(Semaphore::new(READ_QUEUE_FRAMES_PER_SESSION));
        let dead = Arc::new(AtomicBool::new(false));
        let peer_v2 = Arc::new(AtomicBool::new(false));

        let streams_r = streams.clone();
        let pending_r = pending.clone();
        let heartbeats_r = Arc::clone(&heartbeats);
        let rx_frames_r = Arc::clone(&rx_frames);
        let read_permits_r = read_permits.clone();
        let dead_r = dead.clone();
        let peer_v2_r = peer_v2.clone();
        let write_r = write.clone();

        let reader = spike_transport::tasks::spawn(async move {
            let dispatch_state = DispatchState {
                streams: &streams_r,
                pending: &pending_r,
                heartbeats: &heartbeats_r,
                read_permits: &read_permits_r,
                write: &write_r,
                dead: &dead_r,
                peer_v2: &peer_v2_r,
            };
            loop {
                match read_frame(&mut rd).await {
                    Ok((cmd, sid, data)) => {
                        if cmd != CMD_ALERT {
                            rx_frames_r.fetch_add(1, Ordering::Release);
                        }
                        match dispatch(cmd, sid, data, &dispatch_state).await {
                            Ok(DispatchOutcome::Continue) => {}
                            Ok(DispatchOutcome::Alert(msg)) => {
                                debug!(alert = %msg, "anytls server alert");
                                break;
                            }
                            Err(e) => {
                                debug!(error = %e, "anytls dispatch");
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        debug!(error = %e, "anytls reader stop");
                        break;
                    }
                }
            }
            dead_r.store(true, Ordering::Release);
            write_r.permits.close();
            WritePipe::wake_waiters(&write_r.waiters);
            if let Ok(mut waiters) = heartbeats_r.lock() {
                for tx in waiters.drain(..) {
                    let _ = tx.send(false);
                }
            }
            if let Ok(mut p) = pending_r.lock() {
                for (_, pend) in p.drain() {
                    let _ = pend.tx.send(Err(AnyTlsOpenError::Transport(anyhow::anyhow!(
                        "anytls session closed"
                    ))));
                }
            }
            if let Ok(mut s) = streams_r.lock() {
                for (_, ent) in s.drain() {
                    if let Ok(mut reason) = ent.close_reason.lock() {
                        *reason = Some("session closed".into());
                    }
                    let _ = ent.tx.try_send(StreamMsg::Err("session closed".into()));
                }
            }
        });

        Ok(Arc::new(Self {
            write,
            next_sid: AtomicU32::new(1),
            active,
            last_used,
            rx_frames,
            dead,
            peer_v2,
            streams,
            pending,
            heartbeats,
            reader,
            writer,
        }))
    }

    pub fn alive(&self) -> bool {
        !self.dead.load(Ordering::Acquire) && !self.write.write_dead.load(Ordering::Acquire)
    }

    fn mark_dead(&self) {
        self.dead.store(true, Ordering::Release);
        self.write.permits.close();
        WritePipe::wake_waiters(&self.write.waiters);
        if let Ok(mut waiters) = self.heartbeats.lock() {
            for tx in waiters.drain(..) {
                let _ = tx.send(false);
            }
        }
    }

    /// Probe session liveness via `CMD_HEART_REQ` and wait up to `timeout` for
    /// `CMD_HEART_RESP`.
    ///
    /// Returns `true` when the peer answers the heartbeat or delivers any
    /// non-alert inbound frame during the probe window, preserving sibling
    /// streams under heavy downlink traffic where `CMD_HEART_RESP` may queue
    /// behind data frames. Marks the session dead and returns `false` if the
    /// transport is closed or zero inbound frames arrive before `timeout`.
    pub async fn probe_liveness(&self, timeout: Duration) -> bool {
        if !self.alive() {
            return false;
        }
        let start_rx_frames = self.rx_frames.load(Ordering::Acquire);
        let (tx, mut rx) = oneshot::channel();
        {
            let mut waiters = self.heartbeats.lock().unwrap();
            waiters.retain(|waiter| !waiter.is_closed());
            waiters.push(tx);
        }
        if !self.alive() {
            drop(rx);
            self.heartbeats
                .lock()
                .unwrap()
                .retain(|waiter| !waiter.is_closed());
            return false;
        }
        if self
            .write
            .send_control_frame(CMD_HEART_REQ, 0, &[])
            .is_err()
        {
            drop(rx);
            self.mark_dead();
            return false;
        }
        match tokio::time::timeout(timeout, &mut rx).await {
            Ok(Ok(true)) => true,
            Ok(Ok(false)) | Ok(Err(_)) => {
                self.mark_dead();
                false
            }
            Err(_) => match rx.try_recv() {
                Ok(true) => true,
                Ok(false) | Err(oneshot::error::TryRecvError::Closed) => {
                    self.mark_dead();
                    false
                }
                Err(oneshot::error::TryRecvError::Empty) => {
                    drop(rx);
                    if let Ok(mut waiters) = self.heartbeats.lock() {
                        waiters.retain(|waiter| !waiter.is_closed());
                    }
                    if self.alive() && self.rx_frames.load(Ordering::Acquire) != start_rx_frames {
                        return true;
                    }
                    self.mark_dead();
                    false
                }
            },
        }
    }

    pub fn stream_count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    /// Return elapsed idle time, or `None` if the activity lock is poisoned.
    pub fn idle_for(&self) -> Option<Duration> {
        self.last_used
            .lock()
            .ok()
            .map(|last_used| last_used.elapsed())
    }

    pub fn try_reserve_stream(&self) -> Option<StreamReservation> {
        let mut active = self.active.load(Ordering::Acquire);
        loop {
            if active >= MAX_STREAMS_PER_SESSION {
                return None;
            }
            match self.active.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(StreamReservation {
                        active: Arc::clone(&self.active),
                        last_used: Arc::clone(&self.last_used),
                    });
                }
                Err(current) => active = current,
            }
        }
    }

    /// Open a logical stream, consuming a reservation issued by this session's
    /// [`Session::try_reserve_stream`] method.
    pub async fn open_stream(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        open_timeout: Duration,
        reservation: StreamReservation,
    ) -> std::result::Result<MuxStream, AnyTlsOpenError> {
        self.open_stream_with_early_data(host, port, &[], open_timeout, reservation)
            .await
    }

    /// Open a UoT logical stream, consuming a reservation issued by this
    /// session's [`Session::try_reserve_stream`] method.
    pub async fn open_uot_stream(
        self: &Arc<Self>,
        open_timeout: Duration,
        reservation: StreamReservation,
    ) -> std::result::Result<MuxStream, AnyTlsOpenError> {
        let request = encode_uot_request();
        self.open_stream_with_early_data(UOT_V2_MAGIC_HOST, 0, &request, open_timeout, reservation)
            .await
    }

    async fn open_stream_with_early_data(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        early_data: &[u8],
        open_timeout: Duration,
        reservation: StreamReservation,
    ) -> std::result::Result<MuxStream, AnyTlsOpenError> {
        if !self.alive() {
            return Err(AnyTlsOpenError::Transport(anyhow::anyhow!(
                "anytls session dead"
            )));
        }

        let mut addr = Vec::new();
        append_socks_addr(&mut addr, host, port).map_err(AnyTlsOpenError::InvalidRequest)?;
        addr.extend_from_slice(early_data);

        // Allocate stream id (skip 0)
        let sid = loop {
            let id = self.next_sid.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                break id;
            }
        };

        let (data_tx, data_rx) = mpsc::channel(READ_QUEUE_FRAMES_PER_STREAM);
        let close_reason = Arc::new(Mutex::new(None));
        let (ack_tx, mut ack_rx) = oneshot::channel();

        {
            let mut streams = self.streams.lock().unwrap();
            streams.insert(
                sid,
                StreamEntry {
                    tx: data_tx,
                    close_reason: close_reason.clone(),
                    _reservation: reservation,
                },
            );
        }
        {
            let mut pending = self.pending.lock().unwrap();
            pending.insert(sid, PendingOpen { tx: ack_tx });
        }
        let mut guard = OpenStreamGuard {
            session: self,
            sid,
            syn_sent: false,
            armed: true,
        };
        if !self.alive() {
            return Err(AnyTlsOpenError::Transport(anyhow::anyhow!(
                "anytls session dead"
            )));
        }
        // v2 servers only send SYNACK after reading the SocksAddr and dialing
        // the target (HandshakeSuccess). Waiting for SYNACK before the address
        // deadlocks for ~8s and makes probes always hit the test timeout.
        // Protocol order: SYN -> PSH(SocksAddr) -> wait SYNACK.
        self.write
            .send_frame(CMD_SYN, sid, &[])
            .await
            .map_err(AnyTlsOpenError::Transport)?;
        guard.syn_sent = true;
        self.write
            .send_frame(CMD_PSH, sid, &addr)
            .await
            .map_err(AnyTlsOpenError::Transport)?;

        // Wait for SYNACK (v2) with timeout; v1 servers may never send one.
        // Early PSH from the remote also completes this wait (see dispatch).
        match tokio::time::timeout(open_timeout, &mut ack_rx).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => {
                guard.syn_sent = false;
                return Err(e);
            }
            Ok(Err(_)) => {
                guard.syn_sent = false;
                return Err(AnyTlsOpenError::Transport(anyhow::anyhow!(
                    "anytls SYNACK cancelled"
                )));
            }
            Err(_) => {
                let removed = self.pending.lock().unwrap().remove(&sid).is_some();
                if !removed {
                    match ack_rx.try_recv() {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            guard.syn_sent = false;
                            return Err(e);
                        }
                        Err(_) => {
                            guard.syn_sent = false;
                            return Err(AnyTlsOpenError::Transport(anyhow::anyhow!(
                                "anytls SYNACK cancelled"
                            )));
                        }
                    }
                } else if self.peer_v2.load(Ordering::Acquire) {
                    // Leave the shared session alive for sibling streams: dropping
                    // `guard` sends CMD_FIN and unregisters only `sid`, while the
                    // caller can probe session liveness before evicting.
                    return Err(AnyTlsOpenError::SynAckTimeout);
                }
            }
        }

        guard.armed = false;
        Ok(MuxStream {
            session: Arc::clone(self),
            sid,
            rx: data_rx,
            pending: None,
            pending_pos: 0,
            close_reason,
            read_closed: false,
            fin_sent: false,
        })
    }

    fn unregister(&self, sid: u32) {
        let _ = self.streams.lock().unwrap().remove(&sid);
        let _ = self.pending.lock().unwrap().remove(&sid);
    }
}

struct OpenStreamGuard<'a> {
    session: &'a Session,
    sid: u32,
    syn_sent: bool,
    armed: bool,
}

impl Drop for OpenStreamGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            if self.syn_sent {
                let _ = self
                    .session
                    .write
                    .send_control_frame(CMD_FIN, self.sid, &[]);
            }
            self.session.unregister(self.sid);
        }
    }
}

enum DispatchOutcome {
    Continue,
    Alert(String),
}

struct DispatchState<'a> {
    streams: &'a Mutex<HashMap<u32, StreamEntry>>,
    pending: &'a Mutex<HashMap<u32, PendingOpen>>,
    heartbeats: &'a Mutex<Vec<oneshot::Sender<bool>>>,
    read_permits: &'a Arc<Semaphore>,
    write: &'a WritePipe,
    dead: &'a AtomicBool,
    peer_v2: &'a AtomicBool,
}

fn server_settings_negotiated_v2(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    text.lines().any(|line| {
        let Some((key, value)) = line.trim().split_once('=') else {
            return false;
        };
        key.trim() == "v"
            && value
                .trim()
                .parse::<u32>()
                .is_ok_and(|version| version >= 2)
    })
}

async fn dispatch(
    cmd: u8,
    sid: u32,
    data: Vec<u8>,
    state: &DispatchState<'_>,
) -> Result<DispatchOutcome> {
    match cmd {
        CMD_WASTE => Ok(DispatchOutcome::Continue),
        CMD_HEART_REQ => {
            let _ = state.write.send_control_frame(CMD_HEART_RESP, sid, &[]);
            Ok(DispatchOutcome::Continue)
        }
        CMD_HEART_RESP => {
            if let Ok(mut waiters) = state.heartbeats.lock() {
                for tx in waiters.drain(..) {
                    let _ = tx.send(true);
                }
            }
            Ok(DispatchOutcome::Continue)
        }
        CMD_ALERT => {
            let msg = String::from_utf8_lossy(&data).into_owned();
            state.dead.store(true, Ordering::Release);
            state.write.permits.close();
            WritePipe::wake_waiters(&state.write.waiters);
            if let Ok(mut waiters) = state.heartbeats.lock() {
                for tx in waiters.drain(..) {
                    let _ = tx.send(false);
                }
            }
            if let Ok(mut p) = state.pending.lock() {
                for (_, pend) in p.drain() {
                    let _ = pend.tx.send(Err(AnyTlsOpenError::Transport(anyhow::anyhow!(
                        "anytls alert: {msg}"
                    ))));
                }
            }
            if let Ok(mut s) = state.streams.lock() {
                for (_, ent) in s.drain() {
                    if let Ok(mut reason) = ent.close_reason.lock() {
                        *reason = Some(msg.clone());
                    }
                    let _ = ent.tx.try_send(StreamMsg::Err(msg.clone()));
                }
            }
            Ok(DispatchOutcome::Alert(msg))
        }
        CMD_SYNACK => {
            state.peer_v2.store(true, Ordering::Release);
            if let Ok(mut p) = state.pending.lock()
                && let Some(pend) = p.remove(&sid)
            {
                if data.is_empty() {
                    let _ = pend.tx.send(Ok(()));
                } else {
                    let _ = state.streams.lock().ok().and_then(|mut s| s.remove(&sid));
                    let _ = pend.tx.send(Err(AnyTlsOpenError::Rejected(format!(
                        "anytls SYNACK error: {}",
                        String::from_utf8_lossy(&data)
                    ))));
                }
            }
            Ok(DispatchOutcome::Continue)
        }
        CMD_SETTINGS => Ok(DispatchOutcome::Continue),
        CMD_SERVER_SETTINGS => {
            if server_settings_negotiated_v2(&data) {
                state.peer_v2.store(true, Ordering::Release);
            }
            Ok(DispatchOutcome::Continue)
        }
        CMD_PSH => {
            // Early data can substitute for SYNACK on v1 servers
            if let Ok(mut p) = state.pending.lock()
                && let Some(pend) = p.remove(&sid)
            {
                let _ = pend.tx.send(Ok(()));
            }
            let Some(tx) = state
                .streams
                .lock()
                .ok()
                .and_then(|s| s.get(&sid).map(|entry| entry.tx.clone()))
            else {
                return Ok(DispatchOutcome::Continue);
            };
            // Dropping a full frame would corrupt the logical byte stream.
            // Since the protocol has no receive-window update or stream reset,
            // lossless bounded-memory handling must backpressure shared input.
            let permit = state
                .read_permits
                .clone()
                .acquire_owned()
                .await
                .context("anytls inbound session queue closed")?;
            if tx
                .send(StreamMsg::Data(InboundFrame {
                    data,
                    _session_permit: permit,
                }))
                .await
                .is_err()
            {
                close_stream(sid, None, state.streams, state.pending);
            }
            Ok(DispatchOutcome::Continue)
        }
        CMD_FIN => {
            if let Ok(mut p) = state.pending.lock()
                && let Some(pend) = p.remove(&sid)
            {
                let _ = state.streams.lock().ok().and_then(|mut s| s.remove(&sid));
                let _ = pend.tx.send(Err(AnyTlsOpenError::Rejected(
                    "anytls stream closed before SYNACK".into(),
                )));
                return Ok(DispatchOutcome::Continue);
            }
            let tx = state
                .streams
                .lock()
                .ok()
                .and_then(|s| s.get(&sid).map(|entry| entry.tx.clone()));
            if let Some(tx) = tx
                && tx.send(StreamMsg::Fin).await.is_err()
            {
                close_stream(sid, None, state.streams, state.pending);
            }
            Ok(DispatchOutcome::Continue)
        }
        _ => Ok(DispatchOutcome::Continue),
    }
}

fn close_stream(
    sid: u32,
    reason: Option<&str>,
    streams: &Mutex<HashMap<u32, StreamEntry>>,
    pending: &Mutex<HashMap<u32, PendingOpen>>,
) {
    let entry = streams.lock().ok().and_then(|mut s| s.remove(&sid));
    if let Some(entry) = entry
        && let Some(reason) = reason
        && let Ok(mut close_reason) = entry.close_reason.lock()
    {
        *close_reason = Some(reason.to_string());
    }
    if let Ok(mut pending) = pending.lock()
        && let Some(open) = pending.remove(&sid)
    {
        let message = reason.unwrap_or("anytls stream closed");
        let _ = open.tx.send(Err(AnyTlsOpenError::Transport(anyhow::anyhow!(
            message.to_string()
        ))));
    }
}

/// One logical stream carried by a [`Session`].
pub struct MuxStream {
    session: Arc<Session>,
    sid: u32,
    rx: mpsc::Receiver<StreamMsg>,
    pending: Option<InboundFrame>,
    pending_pos: usize,
    close_reason: Arc<Mutex<Option<String>>>,
    read_closed: bool,
    fin_sent: bool,
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        if !self.fin_sent {
            let _ = self
                .session
                .write
                .send_control_frame(CMD_FIN, self.sid, &[]);
            self.fin_sent = true;
        }
        self.session.unregister(self.sid);
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Some(frame) = self.pending.as_ref()
                && self.pending_pos < frame.data.len()
            {
                let frame_len = frame.data.len();
                let end = (self.pending_pos + buf.remaining()).min(frame_len);
                buf.put_slice(&frame.data[self.pending_pos..end]);
                self.pending_pos = end;
                if self.pending_pos >= frame_len {
                    self.pending = None;
                    self.pending_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.read_closed {
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.rx).poll_recv(cx) {
                Poll::Ready(Some(StreamMsg::Data(frame))) => {
                    if frame.data.is_empty() {
                        continue;
                    }
                    self.pending = Some(frame);
                    self.pending_pos = 0;
                }
                Poll::Ready(Some(StreamMsg::Fin)) => {
                    self.read_closed = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(StreamMsg::Err(e))) => {
                    self.read_closed = true;
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, e)));
                }
                Poll::Ready(None) => {
                    self.read_closed = true;
                    let reason = self
                        .close_reason
                        .lock()
                        .ok()
                        .and_then(|reason| reason.clone());
                    return match reason {
                        Some(reason) => {
                            Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, reason)))
                        }
                        None => Poll::Ready(Ok(())),
                    };
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.fin_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls stream closed",
            )));
        }
        if !self.session.alive() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls session dead",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut off = 0;
        let pipe = &self.session.write;
        while off < buf.len() {
            let end = (off + 0xFFFF).min(buf.len());
            match pipe.permits.clone().try_acquire_owned() {
                Ok(permit) => {
                    let frame = build_frame(CMD_PSH, self.sid, &buf[off..end]);
                    if pipe.tx.send((Some(permit), frame)).is_err() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "anytls write closed",
                        )));
                    }
                    off = end;
                }
                Err(tokio::sync::TryAcquireError::Closed) => {
                    if off > 0 {
                        return Poll::Ready(Ok(off));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "anytls write closed",
                    )));
                }
                Err(tokio::sync::TryAcquireError::NoPermits) => {
                    if off > 0 {
                        return Poll::Ready(Ok(off));
                    }
                    // Queue is full: register before re-checking liveness and
                    // capacity so a concurrent permit release or reader/writer
                    // exit cannot lose the wake-up.
                    pipe.park(cx);
                    if !self.session.alive() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "anytls session dead",
                        )));
                    }
                    match pipe.permits.clone().try_acquire_owned() {
                        Ok(permit) => {
                            let frame = build_frame(CMD_PSH, self.sid, &buf[off..end]);
                            if pipe.tx.send((Some(permit), frame)).is_err() {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "anytls write closed",
                                )));
                            }
                            off = end;
                        }
                        Err(tokio::sync::TryAcquireError::Closed) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "anytls write closed",
                            )));
                        }
                        Err(tokio::sync::TryAcquireError::NoPermits) => {
                            return Poll::Pending;
                        }
                    }
                }
            }
        }
        Poll::Ready(Ok(off))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if !self.fin_sent {
            let _ = self
                .session
                .write
                .send_control_frame(CMD_FIN, self.sid, &[]);
            self.fin_sent = true;
        }
        Poll::Ready(Ok(()))
    }
}

/// Default padding scheme from anytls-go (`proxy/padding/padding.go`).
/// MD5 of the exact bytes (including newlines) is `75cff2ad89aadf5e257059ee571ebe11`.
const DEFAULT_PADDING_MD5: &str = "75cff2ad89aadf5e257059ee571ebe11";

async fn auth_and_settings(stream: &mut AnyStream, password: &str) -> Result<()> {
    let hash = Sha256::digest(password.as_bytes());
    let mut pad = [0u8; 30];
    rand::rng().fill_bytes(&mut pad);
    let mut auth = Vec::with_capacity(32 + 2 + pad.len());
    auth.extend_from_slice(&hash);
    auth.extend_from_slice(&(pad.len() as u16).to_be_bytes());
    auth.extend_from_slice(&pad);
    stream.write_all(&auth).await?;

    // padding-md5 must match the client's current scheme so the server can
    // skip (or send) cmdUpdatePaddingScheme. Zeroes forced a scheme push on
    // every session and mis-advertised client behaviour.
    let version = env!("CARGO_PKG_VERSION");
    let settings = format!("v=2\nclient=spike/{version}\npadding-md5={DEFAULT_PADDING_MD5}\n");
    let settings = settings.as_bytes();
    let mut hdr = [0u8; 7];
    hdr[0] = CMD_SETTINGS;
    hdr[5..7].copy_from_slice(&(settings.len() as u16).to_be_bytes());
    stream.write_all(&hdr).await?;
    stream.write_all(settings).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_frame(stream: &mut (impl AsyncReadExt + Unpin)) -> Result<(u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 7];
    stream.read_exact(&mut hdr).await?;
    let cmd = hdr[0];
    let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
    let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
    let mut data = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut data).await?;
    }
    Ok((cmd, sid, data))
}

fn append_socks_addr(out: &mut Vec<u8>, host: &str, port: u16) -> Result<()> {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let b = host.as_bytes();
        if b.len() > 255 {
            bail!("hostname too long");
        }
        out.push(0x03);
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

/// UoT v2 request: packet mode (`isConnect=false`) followed by an ignored
/// standard SOCKS address. The server binds one UDP socket for the stream and
/// reads the actual destination from every packet frame.
fn encode_uot_request() -> Vec<u8> {
    vec![0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
}

/// Encode one sing-box UDP-over-TCP v2 packet in packet mode.
pub fn encode_uot_datagram(host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > u16::MAX as usize {
        bail!("AnyTLS UoT datagram is too large");
    }
    let mut frame = Vec::with_capacity(1 + 16 + 2 + 2 + payload.len());
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        frame.push(0x00);
        frame.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        frame.push(0x01);
        frame.extend_from_slice(&ip.octets());
    } else {
        let host = host.as_bytes();
        if host.len() > u8::MAX as usize {
            bail!("AnyTLS UoT hostname is too long");
        }
        frame.push(0x02);
        frame.push(host.len() as u8);
        frame.extend_from_slice(host);
    }
    frame.extend_from_slice(&port.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Read one complete sing-box UDP-over-TCP v2 packet in packet mode.
pub async fn read_uot_datagram(
    reader: &mut (impl AsyncRead + Unpin),
) -> Result<(String, u16, Vec<u8>)> {
    let family = reader.read_u8().await.context("read AnyTLS UoT family")?;
    let host = match family {
        0x00 => {
            let mut octets = [0_u8; 4];
            reader
                .read_exact(&mut octets)
                .await
                .context("read AnyTLS UoT IPv4 address")?;
            std::net::Ipv4Addr::from(octets).to_string()
        }
        0x01 => {
            let mut octets = [0_u8; 16];
            reader
                .read_exact(&mut octets)
                .await
                .context("read AnyTLS UoT IPv6 address")?;
            std::net::Ipv6Addr::from(octets).to_string()
        }
        0x02 => {
            let length = reader
                .read_u8()
                .await
                .context("read AnyTLS UoT hostname length")? as usize;
            let mut host = vec![0_u8; length];
            reader
                .read_exact(&mut host)
                .await
                .context("read AnyTLS UoT hostname")?;
            String::from_utf8(host).context("AnyTLS UoT hostname is not UTF-8")?
        }
        other => bail!("unsupported AnyTLS UoT address family {other:#04x}"),
    };
    let port = reader.read_u16().await.context("read AnyTLS UoT port")?;
    let length = reader
        .read_u16()
        .await
        .context("read AnyTLS UoT payload length")? as usize;
    let mut payload = vec![0_u8; length];
    reader
        .read_exact(&mut payload)
        .await
        .context("read AnyTLS UoT payload")?;
    Ok((host, port, payload))
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use super::*;

    /// Run the fake v2-like peer used by boundary tests.
    pub async fn run_fake_anytls_server(mut stream: tokio::io::DuplexStream) {
        let mut authentication = [0u8; 64];
        stream.read_exact(&mut authentication).await.unwrap();
        let (command, _, _) = read_frame(&mut stream).await.unwrap();
        assert_eq!(command, CMD_SETTINGS);
        let mut waiting_for_addr: HashMap<u32, ()> = HashMap::new();
        while let Ok((command, sid, data)) = read_frame(&mut stream).await {
            match command {
                CMD_SYN => {
                    waiting_for_addr.insert(sid, ());
                }
                CMD_PSH if waiting_for_addr.remove(&sid).is_some() => {
                    // First PSH is SocksAddr; only then report stream open.
                    assert!(
                        !data.is_empty(),
                        "v2 server expects SocksAddr before SYNACK"
                    );
                    let mut ack = Vec::with_capacity(7);
                    ack.push(CMD_SYNACK);
                    ack.extend_from_slice(&sid.to_be_bytes());
                    ack.extend_from_slice(&0u16.to_be_bytes());
                    stream.write_all(&ack).await.unwrap();
                }
                CMD_HEART_REQ => {
                    stream
                        .write_all(&build_frame(CMD_HEART_RESP, sid, &[]))
                        .await
                        .unwrap();
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;
