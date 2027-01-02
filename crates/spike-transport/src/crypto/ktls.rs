//! Linux kernel TLS (`SOL_TLS` / kTLS) offload over raw TCP sockets.
//!
//! Performs the TLS handshake via `rustls::client::UnbufferedClientConnection`
//! reading one exact TLS record at a time so zero encrypted bytes remain in
//! userspace once `WriteTraffic` is reached, installs kernel TX+RX keys via
//! `TCP_ULP = "tls"` + `SOL_TLS` (`TLS_TX` / `TLS_RX`), and handles TLS 1.3
//! post-handshake control records (`NewSessionTicket`, `KeyUpdate`,
//! `close_notify`) transparently on both `AsyncRead` and `splice(2)`.

use crate::stream::AnyStream;
use crate::{MeteredStream, TcpConnection};
use anyhow::{Context, Result, bail};
use rustls::client::{ClientConnectionData, UnbufferedClientConnection};
use rustls::kernel::KernelConnection;
use rustls::unbuffered::{ConnectionState, EncodeError, InsufficientSizeError, UnbufferedStatus};
use rustls::{ClientConfig, ConnectionTrafficSecrets, ProtocolVersion};
use rustls_pki_types::ServerName;
use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context as TaskContext, Poll, ready};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest, ReadBuf};
use tokio::net::TcpStream;

const SOL_TLS: libc::c_int = 282;
const TCP_ULP: libc::c_int = 31;

const TLS_TX: libc::c_int = 1;
const TLS_RX: libc::c_int = 2;
const TLS_RX_EXPECT_NO_PAD: libc::c_int = 4;

const TLS_1_2_VERSION: u16 = 0x0303;
const TLS_1_3_VERSION: u16 = 0x0304;

const TLS_CIPHER_AES_GCM_128: u16 = 51;
const TLS_CIPHER_AES_GCM_256: u16 = 52;
const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

const TLS_SET_RECORD_TYPE: libc::c_int = 1;
const TLS_GET_RECORD_TYPE: libc::c_int = 2;

const TLS_RECORD_CHANGE_CIPHER_SPEC: u8 = 20;
const TLS_RECORD_ALERT: u8 = 21;
const TLS_RECORD_HANDSHAKE: u8 = 22;
const TLS_RECORD_APPLICATION_DATA: u8 = 23;

const TLS_HANDSHAKE_NEW_SESSION_TICKET: u8 = 4;
const TLS_HANDSHAKE_KEY_UPDATE: u8 = 24;

const MAX_TLS_RECORD_PAYLOAD: usize = 16_384 + 2_048;
const MAX_PENDING_HANDSHAKE_BYTES: usize = 64 * 1024;

#[repr(C)]
#[derive(Clone, Copy)]
struct TlsCryptoInfo {
    version: u16,
    cipher_type: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Tls12CryptoInfoAesGcm128 {
    info: TlsCryptoInfo,
    iv: [u8; 8],
    key: [u8; 16],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Tls12CryptoInfoAesGcm256 {
    info: TlsCryptoInfo,
    iv: [u8; 8],
    key: [u8; 32],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Tls12CryptoInfoChacha20Poly1305 {
    info: TlsCryptoInfo,
    iv: [u8; 12],
    key: [u8; 32],
    rec_seq: [u8; 8],
}

/// Underlying raw TCP stream eligible for Linux kTLS offload.
pub trait KtlsSocket: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static {
    fn ktls_raw_fd(&self) -> RawFd;
    fn ktls_poll_read_ready(&self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>>;
    fn ktls_poll_write_ready(&self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>>;
    fn ktls_try_io(
        &self,
        interest: Interest,
        f: impl FnMut() -> io::Result<usize>,
    ) -> io::Result<usize>;
    fn ktls_record_received(&self, _bytes: usize) {}
    fn ktls_record_sent(&self, _bytes: usize) {}
}

impl KtlsSocket for TcpStream {
    fn ktls_raw_fd(&self) -> RawFd {
        self.as_raw_fd()
    }
    fn ktls_poll_read_ready(&self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        TcpStream::poll_read_ready(self, cx)
    }
    fn ktls_poll_write_ready(&self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        TcpStream::poll_write_ready(self, cx)
    }
    fn ktls_try_io(
        &self,
        interest: Interest,
        f: impl FnMut() -> io::Result<usize>,
    ) -> io::Result<usize> {
        TcpStream::try_io(self, interest, f)
    }
}

impl KtlsSocket for TcpConnection {
    fn ktls_raw_fd(&self) -> RawFd {
        self.as_fd().as_raw_fd()
    }
    fn ktls_poll_read_ready(&self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        TcpConnection::poll_read_ready(self, cx)
    }
    fn ktls_poll_write_ready(&self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        TcpConnection::poll_write_ready(self, cx)
    }
    fn ktls_try_io(
        &self,
        interest: Interest,
        f: impl FnMut() -> io::Result<usize>,
    ) -> io::Result<usize> {
        TcpConnection::try_io(self, interest, f)
    }
}

impl<S: KtlsSocket> KtlsSocket for MeteredStream<S> {
    fn ktls_raw_fd(&self) -> RawFd {
        self.get_ref().ktls_raw_fd()
    }
    fn ktls_poll_read_ready(&self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.get_ref().ktls_poll_read_ready(cx)
    }
    fn ktls_poll_write_ready(&self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.get_ref().ktls_poll_write_ready(cx)
    }
    fn ktls_try_io(
        &self,
        interest: Interest,
        f: impl FnMut() -> io::Result<usize>,
    ) -> io::Result<usize> {
        self.get_ref().ktls_try_io(interest, f)
    }
    fn ktls_record_received(&self, bytes: usize) {
        self.get_ref().ktls_record_received(bytes);
        self.record_received(bytes);
    }
    fn ktls_record_sent(&self, bytes: usize) {
        self.get_ref().ktls_record_sent(bytes);
        self.record_sent(bytes);
    }
}

#[derive(Clone, Copy)]
enum TxControlCompletion {
    UpdateTxKeys,
    CloseNotify,
}

struct PendingTxControl {
    record_type: u8,
    payload: [u8; 5],
    len: usize,
    offset: usize,
    completion: TxControlCompletion,
}

impl PendingTxControl {
    fn key_update_response() -> Self {
        Self {
            record_type: TLS_RECORD_HANDSHAKE,
            payload: [TLS_HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0],
            len: 5,
            offset: 0,
            completion: TxControlCompletion::UpdateTxKeys,
        }
    }

    fn close_notify() -> Self {
        Self {
            record_type: TLS_RECORD_ALERT,
            payload: [1, 0, 0, 0, 0],
            len: 2,
            offset: 0,
            completion: TxControlCompletion::CloseNotify,
        }
    }
}

struct KtlsState {
    conn: KernelConnection<ClientConnectionData>,
    version: u16,
    pending_rx: Vec<u8>,
    pending_rx_offset: usize,
    pending_handshake: Vec<u8>,
    pending_tx_control: VecDeque<PendingTxControl>,
    rx_eof: bool,
    tx_closed: bool,
    close_notify_queued: bool,
}

/// Linux kTLS-offloaded client stream backed by a raw TCP socket.
pub struct KtlsStream<S> {
    inner: S,
    state: Mutex<KtlsState>,
}

impl<S> KtlsStream<S> {
    pub fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: KtlsSocket> KtlsStream<S> {
    fn new(inner: S, conn: KernelConnection<ClientConnectionData>, version: u16) -> Self {
        Self {
            inner,
            state: Mutex::new(KtlsState {
                conn,
                version,
                pending_rx: Vec::new(),
                pending_rx_offset: 0,
                pending_handshake: Vec::new(),
                pending_tx_control: VecDeque::new(),
                rx_eof: false,
                tx_closed: false,
                close_notify_queued: false,
            }),
        }
    }

    /// Take any plaintext bytes already buffered while servicing a TLS control
    /// record before resuming `splice(2)`.
    pub fn take_pending_rx(&self, out: &mut Vec<u8>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.pending_rx_offset < state.pending_rx.len() {
            out.extend_from_slice(&state.pending_rx[state.pending_rx_offset..]);
            state.pending_rx.clear();
            state.pending_rx_offset = 0;
        }
    }

    /// Returns true only after an authenticated TLS `close_notify` alert has
    /// been received from the peer.
    pub fn rx_eof_authenticated(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rx_eof
    }

    /// Returns true when a TLS TX control record (`KeyUpdate` response or
    /// `close_notify`) must be flushed before writing further application data.
    pub fn has_pending_tx_control(&self) -> bool {
        !self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pending_tx_control
            .is_empty()
    }

    /// Attempt to flush all queued TLS TX control records without blocking.
    /// Installs updated TX keys or marks `tx_closed` only after the kernel
    /// accepts the full control record.
    pub fn try_flush_tx_control(&self) -> io::Result<()> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        try_flush_tx_control_locked(&mut state, self.inner.ktls_raw_fd())
    }

    /// Queue a TLS `close_notify` alert for flushing before TCP half-close.
    pub fn queue_close_notify(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.tx_closed && !state.close_notify_queued {
            state.close_notify_queued = true;
            state
                .pending_tx_control
                .push_back(PendingTxControl::close_notify());
        }
    }

    /// Discard pending TX control records after an unrecoverable peer disconnect
    /// during shutdown so `poll_shutdown` can complete TCP half-close.
    pub fn abort_pending_tx_control(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.pending_tx_control.clear();
        state.tx_closed = true;
    }

    fn poll_flush_tx_control(&self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        loop {
            if !self.has_pending_tx_control() {
                return Poll::Ready(Ok(()));
            }
            ready!(self.inner.ktls_poll_write_ready(cx))?;
            match self.inner.ktls_try_io(Interest::WRITABLE, || {
                self.try_flush_tx_control()?;
                Ok(1)
            }) {
                Ok(_) => return Poll::Ready(Ok(())),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    /// Service a kernel TLS control record after `recv` reported `EIO` or
    /// `splice` reported `EINVAL`/`EIO`. Returns `Ok(true)` if the caller
    /// should continue reading/splicing (and flush/account any plaintext
    /// appended to `out`), or `Ok(false)` on authenticated TLS EOF
    /// (`close_notify`).
    pub fn handle_rx_control(&self, out: &mut Vec<u8>) -> io::Result<bool> {
        let action = self.read_and_process_control_record(false)?;
        self.take_pending_rx(out);
        Ok(matches!(action, ControlAction::Continue))
    }

    fn read_and_process_control_record(&self, record_received: bool) -> io::Result<ControlAction> {
        let fd = self.inner.ktls_raw_fd();
        let mut buf = vec![0_u8; MAX_TLS_RECORD_PAYLOAD];
        let mut control = [0_usize; 8];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: zeroed msghdr is valid before initializing fields.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1 as _;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&control) as _;

        // SAFETY: fd is live and owned by `self.inner`; buffers live for call.
        let read = unsafe { libc::recvmsg(fd, &raw mut msg, libc::MSG_DONTWAIT) };
        if read < 0 {
            return Err(io::Error::last_os_error());
        }
        let read = read as usize;
        if read == 0 {
            let state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.rx_eof {
                return Ok(ControlAction::Eof);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed TLS connection without close_notify",
            ));
        }

        let mut record_type = TLS_RECORD_APPLICATION_DATA;
        // SAFETY: kernel populated msg_control up to msg_controllen.
        unsafe {
            let mut hdr = libc::CMSG_FIRSTHDR(&raw const msg);
            while !hdr.is_null() {
                if (*hdr).cmsg_level == SOL_TLS
                    && (*hdr).cmsg_type == TLS_GET_RECORD_TYPE
                    && (*hdr).cmsg_len as usize >= libc::CMSG_LEN(1) as usize
                {
                    record_type = *libc::CMSG_DATA(hdr);
                    break;
                }
                hdr = libc::CMSG_NXTHDR(&raw const msg, hdr);
            }
        }

        let payload = &buf[..read];
        match record_type {
            TLS_RECORD_APPLICATION_DATA => {
                if record_received {
                    self.inner.ktls_record_received(read);
                }
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.pending_rx.extend_from_slice(payload);
                Ok(ControlAction::Continue)
            }
            TLS_RECORD_CHANGE_CIPHER_SPEC => Ok(ControlAction::Continue),
            TLS_RECORD_ALERT => {
                if payload.len() >= 2 && payload[1] == 0 {
                    let mut state = self
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    state.rx_eof = true;
                    return Ok(ControlAction::Eof);
                }
                let level = payload.first().copied().unwrap_or(0);
                let desc = payload.get(1).copied().unwrap_or(0);
                Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("kTLS peer alert (level={level}, desc={desc})"),
                ))
            }
            TLS_RECORD_HANDSHAKE => {
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.pending_handshake.len().saturating_add(payload.len())
                    > MAX_PENDING_HANDSHAKE_BYTES
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "kTLS post-handshake message exceeds buffer limit",
                    ));
                }
                state.pending_handshake.extend_from_slice(payload);
                let version = state.version;
                while state.pending_handshake.len() >= 4 {
                    let msg_type = state.pending_handshake[0];
                    let msg_len = ((state.pending_handshake[1] as usize) << 16)
                        | ((state.pending_handshake[2] as usize) << 8)
                        | (state.pending_handshake[3] as usize);
                    let total_len = 4usize.saturating_add(msg_len);
                    if total_len > MAX_PENDING_HANDSHAKE_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "kTLS post-handshake message length exceeds limit",
                        ));
                    }
                    if state.pending_handshake.len() < total_len {
                        break;
                    }
                    let body = state.pending_handshake[4..total_len].to_vec();
                    state.pending_handshake.drain(..total_len);
                    match msg_type {
                        TLS_HANDSHAKE_NEW_SESSION_TICKET => {
                            let _ = state.conn.handle_new_session_ticket(&body);
                        }
                        TLS_HANDSHAKE_KEY_UPDATE => {
                            let update_requested = body.first().copied().unwrap_or(0);
                            let (rx_seq, rx_secret) =
                                state.conn.update_rx_secret().map_err(|e| {
                                    io::Error::other(format!("kTLS rx key update: {e}"))
                                })?;
                            install_ktls_direction(fd, TLS_RX, version, rx_seq, rx_secret)?;
                            if update_requested == 1 {
                                state
                                    .pending_tx_control
                                    .push_back(PendingTxControl::key_update_response());
                                match try_flush_tx_control_locked(&mut state, fd) {
                                    Ok(()) => {}
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                                    Err(e) => return Err(e),
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Ok(ControlAction::Continue)
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected kTLS record type {other}"),
            )),
        }
    }
}

fn try_flush_tx_control_locked(state: &mut KtlsState, fd: RawFd) -> io::Result<()> {
    while let Some(front) = state.pending_tx_control.front_mut() {
        while front.offset < front.len {
            let written = send_tls_record_partial(
                fd,
                front.record_type,
                &front.payload[front.offset..front.len],
            )?;
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "kTLS control record write returned 0 bytes",
                ));
            }
            front.offset += written;
        }
        let done = state
            .pending_tx_control
            .pop_front()
            .expect("pending control checked");
        match done.completion {
            TxControlCompletion::UpdateTxKeys => {
                let (tx_seq, tx_secret) = state
                    .conn
                    .update_tx_secret()
                    .map_err(|e| io::Error::other(format!("kTLS tx key update: {e}")))?;
                install_ktls_direction(fd, TLS_TX, state.version, tx_seq, tx_secret)?;
            }
            TxControlCompletion::CloseNotify => {
                state.tx_closed = true;
            }
        }
    }
    Ok(())
}

enum ControlAction {
    Continue,
    Eof,
}

impl<S: KtlsSocket> AsyncRead for KtlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            {
                let mut state = this
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.pending_rx_offset < state.pending_rx.len() {
                    let available = &state.pending_rx[state.pending_rx_offset..];
                    let n = available.len().min(buf.remaining());
                    buf.put_slice(&available[..n]);
                    state.pending_rx_offset += n;
                    if state.pending_rx_offset == state.pending_rx.len() {
                        state.pending_rx.clear();
                        state.pending_rx_offset = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                if state.rx_eof {
                    return Poll::Ready(Ok(()));
                }
            }
            if this.has_pending_tx_control() {
                ready!(this.poll_flush_tx_control(cx))?;
            }
            ready!(this.inner.ktls_poll_read_ready(cx))?;
            let fd = this.inner.ktls_raw_fd();
            let result = this.inner.ktls_try_io(Interest::READABLE, || {
                let dst = buf.initialize_unfilled();
                // SAFETY: fd is live and dst is writable for dst.len() bytes.
                let n = unsafe {
                    libc::recv(fd, dst.as_mut_ptr().cast(), dst.len(), libc::MSG_DONTWAIT)
                };
                if n >= 0 {
                    Ok(n as usize)
                } else {
                    Err(io::Error::last_os_error())
                }
            });
            match result {
                Ok(0) => {
                    let state = this
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if state.rx_eof {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed TLS connection without close_notify",
                    )));
                }
                Ok(n) => {
                    buf.advance(n);
                    this.inner.ktls_record_received(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) if e.raw_os_error() == Some(libc::EIO) => {
                    match this.read_and_process_control_record(true) {
                        Ok(ControlAction::Continue) => continue,
                        Ok(ControlAction::Eof) => return Poll::Ready(Ok(())),
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(err) => return Poll::Ready(Err(err)),
                    }
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl<S: KtlsSocket> AsyncWrite for KtlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_flush_tx_control(cx))?;
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_flush_tx_control(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.queue_close_notify();
        match ready!(this.poll_flush_tx_control(cx)) {
            Ok(()) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::NotConnected
                ) =>
            {
                this.abort_pending_tx_control();
            }
            Err(e) => return Poll::Ready(Err(e)),
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Probe once per process whether Linux kTLS TX+RX is available for all cipher
/// suites offered by rustls's ring provider (TLS 1.2 & TLS 1.3 AES-128-GCM,
/// AES-256-GCM, and ChaCha20-Poly1305).
pub(super) fn is_supported() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        if std::env::var_os("SPIKE_DISABLE_KTLS").is_some_and(|v| v == "1" || v == "true") {
            return false;
        }
        let ok = probe_kernel_ktls();
        tracing::debug!(
            ktls_supported = ok,
            "probed Linux kernel TLS offload support"
        );
        ok
    })
}

fn probe_kernel_ktls() -> bool {
    let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:0") else {
        return false;
    };
    let Ok(addr) = listener.local_addr() else {
        return false;
    };
    for version in [TLS_1_3_VERSION, TLS_1_2_VERSION] {
        for cipher in [
            TLS_CIPHER_AES_GCM_128,
            TLS_CIPHER_AES_GCM_256,
            TLS_CIPHER_CHACHA20_POLY1305,
        ] {
            let Ok(client) = std::net::TcpStream::connect(addr) else {
                return false;
            };
            let Ok((_server, _)) = listener.accept() else {
                return false;
            };
            let fd = client.as_raw_fd();
            if set_tcp_ulp_tls(fd).is_err() {
                return false;
            }
            // For TLS 1.3, install each direction twice to verify kernel key-replacement
            // support (required for KeyUpdate; Linux 6.6 rejects the second call with EBUSY).
            let passes = if version == TLS_1_3_VERSION { 2 } else { 1 };
            for direction in [TLS_TX, TLS_RX] {
                for pass in 0..passes {
                    let key_byte = pass as u8;
                    let res = match cipher {
                        TLS_CIPHER_AES_GCM_128 => {
                            let info = Tls12CryptoInfoAesGcm128 {
                                info: TlsCryptoInfo {
                                    version,
                                    cipher_type: TLS_CIPHER_AES_GCM_128,
                                },
                                iv: [0; 8],
                                key: [key_byte; 16],
                                salt: [0; 4],
                                rec_seq: [0; 8],
                            };
                            setsockopt_tls(fd, direction, &info)
                        }
                        TLS_CIPHER_AES_GCM_256 => {
                            let info = Tls12CryptoInfoAesGcm256 {
                                info: TlsCryptoInfo {
                                    version,
                                    cipher_type: TLS_CIPHER_AES_GCM_256,
                                },
                                iv: [0; 8],
                                key: [key_byte; 32],
                                salt: [0; 4],
                                rec_seq: [0; 8],
                            };
                            setsockopt_tls(fd, direction, &info)
                        }
                        TLS_CIPHER_CHACHA20_POLY1305 => {
                            let info = Tls12CryptoInfoChacha20Poly1305 {
                                info: TlsCryptoInfo {
                                    version,
                                    cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                                },
                                iv: [0; 12],
                                key: [key_byte; 32],
                                rec_seq: [0; 8],
                            };
                            setsockopt_tls(fd, direction, &info)
                        }
                        _ => unreachable!(),
                    };
                    if res.is_err() {
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// Returns true if `stream` directly wraps a raw Linux TCP stream that can be
/// upgraded to `KtlsStream`.
pub(super) fn stream_eligible(stream: &AnyStream) -> bool {
    let any = stream.inner_any();
    any.is::<TcpStream>()
        || any.is::<TcpConnection>()
        || any.is::<MeteredStream<TcpStream>>()
        || any.is::<MeteredStream<TcpConnection>>()
}

/// Perform a client TLS handshake over an eligible raw TCP `AnyStream` and
/// upgrade it to a Linux kTLS-offloaded `KtlsStream`.
pub(super) async fn connect_any(
    stream: AnyStream,
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
) -> Result<(AnyStream, Option<Vec<u8>>)> {
    let route = stream.outbound_route_parts();
    let any = stream.into_any();
    let (mut wrapped, alpn) = if any.is::<TcpStream>() {
        let tcp = *any.downcast::<TcpStream>().expect("checked TcpStream");
        let (ktls, alpn) = connect_socket(tcp, config, server_name).await?;
        (AnyStream::new(ktls), alpn)
    } else if any.is::<TcpConnection>() {
        let tcp = *any
            .downcast::<TcpConnection>()
            .expect("checked TcpConnection");
        let (ktls, alpn) = connect_socket(tcp, config, server_name).await?;
        (AnyStream::new(ktls), alpn)
    } else if any.is::<MeteredStream<TcpStream>>() {
        let tcp = *any
            .downcast::<MeteredStream<TcpStream>>()
            .expect("checked MeteredStream<TcpStream>");
        let (ktls, alpn) = connect_socket(tcp, config, server_name).await?;
        (AnyStream::new(ktls), alpn)
    } else if any.is::<MeteredStream<TcpConnection>>() {
        let tcp = *any
            .downcast::<MeteredStream<TcpConnection>>()
            .expect("checked MeteredStream<TcpConnection>");
        let (ktls, alpn) = connect_socket(tcp, config, server_name).await?;
        (AnyStream::new(ktls), alpn)
    } else {
        unreachable!("stream_eligible checked before connect_any");
    };
    if let Some((policy_chain, node)) = route {
        wrapped.set_outbound_route(policy_chain, node);
    }
    Ok((wrapped, alpn))
}

async fn connect_socket<S: KtlsSocket>(
    mut stream: S,
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
) -> Result<(KtlsStream<S>, Option<Vec<u8>>)> {
    let mut conn = UnbufferedClientConnection::new(config, server_name)
        .context("initialize unbuffered TLS client connection")?;
    let mut incoming = Vec::with_capacity(8 * 1024);
    let mut outgoing = vec![0_u8; 16 * 1024];
    let mut outgoing_used = 0usize;
    let mut prefix = Vec::new();

    loop {
        let UnbufferedStatus { discard, state } = conn.process_tls_records(&mut incoming);
        let state = match state {
            Ok(state) => state,
            Err(error) => {
                if outgoing_used > 0 {
                    let _ = stream.write_all(&outgoing[..outgoing_used]).await;
                }
                return Err(error).context("TLS handshake protocol error");
            }
        };
        let mut need_read = false;
        let mut done = false;
        match state {
            ConnectionState::EncodeTlsData(mut state) => loop {
                match state.encode(&mut outgoing[outgoing_used..]) {
                    Ok(written) => {
                        outgoing_used += written;
                        break;
                    }
                    Err(EncodeError::InsufficientSize(InsufficientSizeError { required_size })) => {
                        outgoing.resize(outgoing_used + required_size, 0);
                    }
                    Err(error) => {
                        return Err(anyhow::anyhow!("encode TLS handshake record: {error}"));
                    }
                }
            },
            ConnectionState::TransmitTlsData(state) => {
                if outgoing_used > 0 {
                    stream
                        .write_all(&outgoing[..outgoing_used])
                        .await
                        .context("write TLS handshake flight")?;
                    outgoing_used = 0;
                }
                state.done();
            }
            ConnectionState::BlockedHandshake => {
                need_read = true;
            }
            ConnectionState::ReadTraffic(mut state) => {
                while let Some(record) = state.next_record() {
                    let record = record.context("read TLS record during handshake")?;
                    prefix.extend_from_slice(record.payload);
                }
            }
            ConnectionState::WriteTraffic(_) => {
                if outgoing_used > 0 {
                    stream
                        .write_all(&outgoing[..outgoing_used])
                        .await
                        .context("flush final TLS handshake flight")?;
                    outgoing_used = 0;
                }
                done = true;
            }
            ConnectionState::PeerClosed | ConnectionState::Closed => {
                bail!("peer closed connection during TLS handshake");
            }
            other => {
                bail!("unexpected TLS handshake state: {other:?}");
            }
        }
        if discard > 0 {
            incoming.drain(..discard);
        }
        if done {
            if !incoming.is_empty() {
                bail!(
                    "unexpected {} trailing encrypted bytes after TLS handshake",
                    incoming.len()
                );
            }
            break;
        }
        if need_read {
            read_exact_tls_record(&mut stream, &mut incoming).await?;
        }
    }

    let alpn = conn.alpn_protocol().map(<[u8]>::to_vec);
    let version = match conn.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => TLS_1_3_VERSION,
        Some(ProtocolVersion::TLSv1_2) => TLS_1_2_VERSION,
        other => bail!("unsupported TLS version for kTLS: {other:?}"),
    };
    let (secrets, kernel_conn) = conn
        .dangerous_into_kernel_connection()
        .context("extract TLS traffic secrets for kTLS")?;

    let fd = stream.ktls_raw_fd();
    set_tcp_ulp_tls(fd).context("install Linux TCP_ULP tls")?;
    install_ktls_direction(fd, TLS_TX, version, secrets.tx.0, secrets.tx.1)
        .context("install Linux kTLS TX keys")?;
    install_ktls_direction(fd, TLS_RX, version, secrets.rx.0, secrets.rx.1)
        .context("install Linux kTLS RX keys")?;
    if version == TLS_1_3_VERSION {
        // Opportunistic zero-copy RX on Linux 6.0+; ignore if kernel rejects.
        let one: libc::c_int = 1;
        let _ = setsockopt_tls(fd, TLS_RX_EXPECT_NO_PAD, &one);
    }

    let ktls = KtlsStream::new(stream, kernel_conn, version);
    if !prefix.is_empty() {
        let mut state = ktls
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.pending_rx = prefix;
    }
    Ok((ktls, alpn))
}

async fn read_exact_tls_record<S: AsyncRead + Unpin>(
    stream: &mut S,
    incoming: &mut Vec<u8>,
) -> Result<()> {
    let mut header = [0_u8; 5];
    stream
        .read_exact(&mut header)
        .await
        .context("read TLS record header")?;
    incoming.extend_from_slice(&header);
    let content_type = header[0];
    let record_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if !(TLS_RECORD_CHANGE_CIPHER_SPEC..=TLS_RECORD_APPLICATION_DATA).contains(&content_type)
        || record_len > MAX_TLS_RECORD_PAYLOAD
    {
        // Let rustls process the invalid header and emit the proper alert/error.
        return Ok(());
    }
    if record_len > 0 {
        let start = incoming.len();
        incoming.resize(start + record_len, 0);
        stream
            .read_exact(&mut incoming[start..])
            .await
            .context("read TLS record payload")?;
    }
    Ok(())
}

fn set_tcp_ulp_tls(fd: RawFd) -> io::Result<()> {
    const ULP_TLS: &[u8] = b"tls\0";
    // SAFETY: fd is a connected TCP socket; ULP_TLS is NUL-terminated.
    let res = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_TCP,
            TCP_ULP,
            ULP_TLS.as_ptr().cast(),
            ULP_TLS.len() as libc::socklen_t,
        )
    };
    if res == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn setsockopt_tls<T>(fd: RawFd, optname: libc::c_int, value: &T) -> io::Result<()> {
    // SAFETY: fd is live and `value` is a repr(C) kernel UAPI struct.
    let res = unsafe {
        libc::setsockopt(
            fd,
            SOL_TLS,
            optname,
            std::ptr::from_ref(value).cast(),
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    };
    if res == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn install_ktls_direction(
    fd: RawFd,
    direction: libc::c_int,
    version: u16,
    seq: u64,
    secrets: ConnectionTrafficSecrets,
) -> io::Result<()> {
    let rec_seq = seq.to_be_bytes();
    match secrets {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
            let mut info = Tls12CryptoInfoAesGcm128 {
                info: TlsCryptoInfo {
                    version,
                    cipher_type: TLS_CIPHER_AES_GCM_128,
                },
                iv: [0; 8],
                key: [0; 16],
                salt: [0; 4],
                rec_seq,
            };
            let iv_bytes = iv.as_ref();
            info.salt.copy_from_slice(&iv_bytes[..4]);
            info.iv.copy_from_slice(&iv_bytes[4..12]);
            info.key.copy_from_slice(key.as_ref());
            setsockopt_tls(fd, direction, &info)
        }
        ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
            let mut info = Tls12CryptoInfoAesGcm256 {
                info: TlsCryptoInfo {
                    version,
                    cipher_type: TLS_CIPHER_AES_GCM_256,
                },
                iv: [0; 8],
                key: [0; 32],
                salt: [0; 4],
                rec_seq,
            };
            let iv_bytes = iv.as_ref();
            info.salt.copy_from_slice(&iv_bytes[..4]);
            info.iv.copy_from_slice(&iv_bytes[4..12]);
            info.key.copy_from_slice(key.as_ref());
            setsockopt_tls(fd, direction, &info)
        }
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
            let mut info = Tls12CryptoInfoChacha20Poly1305 {
                info: TlsCryptoInfo {
                    version,
                    cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                },
                iv: [0; 12],
                key: [0; 32],
                rec_seq,
            };
            info.iv.copy_from_slice(iv.as_ref());
            info.key.copy_from_slice(key.as_ref());
            setsockopt_tls(fd, direction, &info)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported cipher suite for Linux kTLS",
        )),
    }
}

fn send_tls_record_partial(fd: RawFd, record_type: u8, payload: &[u8]) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    let mut control = [0_usize; 8];
    // SAFETY: zeroed msghdr is valid before initializing fields.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1 as _;
    msg.msg_control = control.as_mut_ptr().cast();
    // SAFETY: CMSG_SPACE computes size for 1-byte record type.
    let control_len = unsafe { libc::CMSG_SPACE(1) };
    msg.msg_controllen = control_len as _;
    // SAFETY: control buffer is aligned and large enough for one cmsg header + 1 byte.
    unsafe {
        let hdr = libc::CMSG_FIRSTHDR(&raw const msg);
        if hdr.is_null() {
            return Err(io::Error::other("kTLS control header missing"));
        }
        (*hdr).cmsg_level = SOL_TLS;
        (*hdr).cmsg_type = TLS_SET_RECORD_TYPE;
        (*hdr).cmsg_len = libc::CMSG_LEN(1) as _;
        *libc::CMSG_DATA(hdr) = record_type;
    }
    loop {
        // SAFETY: fd is live and msghdr references live stack buffers.
        let sent =
            unsafe { libc::sendmsg(fd, &raw const msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
        if sent >= 0 {
            return Ok(sent as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}
