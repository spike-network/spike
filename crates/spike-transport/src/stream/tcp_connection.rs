//! Physical TCP stream, including macOS's deferred Fast Open handshake.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

#[derive(Debug)]
pub struct TcpConnection {
    inner: TcpStream,
    #[cfg(target_os = "macos")]
    fast_open: bool,
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
    resume_on_read: bool,
}

impl From<TcpStream> for TcpConnection {
    fn from(inner: TcpStream) -> Self {
        Self {
            inner,
            #[cfg(target_os = "macos")]
            fast_open: false,
            #[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
            resume_on_read: false,
        }
    }
}

impl TcpConnection {
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
    pub(crate) fn deferred_fast_open(inner: TcpStream) -> Self {
        Self {
            inner,
            #[cfg(target_os = "macos")]
            fast_open: true,
            resume_on_read: true,
        }
    }

    pub fn get_ref(&self) -> &TcpStream {
        &self.inner
    }

    pub(crate) fn record_retransmission_socket(&self) {
        crate::tcp_retransmission::record_stream(&self.inner);
    }

    fn observe_received(
        &self,
        observer: &dyn crate::StreamTrafficObserver<TcpStream>,
        bytes: usize,
    ) {
        observer.received(&self.inner, bytes);
    }

    fn observe_sent(&self, observer: &dyn crate::StreamTrafficObserver<TcpStream>, bytes: usize) {
        observer.sent(&self.inner, bytes);
    }

    fn observe_counters(
        &self,
        observer: &dyn crate::StreamTrafficObserver<TcpStream>,
    ) -> crate::CounterResolution {
        observer.resolve_counters(&self.inner)
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.peer_addr()
    }
    pub fn set_nodelay(&self, enabled: bool) -> io::Result<()> {
        self.inner.set_nodelay(enabled)
    }

    #[inline]
    pub fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_read_ready(cx)
    }

    #[inline]
    pub fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_write_ready(cx)
    }

    #[inline]
    pub fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.try_read(buf)
    }

    #[inline]
    pub fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        self.inner.try_write(buf)
    }

    #[inline]
    pub fn try_io<R>(
        &self,
        interest: tokio::io::Interest,
        f: impl FnOnce() -> io::Result<R>,
    ) -> io::Result<R> {
        self.inner.try_io(interest, f)
    }

    #[cfg(target_os = "macos")]
    pub(crate) async fn confirm_connected(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_connected(cx)).await
    }

    #[cfg(target_os = "macos")]
    fn resume_for_read(&mut self) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        if !self.resume_on_read {
            return Ok(());
        }
        let mut byte = 0_u8;
        // A real recv must precede readiness polling: connectx has not sent SYN
        // yet. Peek starts the handshake without consuming a server-first byte.
        // SAFETY: the live nonblocking socket and one-byte output buffer are valid.
        let result = unsafe {
            libc::recv(
                self.inner.as_raw_fd(),
                (&mut byte as *mut u8).cast(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::WouldBlock
                && error.raw_os_error() != Some(libc::EINPROGRESS)
            {
                return Err(error);
            }
        }
        self.resume_on_read = false;
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn resume_for_read(&mut self) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        if !self.resume_on_read {
            return Ok(());
        }
        // With TCP_FASTOPEN_CONNECT, connect() defers SYN until the first
        // send(). Trigger the handshake with a zero-byte send so server-first
        // protocols do not stall in poll_read().
        let byte = 0_u8;
        // SAFETY: the live nonblocking socket and zero-length pointer are valid for the call.
        let result = unsafe {
            libc::send(
                self.inner.as_raw_fd(),
                (&byte as *const u8).cast(),
                0,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::WouldBlock
                && error.raw_os_error() != Some(libc::EINPROGRESS)
            {
                return Err(error);
            }
        }
        self.resume_on_read = false;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn poll_connected(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        use tokio::io::Interest;
        self.resume_for_read()?;
        loop {
            std::task::ready!(self.inner.poll_write_ready(cx))?;
            let result = self.inner.try_io(Interest::WRITABLE, || {
                if let Some(error) = self.inner.take_error()? {
                    return Err(error);
                }
                match self.inner.peer_addr() {
                    Ok(_) => Ok(()),
                    Err(error) if error.kind() == io::ErrorKind::NotConnected => {
                        Err(io::ErrorKind::WouldBlock.into())
                    }
                    Err(error) => Err(error),
                }
            });
            match result {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Ok(()) => {
                    self.fast_open = false;
                    return Poll::Ready(Ok(()));
                }
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }
}

struct ConnectionObserver(std::sync::Arc<dyn crate::StreamTrafficObserver<TcpStream>>);

impl crate::StreamTrafficObserver<TcpConnection> for ConnectionObserver {
    fn received(&self, stream: &TcpConnection, bytes: usize) {
        stream.observe_received(self.0.as_ref(), bytes);
    }

    fn sent(&self, stream: &TcpConnection, bytes: usize) {
        stream.observe_sent(self.0.as_ref(), bytes);
    }

    fn resolve_counters(&self, stream: &TcpConnection) -> crate::CounterResolution {
        stream.observe_counters(self.0.as_ref())
    }
}

impl crate::TcpTrafficContext {
    pub fn meter_connection(&self, stream: TcpConnection) -> crate::MeteredStream<TcpConnection> {
        self.meter_mapped(stream, |observer| {
            std::sync::Arc::new(ConnectionObserver(observer))
        })
    }
}

impl AsyncRead for TcpConnection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
        this.resume_for_read()?;
        let result = Pin::new(&mut this.inner).poll_read(cx, buffer);
        #[cfg(target_os = "macos")]
        if matches!(result, Poll::Ready(Ok(()))) {
            this.fast_open = false;
        }
        result
    }
}

impl AsyncWrite for TcpConnection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        #[cfg(target_os = "macos")]
        if this.fast_open {
            use std::os::fd::AsRawFd;
            use tokio::io::Interest;
            if buffer.is_empty() {
                return Poll::Ready(Ok(0));
            }
            loop {
                std::task::ready!(this.inner.poll_write_ready(cx))?;
                let result = this.inner.try_io(Interest::WRITABLE, || {
                    if let Some(error) = this.inner.take_error()? {
                        return Err(error);
                    }
                    // SAFETY: the live nonblocking socket borrows the input only for this call.
                    let written = unsafe {
                        libc::send(
                            this.inner.as_raw_fd(),
                            buffer.as_ptr().cast(),
                            buffer.len(),
                            0,
                        )
                    };
                    this.resume_on_read = false;
                    if written >= 0 {
                        return Ok(written as usize);
                    }
                    let error = io::Error::last_os_error();
                    // Without a cookie the first send starts a normal handshake.
                    // XNU can also report ENOTCONN while that handshake is pending.
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::EINPROGRESS | libc::ENOTCONN)
                    ) {
                        Err(io::ErrorKind::WouldBlock.into())
                    } else {
                        Err(error)
                    }
                });
                match result {
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Ok(written) => {
                        if this.inner.peer_addr().is_ok() {
                            this.fast_open = false;
                        }
                        return Poll::Ready(Ok(written));
                    }
                    Err(error) => return Poll::Ready(Err(error)),
                }
            }
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let result = Pin::new(&mut this.inner).poll_write(cx, buffer);
            if !buffer.is_empty() && matches!(result, Poll::Ready(_)) {
                this.resume_on_read = false;
            }
            result
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        Pin::new(&mut this.inner).poll_write(cx, buffer)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        #[cfg(target_os = "macos")]
        if self.fast_open {
            return self.poll_write(
                cx,
                buffers
                    .iter()
                    .find(|buffer| !buffer.is_empty())
                    .map_or(&[], |buffer| &**buffer),
            );
        }
        let this = self.get_mut();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let result = Pin::new(&mut this.inner).poll_write_vectored(cx, buffers);
            if buffers.iter().any(|buf| !buf.is_empty()) && matches!(result, Poll::Ready(_)) {
                this.resume_on_read = false;
            }
            result
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        Pin::new(&mut this.inner).poll_write_vectored(cx, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        #[cfg(target_os = "macos")]
        if self.fast_open {
            return false;
        }
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // XNU may accept SYN data before the socket is fully connected. An
        // immediate SHUT_WR at that point can discard the pending handshake.
        #[cfg(target_os = "macos")]
        if this.fast_open {
            std::task::ready!(this.poll_connected(cx))?;
            this.fast_open = false;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        this.resume_for_read()?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(unix)]
impl std::os::fd::AsFd for TcpConnection {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.inner.as_fd()
    }
}
