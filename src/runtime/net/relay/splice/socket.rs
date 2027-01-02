use super::raw::RawIo;
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Buffered prefix/fallback I/O with exactly the same accounting boundaries.
pub(super) struct SocketIo {
    io: Arc<dyn RawIo>,
    ktls_pending: Vec<u8>,
    ktls_offset: usize,
    ktls_eof: bool,
}

impl SocketIo {
    pub(super) fn new(io: Arc<dyn RawIo>) -> Self {
        Self {
            io,
            ktls_pending: Vec::new(),
            ktls_offset: 0,
            ktls_eof: false,
        }
    }
}

impl AsyncRead for SocketIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            if this.ktls_offset < this.ktls_pending.len() {
                let avail = &this.ktls_pending[this.ktls_offset..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.ktls_offset += n;
                if this.ktls_offset == this.ktls_pending.len() {
                    this.ktls_pending.clear();
                    this.ktls_offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.ktls_eof {
                return Poll::Ready(Ok(()));
            }
            ready!(this.io.poll_read_ready(cx))?;
            match this.io.try_read(buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    this.io.received(n);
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
                Err(e) if this.io.is_ktls() && e.raw_os_error() == Some(libc::EIO) => {
                    match this.io.handle_ktls_rx_control(&mut this.ktls_pending) {
                        Ok(true) => continue,
                        Ok(false) => {
                            this.ktls_eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(err) => return Poll::Ready(Err(err)),
                    }
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}
impl AsyncWrite for SocketIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            ready!(this.io.poll_write_ready(cx))?;
            match this.io.try_write(buf) {
                Ok(n) => {
                    this.io.sent(n);
                    return Poll::Ready(Ok(n));
                }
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
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.io.is_ktls() {
            self.io.shutdown_ktls();
        }
        // SAFETY: the owning Arc keeps this live socket open for the syscall.
        let result = unsafe { libc::shutdown(self.io.raw_fd(), libc::SHUT_WR) };
        Poll::Ready(if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        })
    }
}
