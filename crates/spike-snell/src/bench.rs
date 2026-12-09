//! Benchmark-only surface; not a stable API.

pub use crate::v4_v5::bench as v4;
pub use crate::v6::bench as v6;

pub fn kdf_argon2id(psk: &[u8], salt: &[u8]) -> [u8; 32] {
    crate::snell_kdf32(psk, salt).unwrap()
}

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// In-memory transport that never blocks: reads drain `input`, and writes are
/// dropped unless a recorder collects them.
pub(crate) struct MemoryIo {
    input: Arc<[u8]>,
    pos: usize,
    output: Option<Arc<Mutex<Vec<u8>>>>,
}

impl MemoryIo {
    pub(crate) fn sink() -> Self {
        Self::source(Arc::from([]))
    }

    pub(crate) fn source(input: Arc<[u8]>) -> Self {
        Self {
            input,
            pos: 0,
            output: None,
        }
    }

    pub(crate) fn recorder() -> (Self, Arc<Mutex<Vec<u8>>>) {
        let output = Arc::new(Mutex::new(Vec::new()));
        let io = Self {
            output: Some(output.clone()),
            ..Self::sink()
        };
        (io, output)
    }
}

impl AsyncRead for MemoryIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = buf.remaining().min(self.input.len() - self.pos);
        let pos = self.pos;
        buf.put_slice(&self.input[pos..pos + n]);
        self.pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MemoryIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(output) = &self.output {
            output.lock().unwrap().extend_from_slice(buf);
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Polls `future` once; over `MemoryIo` it completes without waiting.
pub(crate) fn ready<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match std::pin::pin!(future).poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("in-memory bench transport blocked"),
    }
}
