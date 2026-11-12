//! Passive look at the first bytes a client sends through an established tunnel.

use crate::runtime::http_inspect::prefix_protocol;
use crate::runtime::stats::ConnectionLog;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, ReadBuf};

/// Called once with the first non-empty client chunk. It runs on the relay task,
/// so it must not block; the chunk is forwarded unchanged.
pub(crate) type FirstUpload = Box<dyn FnOnce(&[u8]) + Send>;

/// Records the tunnel's protocol (`HTTPS`, `HTTP` or `TCP`) from its first chunk.
pub(crate) fn record_protocol(conn_log: &Arc<ConnectionLog>, id: u64) -> FirstUpload {
    let conn_log = Arc::clone(conn_log);
    Box::new(move |chunk| {
        let protocol = prefix_protocol(chunk);
        tokio::spawn(async move { conn_log.set_protocol(id, protocol).await });
    })
}

/// Reader that shows its first non-empty read to a [`FirstUpload`] observer.
pub(super) struct ObserveFirst<R> {
    inner: R,
    observer: Option<FirstUpload>,
}

impl<R> ObserveFirst<R> {
    pub(super) fn new(inner: R, observer: Option<FirstUpload>) -> Self {
        Self { inner, observer }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ObserveFirst<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let start = buffer.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(context, buffer);
        if let Poll::Ready(Ok(())) = result {
            let chunk = &buffer.filled()[start..];
            if chunk.is_empty() {
                self.observer = None;
            } else if let Some(observe) = self.observer.take() {
                observe(chunk);
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::AsyncReadExt;

    fn capture() -> (Arc<Mutex<Vec<Vec<u8>>>>, FirstUpload) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let observer: FirstUpload = Box::new(move |chunk: &[u8]| {
            sink.lock().unwrap().push(chunk.to_vec());
        });
        (seen, observer)
    }

    #[tokio::test]
    async fn observes_only_the_first_chunk_and_forwards_it_unchanged() {
        let (mut writer, reader) = tokio::io::duplex(64);
        let (seen, observer) = capture();
        let mut reader = ObserveFirst::new(reader, Some(observer));
        tokio::io::AsyncWriteExt::write_all(&mut writer, b"\x16\x03\x01")
            .await
            .unwrap();
        let mut buffer = [0_u8; 16];
        let count = reader.read(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..count], b"\x16\x03\x01");
        tokio::io::AsyncWriteExt::write_all(&mut writer, b"GET ")
            .await
            .unwrap();
        let count = reader.read(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..count], b"GET ");
        assert_eq!(*seen.lock().unwrap(), vec![b"\x16\x03\x01".to_vec()]);
    }

    #[tokio::test]
    async fn end_of_stream_drops_the_observer_unseen() {
        let (writer, reader) = tokio::io::duplex(64);
        drop(writer);
        let (seen, observer) = capture();
        let mut reader = ObserveFirst::new(reader, Some(observer));
        let mut buffer = [0_u8; 16];
        assert_eq!(reader.read(&mut buffer).await.unwrap(), 0);
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn first_bytes_classify_like_the_transparent_sniff() {
        assert_eq!(prefix_protocol(b"\x16\x03\x01\x02\x00\x01"), "HTTPS");
        assert_eq!(prefix_protocol(b"GET / HTTP/1.1\r\n"), "HTTP");
        assert_eq!(prefix_protocol(b"SSH-2.0-mock\r\n"), "TCP");
    }
}
