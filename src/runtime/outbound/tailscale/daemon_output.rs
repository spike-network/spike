//! Daemon diagnostics can contain login material. Only the typed listener
//! address is consumed; raw stdout/stderr are never forwarded to tracing.

use super::{
    DAEMON_POLL_INTERVAL, INITIALIZATION_ALLOWANCE, ensure_daemon_alive, parse_socks_listener,
};
use anyhow::{Context, Result, bail, ensure};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, ChildStderr};

const MAX_LINE_BYTES: usize = 64 * 1024;

struct BoundedLines<R> {
    reader: BufReader<R>,
    pending: Vec<u8>,
    overflow: bool,
    complete: bool,
}

impl<R: AsyncRead + Unpin> BoundedLines<R> {
    fn new(reader: R) -> Self {
        Self {
            reader: BufReader::new(reader),
            pending: Vec::with_capacity(MAX_LINE_BYTES),
            overflow: false,
            complete: false,
        }
    }

    // Partial data remains in self when a polling timeout drops this future.
    // Discard an oversized line through its newline so its suffix cannot be
    // mistaken for a new listener announcement.
    async fn next_line(&mut self) -> std::io::Result<Option<&[u8]>> {
        if self.complete {
            self.pending.clear();
            self.overflow = false;
            self.complete = false;
        }
        loop {
            let buffer = self.reader.fill_buf().await?;
            if buffer.is_empty() {
                if self.pending.is_empty() && !self.overflow {
                    return Ok(None);
                }
                self.complete = true;
                return Ok(Some(&self.pending));
            }
            let newline = buffer.iter().position(|byte| *byte == b'\n');
            let used = newline.map_or(buffer.len(), |offset| offset + 1);
            if !self.overflow {
                if self.pending.len() + used <= MAX_LINE_BYTES {
                    self.pending.extend_from_slice(&buffer[..used]);
                } else {
                    self.pending.clear();
                    self.overflow = true;
                }
            }
            self.reader.consume(used);
            if newline.is_some() {
                self.complete = true;
                return Ok(Some(&self.pending));
            }
        }
    }
}

pub(super) async fn drain(mut reader: impl AsyncRead + Unpin) -> std::io::Result<()> {
    tokio::io::copy(&mut reader, &mut tokio::io::sink()).await?;
    Ok(())
}

pub(super) async fn wait_for_socks_listener(
    child: &mut Child,
    stderr: ChildStderr,
    timeout: Duration,
) -> Result<SocketAddr> {
    let deadline = tokio::time::Instant::now() + timeout + INITIALIZATION_ALLOWANCE;
    let mut lines = BoundedLines::new(stderr);
    loop {
        ensure_daemon_alive(child)?;
        ensure!(
            tokio::time::Instant::now() < deadline,
            "Tailscale daemon did not publish its userspace SOCKS5 listener"
        );
        match tokio::time::timeout(DAEMON_POLL_INTERVAL, lines.next_line()).await {
            Ok(Ok(Some(line))) => {
                let address = std::str::from_utf8(line)
                    .ok()
                    .and_then(parse_socks_listener);
                if let Some(address) = address {
                    crate::runtime::dns::spawn_connector_task(async move {
                        let _ = drain(lines.reader).await;
                    });
                    return Ok(address);
                }
            }
            Ok(Ok(None)) => bail!("Tailscale daemon closed stderr during startup"),
            Ok(Err(error)) => return Err(error).context("read Tailscale daemon startup output"),
            Err(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn partial_listener_survives_polling_cancellation() {
        let (mut writer, reader) = tokio::io::duplex(1024);
        let mut lines = BoundedLines::new(reader);
        writer
            .write_all(b"mock startup SOCKS5 listen")
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), lines.next_line())
                .await
                .is_err()
        );
        writer.write_all(b"ing on 127.0.0.1:43123\n").await.unwrap();
        let line = lines.next_line().await.unwrap().unwrap();
        assert_eq!(
            parse_socks_listener(std::str::from_utf8(line).unwrap()),
            Some("127.0.0.1:43123".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn oversized_diagnostic_cannot_forge_a_listener_suffix() {
        let input = format!(
            "{}SOCKS5 listening on 127.0.0.1:43124\nSOCKS5 listening on 127.0.0.1:43123\n",
            "x".repeat(MAX_LINE_BYTES * 3)
        );
        let mut lines = BoundedLines::new(input.as_bytes());
        assert!(lines.next_line().await.unwrap().unwrap().is_empty());
        assert!(lines.pending.capacity() <= MAX_LINE_BYTES);
        let line = lines.next_line().await.unwrap().unwrap();
        assert_eq!(
            parse_socks_listener(std::str::from_utf8(line).unwrap()),
            Some("127.0.0.1:43123".parse().unwrap())
        );
        assert!(lines.next_line().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn diagnostic_drain_handles_non_utf8_and_unterminated_output() {
        drain(&b"\xff\0https://login.example.test/mock-secret"[..])
            .await
            .unwrap();
        let mut lines =
            BoundedLines::new(&b"\xff\0mock-secret\nSOCKS5 listening on 127.0.0.1:43123"[..]);
        assert!(std::str::from_utf8(lines.next_line().await.unwrap().unwrap()).is_err());
        let line = lines.next_line().await.unwrap().unwrap();
        assert!(parse_socks_listener(std::str::from_utf8(line).unwrap()).is_some());
        assert!(lines.next_line().await.unwrap().is_none());
    }
}
