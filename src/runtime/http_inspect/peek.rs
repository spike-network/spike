//! Bounded ClientHello/SNI and HTTP Host peeks for transparent and SOCKS IP flows.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time::{Instant, timeout_at};

pub(crate) const MAX_PEEK_BYTES: usize = 16 * 1024;
pub(crate) const PEEK_TIMEOUT: Duration = Duration::from_millis(250);

const TLS_HANDSHAKE: u8 = 0x16;
const CLIENT_HELLO: u8 = 0x01;
const SNI_EXTENSION: u16 = 0x0000;
const SNI_HOSTNAME: u8 = 0x00;
const TLS_HEADER_LEN: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InspectHint {
    Tls {
        sni: Option<String>,
        prefix: Vec<u8>,
    },
    Http {
        host: Option<String>,
        prefix: Vec<u8>,
    },
    Unknown {
        prefix: Vec<u8>,
    },
}

impl InspectHint {
    pub(crate) fn prefix(&self) -> &[u8] {
        match self {
            Self::Tls { prefix, .. } | Self::Http { prefix, .. } | Self::Unknown { prefix } => {
                prefix
            }
        }
    }

    /// Request protocol after a port 80/443 sniff: TLS is `HTTPS`.
    pub(crate) fn protocol(&self) -> &'static str {
        match self {
            Self::Tls { .. } => "HTTPS",
            Self::Http { .. } => "HTTP",
            Self::Unknown { .. } => "TCP",
        }
    }

    pub(crate) fn into_prefix(self) -> Vec<u8> {
        match self {
            Self::Tls { prefix, .. } | Self::Http { prefix, .. } | Self::Unknown { prefix } => {
                prefix
            }
        }
    }
}

/// The [`InspectHint::protocol`] label for a flow that starts with `prefix`,
/// without waiting for a complete ClientHello or HTTP head.
pub(crate) fn prefix_protocol(prefix: &[u8]) -> &'static str {
    if prefix.first() == Some(&TLS_HANDSHAKE) {
        "HTTPS"
    } else if looks_like_http(prefix) {
        "HTTP"
    } else {
        "TCP"
    }
}

/// Stream that replays a previously peeked prefix, then the inner I/O.
pub(crate) struct PrefixedStream<S> {
    inner: S,
    prefix: Vec<u8>,
}

impl<S> PrefixedStream<S> {
    pub(crate) fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self { inner, prefix }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn get_ref(&self) -> &S {
        &self.inner
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn take_prefix(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.prefix)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let read = self.prefix.len().min(buffer.remaining());
            buffer.put_slice(&self.prefix[..read]);
            self.prefix.drain(..read);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Classify {
    NeedMore,
    Done,
}

/// Read a bounded prefix and classify it as TLS (with optional SNI) or HTTP.
/// Timeouts and short reads return whatever has been seen so the caller can
/// prepend the bytes and continue as raw TCP.
pub(crate) async fn peek_inspect_hint<S>(stream: &mut S) -> InspectHint
where
    S: AsyncRead + Unpin,
{
    let mut prefix = Vec::with_capacity(512);
    let deadline = Instant::now() + PEEK_TIMEOUT;
    loop {
        match classify_prefix(&prefix) {
            Classify::Done => return hint_from_prefix(prefix),
            Classify::NeedMore if prefix.len() >= MAX_PEEK_BYTES => {
                return hint_from_prefix(prefix);
            }
            Classify::NeedMore => {}
        }
        let mut bytes = [0u8; 1024];
        let remaining = MAX_PEEK_BYTES.saturating_sub(prefix.len());
        if remaining == 0 {
            return hint_from_prefix(prefix);
        }
        let read = match timeout_at(deadline, stream.read(&mut bytes[..remaining.min(1024)])).await
        {
            Ok(Ok(0)) | Err(_) => return hint_from_prefix(prefix),
            Ok(Ok(read)) => read,
            Ok(Err(_)) => return hint_from_prefix(prefix),
        };
        prefix.extend_from_slice(&bytes[..read]);
    }
}

fn classify_prefix(prefix: &[u8]) -> Classify {
    if prefix.is_empty() {
        return Classify::NeedMore;
    }
    if prefix[0] == TLS_HANDSHAKE {
        return classify_tls(prefix);
    }
    if looks_like_http(prefix) {
        return classify_http(prefix);
    }
    Classify::Done
}

fn classify_tls(prefix: &[u8]) -> Classify {
    if prefix.len() < TLS_HEADER_LEN {
        return Classify::NeedMore;
    }
    let record_len = usize::from(u16::from_be_bytes([prefix[3], prefix[4]]));
    if record_len == 0 || record_len > MAX_PEEK_BYTES.saturating_sub(TLS_HEADER_LEN) {
        return Classify::Done;
    }
    if prefix.len() < TLS_HEADER_LEN + record_len {
        Classify::NeedMore
    } else {
        Classify::Done
    }
}

fn classify_http(prefix: &[u8]) -> Classify {
    if find_header_end(prefix).is_some() || prefix.len() >= MAX_PEEK_BYTES {
        Classify::Done
    } else {
        Classify::NeedMore
    }
}

fn hint_from_prefix(prefix: Vec<u8>) -> InspectHint {
    if prefix.first() == Some(&TLS_HANDSHAKE) {
        let sni = parse_client_hello_sni(&prefix);
        return InspectHint::Tls { sni, prefix };
    }
    if looks_like_http(&prefix) {
        let host = parse_http_host(&prefix);
        return InspectHint::Http { host, prefix };
    }
    InspectHint::Unknown { prefix }
}

fn looks_like_http(prefix: &[u8]) -> bool {
    const METHODS: [&[u8]; 9] = [
        b"GET ",
        b"HEAD ",
        b"POST ",
        b"PUT ",
        b"PATCH ",
        b"DELETE ",
        b"OPTIONS ",
        b"TRACE ",
        b"CONNECT ",
    ];
    METHODS.iter().any(|method| prefix.starts_with(method))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

pub(crate) fn parse_client_hello_sni(record: &[u8]) -> Option<String> {
    if record.len() < TLS_HEADER_LEN || record[0] != TLS_HANDSHAKE {
        return None;
    }
    let record_len = usize::from(u16::from_be_bytes([record[3], record[4]]));
    let payload = record.get(TLS_HEADER_LEN..TLS_HEADER_LEN + record_len)?;
    if payload.len() < 4 || payload[0] != CLIENT_HELLO {
        return None;
    }
    let handshake_len = ((usize::from(payload[1])) << 16)
        | ((usize::from(payload[2])) << 8)
        | usize::from(payload[3]);
    let hello = payload.get(4..4 + handshake_len)?;
    // client_version (2) + random (32)
    if hello.len() < 35 {
        return None;
    }
    let mut offset = 34;
    let session_len = usize::from(*hello.get(offset)?);
    offset += 1;
    offset = offset.checked_add(session_len)?;
    let cipher_len = usize::from(read_u16(hello, offset)?);
    offset = offset.checked_add(2)?.checked_add(cipher_len)?;
    let compression_len = usize::from(*hello.get(offset)?);
    offset = offset.checked_add(1)?.checked_add(compression_len)?;
    if offset == hello.len() {
        return None;
    }
    let extensions_len = usize::from(read_u16(hello, offset)?);
    offset = offset.checked_add(2)?;
    let extensions = hello.get(offset..offset + extensions_len)?;
    parse_sni_extension(extensions)
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *bytes.get(offset)?,
        *bytes.get(offset + 1)?,
    ]))
}

fn parse_sni_extension(mut extensions: &[u8]) -> Option<String> {
    while extensions.len() >= 4 {
        let ext_type = u16::from_be_bytes([extensions[0], extensions[1]]);
        let ext_len = usize::from(u16::from_be_bytes([extensions[2], extensions[3]]));
        let body = extensions.get(4..4 + ext_len)?;
        extensions = extensions.get(4 + ext_len..)?;
        if ext_type != SNI_EXTENSION {
            continue;
        }
        if body.len() < 2 {
            return None;
        }
        let list_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
        let mut list = body.get(2..2 + list_len)?;
        while list.len() >= 3 {
            let name_type = list[0];
            let name_len = usize::from(u16::from_be_bytes([list[1], list[2]]));
            let name = list.get(3..3 + name_len)?;
            list = list.get(3 + name_len..)?;
            if name_type != SNI_HOSTNAME {
                continue;
            }
            let host = std::str::from_utf8(name).ok()?.trim().trim_end_matches('.');
            if host.is_empty() {
                return None;
            }
            return Some(host.to_string());
        }
        return None;
    }
    None
}

/// Method and absolute URL of the first request in a peeked HTTP prefix.
/// Origin-form targets are joined with `host` and the destination port.
pub(crate) fn http_request_url(prefix: &[u8], host: &str, port: u16) -> Option<(String, String)> {
    let line = prefix.split(|byte| *byte == b'\r').next()?;
    let mut parts = std::str::from_utf8(line).ok()?.split(' ');
    let (method, target) = (parts.next()?, parts.next()?);
    let url = if target.starts_with("http://") {
        target.to_string()
    } else if target.starts_with('/') {
        let authority = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        if port == 80 {
            format!("http://{authority}{target}")
        } else {
            format!("http://{authority}:{port}{target}")
        }
    } else {
        return None;
    };
    Some((method.to_string(), url))
}

pub(crate) fn parse_http_host(headers: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(headers).ok()?;
    for line in text.split("\r\n").skip(1) {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("host") {
            let host = host_from_header_value(value.trim())?
                .trim()
                .trim_end_matches('.');
            if host.is_empty() {
                return None;
            }
            return Some(host.to_string());
        }
    }
    None
}

fn host_from_header_value(value: &str) -> Option<&str> {
    if let Some(rest) = value.strip_prefix('[') {
        return rest.split_once(']').map(|(host, _)| host);
    }
    Some(value.split_once(':').map_or(value, |(host, _)| host))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn client_hello_with_sni(host: &str) -> Vec<u8> {
        let host_bytes = host.as_bytes();
        let mut name = Vec::new();
        name.push(SNI_HOSTNAME);
        name.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        name.extend_from_slice(host_bytes);
        let mut sni = Vec::new();
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(&name);
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&SNI_EXTENSION.to_be_bytes());
        extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni);

        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]);
        hello.extend_from_slice(&[0u8; 32]);
        hello.push(0);
        hello.extend_from_slice(&2u16.to_be_bytes());
        hello.extend_from_slice(&[0x00, 0x2f]);
        hello.push(1);
        hello.push(0);
        hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(CLIENT_HELLO);
        let handshake_len = hello.len() as u32;
        handshake.extend_from_slice(&handshake_len.to_be_bytes()[1..]);
        handshake.extend_from_slice(&hello);

        let mut record = vec![TLS_HANDSHAKE, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn extracts_sni_from_complete_client_hello() {
        let record = client_hello_with_sni("blocked.example.test");
        assert_eq!(
            parse_client_hello_sni(&record).as_deref(),
            Some("blocked.example.test")
        );
        assert_eq!(classify_prefix(&record), Classify::Done);
    }

    #[test]
    fn incomplete_client_hello_needs_more() {
        let record = client_hello_with_sni("blocked.example.test");
        assert_eq!(classify_prefix(&record[..8]), Classify::NeedMore);
        assert!(parse_client_hello_sni(&record[..8]).is_none());
    }

    #[test]
    fn rejects_non_handshake_as_unknown() {
        let prefix = b"\x17\x03\x03\x00\x01\x00".to_vec();
        assert!(matches!(
            hint_from_prefix(prefix),
            InspectHint::Unknown { .. }
        ));
    }

    #[test]
    fn extracts_http_host_header() {
        let request = b"GET /index HTTP/1.1\r\nHost: app.example.test:8443\r\n\r\n";
        assert_eq!(
            parse_http_host(request).as_deref(),
            Some("app.example.test")
        );
        assert_eq!(classify_prefix(request), Classify::Done);
    }

    #[test]
    fn extracts_bracketed_ipv6_http_host() {
        let request = b"GET / HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n";
        assert_eq!(parse_http_host(request).as_deref(), Some("2001:db8::1"));
        let with_port = b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n\r\n";
        assert_eq!(parse_http_host(with_port).as_deref(), Some("2001:db8::1"));
    }

    #[test]
    fn sniffed_hints_name_request_protocols() {
        let tls = InspectHint::Tls {
            sni: Some("example.test".into()),
            prefix: Vec::new(),
        };
        let http = InspectHint::Http {
            host: None,
            prefix: Vec::new(),
        };
        let raw = InspectHint::Unknown { prefix: Vec::new() };
        assert_eq!(tls.protocol(), "HTTPS");
        assert_eq!(http.protocol(), "HTTP");
        assert_eq!(raw.protocol(), "TCP");
    }

    #[test]
    fn http_request_url_builds_absolute_urls() {
        let origin = b"POST /upload?a=1 HTTP/1.1\r\nHost: example.test\r\n\r\n";
        assert_eq!(
            http_request_url(origin, "example.test", 80),
            Some(("POST".into(), "http://example.test/upload?a=1".into()))
        );
        assert_eq!(
            http_request_url(origin, "example.test", 8080).map(|(_, url)| url),
            Some("http://example.test:8080/upload?a=1".into())
        );
        assert_eq!(
            http_request_url(b"GET / HTTP/1.1\r\n", "2001:db8::1", 80).map(|(_, url)| url),
            Some("http://[2001:db8::1]/".into())
        );
        let absolute = b"GET http://example.test/a HTTP/1.1\r\n\r\n";
        assert_eq!(
            http_request_url(absolute, "192.0.2.1", 80).map(|(_, url)| url),
            Some("http://example.test/a".into())
        );
        assert_eq!(
            http_request_url(b"OPTIONS * HTTP/1.1\r\n", "example.test", 80),
            None
        );
    }

    #[tokio::test]
    async fn peek_replays_prefix_on_the_same_stream() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let record = client_hello_with_sni("sni.example.test");
        server.write_all(&record).await.unwrap();
        server.write_all(b"more").await.unwrap();
        drop(server);
        let hint = peek_inspect_hint(&mut client).await;
        assert!(matches!(
            hint,
            InspectHint::Tls {
                sni: Some(ref host),
                ..
            } if host == "sni.example.test"
        ));
        let prefix = hint.into_prefix();
        let mut stream = PrefixedStream::new(client, prefix);
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert!(rest.starts_with(&client_hello_with_sni("sni.example.test")));
        assert!(rest.ends_with(b"more"));
    }

    #[tokio::test]
    async fn peek_timeout_keeps_partial_bytes() {
        let (mut client, mut server) = tokio::io::duplex(64);
        server
            .write_all(&[TLS_HANDSHAKE, 0x03, 0x01])
            .await
            .unwrap();
        let hint = peek_inspect_hint(&mut client).await;
        assert_eq!(hint.prefix(), &[TLS_HANDSHAKE, 0x03, 0x01]);
    }

    #[tokio::test]
    async fn partial_reads_do_not_extend_the_peek_deadline() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            for byte in [TLS_HANDSHAKE, 0x03, 0x01, 0x00, 0x0a] {
                if server.write_all(&[byte]).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });

        let hint = tokio::time::timeout(
            PEEK_TIMEOUT + Duration::from_millis(100),
            peek_inspect_hint(&mut client),
        )
        .await
        .expect("partial progress must not restart the peek timeout");
        assert!(
            hint.prefix().len() <= 3,
            "peek exceeded its absolute deadline"
        );

        writer.abort();
        let _ = writer.await;
    }
}
