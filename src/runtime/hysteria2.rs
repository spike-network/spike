//! Hysteria2 TCP client over QUIC + HTTP/3 auth.
//!
//! Protocol: https://v2.hysteria.network/docs/developers/Protocol/
//!
//! Flow:
//! 1. QUIC connect (UDP) with ALPN `h3`
//! 2. HTTP/3 `POST https://hysteria/auth` with `Hysteria-Auth`
//! 3. Expect status **233**
//! 4. For each TCP dial: open bi stream, send TCPRequest (`0x401` + `host:port`),
//!    read TCPResponse, then relay.
//!
//! Port hopping: when configured, pick a random port in the range for the
//! initial QUIC dial. Salamander obfuscation is supported via `salamander-password`.

use crate::runtime::stream::AnyStream;
use anyhow::{bail, Context, Result};
use bytes::BufMut;
use http::{Method, Request};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Connection, Endpoint};
use rand::Rng;
use rustls::ClientConfig as RustlsClientConfig;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::debug;

const FRAME_TCP_REQUEST: u64 = 0x401;
const AUTH_STATUS_OK: u16 = 233;

/// Dial options specific to Hysteria2.
#[derive(Debug, Clone)]
pub struct Hy2Config {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    /// Inclusive range for port hopping, e.g. `(28000, 29000)`.
    pub port_hopping: Option<(u16, u16)>,
    /// Salamander obfuscation PSK (`salamander-password=`).
    pub salamander: Option<String>,
}

/// Open a TCP tunnel to `target_host:target_port` via Hysteria2.
pub async fn dial_hysteria2(
    cfg: &Hy2Config,
    target_host: &str,
    target_port: u16,
    dial_opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let port = pick_port(cfg);
    let server_name = cfg.sni.as_deref().unwrap_or(cfg.server.as_str());

    // Resolve server (respect ipv6 / etc hosts via shared helper logic)
    let addr = resolve_udp_addr(&cfg.server, port, dial_opts).await?;
    debug!(%addr, sni = %server_name, "hysteria2 quic dial");

    let mut endpoint = make_endpoint(cfg.salamander.as_deref())?;
    let client_cfg = make_client_config(cfg.skip_cert_verify)?;
    endpoint.set_default_client_config(client_cfg);

    let connecting = endpoint
        .connect(addr, server_name)
        .with_context(|| format!("hysteria2 connect setup {addr}"))?;
    let conn = connecting
        .await
        .with_context(|| format!("hysteria2 quic handshake {addr}"))?;

    // HTTP/3 auth on this connection
    auth_h3(&conn, &cfg.password).await?;

    // Open proxy stream
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .context("hysteria2 open_bi")?;

    let addr_str = format!("{target_host}:{target_port}");
    let req = encode_tcp_request(&addr_str);
    send.write_all(&req)
        .await
        .context("hysteria2 write TCPRequest")?;

    // Read TCPResponse
    let (ok, msg) = read_tcp_response(&mut recv).await?;
    if !ok {
        bail!("hysteria2 TCP dial rejected: {msg}");
    }

    // Keep endpoint + connection alive by moving into stream wrapper.
    Ok(AnyStream::new(Hy2Stream {
        send,
        recv,
        _conn: conn,
        _endpoint: endpoint,
    }))
}

/// One-shot Hysteria2 UDP relay over QUIC datagrams.
///
/// Wire UDPMessage: `session_id(u32) | pkt_id(u16) | frag_id(u8) | frag_count(u8)
/// | varint(addr_len) | addr | payload`.
pub async fn udp_exchange(
    cfg: &Hy2Config,
    target_host: &str,
    target_port: u16,
    payload: &[u8],
    dial_opts: crate::runtime::outbound::DialOptions,
) -> Result<Vec<u8>> {
    let port = pick_port(cfg);
    let server_name = cfg.sni.as_deref().unwrap_or(cfg.server.as_str());
    let addr = resolve_udp_addr(&cfg.server, port, dial_opts).await?;

    let mut endpoint = make_endpoint(cfg.salamander.as_deref())?;
    let client_cfg = make_client_config(cfg.skip_cert_verify)?;
    endpoint.set_default_client_config(client_cfg);

    let conn = endpoint
        .connect(addr, server_name)
        .with_context(|| format!("hysteria2-udp connect setup {addr}"))?
        .await
        .with_context(|| format!("hysteria2-udp quic handshake {addr}"))?;

    auth_h3(&conn, &cfg.password).await?;

    let session_id: u32 = rand::thread_rng().gen();
    let addr_str = format!("{target_host}:{target_port}");
    let mut msg = Vec::with_capacity(16 + addr_str.len() + payload.len());
    msg.extend_from_slice(&session_id.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes()); // packet id
    msg.push(0); // frag id
    msg.push(1); // frag count
    put_varint(&mut msg, addr_str.len() as u64);
    msg.extend_from_slice(addr_str.as_bytes());
    msg.extend_from_slice(payload);

    conn.send_datagram(bytes::Bytes::from(msg))
        .map_err(|e| anyhow::anyhow!("hysteria2-udp send_datagram: {e}"))?;

    let reply = tokio::time::timeout(std::time::Duration::from_secs(5), conn.read_datagram())
        .await
        .context("hysteria2-udp recv timeout")?
        .context("hysteria2-udp read_datagram")?;

    // Parse UDPMessage; skip header, return payload after address
    if reply.len() < 8 {
        bail!("hysteria2-udp reply too short");
    }
    let mut off = 8; // session + pkt + frag + count
    let (addr_len, n) = decode_varint_at(&reply, off)?;
    off += n;
    if off + addr_len as usize > reply.len() {
        bail!("hysteria2-udp reply address truncated");
    }
    off += addr_len as usize;
    Ok(reply[off..].to_vec())
}

fn decode_varint_at(buf: &[u8], off: usize) -> Result<(u64, usize)> {
    if off >= buf.len() {
        bail!("varint eof");
    }
    let b = buf[off];
    let tag = b >> 6;
    match tag {
        0 => Ok((u64::from(b & 0x3f), 1)),
        1 => {
            if off + 2 > buf.len() {
                bail!("varint short");
            }
            Ok((
                (u64::from(b & 0x3f) << 8) | u64::from(buf[off + 1]),
                2,
            ))
        }
        2 => {
            if off + 4 > buf.len() {
                bail!("varint short");
            }
            Ok((
                (u64::from(b & 0x3f) << 24)
                    | (u64::from(buf[off + 1]) << 16)
                    | (u64::from(buf[off + 2]) << 8)
                    | u64::from(buf[off + 3]),
                4,
            ))
        }
        _ => {
            if off + 8 > buf.len() {
                bail!("varint short");
            }
            let mut v = u64::from(b & 0x3f) << 56;
            for i in 0..7 {
                v |= u64::from(buf[off + 1 + i]) << (48 - i * 8);
            }
            Ok((v, 8))
        }
    }
}

fn pick_port(cfg: &Hy2Config) -> u16 {
    if let Some((lo, hi)) = cfg.port_hopping {
        let lo = lo.min(hi);
        let hi = lo.max(hi);
        if lo == hi {
            return lo;
        }
        rand::thread_rng().gen_range(lo..=hi)
    } else {
        cfg.port
    }
}

async fn resolve_udp_addr(
    host: &str,
    port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if !opts.ipv6 && ip.is_ipv6() {
            bail!("IPv6 address blocked (ipv6=false)");
        }
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("resolve {host}:{port}"))?
        .collect();
    let candidates: Vec<SocketAddr> = if opts.ipv6 {
        addrs
    } else {
        addrs.into_iter().filter(|a| a.is_ipv4()).collect()
    };
    candidates
        .into_iter()
        .next()
        .with_context(|| format!("no usable address for {host}:{port}"))
}

fn make_endpoint(salamander: Option<&str>) -> Result<Endpoint> {
    let runtime = quinn::default_runtime().context("no async runtime for quinn")?;
    let std_sock = std::net::UdpSocket::bind("0.0.0.0:0").context("bind udp for hy2")?;
    std_sock.set_nonblocking(true)?;
    let inner = runtime
        .wrap_udp_socket(std_sock)
        .context("wrap udp socket")?;
    let socket: std::sync::Arc<dyn quinn::AsyncUdpSocket> = if let Some(psk) = salamander {
        if psk.len() < 4 {
            bail!("salamander-password must be at least 4 bytes");
        }
        std::sync::Arc::new(SalamanderUdp {
            inner,
            psk: psk.as_bytes().to_vec(),
            write_buf: std::sync::Mutex::new(Vec::with_capacity(2048)),
        })
    } else {
        inner
    };
    let mut endpoint = Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        runtime,
    )
    .context("create quinn endpoint")?;
    let _ = &mut endpoint;
    Ok(endpoint)
}

/// Quinn UDP socket wrapper applying Salamander XOR obfuscation.
#[derive(Debug)]
struct SalamanderUdp {
    inner: std::sync::Arc<dyn quinn::AsyncUdpSocket>,
    psk: Vec<u8>,
    write_buf: std::sync::Mutex<Vec<u8>>,
}

impl quinn::AsyncUdpSocket for SalamanderUdp {
    fn create_io_poller(self: std::sync::Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> std::io::Result<()> {
        let wire = crate::runtime::salamander::obfuscate(&self.psk, transmit.contents)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut guard = self
            .write_buf
            .lock()
            .map_err(|_| std::io::Error::other("salamander write lock"))?;
        *guard = wire;
        let t = quinn::udp::Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: guard.as_slice(),
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&t)
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        // Receive into temporary buffers then deobfuscate in place into caller's bufs.
        // For simplicity, use stack buffers per segment (max 1 typically).
        let mut tmp_bufs: Vec<Vec<u8>> = bufs.iter().map(|b| vec![0u8; b.len() + 8]).collect();
        let mut ios: Vec<std::io::IoSliceMut<'_>> = tmp_bufs
            .iter_mut()
            .map(|b| std::io::IoSliceMut::new(b.as_mut_slice()))
            .collect();
        match self.inner.poll_recv(cx, &mut ios, meta) {
            std::task::Poll::Ready(Ok(n)) => {
                for i in 0..n {
                    let got = meta[i].len;
                    let packet = &tmp_bufs[i][..got];
                    match crate::runtime::salamander::deobfuscate(
                        &self.psk,
                        packet,
                        &mut bufs[i],
                    ) {
                        Ok(plain_len) => {
                            meta[i].len = plain_len;
                        }
                        Err(_) => {
                            // Drop invalid packet by marking zero length; quinn may ignore
                            meta[i].len = 0;
                        }
                    }
                }
                std::task::Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1 // Salamander expands packets; disable GSO multi-seg
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

fn make_client_config(skip_cert_verify: bool) -> Result<ClientConfig> {
    let mut tls = if skip_cert_verify {
        let provider = rustls::crypto::ring::default_provider();
        RustlsClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("tls versions: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = rustls::crypto::ring::default_provider();
        RustlsClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("tls versions: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    tls.alpn_protocols = vec![b"h3".to_vec()];
    // Hysteria masquerades as HTTP/3
    let quic_tls = QuicClientConfig::try_from(tls)
        .map_err(|e| anyhow::anyhow!("quic tls config: {e}"))?;
    Ok(ClientConfig::new(Arc::new(quic_tls)))
}

/// HTTP/3 POST /auth — status must be 233.
async fn auth_h3(conn: &Connection, password: &str) -> Result<()> {
    let h3_conn = h3_quinn::Connection::new(conn.clone());
    let (mut driver, mut send_request) = h3::client::new(h3_conn)
        .await
        .context("h3 client new")?;

    let drive = tokio::spawn(async move {
        // Drive the connection until closed/error
        std::future::poll_fn(|cx| match driver.poll_close(cx) {
            Poll::Ready(_) => Poll::Ready(()),
            Poll::Pending => Poll::Pending,
        })
        .await;
    });

    let mut padding = [0u8; 16];
    rand::thread_rng().fill(&mut padding);
    let pad_hex = hex::encode(padding);

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://hysteria/auth")
        .header("Hysteria-Auth", password)
        .header("Hysteria-CC-RX", "0")
        .header("Hysteria-Padding", pad_hex)
        .body(())
        .context("build auth request")?;

    let mut stream = send_request
        .send_request(req)
        .await
        .context("h3 send auth request")?;
    stream.finish().await.context("h3 finish auth request")?;

    let response = stream
        .recv_response()
        .await
        .context("h3 recv auth response")?;
    let status = response.status();
    // Drain body
    while stream
        .recv_data()
        .await
        .context("h3 recv auth body")?
        .is_some()
    {}

    drive.abort();

    if status.as_u16() != AUTH_STATUS_OK {
        // Also accept as StatusCode if somehow mapped
        if u16::from(status) != AUTH_STATUS_OK {
            bail!(
                "hysteria2 auth failed: HTTP status {} (want {AUTH_STATUS_OK})",
                status
            );
        }
    }
    debug!(%status, "hysteria2 auth ok");
    Ok(())
}

fn encode_tcp_request(addr: &str) -> Vec<u8> {
    let mut pad = [0u8; 32];
    rand::thread_rng().fill(&mut pad);
    let mut buf = Vec::with_capacity(64 + addr.len());
    put_varint(&mut buf, FRAME_TCP_REQUEST);
    put_varint(&mut buf, addr.len() as u64);
    buf.extend_from_slice(addr.as_bytes());
    put_varint(&mut buf, pad.len() as u64);
    buf.extend_from_slice(&pad);
    buf
}

async fn read_tcp_response(recv: &mut quinn::RecvStream) -> Result<(bool, String)> {
    let mut status = [0u8; 1];
    read_exact(recv, &mut status).await?;
    let msg_len = read_varint(recv).await? as usize;
    if msg_len > 2048 {
        bail!("hysteria2 response message too long");
    }
    let mut msg = vec![0u8; msg_len];
    if msg_len > 0 {
        read_exact(recv, &mut msg).await?;
    }
    let pad_len = read_varint(recv).await? as usize;
    if pad_len > 4096 {
        bail!("hysteria2 response padding too long");
    }
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        read_exact(recv, &mut pad).await?;
    }
    Ok((status[0] == 0, String::from_utf8_lossy(&msg).into_owned()))
}

async fn read_exact(recv: &mut quinn::RecvStream, buf: &mut [u8]) -> Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = recv
            .read(&mut buf[off..])
            .await
            .context("hysteria2 read")?
            .ok_or_else(|| anyhow::anyhow!("hysteria2 unexpected EOF"))?;
        off += n;
    }
    Ok(())
}

async fn read_varint(recv: &mut quinn::RecvStream) -> Result<u64> {
    let mut first = [0u8; 1];
    read_exact(recv, &mut first).await?;
    let b = first[0];
    let tag = b >> 6;
    match tag {
        0 => Ok(u64::from(b & 0x3f)),
        1 => {
            let mut rest = [0u8; 1];
            read_exact(recv, &mut rest).await?;
            Ok((u64::from(b & 0x3f) << 8) | u64::from(rest[0]))
        }
        2 => {
            let mut rest = [0u8; 3];
            read_exact(recv, &mut rest).await?;
            Ok((u64::from(b & 0x3f) << 24)
                | (u64::from(rest[0]) << 16)
                | (u64::from(rest[1]) << 8)
                | u64::from(rest[2]))
        }
        _ => {
            let mut rest = [0u8; 7];
            read_exact(recv, &mut rest).await?;
            let mut v = u64::from(b & 0x3f) << 56;
            for (i, x) in rest.iter().enumerate() {
                v |= u64::from(*x) << (48 - i * 8);
            }
            Ok(v)
        }
    }
}

fn put_varint(buf: &mut Vec<u8>, n: u64) {
    if n <= 63 {
        buf.push(n as u8);
    } else if n <= 16383 {
        buf.put_u16(0x4000 | (n as u16));
    } else if n <= 1_073_741_823 {
        buf.put_u32(0x8000_0000 | (n as u32));
    } else {
        buf.put_u64(0xc000_0000_0000_0000 | n);
    }
}

/// Combined QUIC bi-stream as AsyncRead + AsyncWrite.
struct Hy2Stream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _conn: Connection,
    _endpoint: Endpoint,
}

impl AsyncRead for Hy2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // quinn RecvStream::poll_read uses ReadBuf
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hy2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        match Pin::new(&mut self.send).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => {
                Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::Other, e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        match Pin::new(&mut self.send).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => {
                Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::Other, e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        match Pin::new(&mut self.send).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => {
                Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::Other, e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

#[derive(Debug)]
struct SkipServerVerification;

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_small() {
        let mut buf = Vec::new();
        put_varint(&mut buf, 0x401);
        // 0x401 = 1025 > 63, <= 16383 → 2-byte form
        assert_eq!(buf.len(), 2);
        assert_eq!(buf[0] & 0xc0, 0x40);
    }

    #[test]
    fn tcp_request_starts_with_frame_type() {
        let enc = encode_tcp_request("example.com:443");
        // first varint is 0x401
        assert_eq!(enc[0] & 0xc0, 0x40);
    }

    #[test]
    fn parse_port_range() {
        let (lo, hi) = parse_port_hopping("28000-29000").unwrap();
        assert_eq!((lo, hi), (28000, 29000));
    }
}

/// Parse `28000-29000` style ranges.
pub fn parse_port_hopping(s: &str) -> Option<(u16, u16)> {
    let (a, b) = s.split_once('-')?;
    let lo: u16 = a.trim().parse().ok()?;
    let hi: u16 = b.trim().parse().ok()?;
    Some((lo.min(hi), lo.max(hi)))
}
