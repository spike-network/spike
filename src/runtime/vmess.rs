//! VMess AEAD TCP client (alterId=0 / `vmess-aead`).
//!
//! Spec: https://www.v2fly.org/en_US/developer/protocols/vmess.html

use crate::runtime::stream::AnyStream;
use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit};
use aes_gcm::{Aes128Gcm, Nonce, aead::Aead};
use anyhow::{Context, Result, bail};
use chacha20poly1305::ChaCha20Poly1305;
use md5::{Digest as Md5Digest, Md5};
use rand::RngCore;
use sha2::Sha256;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x02;
const ADDR_IPV4: u8 = 0x01;
const ADDR_DOMAIN: u8 = 0x02;
const ADDR_IPV6: u8 = 0x03;
const SEC_AES128_GCM: u8 = 0x03;
const SEC_CHACHA20: u8 = 0x04;
const OPT_S: u8 = 0x01; // standard format

const KDF_SALT: &[u8] = b"VMess AEAD KDF";

#[derive(Debug, Clone, Copy)]
pub enum VmessSecurity {
    Aes128Gcm,
    Chacha20Poly1305,
}

impl VmessSecurity {
    pub fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "chacha20-poly1305" | "chacha20-ietf-poly1305" | "chacha20" => Self::Chacha20Poly1305,
            _ => Self::Aes128Gcm, // auto / aes-128-gcm / default
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Aes128Gcm => SEC_AES128_GCM,
            Self::Chacha20Poly1305 => SEC_CHACHA20,
        }
    }
}

/// Dial VMess AEAD TCP tunnel (plain TCP, optional TLS, optional WebSocket).
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge VMess schema
pub async fn dial_vmess(
    server: &str,
    port: u16,
    uuid: &str,
    security: VmessSecurity,
    use_tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    dial_vmess_cmd(
        server,
        port,
        uuid,
        security,
        use_tls,
        sni,
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn,
        ws,
        ws_path,
        ws_headers,
        target_host,
        target_port,
        CMD_TCP,
        opts,
    )
    .await
}

/// Open a VMess UDP association (CMD=0x02) over TCP/TLS/WS.
///
/// Each write = one UDP datagram payload; each read chunk = one reply datagram.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge VMess schema
pub async fn dial_vmess_udp(
    server: &str,
    port: u16,
    uuid: &str,
    security: VmessSecurity,
    use_tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    dial_vmess_cmd(
        server,
        port,
        uuid,
        security,
        use_tls,
        sni,
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn,
        ws,
        ws_path,
        ws_headers,
        target_host,
        target_port,
        CMD_UDP,
        opts,
    )
    .await
}

/// Open a VMess UDP association over an already-connected transport.
///
/// The supplied stream reaches the VMess server through an arbitrary TCP
/// policy chain. VMess's TLS and optional WebSocket layers are then applied on
/// top before the UDP command header is written.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge VMess schema
pub async fn dial_vmess_udp_over(
    stream: AnyStream,
    server: &str,
    port: u16,
    uuid: &str,
    security: VmessSecurity,
    use_tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    dial_vmess_over_transport_cmd(
        stream,
        server,
        port,
        uuid,
        security,
        use_tls,
        sni,
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn,
        ws,
        ws_path,
        ws_headers,
        target_host,
        target_port,
        CMD_UDP,
    )
    .await
}

#[allow(clippy::too_many_arguments)] // dial params mirror the Surge VMess schema
async fn dial_vmess_cmd(
    server: &str,
    port: u16,
    uuid: &str,
    security: VmessSecurity,
    use_tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    target_host: &str,
    target_port: u16,
    cmd: u8,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let tcp = crate::runtime::outbound::tcp_connect(server, port, opts)
        .await
        .with_context(|| format!("vmess connect {server}:{port}"))?;
    dial_vmess_over_transport_cmd(
        AnyStream::new(tcp),
        server,
        port,
        uuid,
        security,
        use_tls,
        sni,
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn,
        ws,
        ws_path,
        ws_headers,
        target_host,
        target_port,
        cmd,
    )
    .await
}

#[allow(clippy::too_many_arguments)] // dial params mirror the Surge VMess schema
async fn dial_vmess_over_transport_cmd(
    stream: AnyStream,
    server: &str,
    port: u16,
    uuid: &str,
    security: VmessSecurity,
    use_tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    target_host: &str,
    target_port: u16,
    cmd: u8,
) -> Result<AnyStream> {
    let mut stream = if use_tls {
        crate::runtime::trojan::wrap_tls_stream_proxy_configured(
            stream,
            server,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
        )
        .await
        .context("vmess TLS")?
    } else {
        stream
    };
    if ws {
        let path = ws_path.unwrap_or("/");
        let headers = crate::runtime::ws::parse_ws_headers(ws_headers);
        let (host, _) = crate::runtime::trojan::resolve_sni(server, sni);
        stream = crate::runtime::ws::upgrade_websocket(stream, host, port, path, &headers)
            .await
            .context("vmess websocket upgrade")?;
    }
    dial_vmess_over_cmd(stream, uuid, security, target_host, target_port, cmd).await
}

pub async fn dial_vmess_over(
    stream: AnyStream,
    uuid: &str,
    security: VmessSecurity,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    dial_vmess_over_cmd(stream, uuid, security, target_host, target_port, CMD_TCP).await
}

async fn dial_vmess_over_cmd(
    mut stream: AnyStream,
    uuid: &str,
    security: VmessSecurity,
    target_host: &str,
    target_port: u16,
    cmd: u8,
) -> Result<AnyStream> {
    let uuid_bytes = parse_uuid(uuid)?;
    let cmd_key = cmd_key(&uuid_bytes);

    let mut req_iv = [0u8; 16];
    let mut req_key = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut req_iv);
    rand::thread_rng().fill_bytes(&mut req_key);
    let resp_header = rand::random::<u8>();

    // Instruction section (plaintext header)
    let mut header = Vec::with_capacity(64);
    header.push(1); // version
    header.extend_from_slice(&req_iv);
    header.extend_from_slice(&req_key);
    header.push(resp_header);
    header.push(OPT_S);
    let padding_len = (rand::random::<u8>() & 0x0f) as usize;
    header.push(((padding_len as u8) << 4) | security.code());
    header.push(0); // reserved
    header.push(cmd);
    header.extend_from_slice(&target_port.to_be_bytes());
    append_addr(&mut header, target_host)?;
    let mut pad = vec![0u8; padding_len];
    if padding_len > 0 {
        rand::thread_rng().fill_bytes(&mut pad);
        header.extend_from_slice(&pad);
    }
    let checksum = fnv1a32(&header);
    header.extend_from_slice(&checksum.to_be_bytes());

    // Auth ID
    let auth_id = seal_auth_id(&cmd_key)?;
    let mut header_nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut header_nonce);

    // Length AEAD
    let len_be = (header.len() as u16).to_be_bytes();
    let len_key = kdf16(
        &cmd_key,
        &[b"VMess Header AEAD Key_Length", &auth_id, &header_nonce],
    );
    let len_iv = kdf12(
        &cmd_key,
        &[b"VMess Header AEAD Nonce_Length", &auth_id, &header_nonce],
    );
    let len_aead = Aes128Gcm::new_from_slice(&len_key).map_err(|e| anyhow::anyhow!("{e}"))?;
    let len_ct = len_aead
        .encrypt(
            Nonce::from_slice(&len_iv),
            aes_gcm::aead::Payload {
                msg: &len_be,
                aad: &auth_id,
            },
        )
        .map_err(|e| anyhow::anyhow!("vmess len seal: {e}"))?;

    // Header AEAD
    let hdr_key = kdf16(
        &cmd_key,
        &[b"VMess Header AEAD Key", &auth_id, &header_nonce],
    );
    let hdr_iv = kdf12(
        &cmd_key,
        &[b"VMess Header AEAD Nonce", &auth_id, &header_nonce],
    );
    let hdr_aead = Aes128Gcm::new_from_slice(&hdr_key).map_err(|e| anyhow::anyhow!("{e}"))?;
    let hdr_ct = hdr_aead
        .encrypt(
            Nonce::from_slice(&hdr_iv),
            aes_gcm::aead::Payload {
                msg: &header,
                aad: &auth_id,
            },
        )
        .map_err(|e| anyhow::anyhow!("vmess header seal: {e}"))?;

    let mut req = Vec::with_capacity(16 + 18 + 8 + hdr_ct.len());
    req.extend_from_slice(&auth_id);
    req.extend_from_slice(&len_ct);
    req.extend_from_slice(&header_nonce);
    req.extend_from_slice(&hdr_ct);
    stream.write_all(&req).await?;

    // Response-side keys (AEAD response header uses sha256 of the request
    // key/iv). The response header itself is read lazily on first read — the
    // reference server only flushes it once the request body starts flowing,
    // so waiting for it here would deadlock (v2fly/v2ray-core streams the
    // request body concurrently with reading the response header).
    let resp_body_key = {
        let h = Sha256::digest(req_key);
        let mut k = [0u8; 16];
        k.copy_from_slice(&h[..16]);
        k
    };
    let resp_body_iv = {
        let h = Sha256::digest(req_iv);
        let mut k = [0u8; 16];
        k.copy_from_slice(&h[..16]);
        k
    };

    Ok(AnyStream::new(VmessStream {
        inner: stream,
        security,
        req_key,
        req_iv,
        resp_key: resp_body_key,
        resp_iv: resp_body_iv,
        resp_header,
        read_state: ReadState::RespLen {
            buf: [0u8; 18],
            filled: 0,
        },
        write_count: 0,
        read_count: 0,
        read_buf: Vec::new(),
        read_pos: 0,
    }))
}

/// Incremental read state for the VMess response stream. Reading is driven
/// purely by poll_read so the tokio::io::split lock is never held while
/// waiting for the server (block_in_place + split deadlocks the write side).
enum ReadState {
    /// AEAD response header length (18 bytes).
    RespLen { buf: [u8; 18], filled: usize },
    /// AEAD response header payload.
    RespPayload { buf: Vec<u8>, filled: usize },
    /// Body chunk length prefix (2 bytes).
    ChunkLen { buf: [u8; 2], filled: usize },
    /// Body chunk payload.
    ChunkBody { buf: Vec<u8>, filled: usize },
    /// Zero-length chunk received (clean end-of-stream).
    Eof,
}

struct VmessStream {
    inner: AnyStream,
    security: VmessSecurity,
    req_key: [u8; 16],
    req_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    /// Random byte echoed in the AEAD response header.
    resp_header: u8,
    read_state: ReadState,
    write_count: u16,
    read_count: u16,
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl VmessStream {
    fn aead_nonce(count: u16, iv: &[u8; 16]) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[0..2].copy_from_slice(&count.to_be_bytes());
        n[2..12].copy_from_slice(&iv[2..12]);
        n
    }

    async fn write_chunk(&mut self, data: &[u8]) -> Result<()> {
        let nonce = Self::aead_nonce(self.write_count, &self.req_iv);
        self.write_count = self.write_count.wrapping_add(1);
        let ct = match self.security {
            VmessSecurity::Aes128Gcm => {
                let aead =
                    Aes128Gcm::new_from_slice(&self.req_key).map_err(|e| anyhow::anyhow!("{e}"))?;
                aead.encrypt(Nonce::from_slice(&nonce), data)
                    .map_err(|e| anyhow::anyhow!("vmess seal: {e}"))?
            }
            VmessSecurity::Chacha20Poly1305 => {
                let key32 = chacha_key(&self.req_key);
                let aead =
                    ChaCha20Poly1305::new_from_slice(&key32).map_err(|e| anyhow::anyhow!("{e}"))?;
                aead.encrypt(Nonce::from_slice(&nonce), data)
                    .map_err(|e| anyhow::anyhow!("vmess seal: {e}"))?
            }
        };
        let mut frame = Vec::with_capacity(2 + ct.len());
        frame.extend_from_slice(&(ct.len() as u16).to_be_bytes());
        frame.extend_from_slice(&ct);
        self.inner.write_all(&frame).await?;
        Ok(())
    }

    /// Fill `dst` from the inner stream without blocking. Always accounts for
    /// partial fills (even on Pending) and maps an underlying EOF to an error.
    fn poll_fill(
        cx: &mut TaskContext<'_>,
        inner: &mut AnyStream,
        dst: &mut [u8],
        filled: &mut usize,
    ) -> Poll<io::Result<()>> {
        if *filled >= dst.len() {
            return Poll::Ready(Ok(()));
        }
        let mut sub = ReadBuf::new(&mut dst[*filled..]);
        let result = Pin::new(&mut *inner).poll_read(cx, &mut sub);
        let n = sub.filled().len();
        *filled += n;
        match result {
            Poll::Ready(Ok(())) if n == 0 => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "vmess stream closed",
            ))),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    /// Advance the read state machine. Returns `Ok(Some(chunk))` when a
    /// decrypted body chunk is complete (empty = clean EOF), `Ok(None)` when
    /// the inner stream needs more data (caller returns Pending and retries
    /// on wake). Never blocks: the tokio::io::split lock must not be held
    /// while waiting on the server, or the write side starves.
    fn advance_read(&mut self, cx: &mut TaskContext<'_>) -> io::Result<Option<Vec<u8>>> {
        loop {
            match &mut self.read_state {
                ReadState::RespLen { buf, filled } => {
                    match Self::poll_fill(cx, &mut self.inner, buf, filled) {
                        Poll::Ready(Ok(())) if *filled < 18 => return Ok(None),
                        Poll::Ready(Ok(())) => {
                            let rlen_key = kdf16(&self.resp_key, &[b"AEAD Resp Header Len Key"]);
                            let rlen_iv = kdf12(&self.resp_iv, &[b"AEAD Resp Header Len IV"]);
                            let rlen_aead = Aes128Gcm::new_from_slice(&rlen_key)
                                .map_err(|e| io::Error::other(format!("{e}")))?;
                            let rlen_pt = rlen_aead
                                .decrypt(Nonce::from_slice(&rlen_iv), buf.as_ref())
                                .map_err(|e| {
                                    io::Error::other(format!("vmess resp len open: {e}"))
                                })?;
                            if rlen_pt.len() < 2 {
                                return Err(io::Error::other("vmess resp len short"));
                            }
                            let resp_len = u16::from_be_bytes([rlen_pt[0], rlen_pt[1]]) as usize;
                            self.read_state = ReadState::RespPayload {
                                buf: vec![0u8; resp_len + 16],
                                filled: 0,
                            };
                        }
                        Poll::Ready(Err(e)) => return Err(e),
                        Poll::Pending => return Ok(None),
                    }
                }
                ReadState::RespPayload { buf, filled } => {
                    match Self::poll_fill(cx, &mut self.inner, buf, filled) {
                        Poll::Ready(Ok(())) if *filled < buf.len() => return Ok(None),
                        Poll::Ready(Ok(())) => {
                            let rh_key = kdf16(&self.resp_key, &[b"AEAD Resp Header Key"]);
                            let rh_iv = kdf12(&self.resp_iv, &[b"AEAD Resp Header IV"]);
                            let rh_aead = Aes128Gcm::new_from_slice(&rh_key)
                                .map_err(|e| io::Error::other(format!("{e}")))?;
                            let resp_pt = rh_aead
                                .decrypt(Nonce::from_slice(&rh_iv), buf.as_ref())
                                .map_err(|e| {
                                    io::Error::other(format!("vmess resp header open: {e}"))
                                })?;
                            if resp_pt.is_empty() || resp_pt[0] != self.resp_header {
                                return Err(io::Error::other("vmess response header mismatch"));
                            }
                            self.read_state = ReadState::ChunkLen {
                                buf: [0u8; 2],
                                filled: 0,
                            };
                        }
                        Poll::Ready(Err(e)) => return Err(e),
                        Poll::Pending => return Ok(None),
                    }
                }
                ReadState::ChunkLen { buf, filled } => {
                    match Self::poll_fill(cx, &mut self.inner, buf, filled) {
                        Poll::Ready(Ok(())) if *filled < 2 => return Ok(None),
                        Poll::Ready(Ok(())) => {
                            let len = u16::from_be_bytes(*buf) as usize;
                            if len == 0 {
                                self.read_state = ReadState::Eof;
                                return Ok(Some(Vec::new()));
                            }
                            if len > 0x4000 {
                                return Err(io::Error::other(format!(
                                    "vmess chunk too large: {len}"
                                )));
                            }
                            self.read_state = ReadState::ChunkBody {
                                buf: vec![0u8; len],
                                filled: 0,
                            };
                        }
                        Poll::Ready(Err(e)) => return Err(e),
                        Poll::Pending => return Ok(None),
                    }
                }
                ReadState::ChunkBody { buf, filled } => {
                    match Self::poll_fill(cx, &mut self.inner, buf, filled) {
                        Poll::Ready(Ok(())) if *filled < buf.len() => return Ok(None),
                        Poll::Ready(Ok(())) => {
                            let nonce = Self::aead_nonce(self.read_count, &self.resp_iv);
                            self.read_count = self.read_count.wrapping_add(1);
                            let pt = match self.security {
                                VmessSecurity::Aes128Gcm => {
                                    let aead = Aes128Gcm::new_from_slice(&self.resp_key)
                                        .map_err(|e| io::Error::other(format!("{e}")))?;
                                    aead.decrypt(Nonce::from_slice(&nonce), buf.as_ref())
                                        .map_err(|e| io::Error::other(format!("vmess open: {e}")))?
                                }
                                VmessSecurity::Chacha20Poly1305 => {
                                    let key32 = chacha_key(&self.resp_key);
                                    let aead = ChaCha20Poly1305::new_from_slice(&key32)
                                        .map_err(|e| io::Error::other(format!("{e}")))?;
                                    aead.decrypt(Nonce::from_slice(&nonce), buf.as_ref())
                                        .map_err(|e| io::Error::other(format!("vmess open: {e}")))?
                                }
                            };
                            self.read_state = ReadState::ChunkLen {
                                buf: [0u8; 2],
                                filled: 0,
                            };
                            return Ok(Some(pt));
                        }
                        Poll::Ready(Err(e)) => return Err(e),
                        Poll::Pending => return Ok(None),
                    }
                }
                ReadState::Eof => return Ok(Some(Vec::new())),
            }
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let data = buf.to_vec();
        match tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let mut off = 0;
                while off < data.len() {
                    let end = (off + 0x3fff - 16).min(data.len());
                    this.write_chunk(&data[off..end]).await?;
                    off = end;
                }
                Ok::<(), anyhow::Error>(())
            })
        }) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(e) => Poll::Ready(Err(io::Error::other(e))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        // AEAD-encrypted empty chunk = EOF signal
        let this = &mut *self;
        let _ = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async { this.write_chunk(&[]).await })
        });
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.read_pos < self.read_buf.len() {
                let n = std::cmp::min(buf.remaining(), self.read_buf.len() - self.read_pos);
                buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + n]);
                self.read_pos += n;
                return Poll::Ready(Ok(()));
            }
            match self.advance_read(cx) {
                Ok(Some(chunk)) if chunk.is_empty() => {
                    // Zero-length chunk = VMess end-of-stream signal (clean EOF).
                    return Poll::Ready(Ok(()));
                }
                Ok(Some(chunk)) => {
                    self.read_buf = chunk;
                    self.read_pos = 0;
                }
                Ok(None) => return Poll::Pending,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

fn parse_uuid(s: &str) -> Result<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        bail!("invalid uuid `{s}`");
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| anyhow::anyhow!("invalid uuid hex"))?;
    }
    Ok(out)
}

fn cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(uuid);
    h.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    h.finalize().into()
}

fn seal_auth_id(cmd_key: &[u8; 16]) -> Result<[u8; 16]> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut plain = [0u8; 16];
    plain[0..8].copy_from_slice(&ts.to_be_bytes());
    rand::thread_rng().fill_bytes(&mut plain[8..12]);
    let crc = crc32fast::hash(&plain[0..12]);
    plain[12..16].copy_from_slice(&crc.to_be_bytes());

    let key = kdf16(cmd_key, &[b"AES Auth ID Encryption"]);
    let cipher = Aes128::new_from_slice(&key).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut block = plain;
    cipher.encrypt_block((&mut block).into());
    Ok(block)
}

fn chacha_key(key: &[u8; 16]) -> [u8; 32] {
    let first = Md5::digest(key);
    let second = Md5::digest(first);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

fn kdf(cmd_key: &[u8], path: &[&[u8]]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    type HmacSha256 = Hmac<Sha256>;

    fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac key");
        Mac::update(&mut mac, data);
        Mac::finalize(mac).into_bytes().to_vec()
    }

    // v2ray's chained-HMAC KDF (v2fly/v2ray-core `aead.KDF`): the innermost
    // hash is HMAC-SHA256 keyed with KDF_SALT, each path element becomes the
    // key of the next outer layer (outermost = last element), and cmd_key is
    // the final message:
    //   KDF(key, p1..pn) = HMAC(pn, ... HMAC(p1, HMAC(salt, ·)) ... )(key)
    // i.e. layer f_{i+1} over message m is
    //   f_i((K_{i+1} ⊕ opad) || f_i((K_{i+1} ⊕ ipad) || m)).
    let mut keys: Vec<&[u8]> = Vec::with_capacity(path.len() + 1);
    keys.push(KDF_SALT);
    keys.extend_from_slice(path);

    fn eval(keys: &[&[u8]], idx: usize, msg: &[u8]) -> Vec<u8> {
        let key = keys[idx];
        if idx == 0 {
            return hmac_sha256(key, msg);
        }
        let mut key_block = [0u8; 64];
        key_block[..key.len().min(64)].copy_from_slice(&key[..key.len().min(64)]);
        let ipad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
        let opad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
        let mut inner = ipad;
        inner.extend_from_slice(msg);
        let inner_hash = eval(keys, idx - 1, &inner);
        let mut outer = opad;
        outer.extend_from_slice(&inner_hash);
        eval(keys, idx - 1, &outer)
    }

    eval(&keys, keys.len() - 1, cmd_key)
}

fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = kdf(key, path);
    let mut o = [0u8; 16];
    o.copy_from_slice(&full[..16]);
    o
}

fn kdf12(key: &[u8], path: &[&[u8]]) -> [u8; 12] {
    let full = kdf(key, path);
    let mut o = [0u8; 12];
    o.copy_from_slice(&full[..12]);
    o
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for b in data {
        hash ^= u32::from(*b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn append_addr(out: &mut Vec<u8>, host: &str) -> Result<()> {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(ADDR_IPV4);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(ADDR_IPV6);
        out.extend_from_slice(&ip.octets());
    } else {
        let b = host.as_bytes();
        if b.len() > 255 {
            bail!("hostname too long");
        }
        out.push(ADDR_DOMAIN);
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn uuid_parse() {
        let u = parse_uuid("0233d11c-15a4-47d3-ade3-48ffca0ce119").unwrap();
        assert_eq!(u[0], 0x02);
        assert_eq!(u[15], 0x19);
    }

    #[test]
    fn cmd_key_len() {
        let u = parse_uuid("0233d11c-15a4-47d3-ade3-48ffca0ce119").unwrap();
        let k = cmd_key(&u);
        assert_eq!(k.len(), 16);
    }

    #[test]
    fn kdf_matches_v2ray_reference_vector() {
        // From v2fly/v2ray-core proxy/vmess/aead/kdf_test.go TestKDFValue.
        let out = kdf(
            b"Demo Key for KDF Value Test",
            &[
                b"Demo Path for KDF Value Test",
                b"Demo Path for KDF Value Test2",
                b"Demo Path for KDF Value Test3",
            ],
        );
        assert_eq!(
            hex::encode(out),
            "53e9d7e1bd7bd25022b71ead07d8a596efc8a845c7888652fd684b4903dc8892"
        );
    }

    #[tokio::test]
    async fn udp_can_start_over_an_existing_transport() {
        let (client, mut server) = tokio::io::duplex(4096);
        let _stream = dial_vmess_udp_over(
            AnyStream::new(client),
            "vmess.test",
            443,
            "0233d11c-15a4-47d3-ade3-48ffca0ce119",
            VmessSecurity::Aes128Gcm,
            false,
            None,
            false,
            None,
            &[],
            false,
            None,
            None,
            "origin.test",
            53,
        )
        .await
        .unwrap();

        let mut header = [0u8; 256];
        let length = server.read(&mut header).await.unwrap();
        assert!(length > 32);
    }
}
