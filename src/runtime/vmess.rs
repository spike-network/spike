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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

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

#[allow(clippy::too_many_arguments)] // dial params mirror the Surge VMess schema
async fn dial_vmess_cmd(
    server: &str,
    port: u16,
    uuid: &str,
    security: VmessSecurity,
    use_tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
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
    let mut stream = if use_tls {
        let name = sni.unwrap_or(server);
        let tls = crate::runtime::trojan::wrap_tls(tcp, name, skip_cert_verify)
            .await
            .context("vmess TLS")?;
        AnyStream::new(tls)
    } else {
        AnyStream::new(tcp)
    };
    if ws {
        let path = ws_path.unwrap_or("/");
        let headers = crate::runtime::ws::parse_ws_headers(ws_headers);
        let host = sni.unwrap_or(server);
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

    // Response header AEAD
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

    // AEAD Resp Header Len
    let mut len_ct_buf = [0u8; 18];
    stream.read_exact(&mut len_ct_buf).await?;
    let rlen_key = kdf16(&resp_body_key, &[b"AEAD Resp Header Len Key"]);
    let rlen_iv = kdf12(&resp_body_iv, &[b"AEAD Resp Header Len IV"]);
    let rlen_aead = Aes128Gcm::new_from_slice(&rlen_key).map_err(|e| anyhow::anyhow!("{e}"))?;
    let rlen_pt = rlen_aead
        .decrypt(Nonce::from_slice(&rlen_iv), len_ct_buf.as_ref())
        .map_err(|e| anyhow::anyhow!("vmess resp len open: {e}"))?;
    if rlen_pt.len() < 2 {
        bail!("vmess resp len short");
    }
    let resp_len = u16::from_be_bytes([rlen_pt[0], rlen_pt[1]]) as usize;

    let mut resp_ct = vec![0u8; resp_len + 16];
    stream.read_exact(&mut resp_ct).await?;
    let rh_key = kdf16(&resp_body_key, &[b"AEAD Resp Header Key"]);
    let rh_iv = kdf12(&resp_body_iv, &[b"AEAD Resp Header IV"]);
    let rh_aead = Aes128Gcm::new_from_slice(&rh_key).map_err(|e| anyhow::anyhow!("{e}"))?;
    let resp_pt = rh_aead
        .decrypt(Nonce::from_slice(&rh_iv), resp_ct.as_ref())
        .map_err(|e| anyhow::anyhow!("vmess resp header open: {e}"))?;
    if resp_pt.is_empty() || resp_pt[0] != resp_header {
        bail!("vmess response header mismatch");
    }

    Ok(AnyStream::new(VmessStream {
        inner: stream,
        security,
        req_key,
        req_iv,
        resp_key: resp_body_key,
        resp_iv: resp_body_iv,
        write_count: 0,
        read_count: 0,
        read_buf: Vec::new(),
        read_pos: 0,
    }))
}

struct VmessStream {
    inner: AnyStream,
    security: VmessSecurity,
    req_key: [u8; 16],
    req_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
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
                // ChaCha20-Poly1305 key is 32 bytes derived from md5 pairs historically;
                // for AEAD VMess, key is expanded: key32 = req_key || req_key
                let mut key32 = [0u8; 32];
                key32[..16].copy_from_slice(&self.req_key);
                key32[16..].copy_from_slice(&self.req_key);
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

    async fn read_chunk(&mut self) -> Result<Vec<u8>> {
        let mut len_b = [0u8; 2];
        self.inner.read_exact(&mut len_b).await?;
        let len = u16::from_be_bytes(len_b) as usize;
        if len == 0 {
            return Ok(Vec::new());
        }
        if len > 0x4000 {
            bail!("vmess chunk too large: {len}");
        }
        let mut ct = vec![0u8; len];
        self.inner.read_exact(&mut ct).await?;
        let nonce = Self::aead_nonce(self.read_count, &self.resp_iv);
        self.read_count = self.read_count.wrapping_add(1);
        let pt = match self.security {
            VmessSecurity::Aes128Gcm => {
                let aead = Aes128Gcm::new_from_slice(&self.resp_key)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                aead.decrypt(Nonce::from_slice(&nonce), ct.as_ref())
                    .map_err(|e| anyhow::anyhow!("vmess open: {e}"))?
            }
            VmessSecurity::Chacha20Poly1305 => {
                let mut key32 = [0u8; 32];
                key32[..16].copy_from_slice(&self.resp_key);
                key32[16..].copy_from_slice(&self.resp_key);
                let aead =
                    ChaCha20Poly1305::new_from_slice(&key32).map_err(|e| anyhow::anyhow!("{e}"))?;
                aead.decrypt(Nonce::from_slice(&nonce), ct.as_ref())
                    .map_err(|e| anyhow::anyhow!("vmess open: {e}"))?
            }
        };
        Ok(pt)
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
        // empty chunk = EOF
        let this = &mut *self;
        let _ = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let frame = [0u8; 2];
                this.inner.write_all(&frame).await
            })
        });
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.read_pos < self.read_buf.len() {
                let n = std::cmp::min(buf.remaining(), self.read_buf.len() - self.read_pos);
                buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + n]);
                self.read_pos += n;
                return Poll::Ready(Ok(()));
            }
            let this = &mut *self;
            match tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(this.read_chunk())
            }) {
                Ok(chunk) if chunk.is_empty() => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "vmess EOF",
                    )));
                }
                Ok(chunk) => {
                    this.read_buf = chunk;
                    this.read_pos = 0;
                    continue;
                }
                Err(e) => {
                    return Poll::Ready(Err(io::Error::other(e)));
                }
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

fn kdf(cmd_key: &[u8], path: &[&[u8]]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    type HmacSha256 = Hmac<Sha256>;

    // Portable chaining used by multiple VMess AEAD ports:
    // start from salt, fold path segments via HMAC, then HMAC over cmd_key.
    let mut key = KDF_SALT.to_vec();
    for p in path {
        let mut m = <HmacSha256 as Mac>::new_from_slice(&key).expect("hmac");
        Mac::update(&mut m, p);
        key = Mac::finalize(m).into_bytes().to_vec();
    }
    let mut m = <HmacSha256 as Mac>::new_from_slice(&key).expect("hmac");
    Mac::update(&mut m, cmd_key);
    Mac::finalize(m).into_bytes().to_vec()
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
}
