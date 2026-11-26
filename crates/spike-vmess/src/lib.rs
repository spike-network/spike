//! VMess AEAD TCP client (alterId=0 / `vmess-aead`).
//!
//! Spec: https://www.v2fly.org/en_US/developer/protocols/vmess.html

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit as AesKeyInit};
use anyhow::{Result, bail};
use md5::{Digest as Md5Digest, Md5};
use rand::Rng;
use ring::aead::{AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::error::Unspecified;
use sha2::Sha256;
use spike_transport::{AnyStream, finish_pending_write};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x02;
const ADDR_IPV4: u8 = 0x01;
const ADDR_DOMAIN: u8 = 0x02;
const ADDR_IPV6: u8 = 0x03;
const SEC_LEGACY: u8 = 0x01;
const SEC_AES128_GCM: u8 = 0x03;
const SEC_CHACHA20: u8 = 0x04;
const OPT_S: u8 = 0x01; // standard format
const TAG_LEN: usize = 16;
const MAX_BODY_PLAINTEXT: usize = 0x3fff - TAG_LEN;
const MAX_LEGACY_BODY_PLAINTEXT: usize = 0x3fff - 4;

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

pub async fn dial_vmess_over(
    stream: AnyStream,
    uuid: &str,
    security: VmessSecurity,
    target_host: &str,
    target_port: u16,
    legacy: bool,
) -> Result<AnyStream> {
    dial_vmess_over_cmd(
        stream,
        uuid,
        security,
        target_host,
        target_port,
        CMD_TCP,
        legacy,
    )
    .await
}

/// Open a VMess UDP association over an already-connected transport.
///
/// Each write = one UDP datagram payload; each read chunk = one reply datagram.
pub async fn dial_vmess_udp_over(
    stream: AnyStream,
    uuid: &str,
    security: VmessSecurity,
    target_host: &str,
    target_port: u16,
    legacy: bool,
) -> Result<AnyStream> {
    dial_vmess_over_cmd(
        stream,
        uuid,
        security,
        target_host,
        target_port,
        CMD_UDP,
        legacy,
    )
    .await
}

async fn dial_vmess_over_cmd(
    mut stream: AnyStream,
    uuid: &str,
    security: VmessSecurity,
    target_host: &str,
    target_port: u16,
    cmd: u8,
    legacy: bool,
) -> Result<AnyStream> {
    let uuid_bytes = parse_uuid(uuid)?;
    let cmd_key = cmd_key(&uuid_bytes);

    if legacy {
        return dial_vmess_legacy_over_cmd(stream, &uuid_bytes, target_host, target_port, cmd)
            .await;
    }

    let mut req_iv = [0u8; 16];
    let mut req_key = [0u8; 16];
    rand::rng().fill_bytes(&mut req_iv);
    rand::rng().fill_bytes(&mut req_key);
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
        rand::rng().fill_bytes(&mut pad);
        header.extend_from_slice(&pad);
    }
    let checksum = fnv1a32(&header);
    header.extend_from_slice(&checksum.to_be_bytes());

    // Auth ID
    let auth_id = seal_auth_id(&cmd_key)?;
    let mut header_nonce = [0u8; 8];
    rand::rng().fill_bytes(&mut header_nonce);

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
    let len_ct = seal_header(&len_key, &len_iv, &auth_id, &len_be)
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
    let hdr_ct = seal_header(&hdr_key, &hdr_iv, &auth_id, &header)
        .map_err(|e| anyhow::anyhow!("vmess header seal: {e}"))?;

    let mut req = Vec::with_capacity(16 + 18 + 8 + hdr_ct.len());
    req.extend_from_slice(&auth_id);
    req.extend_from_slice(&len_ct);
    req.extend_from_slice(&header_nonce);
    req.extend_from_slice(&hdr_ct);
    stream.write_all(&req).await?;
    stream.flush().await?;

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
        write_aead: VmessAead::new(security, &req_key)?,
        read_aead: VmessAead::new(security, &resp_body_key)?,
        req_iv,
        resp_key: resp_body_key,
        resp_iv: resp_body_iv,
        resp_header,
        packet_mode: cmd == CMD_UDP,
        read_state: ReadState::RespLen {
            buf: [0u8; 18],
            filled: 0,
        },
        write_count: 0,
        read_count: 0,
        read_buf: Vec::new(),
        read_pos: 0,
        read_waker: None,
        write_waker: None,
        combined_waker_cache: None,
        pending_frame: None,
        write_poison: None,
        read_poison: None,
        shutdown_state: ShutdownState::Open,
    }))
}

/// Incremental read state for the VMess response stream. Reading is driven
/// purely by poll_read so the tokio::io::split lock is never held while
/// waiting for the server, which would deadlock the write side.
/// AES-128-CFB state for the legacy (alterId) VMess wire format. CFB
/// encrypt and decrypt are symmetric: the keystream block is E(iv) and the
/// IV feedbacks the ciphertext (the byte actually sent on the wire).
struct Cfb128 {
    cipher: Aes128,
    iv: [u8; 16],
    keystream: [u8; 16],
    pos: usize,
}

impl Cfb128 {
    fn new(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        Self {
            cipher: Aes128::new_from_slice(key).expect("16-byte aes key"),
            iv: *iv,
            keystream: [0u8; 16],
            pos: 16,
        }
    }

    /// XOR `data` with the CFB keystream. `encrypt` selects the feedback
    /// source: the ciphertext byte for encryption, the raw input byte for
    /// decryption (both equal the wire byte).
    fn apply(&mut self, data: &mut [u8], encrypt: bool) {
        for byte in data {
            if self.pos == 16 {
                let mut block = self.iv;
                self.cipher.encrypt_block((&mut block).into());
                self.keystream = block;
                self.pos = 0;
            }
            let original = *byte;
            *byte ^= self.keystream[self.pos];
            self.pos += 1;
            if encrypt {
                self.iv[self.pos - 1] = *byte;
            } else {
                self.iv[self.pos - 1] = original;
            }
        }
    }
}

/// Legacy authentication ID: HMAC-MD5(user-id, timestamp_be64).
fn legacy_auth_id(user_id: &[u8; 16], timestamp: u64) -> [u8; 16] {
    use hmac::{Hmac, Mac};
    type HmacMd5 = Hmac<Md5>;
    let mut mac = <HmacMd5 as hmac::KeyInit>::new_from_slice(user_id).expect("hmac key");
    Mac::update(&mut mac, &timestamp.to_be_bytes());
    let out = Mac::finalize(mac).into_bytes();
    let mut id = [0u8; 16];
    id.copy_from_slice(&out);
    id
}

/// Legacy VMess handshake: HMAC-MD5 authentication + AES-128-CFB
/// encrypted instruction header, then CFB chunked body with fnv1a checksums
/// in both directions.
async fn dial_vmess_legacy_over_cmd(
    mut stream: AnyStream,
    uuid: &[u8; 16],
    target_host: &str,
    target_port: u16,
    cmd: u8,
) -> Result<AnyStream> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let auth_id = legacy_auth_id(uuid, timestamp);

    let mut req_iv = [0u8; 16];
    let mut req_key = [0u8; 16];
    rand::rng().fill_bytes(&mut req_iv);
    rand::rng().fill_bytes(&mut req_key);
    let resp_header = rand::random::<u8>();

    // Instruction section, identical shape to AEAD but security=legacy.
    let mut header = Vec::with_capacity(64);
    header.push(1); // version
    header.extend_from_slice(&req_iv);
    header.extend_from_slice(&req_key);
    header.push(resp_header);
    header.push(OPT_S);
    let padding_len = (rand::random::<u8>() & 0x0f) as usize;
    header.push(((padding_len as u8) << 4) | SEC_LEGACY);
    header.push(0); // reserved
    header.push(cmd);
    header.extend_from_slice(&target_port.to_be_bytes());
    append_addr(&mut header, target_host)?;
    let mut pad = vec![0u8; padding_len];
    if padding_len > 0 {
        rand::rng().fill_bytes(&mut pad);
        header.extend_from_slice(&pad);
    }
    let checksum = fnv1a32(&header);
    header.extend_from_slice(&checksum.to_be_bytes());

    // Header encryption: key = CmdKey(uuid), iv = MD5(ts||ts||ts||ts).
    let cmd_key = cmd_key(uuid);
    let mut time_hash = Md5::new();
    for _ in 0..4 {
        time_hash.update(timestamp.to_be_bytes());
    }
    let header_iv: [u8; 16] = time_hash.finalize().into();
    let mut enc_header = header.clone();
    Cfb128::new(&cmd_key, &header_iv).apply(&mut enc_header, true);

    let mut req = Vec::with_capacity(16 + enc_header.len());
    req.extend_from_slice(&auth_id);
    req.extend_from_slice(&enc_header);
    stream.write_all(&req).await?;
    stream.flush().await?;

    // Response keys are the MD5 of the request key/iv.
    let resp_key: [u8; 16] = {
        let mut h = Md5::new();
        h.update(req_key);
        h.finalize().into()
    };
    let resp_iv: [u8; 16] = {
        let mut h = Md5::new();
        h.update(req_iv);
        h.finalize().into()
    };

    Ok(AnyStream::new(VmessStreamLegacy {
        inner: stream,
        enc: Cfb128::new(&req_key, &req_iv),
        dec: Some(Cfb128::new(&resp_key, &resp_iv)),
        resp_header,
        packet_mode: cmd == CMD_UDP,
        state: LegacyReadState::RespHeader {
            buf: [0u8; 4],
            filled: 0,
        },
        read_buf: Vec::new(),
        read_pos: 0,
        pending_frame: None,
        pending_write_plain: None,
        flushed_write_plain: None,
        write_poison: None,
        shutdown_state: LegacyShutdownState::Open,
    }))
}

/// Incremental read state for the legacy response stream.
enum LegacyReadState {
    /// 4-byte response header: response-auth | option | command | command-len.
    RespHeader {
        buf: [u8; 4],
        filled: usize,
    },
    /// Dropping the command payload the server attached to the response.
    CmdData {
        remaining: usize,
    },
    /// 2-byte big-endian chunk length.
    ChunkLen {
        buf: [u8; 2],
        filled: usize,
    },
    /// Encrypted-body packet: FNV-1a checksum followed by plaintext.
    ChunkBody {
        buf: Vec<u8>,
        filled: usize,
    },
    Eof,
}

struct LegacyPendingFrame {
    wire: Vec<u8>,
    offset: usize,
    payload_len: usize,
    eof: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LegacyShutdownState {
    Open,
    DrainData,
    WriteEof,
    Flush,
    Shutdown,
    Done,
}

/// Legacy (alterId) VMess stream with CFB body encryption.
struct VmessStreamLegacy {
    inner: AnyStream,
    enc: Cfb128,
    dec: Option<Cfb128>,
    resp_header: u8,
    packet_mode: bool,
    state: LegacyReadState,
    read_buf: Vec<u8>,
    read_pos: usize,
    pending_frame: Option<LegacyPendingFrame>,
    pending_write_plain: Option<Vec<u8>>,
    flushed_write_plain: Option<Vec<u8>>,
    write_poison: Option<StoredIoError>,
    shutdown_state: LegacyShutdownState,
}

impl VmessStreamLegacy {
    fn finish_read(&mut self, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        copy_buffered_read(
            &mut self.read_buf,
            &mut self.read_pos,
            self.packet_mode,
            out,
        )
    }

    /// Read exactly `want` bytes into `buf[filled..]`, applying the CFB
    /// decrypt stream. Works on field borrows so it can run inside a
    /// `match &mut self.state` arm.
    fn poll_read_exact_cfb(
        inner: &mut AnyStream,
        dec: &mut Cfb128,
        cx: &mut TaskContext<'_>,
        buf: &mut [u8],
        filled: &mut usize,
        want: usize,
    ) -> Poll<io::Result<()>> {
        while *filled < want {
            let mut slice_buf = [0u8; 512];
            let n = slice_buf.len().min(want - *filled);
            let mut rb = ReadBuf::new(&mut slice_buf[..n]);
            match Pin::new(&mut *inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let got = rb.filled().len();
                    if got == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "vmess legacy stream closed mid-frame",
                        )));
                    }
                    dec.apply(&mut slice_buf[..got], false);
                    buf[*filled..*filled + got].copy_from_slice(&slice_buf[..got]);
                    *filled += got;
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn encode_frame(&mut self, payload: &[u8], eof: bool) -> LegacyPendingFrame {
        let checksum = fnv1a32(payload);
        let mut wire = Vec::with_capacity(6 + payload.len());
        wire.extend_from_slice(&((4 + payload.len()) as u16).to_be_bytes());
        wire.extend_from_slice(&checksum.to_be_bytes());
        wire.extend_from_slice(payload);
        self.enc.apply(&mut wire, true);
        LegacyPendingFrame {
            wire,
            offset: 0,
            payload_len: payload.len(),
            eof,
        }
    }

    fn poison_write(&mut self, error: io::Error) -> io::Error {
        self.pending_frame = None;
        self.pending_write_plain = None;
        self.flushed_write_plain = None;
        self.write_poison = Some(StoredIoError::from_error(&error));
        error
    }

    fn poll_pending_frame(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<Option<LegacyPendingFrame>>> {
        let Some(pending) = self.pending_frame.as_mut() else {
            return Poll::Ready(Ok(None));
        };
        while pending.offset < pending.wire.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &pending.wire[pending.offset..]) {
                Poll::Ready(Ok(0)) => {
                    let error = io::Error::new(io::ErrorKind::WriteZero, "vmess legacy write zero");
                    return Poll::Ready(Err(self.poison_write(error)));
                }
                Poll::Ready(Ok(written)) => pending.offset += written,
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(self.poison_write(error)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(self.pending_frame.take()))
    }
}

impl AsyncRead for VmessStreamLegacy {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        loop {
            if this.read_pos < this.read_buf.len() {
                return this.finish_read(out);
            }
            match &mut this.state {
                LegacyReadState::RespHeader { buf, filled } => {
                    let dec = this.dec.as_mut().expect("legacy dec initialized");
                    let inner = &mut this.inner;
                    match Self::poll_read_exact_cfb(inner, dec, cx, buf, filled, 4) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            if buf[0] != this.resp_header {
                                return Poll::Ready(Err(io::Error::other(
                                    "bad vmess legacy response header",
                                )));
                            }
                            let cmd_len = usize::from(buf[3]);
                            if cmd_len > 0 {
                                this.state = LegacyReadState::CmdData { remaining: cmd_len };
                            } else {
                                this.state = LegacyReadState::ChunkLen {
                                    buf: [0u8; 2],
                                    filled: 0,
                                };
                            }
                        }
                    }
                }
                LegacyReadState::CmdData { remaining } => {
                    let want = (*remaining).min(512);
                    let mut discard = [0u8; 512];
                    let mut rb = ReadBuf::new(&mut discard[..want]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let got = rb.filled().len();
                            if got == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "vmess legacy command data truncated",
                                )));
                            }
                            let dec = this.dec.as_mut().expect("legacy dec initialized");
                            dec.apply(&mut discard[..got], false);
                            *remaining -= got;
                            if *remaining == 0 {
                                this.state = LegacyReadState::ChunkLen {
                                    buf: [0u8; 2],
                                    filled: 0,
                                };
                            }
                        }
                    }
                }
                LegacyReadState::ChunkLen { buf, filled } => {
                    let dec = this.dec.as_mut().expect("legacy dec initialized");
                    let inner = &mut this.inner;
                    match Self::poll_read_exact_cfb(inner, dec, cx, buf, filled, 2) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let len = u16::from_be_bytes(*buf) as usize;
                            if len == 0 {
                                this.state = LegacyReadState::Eof;
                                continue;
                            }
                            if !(4..=0x4000).contains(&len) {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("invalid vmess legacy chunk length {len}"),
                                )));
                            }
                            this.state = LegacyReadState::ChunkBody {
                                buf: vec![0u8; len],
                                filled: 0,
                            };
                        }
                    }
                }
                LegacyReadState::ChunkBody { buf, filled } => {
                    let dec = this.dec.as_mut().expect("legacy dec initialized");
                    let inner = &mut this.inner;
                    let want = buf.len();
                    match Self::poll_read_exact_cfb(inner, dec, cx, buf, filled, want) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let stored = u32::from_be_bytes(buf[..4].try_into().expect("4 bytes"));
                            let payload = &buf[4..];
                            if stored != fnv1a32(payload) {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "vmess legacy chunk checksum mismatch",
                                )));
                            }
                            if payload.is_empty() {
                                this.state = LegacyReadState::Eof;
                                continue;
                            }
                            this.read_buf.clear();
                            this.read_buf.extend_from_slice(payload);
                            this.read_pos = 0;
                            this.state = LegacyReadState::ChunkLen {
                                buf: [0u8; 2],
                                filled: 0,
                            };
                            return this.finish_read(out);
                        }
                    }
                }
                LegacyReadState::Eof => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl AsyncWrite for VmessStreamLegacy {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.shutdown_state != LegacyShutdownState::Open {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "vmess legacy stream is shutting down",
            )));
        }
        if let Some(error) = &this.write_poison {
            return Poll::Ready(Err(error.to_error()));
        }
        if this.packet_mode && buf.len() > MAX_LEGACY_BODY_PLAINTEXT {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "VMess legacy UDP datagram is too large: {} > {MAX_LEGACY_BODY_PLAINTEXT}",
                    buf.len()
                ),
            )));
        }
        if this.pending_frame.is_none() && this.pending_write_plain.is_some() {
            return Poll::Ready(finish_pending_write(
                &mut this.pending_write_plain,
                buf,
                "vmess legacy",
            ));
        }
        if this.pending_frame.is_none() {
            if let Some(flushed) = this.flushed_write_plain.take()
                && buf.starts_with(&flushed)
            {
                return Poll::Ready(Ok(flushed.len()));
            }
            let payload_len = buf.len().min(MAX_LEGACY_BODY_PLAINTEXT);
            this.pending_frame = Some(this.encode_frame(&buf[..payload_len], false));
            this.pending_write_plain = Some(buf[..payload_len].to_vec());
        }
        match this.poll_pending_frame(cx) {
            Poll::Ready(Ok(Some(frame))) => {
                debug_assert!(!frame.eof);
                debug_assert_eq!(
                    this.pending_write_plain.as_ref().map(Vec::len),
                    Some(frame.payload_len)
                );
                Poll::Ready(finish_pending_write(
                    &mut this.pending_write_plain,
                    buf,
                    "vmess legacy",
                ))
            }
            Poll::Ready(Ok(None)) => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if let Some(error) = &self.write_poison {
            return Poll::Ready(Err(error.to_error()));
        }
        match self.poll_pending_frame(cx) {
            Poll::Ready(Ok(_)) => {
                if let Some(plain) = self.pending_write_plain.take() {
                    self.flushed_write_plain = Some(plain);
                }
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if let Some(error) = &self.write_poison {
            return Poll::Ready(Err(error.to_error()));
        }
        loop {
            match self.shutdown_state {
                LegacyShutdownState::Open => {
                    self.flushed_write_plain = None;
                    self.shutdown_state = if self.pending_frame.is_some() {
                        LegacyShutdownState::DrainData
                    } else {
                        LegacyShutdownState::WriteEof
                    };
                }
                LegacyShutdownState::DrainData => match self.poll_pending_frame(cx) {
                    Poll::Ready(Ok(_)) => {
                        self.pending_write_plain = None;
                        self.flushed_write_plain = None;
                        self.shutdown_state = LegacyShutdownState::WriteEof;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                },
                LegacyShutdownState::WriteEof => {
                    if self.pending_frame.is_none() {
                        self.pending_frame = Some(self.encode_frame(&[], true));
                    }
                    match self.poll_pending_frame(cx) {
                        Poll::Ready(Ok(Some(frame))) => {
                            debug_assert!(frame.eof);
                            self.shutdown_state = LegacyShutdownState::Flush;
                        }
                        Poll::Ready(Ok(None)) => {}
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                LegacyShutdownState::Flush => match Pin::new(&mut self.inner).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        self.shutdown_state = LegacyShutdownState::Shutdown;
                    }
                    other => return other,
                },
                LegacyShutdownState::Shutdown => {
                    return match Pin::new(&mut self.inner).poll_shutdown(cx) {
                        Poll::Ready(Ok(())) => {
                            self.shutdown_state = LegacyShutdownState::Done;
                            Poll::Ready(Ok(()))
                        }
                        other => other,
                    };
                }
                LegacyShutdownState::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingFrameKind {
    Data,
    Eof,
}

struct PendingFrame {
    wire: Vec<u8>,
    offset: usize,
    kind: PendingFrameKind,
}

#[derive(Clone)]
struct StoredIoError {
    kind: io::ErrorKind,
    message: String,
}

impl StoredIoError {
    fn from_error(error: &io::Error) -> Self {
        Self {
            kind: error.kind(),
            message: error.to_string(),
        }
    }

    fn to_error(&self) -> io::Error {
        io::Error::new(self.kind, self.message.clone())
    }
}

struct CombinedIoWake {
    read: Option<std::task::Waker>,
    write: Option<std::task::Waker>,
}

/// Body AEAD built once per stream; the per-frame nonce is the only input
/// that changes between frames. Both ciphers run on ring's assembly: AES-128-GCM
/// on the AES and carry-less multiply instructions, ChaCha20-Poly1305 on the
/// vector unit.
struct VmessAead(LessSafeKey);

impl VmessAead {
    fn new(security: VmessSecurity, key: &[u8; 16]) -> Result<Self> {
        let key = match security {
            VmessSecurity::Aes128Gcm => UnboundKey::new(&AES_128_GCM, key),
            VmessSecurity::Chacha20Poly1305 => {
                UnboundKey::new(&CHACHA20_POLY1305, &chacha_key(key))
            }
        }
        .map_err(|_| anyhow::anyhow!("vmess body key"))?;
        Ok(Self(LessSafeKey::new(key)))
    }

    /// Encrypts `out[body..]` in place and appends the tag.
    fn seal_appending(
        &self,
        nonce: &[u8; 12],
        out: &mut Vec<u8>,
        body: usize,
    ) -> Result<(), Unspecified> {
        let nonce = Nonce::assume_unique_for_key(*nonce);
        let tag = self
            .0
            .seal_in_place_separate_tag(nonce, Aad::empty(), &mut out[body..])?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    /// Decrypts a ciphertext-and-tag frame in place and returns the plaintext
    /// length; the plaintext is the frame's prefix.
    fn open_in_place(&self, nonce: &[u8; 12], frame: &mut [u8]) -> Result<usize, Unspecified> {
        let nonce = Nonce::assume_unique_for_key(*nonce);
        Ok(self.0.open_in_place(nonce, Aad::empty(), frame)?.len())
    }
}

/// Seals a one-off AES-128-GCM request header field.
fn seal_header(
    key: &[u8; 16],
    iv: &[u8; 12],
    aad: &[u8],
    msg: &[u8],
) -> Result<Vec<u8>, Unspecified> {
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key)?);
    let mut out = msg.to_vec();
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(*iv), Aad::from(aad), &mut out)?;
    Ok(out)
}

/// Opens a one-off AES-128-GCM response header field.
fn open_header(key: &[u8; 16], iv: &[u8; 12], ciphertext: &[u8]) -> Result<Vec<u8>, Unspecified> {
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key)?);
    let mut plaintext = ciphertext.to_vec();
    let len = key
        .open_in_place(
            Nonce::assume_unique_for_key(*iv),
            Aad::empty(),
            &mut plaintext,
        )?
        .len();
    plaintext.truncate(len);
    Ok(plaintext)
}

impl std::task::Wake for CombinedIoWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if let Some(waker) = &self.read {
            waker.wake_by_ref();
        }
        if let Some(waker) = &self.write {
            waker.wake_by_ref();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShutdownState {
    Open,
    DrainData,
    WriteEof,
    Flush,
    Shutdown,
    Done,
}

struct VmessStream {
    inner: AnyStream,
    write_aead: VmessAead,
    read_aead: VmessAead,
    req_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    /// Random byte echoed in the AEAD response header.
    resp_header: u8,
    packet_mode: bool,
    read_state: ReadState,
    write_count: u32,
    read_count: u32,
    read_buf: Vec<u8>,
    read_pos: usize,
    read_waker: Option<std::task::Waker>,
    write_waker: Option<std::task::Waker>,
    /// Combined read/write waker, rebuilt only when either side changes.
    combined_waker_cache: Option<std::task::Waker>,
    pending_frame: Option<PendingFrame>,
    write_poison: Option<StoredIoError>,
    read_poison: Option<StoredIoError>,
    shutdown_state: ShutdownState,
}

fn copy_buffered_read(
    read_buf: &mut Vec<u8>,
    read_pos: &mut usize,
    packet_mode: bool,
    out: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    if *read_pos >= read_buf.len() {
        return Poll::Pending;
    }
    if out.remaining() == 0 {
        return Poll::Ready(Ok(()));
    }

    let remaining = read_buf.len() - *read_pos;
    if packet_mode && out.remaining() < remaining {
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "VMess UDP receive buffer is too small: {} < {remaining}",
                out.remaining()
            ),
        )));
    }

    let count = out.remaining().min(remaining);
    out.put_slice(&read_buf[*read_pos..*read_pos + count]);
    *read_pos += count;
    if *read_pos == read_buf.len() {
        read_buf.clear();
        *read_pos = 0;
    }
    Poll::Ready(Ok(()))
}

impl VmessStream {
    fn aead_nonce(count: u16, iv: &[u8; 16]) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&count.to_be_bytes());
        nonce[2..].copy_from_slice(&iv[2..12]);
        nonce
    }

    fn checked_aead_nonce(count: u32, iv: &[u8; 16]) -> io::Result<[u8; 12]> {
        let wire_count = u16::try_from(count).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "vmess AEAD nonce counter exhausted",
            )
        })?;
        Ok(Self::aead_nonce(wire_count, iv))
    }

    fn encode_frame(&mut self, data: &[u8], kind: PendingFrameKind) -> io::Result<PendingFrame> {
        let nonce = Self::checked_aead_nonce(self.write_count, &self.req_iv)?;
        let ct_len = data.len() + TAG_LEN;
        let mut wire = Vec::with_capacity(2 + ct_len);
        wire.extend_from_slice(&(ct_len as u16).to_be_bytes());
        wire.extend_from_slice(data);
        self.write_aead
            .seal_appending(&nonce, &mut wire, 2)
            .map_err(|e| io::Error::other(format!("vmess seal: {e}")))?;
        self.write_count += 1;
        Ok(PendingFrame {
            wire,
            offset: 0,
            kind,
        })
    }

    fn register_read_waker(&mut self, waker: &std::task::Waker) {
        if self
            .read_waker
            .as_ref()
            .is_none_or(|current| !current.will_wake(waker))
        {
            self.read_waker = Some(waker.clone());
            self.combined_waker_cache = None;
        }
    }

    fn register_write_waker(&mut self, waker: &std::task::Waker) {
        if self
            .write_waker
            .as_ref()
            .is_none_or(|current| !current.will_wake(waker))
        {
            self.write_waker = Some(waker.clone());
            self.combined_waker_cache = None;
        }
    }

    fn combined_waker(&mut self) -> std::task::Waker {
        if let Some(waker) = &self.combined_waker_cache {
            return waker.clone();
        }
        let waker = std::task::Waker::from(Arc::new(CombinedIoWake {
            read: self.read_waker.clone(),
            write: self.write_waker.clone(),
        }));
        self.combined_waker_cache = Some(waker.clone());
        waker
    }

    fn wake_read(&mut self) {
        if let Some(waker) = self.read_waker.take() {
            self.combined_waker_cache = None;
            waker.wake();
        }
    }

    fn wake_write(&mut self) {
        if let Some(waker) = self.write_waker.take() {
            self.combined_waker_cache = None;
            waker.wake();
        }
    }

    fn clear_read_waker(&mut self) {
        if self.read_waker.take().is_some() {
            self.combined_waker_cache = None;
        }
    }

    fn clear_write_waker(&mut self) {
        if self.write_waker.take().is_some() {
            self.combined_waker_cache = None;
        }
    }

    fn poison_write(&mut self, error: io::Error) -> io::Error {
        self.pending_frame = None;
        self.write_poison = Some(StoredIoError::from_error(&error));
        self.wake_read();
        self.wake_write();
        error
    }

    fn poisoned_error(&self) -> Option<io::Error> {
        self.write_poison.as_ref().map(StoredIoError::to_error)
    }

    fn finish_pending_frame(&mut self) {
        let Some(pending) = self.pending_frame.take() else {
            return;
        };
        if pending.kind == PendingFrameKind::Eof && self.shutdown_state == ShutdownState::WriteEof {
            self.shutdown_state = ShutdownState::Flush;
        }
    }

    fn poll_pending_frame(&mut self) -> Poll<io::Result<()>> {
        let combined_waker = self.combined_waker();
        let Some(pending) = self.pending_frame.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        let mut inner_cx = TaskContext::from_waker(&combined_waker);
        while pending.offset < pending.wire.len() {
            match Pin::new(&mut self.inner)
                .poll_write(&mut inner_cx, &pending.wire[pending.offset..])
            {
                Poll::Ready(Ok(0)) => {
                    let error = io::Error::new(io::ErrorKind::WriteZero, "vmess write zero");
                    return Poll::Ready(Err(self.poison_write(error)));
                }
                Poll::Ready(Ok(written)) => pending.offset += written,
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(self.poison_write(error)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        self.finish_pending_frame();
        Poll::Ready(Ok(()))
    }

    fn poll_inner_flush(&mut self) -> Poll<io::Result<()>> {
        let combined_waker = self.combined_waker();
        let mut inner_cx = TaskContext::from_waker(&combined_waker);
        match Pin::new(&mut self.inner).poll_flush(&mut inner_cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.poison_write(error))),
            other => other,
        }
    }

    fn poll_inner_shutdown(&mut self) -> Poll<io::Result<()>> {
        let combined_waker = self.combined_waker();
        let mut inner_cx = TaskContext::from_waker(&combined_waker);
        match Pin::new(&mut self.inner).poll_shutdown(&mut inner_cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.poison_write(error))),
            other => other,
        }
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
    fn advance_read(&mut self) -> io::Result<Option<Vec<u8>>> {
        let combined_waker = self.combined_waker();
        let mut inner_cx = TaskContext::from_waker(&combined_waker);
        loop {
            match &mut self.read_state {
                ReadState::RespLen { buf, filled } => {
                    match Self::poll_fill(&mut inner_cx, &mut self.inner, buf, filled) {
                        Poll::Ready(Ok(())) if *filled < 18 => {}
                        Poll::Ready(Ok(())) => {
                            let rlen_key = kdf16(&self.resp_key, &[b"AEAD Resp Header Len Key"]);
                            let rlen_iv = kdf12(&self.resp_iv, &[b"AEAD Resp Header Len IV"]);
                            let rlen_pt = open_header(&rlen_key, &rlen_iv, buf).map_err(|e| {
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
                    match Self::poll_fill(&mut inner_cx, &mut self.inner, buf, filled) {
                        Poll::Ready(Ok(())) if *filled < buf.len() => {}
                        Poll::Ready(Ok(())) => {
                            let rh_key = kdf16(&self.resp_key, &[b"AEAD Resp Header Key"]);
                            let rh_iv = kdf12(&self.resp_iv, &[b"AEAD Resp Header IV"]);
                            let resp_pt = open_header(&rh_key, &rh_iv, buf).map_err(|e| {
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
                    match Self::poll_fill(&mut inner_cx, &mut self.inner, buf, filled) {
                        Poll::Ready(Ok(())) if *filled < 2 => {}
                        Poll::Ready(Ok(())) => {
                            let len = u16::from_be_bytes(*buf) as usize;
                            if !(TAG_LEN..=0x4000).contains(&len) {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("invalid vmess AEAD chunk length: {len}"),
                                ));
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
                    match Self::poll_fill(&mut inner_cx, &mut self.inner, buf, filled) {
                        Poll::Ready(Ok(())) if *filled < buf.len() => {}
                        Poll::Ready(Ok(())) => {
                            let nonce = Self::checked_aead_nonce(self.read_count, &self.resp_iv)?;
                            let len = self
                                .read_aead
                                .open_in_place(&nonce, buf)
                                .map_err(|e| io::Error::other(format!("vmess open: {e}")))?;
                            // The frame buffer becomes the chunk: no second
                            // allocation or copy for the plaintext.
                            let mut pt = std::mem::take(buf);
                            pt.truncate(len);
                            self.read_count += 1;
                            self.read_state = if pt.is_empty() {
                                ReadState::Eof
                            } else {
                                ReadState::ChunkLen {
                                    buf: [0u8; 2],
                                    filled: 0,
                                }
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

    fn poll_write_impl(&mut self, buf: &[u8]) -> Poll<io::Result<usize>> {
        if let Some(error) = self.poisoned_error() {
            return Poll::Ready(Err(error));
        }
        if self.shutdown_state != ShutdownState::Open {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "vmess stream is shutting down",
            )));
        }
        if self.packet_mode && buf.len() > MAX_BODY_PLAINTEXT {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "VMess UDP datagram is too large: {} > {MAX_BODY_PLAINTEXT}",
                    buf.len()
                ),
            )));
        }
        if self.pending_frame.is_some() {
            match self.poll_pending_frame() {
                Poll::Ready(Ok(())) => self.wake_read(),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let accepted = buf.len().min(MAX_BODY_PLAINTEXT);
        let pending = match self.encode_frame(&buf[..accepted], PendingFrameKind::Data) {
            Ok(pending) => pending,
            Err(error) => return Poll::Ready(Err(error)),
        };
        self.pending_frame = Some(pending);
        self.wake_read();
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush_impl(&mut self) -> Poll<io::Result<()>> {
        if let Some(error) = self.poisoned_error() {
            return Poll::Ready(Err(error));
        }
        if self.pending_frame.is_some() {
            match self.poll_pending_frame() {
                Poll::Ready(Ok(())) => self.wake_read(),
                other => return other,
            }
        }
        match self.poll_inner_flush() {
            Poll::Ready(Ok(())) if self.shutdown_state == ShutdownState::Flush => {
                self.shutdown_state = ShutdownState::Shutdown;
                self.wake_read();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(())) => {
                self.wake_read();
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }

    fn poll_shutdown_impl(&mut self) -> Poll<io::Result<()>> {
        if let Some(error) = self.poisoned_error() {
            return Poll::Ready(Err(error));
        }
        if self.shutdown_state == ShutdownState::Open {
            self.shutdown_state = ShutdownState::DrainData;
        }

        loop {
            match self.shutdown_state {
                ShutdownState::Open => unreachable!(),
                ShutdownState::DrainData => {
                    if self.pending_frame.is_some() {
                        match self.poll_pending_frame() {
                            Poll::Ready(Ok(())) => self.wake_read(),
                            other => return other,
                        }
                    }
                    self.shutdown_state = ShutdownState::WriteEof;
                }
                ShutdownState::WriteEof => {
                    if self.pending_frame.is_none() {
                        let frame = match self.encode_frame(&[], PendingFrameKind::Eof) {
                            Ok(frame) => frame,
                            Err(error) => return Poll::Ready(Err(error)),
                        };
                        self.pending_frame = Some(frame);
                        self.wake_read();
                    }
                    match self.poll_pending_frame() {
                        Poll::Ready(Ok(())) => self.wake_read(),
                        other => return other,
                    }
                }
                ShutdownState::Flush => match self.poll_inner_flush() {
                    Poll::Ready(Ok(())) => {
                        self.shutdown_state = ShutdownState::Shutdown;
                        self.wake_read();
                    }
                    other => return other,
                },
                ShutdownState::Shutdown => match self.poll_inner_shutdown() {
                    Poll::Ready(Ok(())) => {
                        self.shutdown_state = ShutdownState::Done;
                        self.wake_read();
                    }
                    other => return other,
                },
                ShutdownState::Done => return Poll::Ready(Ok(())),
            }
        }
    }

    fn poll_read_impl(&mut self, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.pending_frame.is_some() {
            match self.poll_pending_frame() {
                Poll::Ready(Ok(())) => self.wake_write(),
                // Write-side failures poison only the write path and wake any
                // waiting writer; incoming or buffered response bytes remain readable.
                Poll::Ready(Err(_)) | Poll::Pending => {}
            }
        }
        if self.read_pos < self.read_buf.len() {
            return copy_buffered_read(
                &mut self.read_buf,
                &mut self.read_pos,
                self.packet_mode,
                buf,
            );
        }
        if matches!(self.read_state, ReadState::Eof) {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = self.read_poison.as_ref().map(StoredIoError::to_error) {
            return Poll::Ready(Err(error));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match self.advance_read() {
            Ok(Some(chunk)) if chunk.is_empty() => Poll::Ready(Ok(())),
            Ok(Some(chunk)) => {
                self.read_buf = chunk;
                self.read_pos = 0;
                copy_buffered_read(
                    &mut self.read_buf,
                    &mut self.read_pos,
                    self.packet_mode,
                    buf,
                )
            }
            Ok(None) => Poll::Pending,
            Err(error) => {
                self.read_poison = Some(StoredIoError::from_error(&error));
                self.wake_write();
                Poll::Ready(Err(error))
            }
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.register_write_waker(cx.waker());
        let result = self.poll_write_impl(buf);
        if result.is_ready() {
            self.clear_write_waker();
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.register_write_waker(cx.waker());
        let result = self.poll_flush_impl();
        if result.is_ready() {
            self.clear_write_waker();
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.register_write_waker(cx.waker());
        let result = self.poll_shutdown_impl();
        if result.is_ready() {
            self.clear_write_waker();
        }
        result
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.register_read_waker(cx.waker());
        let result = self.poll_read_impl(buf);
        if result.is_ready() {
            self.clear_read_waker();
        }
        result
    }
}

fn parse_uuid(s: &str) -> Result<[u8; 16]> {
    let hex: Vec<u8> = s.bytes().filter(|b| *b != b'-').collect();
    if hex.len() != 32 || !hex.iter().all(u8::is_ascii_hexdigit) {
        bail!("invalid uuid `{s}`");
    }
    let mut out = [0u8; 16];
    let (pairs, _) = hex.as_chunks::<2>();
    for (dst, pair) in out.iter_mut().zip(pairs) {
        *dst = (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => unreachable!("validated ascii hex digit"),
    }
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
    rand::rng().fill_bytes(&mut plain[8..12]);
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
        let mut mac = <HmacSha256 as hmac::KeyInit>::new_from_slice(key).expect("hmac key");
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
    let bare = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<std::net::Ipv4Addr>() {
        out.push(ADDR_IPV4);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = bare.parse::<std::net::Ipv6Addr>() {
        out.push(ADDR_IPV6);
        out.extend_from_slice(&ip.octets());
    } else {
        let b = bare.as_bytes();
        if b.is_empty() {
            bail!("empty hostname");
        }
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
mod tests;

/// Benchmark-only access to the private framing hot paths.
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    struct SliceIo {
        data: Vec<u8>,
        pos: usize,
    }

    impl AsyncRead for SliceIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let n = std::cmp::min(buf.remaining(), self.data.len() - self.pos);
            let pos = self.pos;
            buf.put_slice(&self.data[pos..pos + n]);
            self.pos += n;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for SliceIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    const RESP_KEY: [u8; 16] = [0x33; 16];
    const RESP_IV: [u8; 16] = [0x44; 16];

    fn bench_stream(security: &str, inner_data: Vec<u8>, read_state: ReadState) -> VmessStream {
        let security = VmessSecurity::parse(security);
        VmessStream {
            inner: AnyStream::new(SliceIo {
                data: inner_data,
                pos: 0,
            }),
            write_aead: VmessAead::new(security, &[0x11; 16]).unwrap(),
            read_aead: VmessAead::new(security, &RESP_KEY).unwrap(),
            req_iv: [0x22; 16],
            resp_key: RESP_KEY,
            resp_iv: RESP_IV,
            resp_header: 0,
            packet_mode: false,
            read_state,
            write_count: 0,
            read_count: 0,
            read_buf: Vec::new(),
            read_pos: 0,
            read_waker: None,
            write_waker: None,
            combined_waker_cache: None,
            pending_frame: None,
            write_poison: None,
            read_poison: None,
            shutdown_state: ShutdownState::Open,
        }
    }

    pub fn encode_frames(security: &str, payload: &[u8], repeat: usize) -> usize {
        let mut stream = bench_stream(security, Vec::new(), ReadState::Eof);
        let mut total = 0;
        for _ in 0..repeat {
            total += stream
                .encode_frame(payload, PendingFrameKind::Data)
                .unwrap()
                .wire
                .len();
        }
        total
    }

    pub fn wire_frames(security: &str, payload: &[u8], repeat: usize) -> Vec<u8> {
        let aead = VmessAead::new(VmessSecurity::parse(security), &RESP_KEY).unwrap();
        let mut wire = Vec::new();
        for count in 0..=repeat {
            let body: &[u8] = if count < repeat { payload } else { &[] };
            let nonce = VmessStream::aead_nonce(count as u16, &RESP_IV);
            wire.extend_from_slice(&((body.len() + TAG_LEN) as u16).to_be_bytes());
            let start = wire.len();
            wire.extend_from_slice(body);
            aead.seal_appending(&nonce, &mut wire, start).unwrap();
        }
        wire
    }

    pub fn decode_frames(security: &str, wire: Vec<u8>) -> usize {
        let mut stream = bench_stream(
            security,
            wire,
            ReadState::ChunkLen {
                buf: [0u8; 2],
                filled: 0,
            },
        );
        let mut total = 0;
        loop {
            match stream.advance_read().unwrap() {
                Some(pt) if pt.is_empty() => return total,
                Some(pt) => total += pt.len(),
                None => panic!("bench wire ended before EOF frame"),
            }
        }
    }
}
