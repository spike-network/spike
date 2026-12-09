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
/// Read-ahead target per underlying `poll_read`: 32 KiB plus headroom so two
/// max-size 16 KiB frames (32,770 B) or four 8 KiB frames (32,840 B) plus the
/// response header fit in one read and coalesce into a 32 KiB caller buffer.
const RX_READ_CHUNK: usize = 32 * 1024 + 256;
/// Minimum spare capacity retained before compacting or growing `RxWireBuf`.
const RX_MIN_SPARE: usize = 16 * 1024 + 64;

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
        read_state: ReadState::RespLen,
        write_count: 0,
        read_count: 0,
        rx_wire: RxWireBuf::new(),
        tx_wire: Vec::new(),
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
        if data.is_empty() {
            return;
        }
        let mut rest = data;
        if self.pos < 16 {
            let take = (16 - self.pos).min(rest.len());
            let (head, tail) = rest.split_at_mut(take);
            for byte in head {
                let original = *byte;
                *byte ^= self.keystream[self.pos];
                self.iv[self.pos] = if encrypt { *byte } else { original };
                self.pos += 1;
            }
            rest = tail;
            if rest.is_empty() {
                return;
            }
        }

        if encrypt {
            while rest.len() >= 16 {
                let (chunk, tail) = rest.split_at_mut(16);
                let mut block = self.iv;
                self.cipher.encrypt_block((&mut block).into());
                let ks = u128::from_ne_bytes(block);
                let input = u128::from_ne_bytes(chunk.try_into().expect("16-byte chunk"));
                let out = (input ^ ks).to_ne_bytes();
                chunk.copy_from_slice(&out);
                self.iv = out;
                rest = tail;
            }
        } else {
            const BATCH: usize = 16;
            while rest.len() >= 16 {
                let nblocks = (rest.len() / 16).min(BATCH);
                let (batch_bytes, tail) = rest.split_at_mut(nblocks * 16);
                let mut blocks = [aes::Block::default(); BATCH];
                blocks[0].copy_from_slice(&self.iv);
                for k in 1..nblocks {
                    blocks[k].copy_from_slice(&batch_bytes[(k - 1) * 16..k * 16]);
                }
                self.iv
                    .copy_from_slice(&batch_bytes[(nblocks - 1) * 16..nblocks * 16]);
                self.cipher.encrypt_blocks(&mut blocks[..nblocks]);
                for (chunk, ks_block) in batch_bytes
                    .as_chunks_mut::<16>()
                    .0
                    .iter_mut()
                    .zip(blocks[..nblocks].iter())
                {
                    let ks = u128::from_ne_bytes(
                        ks_block
                            .as_slice()
                            .try_into()
                            .expect("AES has a 16-byte block size"),
                    );
                    let ct = u128::from_ne_bytes(*chunk);
                    *chunk = (ct ^ ks).to_ne_bytes();
                }
                rest = tail;
            }
        }

        if !rest.is_empty() {
            let mut block = self.iv;
            self.cipher.encrypt_block((&mut block).into());
            self.keystream = block;
            self.pos = 0;
            for byte in rest {
                let original = *byte;
                *byte ^= self.keystream[self.pos];
                self.iv[self.pos] = if encrypt { *byte } else { original };
                self.pos += 1;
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
        state: LegacyReadState::RespHeader,
        rx_wire: RxWireBuf::new(),
        tx_wire: Vec::new(),
        tx_offset: 0,
        read_buf: Vec::new(),
        read_pos: 0,
        pending_frame: None,
        pending_write_plain: None,
        flushed_write_plain: None,
        write_poison: None,
        read_poison: None,
        shutdown_state: LegacyShutdownState::Open,
    }))
}

/// Reusable read-ahead wire buffer that avoids per-frame heap allocations and
/// zero-fills by reading directly into spare capacity via `ReadBuf::uninit`.
struct RxWireBuf {
    buf: Vec<u8>,
    pos: usize,
}

impl RxWireBuf {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
        }
    }

    #[cfg(test)]
    fn from_vec(buf: Vec<u8>) -> Self {
        Self { buf, pos: 0 }
    }

    fn len(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf[self.pos..]
    }

    fn consume(&mut self, n: usize) {
        self.pos += n;
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
    }

    fn compact_and_reserve(&mut self) {
        if self.pos > 0 {
            if self.pos >= self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            } else if self.buf.capacity() - self.buf.len() < RX_MIN_SPARE {
                let remaining = self.buf.len() - self.pos;
                self.buf.copy_within(self.pos.., 0);
                self.buf.truncate(remaining);
                self.pos = 0;
            }
        }
        if self.buf.capacity() < RX_READ_CHUNK {
            self.buf.reserve_exact(RX_READ_CHUNK - self.buf.len());
        } else if self.buf.capacity() - self.buf.len() < RX_MIN_SPARE {
            self.buf.reserve(RX_MIN_SPARE);
        }
    }

    fn poll_read_from_mapped(
        &mut self,
        inner: &mut AnyStream,
        cx: &mut TaskContext<'_>,
        on_read: impl FnOnce(&mut [u8]),
    ) -> Poll<io::Result<usize>> {
        self.compact_and_reserve();
        let old_len = self.buf.len();
        let spare = self.buf.spare_capacity_mut();
        let read_len = spare.len().min(RX_READ_CHUNK);
        let mut rb = ReadBuf::uninit(&mut spare[..read_len]);
        let result = Pin::new(inner).poll_read(cx, &mut rb);
        let n = rb.filled().len();
        if n > 0 {
            // SAFETY: `ReadBuf` guarantees its filled prefix (`n` bytes) within
            // `spare[..read_len]` has been initialized by `poll_read`.
            unsafe { self.buf.set_len(old_len + n) };
            on_read(&mut self.buf[old_len..old_len + n]);
        }
        match result {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_read_from(
        &mut self,
        inner: &mut AnyStream,
        cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<usize>> {
        self.poll_read_from_mapped(inner, cx, |_| {})
    }
}

enum DecodeOutcome {
    Ready,
    Continue,
    NeedMore,
    BufferTooSmall(usize),
}

fn udp_buffer_too_small(have: usize, need: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("VMess UDP receive buffer is too small: {have} < {need}"),
    )
}

fn deliver_decrypted_payload(
    payload: &[u8],
    packet_mode: bool,
    read_buf: &mut Vec<u8>,
    read_pos: &mut usize,
    out: &mut ReadBuf<'_>,
) -> DecodeOutcome {
    if packet_mode {
        if out.remaining() < payload.len() {
            read_buf.clear();
            read_buf.extend_from_slice(payload);
            *read_pos = 0;
            return DecodeOutcome::BufferTooSmall(payload.len());
        }
        out.put_slice(payload);
        return DecodeOutcome::Ready;
    }
    let take = out.remaining().min(payload.len());
    out.put_slice(&payload[..take]);
    if take < payload.len() {
        read_buf.clear();
        read_buf.extend_from_slice(&payload[take..]);
        *read_pos = 0;
    }
    if out.remaining() == 0 {
        DecodeOutcome::Ready
    } else {
        DecodeOutcome::Continue
    }
}

/// Incremental read state for the legacy response stream.
enum LegacyReadState {
    /// 4-byte response header: response-auth | option | command | command-len.
    RespHeader,
    /// Dropping the command payload the server attached to the response.
    CmdData {
        remaining: usize,
    },
    /// 2-byte big-endian chunk length.
    ChunkLen,
    /// Decrypted body packet: 4-byte FNV-1a checksum followed by plaintext.
    ChunkBody {
        len: usize,
    },
    Eof,
}

struct LegacyPendingFrame {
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
    rx_wire: RxWireBuf,
    tx_wire: Vec<u8>,
    tx_offset: usize,
    read_buf: Vec<u8>,
    read_pos: usize,
    pending_frame: Option<LegacyPendingFrame>,
    pending_write_plain: Option<Vec<u8>>,
    flushed_write_plain: Option<Vec<u8>>,
    write_poison: Option<StoredIoError>,
    read_poison: Option<StoredIoError>,
    shutdown_state: LegacyShutdownState,
}

impl VmessStreamLegacy {
    fn decode_buffered(&mut self, out: &mut ReadBuf<'_>) -> io::Result<DecodeOutcome> {
        let start_filled = out.filled().len();
        loop {
            match &mut self.state {
                LegacyReadState::RespHeader => {
                    if self.rx_wire.len() < 4 {
                        return Ok(DecodeOutcome::NeedMore);
                    }
                    let slice = self.rx_wire.as_slice();
                    if slice[0] != self.resp_header {
                        return Err(io::Error::other("bad vmess legacy response header"));
                    }
                    let cmd_len = usize::from(slice[3]);
                    self.rx_wire.consume(4);
                    self.state = if cmd_len > 0 {
                        LegacyReadState::CmdData { remaining: cmd_len }
                    } else {
                        LegacyReadState::ChunkLen
                    };
                }
                LegacyReadState::CmdData { remaining } => {
                    if self.rx_wire.is_empty() {
                        return Ok(DecodeOutcome::NeedMore);
                    }
                    let drop_n = (*remaining).min(self.rx_wire.len());
                    self.rx_wire.consume(drop_n);
                    *remaining -= drop_n;
                    if *remaining == 0 {
                        self.state = LegacyReadState::ChunkLen;
                    }
                }
                LegacyReadState::ChunkLen => {
                    if self.rx_wire.len() < 2 {
                        return Ok(if out.filled().len() > start_filled {
                            DecodeOutcome::Ready
                        } else {
                            DecodeOutcome::NeedMore
                        });
                    }
                    let slice = self.rx_wire.as_slice();
                    let len = u16::from_be_bytes([slice[0], slice[1]]) as usize;
                    self.rx_wire.consume(2);
                    if len == 0 {
                        self.state = LegacyReadState::Eof;
                        return Ok(DecodeOutcome::Ready);
                    }
                    if !(4..=0x4000).contains(&len) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid vmess legacy chunk length {len}"),
                        ));
                    }
                    self.state = LegacyReadState::ChunkBody { len };
                }
                LegacyReadState::ChunkBody { len } => {
                    let len = *len;
                    if self.rx_wire.len() < len {
                        return Ok(if out.filled().len() > start_filled {
                            DecodeOutcome::Ready
                        } else {
                            DecodeOutcome::NeedMore
                        });
                    }
                    let slice = self.rx_wire.as_slice();
                    let stored = u32::from_be_bytes(slice[..4].try_into().expect("4 bytes"));
                    let payload = &slice[4..len];
                    if stored != fnv1a32(payload) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "vmess legacy chunk checksum mismatch",
                        ));
                    }
                    if payload.is_empty() {
                        self.rx_wire.consume(len);
                        self.state = LegacyReadState::Eof;
                        return Ok(DecodeOutcome::Ready);
                    }
                    let outcome = deliver_decrypted_payload(
                        payload,
                        self.packet_mode,
                        &mut self.read_buf,
                        &mut self.read_pos,
                        out,
                    );
                    self.rx_wire.consume(len);
                    self.state = LegacyReadState::ChunkLen;
                    if !matches!(outcome, DecodeOutcome::Continue) {
                        return Ok(outcome);
                    }
                }
                LegacyReadState::Eof => return Ok(DecodeOutcome::Ready),
            }
        }
    }

    fn encode_frame(&mut self, payload: &[u8], eof: bool) {
        let checksum = fnv1a32(payload);
        self.tx_wire.clear();
        self.tx_wire.reserve(6 + payload.len());
        self.tx_wire
            .extend_from_slice(&((4 + payload.len()) as u16).to_be_bytes());
        self.tx_wire.extend_from_slice(&checksum.to_be_bytes());
        self.tx_wire.extend_from_slice(payload);
        self.enc.apply(&mut self.tx_wire, true);
        self.tx_offset = 0;
        self.pending_frame = Some(LegacyPendingFrame {
            payload_len: payload.len(),
            eof,
        });
    }

    fn poison_write(&mut self, error: io::Error) -> io::Error {
        self.pending_frame = None;
        self.tx_wire.clear();
        self.tx_offset = 0;
        self.pending_write_plain = None;
        self.flushed_write_plain = None;
        self.write_poison = Some(StoredIoError::from_error(&error));
        error
    }

    fn poll_pending_frame(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<Option<LegacyPendingFrame>>> {
        if self.pending_frame.is_none() {
            return Poll::Ready(Ok(None));
        }
        while self.tx_offset < self.tx_wire.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_wire[self.tx_offset..]) {
                Poll::Ready(Ok(0)) => {
                    let error = io::Error::new(io::ErrorKind::WriteZero, "vmess legacy write zero");
                    return Poll::Ready(Err(self.poison_write(error)));
                }
                Poll::Ready(Ok(written)) => self.tx_offset += written,
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(self.poison_write(error)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_wire.clear();
        self.tx_offset = 0;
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
        let start_filled = out.filled().len();
        if this.read_pos < this.read_buf.len() {
            match copy_buffered_read(
                &mut this.read_buf,
                &mut this.read_pos,
                this.packet_mode,
                out,
            ) {
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    if !this.packet_mode
                        && out.remaining() > 0
                        && !this.rx_wire.is_empty()
                        && this.read_poison.is_none()
                        && !matches!(this.state, LegacyReadState::Eof)
                        && let Err(error) = this.decode_buffered(out)
                    {
                        this.read_poison = Some(StoredIoError::from_error(&error));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => {}
            }
        }
        if matches!(this.state, LegacyReadState::Eof) {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = this.read_poison.as_ref().map(StoredIoError::to_error) {
            return Poll::Ready(Err(error));
        }
        loop {
            match this.decode_buffered(out) {
                Ok(DecodeOutcome::Ready) => return Poll::Ready(Ok(())),
                Ok(DecodeOutcome::BufferTooSmall(remaining)) => {
                    return Poll::Ready(Err(udp_buffer_too_small(out.remaining(), remaining)));
                }
                Ok(DecodeOutcome::NeedMore | DecodeOutcome::Continue) => {}
                Err(error) => {
                    this.read_poison = Some(StoredIoError::from_error(&error));
                    return if out.filled().len() > start_filled {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Ready(Err(error))
                    };
                }
            }
            let dec = this.dec.as_mut().expect("legacy dec initialized");
            match this
                .rx_wire
                .poll_read_from_mapped(&mut this.inner, cx, |chunk| dec.apply(chunk, false))
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    this.read_poison = Some(StoredIoError::from_error(&error));
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(0)) => {
                    let message = if matches!(this.state, LegacyReadState::CmdData { .. }) {
                        "vmess legacy command data truncated"
                    } else {
                        "vmess legacy stream closed mid-frame"
                    };
                    let error = io::Error::new(io::ErrorKind::UnexpectedEof, message);
                    this.read_poison = Some(StoredIoError::from_error(&error));
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(_)) => {}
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
            this.encode_frame(&buf[..payload_len], false);
            return match this.poll_pending_frame(cx) {
                Poll::Ready(Ok(Some(frame))) => {
                    debug_assert!(!frame.eof);
                    Poll::Ready(Ok(frame.payload_len))
                }
                Poll::Ready(Ok(None)) => Poll::Pending,
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => {
                    this.pending_write_plain = Some(buf[..payload_len].to_vec());
                    Poll::Pending
                }
            };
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
                        self.encode_frame(&[], true);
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
    RespLen,
    /// AEAD response header payload.
    RespPayload { len: usize },
    /// Body chunk length prefix (2 bytes).
    ChunkLen,
    /// Body chunk payload.
    ChunkBody { len: usize },
    /// Zero-length chunk received (clean end-of-stream).
    Eof,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IoSide {
    Read,
    Write,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingFrameKind {
    Data,
    Eof,
}

struct PendingFrame {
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
    rx_wire: RxWireBuf,
    tx_wire: Vec<u8>,
    read_buf: Vec<u8>,
    read_pos: usize,
    read_waker: Option<std::task::Waker>,
    write_waker: Option<std::task::Waker>,
    /// Combined read/write waker, constructed lazily only when both sides park.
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
        return Poll::Ready(Err(udp_buffer_too_small(out.remaining(), remaining)));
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
        self.tx_wire.clear();
        self.tx_wire.reserve(2 + ct_len);
        self.tx_wire
            .extend_from_slice(&(ct_len as u16).to_be_bytes());
        self.tx_wire.extend_from_slice(data);
        self.write_aead
            .seal_appending(&nonce, &mut self.tx_wire, 2)
            .map_err(|e| io::Error::other(format!("vmess seal: {e}")))?;
        self.write_count += 1;
        Ok(PendingFrame { offset: 0, kind })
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

    fn combined_waker_on_pending(
        &mut self,
        waker: &std::task::Waker,
        side: IoSide,
    ) -> Option<std::task::Waker> {
        match side {
            IoSide::Read => self.register_read_waker(waker),
            IoSide::Write => self.register_write_waker(waker),
        }
        if self.read_waker.is_some() && self.write_waker.is_some() {
            Some(self.combined_waker())
        } else {
            None
        }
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
        self.tx_wire.clear();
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
        self.tx_wire.clear();
        if pending.kind == PendingFrameKind::Eof && self.shutdown_state == ShutdownState::WriteEof {
            self.shutdown_state = ShutdownState::Flush;
        }
    }

    fn poll_inner_op<T>(
        &mut self,
        cx: &mut TaskContext<'_>,
        side: IoSide,
        mut op: impl FnMut(&mut Self, &mut TaskContext<'_>) -> Poll<T>,
    ) -> Poll<T> {
        match op(self, cx) {
            Poll::Pending => {
                let Some(combined) = self.combined_waker_on_pending(cx.waker(), side) else {
                    return Poll::Pending;
                };
                let mut combined_cx = TaskContext::from_waker(&combined);
                op(self, &mut combined_cx)
            }
            ready => ready,
        }
    }

    fn poll_pending_frame(
        &mut self,
        cx: &mut TaskContext<'_>,
        side: IoSide,
    ) -> Poll<io::Result<()>> {
        while let Some(offset) = self.pending_frame.as_ref().map(|p| p.offset) {
            if offset >= self.tx_wire.len() {
                self.finish_pending_frame();
                return Poll::Ready(Ok(()));
            }
            match self.poll_inner_op(cx, side, |this, cx| {
                Pin::new(&mut this.inner).poll_write(cx, &this.tx_wire[offset..])
            }) {
                Poll::Ready(Ok(0)) => {
                    let error = io::Error::new(io::ErrorKind::WriteZero, "vmess write zero");
                    return Poll::Ready(Err(self.poison_write(error)));
                }
                Poll::Ready(Ok(written)) => {
                    if let Some(pending) = self.pending_frame.as_mut() {
                        pending.offset += written;
                    }
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(self.poison_write(error))),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_inner_flush(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.poll_inner_op(cx, IoSide::Write, |this, cx| {
            Pin::new(&mut this.inner).poll_flush(cx)
        }) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.poison_write(error))),
            other => other,
        }
    }

    fn poll_inner_shutdown(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.poll_inner_op(cx, IoSide::Write, |this, cx| {
            Pin::new(&mut this.inner).poll_shutdown(cx)
        }) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.poison_write(error))),
            other => other,
        }
    }

    fn poll_read_inner(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<usize>> {
        self.poll_inner_op(cx, IoSide::Read, |this, cx| {
            this.rx_wire.poll_read_from(&mut this.inner, cx)
        })
    }

    /// Parse and decrypt as many complete AEAD frames from `rx_wire` as fit into
    /// `out` (coalescing consecutive frames in TCP mode while preserving strict
    /// single-datagram boundaries in UDP `packet_mode`).
    fn decode_buffered(&mut self, out: &mut ReadBuf<'_>) -> io::Result<DecodeOutcome> {
        let start_filled = out.filled().len();
        loop {
            match self.read_state {
                ReadState::RespLen => {
                    if self.rx_wire.len() < 18 {
                        return Ok(DecodeOutcome::NeedMore);
                    }
                    let rlen_key = kdf16(&self.resp_key, &[b"AEAD Resp Header Len Key"]);
                    let rlen_iv = kdf12(&self.resp_iv, &[b"AEAD Resp Header Len IV"]);
                    let rlen_pt = open_header(&rlen_key, &rlen_iv, &self.rx_wire.as_slice()[..18])
                        .map_err(|e| io::Error::other(format!("vmess resp len open: {e}")))?;
                    if rlen_pt.len() < 2 {
                        return Err(io::Error::other("vmess resp len short"));
                    }
                    let resp_len = u16::from_be_bytes([rlen_pt[0], rlen_pt[1]]) as usize;
                    self.rx_wire.consume(18);
                    self.read_state = ReadState::RespPayload { len: resp_len + 16 };
                }
                ReadState::RespPayload { len } => {
                    if self.rx_wire.len() < len {
                        return Ok(DecodeOutcome::NeedMore);
                    }
                    let rh_key = kdf16(&self.resp_key, &[b"AEAD Resp Header Key"]);
                    let rh_iv = kdf12(&self.resp_iv, &[b"AEAD Resp Header IV"]);
                    let resp_pt = open_header(&rh_key, &rh_iv, &self.rx_wire.as_slice()[..len])
                        .map_err(|e| io::Error::other(format!("vmess resp header open: {e}")))?;
                    if resp_pt.is_empty() || resp_pt[0] != self.resp_header {
                        return Err(io::Error::other("vmess response header mismatch"));
                    }
                    self.rx_wire.consume(len);
                    self.read_state = ReadState::ChunkLen;
                }
                ReadState::ChunkLen => {
                    if self.rx_wire.len() < 2 {
                        return Ok(if out.filled().len() > start_filled {
                            DecodeOutcome::Ready
                        } else {
                            DecodeOutcome::NeedMore
                        });
                    }
                    let slice = self.rx_wire.as_slice();
                    let len = u16::from_be_bytes([slice[0], slice[1]]) as usize;
                    if !(TAG_LEN..=0x4000).contains(&len) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid vmess AEAD chunk length: {len}"),
                        ));
                    }
                    self.rx_wire.consume(2);
                    self.read_state = ReadState::ChunkBody { len };
                }
                ReadState::ChunkBody { len } => {
                    if self.rx_wire.len() < len {
                        return Ok(if out.filled().len() > start_filled {
                            DecodeOutcome::Ready
                        } else {
                            DecodeOutcome::NeedMore
                        });
                    }
                    let nonce = Self::checked_aead_nonce(self.read_count, &self.resp_iv)?;
                    let pt_len = self
                        .read_aead
                        .open_in_place(&nonce, &mut self.rx_wire.as_mut_slice()[..len])
                        .map_err(|e| io::Error::other(format!("vmess open: {e}")))?;
                    self.read_count += 1;
                    if pt_len == 0 {
                        self.rx_wire.consume(len);
                        self.read_state = ReadState::Eof;
                        return Ok(DecodeOutcome::Ready);
                    }
                    let outcome = deliver_decrypted_payload(
                        &self.rx_wire.as_slice()[..pt_len],
                        self.packet_mode,
                        &mut self.read_buf,
                        &mut self.read_pos,
                        out,
                    );
                    self.rx_wire.consume(len);
                    self.read_state = ReadState::ChunkLen;
                    if !matches!(outcome, DecodeOutcome::Continue) {
                        return Ok(outcome);
                    }
                }
                ReadState::Eof => return Ok(DecodeOutcome::Ready),
            }
        }
    }

    fn poison_read(&mut self, error: io::Error) -> io::Error {
        self.read_poison = Some(StoredIoError::from_error(&error));
        self.wake_write();
        error
    }

    fn finish_write_poll<T>(&mut self, result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if result.is_ready() {
            self.clear_write_waker();
        } else {
            self.wake_read();
        }
        result
    }

    fn poll_write_impl(&mut self, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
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
        let had_pending = self.pending_frame.is_some();
        if had_pending
            && let Err(error) = std::task::ready!(self.poll_pending_frame(cx, IoSide::Write))
        {
            return Poll::Ready(Err(error));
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
        if !had_pending {
            self.wake_read();
        }
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush_impl(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if let Some(error) = self.poisoned_error() {
            return Poll::Ready(Err(error));
        }
        if self.pending_frame.is_some()
            && let Err(error) = std::task::ready!(self.poll_pending_frame(cx, IoSide::Write))
        {
            return Poll::Ready(Err(error));
        }
        if let Err(error) = std::task::ready!(self.poll_inner_flush(cx)) {
            return Poll::Ready(Err(error));
        }
        if self.shutdown_state == ShutdownState::Flush {
            self.shutdown_state = ShutdownState::Shutdown;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown_impl(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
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
                    if self.pending_frame.is_some()
                        && let Err(error) =
                            std::task::ready!(self.poll_pending_frame(cx, IoSide::Write))
                    {
                        return Poll::Ready(Err(error));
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
                    }
                    if let Err(error) =
                        std::task::ready!(self.poll_pending_frame(cx, IoSide::Write))
                    {
                        return Poll::Ready(Err(error));
                    }
                }
                ShutdownState::Flush => {
                    if let Err(error) = std::task::ready!(self.poll_inner_flush(cx)) {
                        return Poll::Ready(Err(error));
                    }
                    self.shutdown_state = ShutdownState::Shutdown;
                }
                ShutdownState::Shutdown => {
                    if let Err(error) = std::task::ready!(self.poll_inner_shutdown(cx)) {
                        return Poll::Ready(Err(error));
                    }
                    self.shutdown_state = ShutdownState::Done;
                }
                ShutdownState::Done => return Poll::Ready(Ok(())),
            }
        }
    }

    fn poll_read_impl(
        &mut self,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pending_frame.is_some() {
            match self.poll_pending_frame(cx, IoSide::Read) {
                Poll::Ready(Ok(())) => self.wake_write(),
                // Write-side failures poison only the write path and wake any
                // waiting writer; incoming or buffered response bytes remain readable.
                Poll::Ready(Err(_)) | Poll::Pending => {}
            }
        }
        let start_filled = buf.filled().len();
        if self.read_pos < self.read_buf.len() {
            match copy_buffered_read(
                &mut self.read_buf,
                &mut self.read_pos,
                self.packet_mode,
                buf,
            ) {
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    if !self.packet_mode
                        && buf.remaining() > 0
                        && !self.rx_wire.is_empty()
                        && self.read_poison.is_none()
                        && !matches!(self.read_state, ReadState::Eof)
                        && let Err(error) = self.decode_buffered(buf)
                    {
                        self.poison_read(error);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => {}
            }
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
        loop {
            match self.decode_buffered(buf) {
                Ok(DecodeOutcome::Ready) => return Poll::Ready(Ok(())),
                Ok(DecodeOutcome::BufferTooSmall(remaining)) => {
                    return Poll::Ready(Err(udp_buffer_too_small(buf.remaining(), remaining)));
                }
                Ok(DecodeOutcome::NeedMore | DecodeOutcome::Continue) => {}
                Err(error) => {
                    let error = self.poison_read(error);
                    return if buf.filled().len() > start_filled {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Ready(Err(error))
                    };
                }
            }
            match std::task::ready!(self.poll_read_inner(cx)) {
                Ok(0) => {
                    let error = io::Error::new(io::ErrorKind::UnexpectedEof, "vmess stream closed");
                    return Poll::Ready(Err(self.poison_read(error)));
                }
                Ok(_) => {}
                Err(error) => return Poll::Ready(Err(self.poison_read(error))),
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
        let result = self.poll_write_impl(cx, buf);
        self.finish_write_poll(result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let result = self.poll_flush_impl(cx);
        self.finish_write_poll(result)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let result = self.poll_shutdown_impl(cx);
        self.finish_write_poll(result)
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = self.poll_read_impl(cx, buf);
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
            rx_wire: RxWireBuf::new(),
            tx_wire: Vec::new(),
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
            stream
                .encode_frame(payload, PendingFrameKind::Data)
                .unwrap();
            total += stream.tx_wire.len();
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
        let mut stream = bench_stream(security, wire, ReadState::ChunkLen);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut out = vec![0u8; 32 * 1024];
        let mut total = 0;
        loop {
            let mut rb = ReadBuf::new(&mut out);
            match Pin::new(&mut stream).poll_read(&mut cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        return total;
                    }
                    total += n;
                }
                Poll::Ready(Err(error)) => panic!("bench decode failed: {error}"),
                Poll::Pending => panic!("bench wire ended before EOF frame"),
            }
        }
    }

    pub fn cfb128_apply(data: &mut [u8], encrypt: bool) -> usize {
        let mut cipher = Cfb128::new(&[0x11; 16], &[0x22; 16]);
        cipher.apply(data, encrypt);
        data.len()
    }
}

#[cfg(test)]
mod cfb128_pipeline_tests {
    use super::*;

    fn reference_cfb128(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8], encrypt: bool) {
        let cipher = Aes128::new_from_slice(key).unwrap();
        let mut state_iv = *iv;
        let mut ks = [0u8; 16];
        let mut pos = 16usize;
        for byte in data {
            if pos == 16 {
                let mut block = state_iv;
                cipher.encrypt_block((&mut block).into());
                ks = block;
                pos = 0;
            }
            let orig = *byte;
            *byte ^= ks[pos];
            state_iv[pos] = if encrypt { *byte } else { orig };
            pos += 1;
        }
    }

    #[test]
    fn pipelined_cfb128_matches_bytewise_reference() {
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        for len in [0usize, 1, 15, 16, 17, 127, 128, 255, 256, 257, 1000, 16_384] {
            let plain: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(31).wrapping_add(9))
                .collect();
            let mut expected = plain.clone();
            reference_cfb128(&key, &iv, &mut expected, true);

            let mut ct = plain.clone();
            Cfb128::new(&key, &iv).apply(&mut ct, true);
            assert_eq!(ct, expected, "enc len={len}");

            let mut pt = ct.clone();
            Cfb128::new(&key, &iv).apply(&mut pt, false);
            assert_eq!(pt, plain, "dec len={len}");
        }

        let splits = [0usize, 1, 3, 15, 16, 17, 255, 256, 257, 5, 100, 13, 512];
        let total: usize = splits.iter().sum();
        let plain: Vec<u8> = (0..total)
            .map(|i| (i as u8).wrapping_mul(59).wrapping_add(1))
            .collect();
        let mut expected = plain.clone();
        reference_cfb128(&key, &iv, &mut expected, true);

        let mut enc = Cfb128::new(&key, &iv);
        let mut ct = plain.clone();
        let mut off = 0;
        for &n in &splits {
            enc.apply(&mut ct[off..off + n], true);
            off += n;
        }
        assert_eq!(ct, expected);

        let mut dec = Cfb128::new(&key, &iv);
        let mut pt = ct.clone();
        off = 0;
        for &n in &splits {
            dec.apply(&mut pt[off..off + n], false);
            off += n;
        }
        assert_eq!(pt, plain);
    }
}
