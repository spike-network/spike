//! VMess AEAD TCP client (alterId=0 / `vmess-aead`).
//!
//! Spec: https://www.v2fly.org/en_US/developer/protocols/vmess.html

use crate::runtime::stream::AnyStream;
use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit as AesKeyInit};
use aes_gcm::{Aes128Gcm, aead::Aead};
use anyhow::{Context, Result, bail};
use chacha20poly1305::ChaCha20Poly1305;
use md5::{Digest as Md5Digest, Md5};
use rand::Rng;
use sha2::Sha256;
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
const MAX_BODY_PLAINTEXT: usize = 0x3fff - 16;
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
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::outbound::trojan::TlsClientIdentity>,
    legacy: bool,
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
        verify_name,
        client_identity,
        legacy,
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
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::outbound::trojan::TlsClientIdentity>,
    legacy: bool,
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
        verify_name,
        client_identity,
        legacy,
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
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::outbound::trojan::TlsClientIdentity>,
    legacy: bool,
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
        verify_name,
        client_identity,
        legacy,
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
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::outbound::trojan::TlsClientIdentity>,
    legacy: bool,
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
        verify_name,
        client_identity,
        legacy,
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
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::outbound::trojan::TlsClientIdentity>,
    legacy: bool,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    target_host: &str,
    target_port: u16,
    cmd: u8,
) -> Result<AnyStream> {
    let mut stream = if use_tls {
        crate::runtime::outbound::trojan::wrap_tls_stream_proxy_configured_with_identity(
            stream,
            server,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            verify_name,
            client_identity,
        )
        .await
        .context("vmess TLS")?
    } else {
        stream
    };
    if ws {
        let path = ws_path.unwrap_or("/");
        let headers = crate::runtime::outbound::ws::parse_ws_headers(ws_headers);
        let (host, _) = crate::runtime::outbound::trojan::resolve_sni(server, sni);
        stream =
            crate::runtime::outbound::ws::upgrade_websocket(stream, host, port, path, &headers)
                .await
                .context("vmess websocket upgrade")?;
    }
    dial_vmess_over_cmd(
        stream,
        uuid,
        security,
        target_host,
        target_port,
        cmd,
        legacy,
    )
    .await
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
    let len_aead = Aes128Gcm::new_from_slice(&len_key).map_err(|e| anyhow::anyhow!("{e}"))?;
    let len_ct = len_aead
        .encrypt(
            (&len_iv).into(),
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
            (&hdr_iv).into(),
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
        write_aead: VmessAead::new(security, &req_key),
        read_aead: VmessAead::new(security, &resp_body_key),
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
        if this.pending_frame.is_none() && this.pending_write_plain.is_some() {
            return Poll::Ready(crate::runtime::outbound::finish_pending_write(
                &mut this.pending_write_plain,
                buf,
                "vmess legacy",
            ));
        }
        if this.pending_frame.is_none() {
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
                Poll::Ready(crate::runtime::outbound::finish_pending_write(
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
            Poll::Ready(Ok(_)) => Pin::new(&mut self.inner).poll_flush(cx),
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
                    self.shutdown_state = if self.pending_frame.is_some() {
                        LegacyShutdownState::DrainData
                    } else {
                        LegacyShutdownState::WriteEof
                    };
                }
                LegacyShutdownState::DrainData => match self.poll_pending_frame(cx) {
                    Poll::Ready(Ok(_)) => {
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
/// that changes between frames.
enum VmessAead {
    Aes(Box<Aes128Gcm>),
    Chacha(Box<ChaCha20Poly1305>),
}

impl VmessAead {
    fn new(security: VmessSecurity, key: &[u8; 16]) -> Self {
        match security {
            VmessSecurity::Aes128Gcm => Self::Aes(Box::new(Aes128Gcm::new(key.into()))),
            VmessSecurity::Chacha20Poly1305 => {
                Self::Chacha(Box::new(ChaCha20Poly1305::new((&chacha_key(key)).into())))
            }
        }
    }

    fn encrypt(&self, nonce: &[u8; 12], data: &[u8]) -> Result<Vec<u8>, aes_gcm::Error> {
        match self {
            Self::Aes(aead) => aead.encrypt(nonce.into(), data),
            Self::Chacha(aead) => aead.encrypt(nonce.into(), data),
        }
    }

    fn decrypt(&self, nonce: &[u8; 12], data: &[u8]) -> Result<Vec<u8>, aes_gcm::Error> {
        match self {
            Self::Aes(aead) => aead.decrypt(nonce.into(), data),
            Self::Chacha(aead) => aead.decrypt(nonce.into(), data),
        }
    }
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
        let ct = self
            .write_aead
            .encrypt(&nonce, data)
            .map_err(|e| io::Error::other(format!("vmess seal: {e}")))?;
        self.write_count += 1;
        let mut wire = Vec::with_capacity(2 + ct.len());
        wire.extend_from_slice(&(ct.len() as u16).to_be_bytes());
        wire.extend_from_slice(&ct);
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
                            let rlen_aead = Aes128Gcm::new_from_slice(&rlen_key)
                                .map_err(|e| io::Error::other(format!("{e}")))?;
                            let rlen_pt =
                                rlen_aead.decrypt((&rlen_iv).into(), buf.as_ref()).map_err(
                                    |e| io::Error::other(format!("vmess resp len open: {e}")),
                                )?;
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
                            let rh_aead = Aes128Gcm::new_from_slice(&rh_key)
                                .map_err(|e| io::Error::other(format!("{e}")))?;
                            let resp_pt =
                                rh_aead
                                    .decrypt((&rh_iv).into(), buf.as_ref())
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
                    match Self::poll_fill(&mut inner_cx, &mut self.inner, buf, filled) {
                        Poll::Ready(Ok(())) if *filled < 2 => {}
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
                    match Self::poll_fill(&mut inner_cx, &mut self.inner, buf, filled) {
                        Poll::Ready(Ok(())) if *filled < buf.len() => {}
                        Poll::Ready(Ok(())) => {
                            let nonce = Self::checked_aead_nonce(self.read_count, &self.resp_iv)?;
                            let pt = self
                                .read_aead
                                .decrypt(&nonce, buf.as_ref())
                                .map_err(|e| io::Error::other(format!("vmess open: {e}")))?;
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
        if matches!(self.read_state, ReadState::Eof) {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = self.read_poison.as_ref().map(StoredIoError::to_error) {
            return Poll::Ready(Err(error));
        }
        if let Some(error) = self.poisoned_error() {
            return Poll::Ready(Err(error));
        }
        if self.pending_frame.is_some() {
            match self.poll_pending_frame() {
                Poll::Ready(Ok(())) => self.wake_write(),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {}
            }
        }
        loop {
            if self.read_pos < self.read_buf.len() {
                return copy_buffered_read(
                    &mut self.read_buf,
                    &mut self.read_pos,
                    self.packet_mode,
                    buf,
                );
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            match self.advance_read() {
                Ok(Some(chunk)) if chunk.is_empty() => {
                    return Poll::Ready(Ok(()));
                }
                Ok(Some(chunk)) => {
                    self.read_buf = chunk;
                    self.read_pos = 0;
                }
                Ok(None) => return Poll::Pending,
                Err(error) => {
                    self.read_poison = Some(StoredIoError::from_error(&error));
                    self.wake_write();
                    return Poll::Ready(Err(error));
                }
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
            self.write_waker = None;
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.register_write_waker(cx.waker());
        let result = self.poll_flush_impl();
        if result.is_ready() {
            self.write_waker = None;
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.register_write_waker(cx.waker());
        let result = self.poll_shutdown_impl();
        if result.is_ready() {
            self.write_waker = None;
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
            self.read_waker = None;
        }
        result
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
    use std::collections::VecDeque;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::task::Waker;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Notify;

    #[test]
    fn aead_nonce_counter_rejects_wraparound() {
        let iv = [0x5a; 16];
        let last = VmessStream::checked_aead_nonce(u16::MAX as u32, &iv).unwrap();
        assert_eq!(&last[..2], &u16::MAX.to_be_bytes());

        let error = VmessStream::checked_aead_nonce(u16::MAX as u32 + 1, &iv).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[derive(Clone)]
    enum WriteAction {
        Limit(usize),
        PendingOnce,
        PendingForever,
        Gate(Arc<IoGate>),
        Error(io::ErrorKind),
    }

    struct IoGate {
        ready: AtomicBool,
        polls: AtomicUsize,
        waker: Mutex<Option<Waker>>,
    }

    impl IoGate {
        fn closed() -> Arc<Self> {
            Arc::new(Self {
                ready: AtomicBool::new(false),
                polls: AtomicUsize::new(0),
                waker: Mutex::new(None),
            })
        }

        fn poll(&self, cx: &TaskContext<'_>) -> bool {
            self.polls.fetch_add(1, Ordering::SeqCst);
            if self.ready.load(Ordering::SeqCst) {
                true
            } else {
                *self.waker.lock().unwrap() = Some(cx.waker().clone());
                false
            }
        }

        fn open(&self) {
            self.ready.store(true, Ordering::SeqCst);
            if let Some(waker) = self.waker.lock().unwrap().take() {
                waker.wake();
            }
        }
    }

    struct TestIoState {
        wire: Vec<u8>,
        writes: VecDeque<WriteAction>,
        flush_error: Option<io::ErrorKind>,
        shutdown_error: Option<io::ErrorKind>,
        flush_gate: Option<Arc<IoGate>>,
        read_gate: Option<Arc<IoGate>>,
        flushes: usize,
        shutdowns: usize,
        reads: usize,
    }

    struct TestIo {
        state: Arc<Mutex<TestIoState>>,
        write_polled: Arc<Notify>,
        dropped: Arc<AtomicBool>,
    }

    impl Drop for TestIo {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    impl AsyncRead for TestIo {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let gate = {
                let mut state = self.state.lock().unwrap();
                state.reads += 1;
                state.read_gate.clone()
            };
            if gate.as_ref().is_some_and(|gate| gate.poll(cx)) {
                return Poll::Ready(Ok(()));
            }
            Poll::Pending
        }
    }

    impl AsyncWrite for TestIo {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.write_polled.notify_one();
            let mut state = self.state.lock().unwrap();
            let action = state
                .writes
                .pop_front()
                .unwrap_or(WriteAction::Limit(usize::MAX));
            match action {
                WriteAction::Limit(limit) => {
                    let written = buf.len().min(limit);
                    state.wire.extend_from_slice(&buf[..written]);
                    Poll::Ready(Ok(written))
                }
                WriteAction::PendingOnce => Poll::Pending,
                WriteAction::PendingForever => {
                    state.writes.push_front(WriteAction::PendingForever);
                    Poll::Pending
                }
                WriteAction::Gate(gate) => {
                    if gate.poll(cx) {
                        state.wire.extend_from_slice(buf);
                        Poll::Ready(Ok(buf.len()))
                    } else {
                        state.writes.push_front(WriteAction::Gate(gate));
                        Poll::Pending
                    }
                }
                WriteAction::Error(kind) => {
                    Poll::Ready(Err(io::Error::new(kind, "test write error")))
                }
            }
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            let (error, gate) = {
                let mut state = self.state.lock().unwrap();
                state.flushes += 1;
                (state.flush_error, state.flush_gate.clone())
            };
            if gate.as_ref().is_some_and(|gate| !gate.poll(cx)) {
                return Poll::Pending;
            }
            match error {
                Some(kind) => Poll::Ready(Err(io::Error::new(kind, "test flush error"))),
                None => Poll::Ready(Ok(())),
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            let mut state = self.state.lock().unwrap();
            state.shutdowns += 1;
            match state.shutdown_error {
                Some(kind) => Poll::Ready(Err(io::Error::new(kind, "test shutdown error"))),
                None => Poll::Ready(Ok(())),
            }
        }
    }

    fn test_stream(
        writes: impl IntoIterator<Item = WriteAction>,
        flush_error: Option<io::ErrorKind>,
        shutdown_error: Option<io::ErrorKind>,
    ) -> (
        VmessStream,
        Arc<Mutex<TestIoState>>,
        Arc<Notify>,
        Arc<AtomicBool>,
    ) {
        let state = Arc::new(Mutex::new(TestIoState {
            wire: Vec::new(),
            writes: writes.into_iter().collect(),
            flush_error,
            shutdown_error,
            flush_gate: None,
            read_gate: None,
            flushes: 0,
            shutdowns: 0,
            reads: 0,
        }));
        let write_polled = Arc::new(Notify::new());
        let dropped = Arc::new(AtomicBool::new(false));
        let inner = TestIo {
            state: Arc::clone(&state),
            write_polled: Arc::clone(&write_polled),
            dropped: Arc::clone(&dropped),
        };
        (
            VmessStream {
                inner: AnyStream::new(inner),
                write_aead: VmessAead::new(VmessSecurity::Aes128Gcm, &[0x11; 16]),
                read_aead: VmessAead::new(VmessSecurity::Aes128Gcm, &[0x33; 16]),
                req_iv: [0x22; 16],
                resp_key: [0x33; 16],
                resp_iv: [0x44; 16],
                resp_header: 0,
                packet_mode: false,
                read_state: ReadState::Eof,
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
            },
            state,
            write_polled,
            dropped,
        )
    }

    fn decrypt_frames(wire: &[u8]) -> Vec<Vec<u8>> {
        let key = [0x11; 16];
        let iv = [0x22; 16];
        let aead = Aes128Gcm::new_from_slice(&key).unwrap();
        let mut frames = Vec::new();
        let mut offset = 0;
        let mut count = 0u16;
        while offset < wire.len() {
            let ciphertext_len = u16::from_be_bytes([wire[offset], wire[offset + 1]]) as usize;
            offset += 2;
            let end = offset + ciphertext_len;
            let nonce = VmessStream::aead_nonce(count, &iv);
            frames.push(aead.decrypt((&nonce).into(), &wire[offset..end]).unwrap());
            count = count.wrapping_add(1);
            offset = end;
        }
        frames
    }

    fn test_context() -> TaskContext<'static> {
        TaskContext::from_waker(Waker::noop())
    }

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

    #[test]
    fn accepted_write_is_owned_and_resumes_without_reencoding() {
        let (mut stream, state, _, _) = test_stream(
            [WriteAction::Limit(5), WriteAction::PendingOnce],
            None,
            None,
        );
        let payload = b"one vmess payload";
        let mut cx = test_context();

        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, payload),
            Poll::Ready(Ok(written)) if written == payload.len()
        ));
        assert_eq!(stream.write_count, 1);
        assert!(state.lock().unwrap().wire.is_empty());

        assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
        assert_eq!(state.lock().unwrap().wire.len(), 5);
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(stream.write_count, 1);
        assert_eq!(
            decrypt_frames(&state.lock().unwrap().wire),
            vec![payload.to_vec()]
        );
    }

    #[test]
    fn write_cancelled_before_takeover_is_not_sent() {
        let (mut stream, state, _, _) = test_stream([WriteAction::PendingOnce], None, None);
        let mut cx = test_context();

        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"owned"),
            Poll::Ready(Ok(written)) if written == b"owned".len()
        ));
        assert!(
            Pin::new(&mut stream)
                .poll_write(&mut cx, b"cancelled-before-takeover")
                .is_pending()
        );
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(stream.write_count, 1);
        assert_eq!(
            decrypt_frames(&state.lock().unwrap().wire),
            vec![b"owned".to_vec()]
        );
    }

    #[test]
    fn large_write_accepts_only_one_maximum_payload() {
        let (mut stream, state, _, _) = test_stream([], None, None);
        let payload = vec![0x5a; MAX_BODY_PLAINTEXT + 31];
        let mut cx = test_context();

        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &payload),
            Poll::Ready(Ok(written)) if written == MAX_BODY_PLAINTEXT
        ));
        assert_eq!(stream.write_count, 1);
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(
            decrypt_frames(&state.lock().unwrap().wire),
            [payload[..MAX_BODY_PLAINTEXT].to_vec()]
        );
    }

    #[test]
    fn write_zero_is_reported() {
        let (mut stream, _, _, _) = test_stream([WriteAction::Limit(0)], None, None);
        let mut cx = test_context();

        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"payload"),
            Poll::Ready(Ok(7))
        ));
        let Poll::Ready(Err(error)) = Pin::new(&mut stream).poll_flush(&mut cx) else {
            panic!("expected deferred write-zero error");
        };
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
    }

    #[tokio::test]
    async fn udp_writes_preserve_datagram_frame_boundaries() {
        let (mut stream, state, _, _) = test_stream([], None, None);
        stream.packet_mode = true;

        stream.write_all(b"abc").await.unwrap();
        stream.write_all(b"abcdef").await.unwrap();
        stream.flush().await.unwrap();

        assert_eq!(
            decrypt_frames(&state.lock().unwrap().wire),
            vec![b"abc".to_vec(), b"abcdef".to_vec()]
        );
    }

    #[test]
    fn udp_reads_preserve_datagram_frame_boundaries_during_buffer_growth() {
        let (mut stream, _, _, _) = test_stream([], None, None);
        stream.packet_mode = true;
        stream.read_state = ReadState::ChunkLen {
            buf: [0; 2],
            filled: 0,
        };
        stream.read_buf = vec![0x5a; 4096];
        let mut cx = test_context();
        let mut small = [0u8; 2048];
        let mut small_buf = ReadBuf::new(&mut small);

        let Poll::Ready(Err(error)) = Pin::new(&mut stream).poll_read(&mut cx, &mut small_buf)
        else {
            panic!("expected a small UDP receive buffer to be rejected");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(stream.read_pos, 0);
        assert!(small_buf.filled().is_empty());

        let mut full = [0u8; 4096];
        let mut full_buf = ReadBuf::new(&mut full);
        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut cx, &mut full_buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(full_buf.filled(), &[0x5a; 4096]);
        assert!(stream.read_buf.is_empty());
    }

    #[test]
    fn udp_maximum_datagram_is_one_frame_and_oversize_has_no_side_effects() {
        let (mut stream, state, _, _) = test_stream([], None, None);
        stream.packet_mode = true;
        let mut cx = test_context();
        let oversized = vec![0x41; MAX_BODY_PLAINTEXT + 1];

        let Poll::Ready(Err(error)) = Pin::new(&mut stream).poll_write(&mut cx, &oversized) else {
            panic!("expected oversized VMess UDP datagram to be rejected");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(stream.write_count, 0);
        assert!(stream.pending_frame.is_none());
        assert!(state.lock().unwrap().wire.is_empty());

        let maximum = vec![0x5a; MAX_BODY_PLAINTEXT];
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &maximum),
            Poll::Ready(Ok(written)) if written == maximum.len()
        ));
        assert_eq!(stream.write_count, 1);
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(decrypt_frames(&state.lock().unwrap().wire), vec![maximum]);
    }

    #[test]
    fn udp_oversize_does_not_touch_an_existing_partial_frame() {
        let (mut stream, state, _, _) = test_stream(
            [WriteAction::Limit(5), WriteAction::PendingOnce],
            None,
            None,
        );
        stream.packet_mode = true;
        let mut cx = test_context();
        let first = b"existing datagram";

        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, first),
            Poll::Ready(Ok(written)) if written == first.len()
        ));
        assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
        let offset = stream.pending_frame.as_ref().unwrap().offset;
        let wire_before = state.lock().unwrap().wire.clone();
        let count_before = stream.write_count;

        let oversized = vec![0x42; MAX_BODY_PLAINTEXT + 1];
        let Poll::Ready(Err(error)) = Pin::new(&mut stream).poll_write(&mut cx, &oversized) else {
            panic!("expected oversized VMess UDP datagram to be rejected");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(stream.write_count, count_before);
        assert_eq!(stream.pending_frame.as_ref().unwrap().offset, offset);
        assert_eq!(state.lock().unwrap().wire, wire_before);

        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(
            decrypt_frames(&state.lock().unwrap().wire),
            vec![first.to_vec()]
        );
    }

    #[tokio::test]
    async fn tcp_write_all_preserves_bytes_across_frames() {
        let (mut stream, state, _, _) = test_stream([], None, None);
        let payload = vec![0x5a; MAX_BODY_PLAINTEXT * 2 + 31];

        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();

        let frames = decrypt_frames(&state.lock().unwrap().wire);
        assert_eq!(frames.len(), 3);
        assert!(frames.iter().all(|frame| frame.len() <= MAX_BODY_PLAINTEXT));
        assert_eq!(frames.concat(), payload);
    }

    #[tokio::test]
    async fn write_all_without_flush_is_drained_before_read() {
        let (mut stream, state, _, _) = test_stream([], None, None);
        stream.read_state = ReadState::RespLen {
            buf: [0; 18],
            filled: 0,
        };

        stream.write_all(b"request before response").await.unwrap();
        let mut response = [0u8; 1];
        let mut read_buf = ReadBuf::new(&mut response);
        let mut cx = test_context();
        assert!(
            Pin::new(&mut stream)
                .poll_read(&mut cx, &mut read_buf)
                .is_pending()
        );

        assert_eq!(
            decrypt_frames(&state.lock().unwrap().wire),
            vec![b"request before response".to_vec()]
        );
    }

    #[tokio::test]
    async fn pending_write_wakes_split_reader_to_drive_request() {
        let gate = IoGate::closed();
        let (mut stream, state, _, _) =
            test_stream([WriteAction::Gate(Arc::clone(&gate))], None, None);
        stream.read_state = ReadState::RespLen {
            buf: [0; 18],
            filled: 0,
        };
        let (mut read, mut write) = tokio::io::split(stream);
        let reader = tokio::spawn(async move {
            let mut response = [0u8; 1];
            read.read(&mut response).await
        });

        tokio::time::timeout(Duration::from_millis(250), async {
            while state.lock().unwrap().reads == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("split reader was not polled");

        let payload = vec![0x5a; MAX_BODY_PLAINTEXT + 31];
        let writer_payload = payload.clone();
        let writer = tokio::spawn(async move { write.write_all(&writer_payload).await });
        tokio::time::timeout(Duration::from_millis(250), async {
            while gate.polls.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("pending frame was not polled by both writer and takeover reader");
        assert!(!writer.is_finished());

        gate.open();
        tokio::time::timeout(Duration::from_millis(250), writer)
            .await
            .expect("split writer was not woken after the gate opened")
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_millis(250), async {
            while state.lock().unwrap().wire.len() < payload.len() + 36 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("split reader did not drain all accepted frames");

        let frames = decrypt_frames(&state.lock().unwrap().wire);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames.concat(), payload);
        reader.abort();
        assert!(reader.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn split_flush_survives_reader_takeover_then_abort() {
        let gate = IoGate::closed();
        let (mut stream, state, _, _) =
            test_stream([WriteAction::Gate(Arc::clone(&gate))], None, None);
        stream.read_state = ReadState::RespLen {
            buf: [0; 18],
            filled: 0,
        };
        let (mut read, mut write) = tokio::io::split(stream);
        let reader = tokio::spawn(async move {
            let mut response = [0u8; 1];
            read.read(&mut response).await
        });
        tokio::time::timeout(Duration::from_millis(250), async {
            while state.lock().unwrap().reads == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("split reader was not registered");

        let payload = b"flush takeover".to_vec();
        let writer = tokio::spawn(async move {
            write.write_all(&payload).await?;
            write.flush().await
        });
        tokio::time::timeout(Duration::from_millis(250), async {
            while gate.polls.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("reader did not take over the pending flush frame");

        reader.abort();
        assert!(reader.await.unwrap_err().is_cancelled());
        gate.open();
        tokio::time::timeout(Duration::from_millis(250), writer)
            .await
            .expect("active writer was not woken after reader cancellation")
            .unwrap()
            .unwrap();
        assert_eq!(
            decrypt_frames(&state.lock().unwrap().wire),
            vec![b"flush takeover".to_vec()]
        );
    }

    #[tokio::test]
    async fn split_shutdown_survives_reader_takeover() {
        let gate = IoGate::closed();
        let (mut stream, state, _, _) =
            test_stream([WriteAction::Gate(Arc::clone(&gate))], None, None);
        stream.read_state = ReadState::RespLen {
            buf: [0; 18],
            filled: 0,
        };
        let (mut read, mut write) = tokio::io::split(stream);
        let reader = tokio::spawn(async move {
            let mut response = [0u8; 1];
            read.read(&mut response).await
        });
        tokio::time::timeout(Duration::from_millis(250), async {
            while state.lock().unwrap().reads == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("split reader was not registered");

        let writer = tokio::spawn(async move {
            write.write_all(b"shutdown takeover").await?;
            write.shutdown().await
        });
        tokio::time::timeout(Duration::from_millis(250), async {
            while gate.polls.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("reader did not take over the pending shutdown frame");
        gate.open();
        tokio::time::timeout(Duration::from_millis(250), writer)
            .await
            .expect("shutdown writer was not woken")
            .unwrap()
            .unwrap();
        reader.abort();
        assert!(reader.await.unwrap_err().is_cancelled());
        assert_eq!(
            decrypt_frames(&state.lock().unwrap().wire),
            vec![b"shutdown takeover".to_vec(), Vec::new()]
        );
    }

    #[tokio::test]
    async fn ws_like_read_poll_cannot_steal_flush_wakeup() {
        let gate = IoGate::closed();
        let (mut stream, state, _, _) = test_stream([], None, None);
        stream.read_state = ReadState::RespLen {
            buf: [0; 18],
            filled: 0,
        };
        {
            let mut state = state.lock().unwrap();
            state.flush_gate = Some(Arc::clone(&gate));
            state.read_gate = Some(Arc::clone(&gate));
        }
        let (mut read, mut write) = tokio::io::split(stream);
        let reader = tokio::spawn(async move {
            let mut response = [0u8; 1];
            read.read(&mut response).await
        });
        tokio::time::timeout(Duration::from_millis(250), async {
            while gate.polls.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("reader did not enter the WS-like inner read");

        let writer = tokio::spawn(async move {
            write.write_all(b"ws-like flush").await?;
            write.flush().await
        });
        tokio::time::timeout(Duration::from_millis(250), async {
            while gate.polls.load(Ordering::SeqCst) < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("reader did not overwrite the inner flush waiter");

        reader.abort();
        assert!(reader.await.unwrap_err().is_cancelled());
        gate.open();
        tokio::time::timeout(Duration::from_millis(250), writer)
            .await
            .expect("combined waker did not preserve the flush waiter")
            .unwrap()
            .unwrap();
    }

    #[test]
    fn cancelled_shutdown_eof_can_be_drained_by_read() {
        let (mut stream, state, _, _) = test_stream([WriteAction::PendingOnce], None, None);
        stream.read_state = ReadState::RespLen {
            buf: [0; 18],
            filled: 0,
        };
        let mut cx = test_context();

        assert!(Pin::new(&mut stream).poll_shutdown(&mut cx).is_pending());
        assert_eq!(stream.shutdown_state, ShutdownState::WriteEof);
        assert_eq!(stream.write_count, 1);
        assert!(
            stream
                .pending_frame
                .as_ref()
                .is_some_and(|pending| pending.kind == PendingFrameKind::Eof)
        );

        let mut response = [0u8; 1];
        let mut read_buf = ReadBuf::new(&mut response);
        assert!(
            Pin::new(&mut stream)
                .poll_read(&mut cx, &mut read_buf)
                .is_pending()
        );
        assert!(stream.pending_frame.is_none());
        assert_eq!(stream.shutdown_state, ShutdownState::Flush);
        assert!(matches!(
            Pin::new(&mut stream).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(stream.write_count, 1);
        assert_eq!(
            decrypt_frames(&state.lock().unwrap().wire),
            vec![Vec::<u8>::new()]
        );
    }

    #[test]
    fn aead_eof_and_read_errors_are_sticky() {
        let (mut eof_stream, _, _, _) = test_stream([], None, None);
        let aead = Aes128Gcm::new_from_slice(&eof_stream.resp_key).unwrap();
        let nonce = VmessStream::aead_nonce(0, &eof_stream.resp_iv);
        let ciphertext = aead.encrypt((&nonce).into(), &[][..]).unwrap();
        eof_stream.read_state = ReadState::ChunkBody {
            filled: ciphertext.len(),
            buf: ciphertext,
        };
        let mut cx = test_context();
        let mut byte = [0u8; 1];
        let mut read_buf = ReadBuf::new(&mut byte);
        assert!(matches!(
            Pin::new(&mut eof_stream).poll_read(&mut cx, &mut read_buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(eof_stream.read_count, 1);
        eof_stream.write_poison = Some(StoredIoError {
            kind: io::ErrorKind::BrokenPipe,
            message: "later write failure".to_string(),
        });
        let mut read_buf = ReadBuf::new(&mut byte);
        assert!(matches!(
            Pin::new(&mut eof_stream).poll_read(&mut cx, &mut read_buf),
            Poll::Ready(Ok(()))
        ));

        let (mut failed, _, _, _) = test_stream([], None, None);
        failed.read_state = ReadState::ChunkBody {
            buf: vec![0; 16],
            filled: 16,
        };
        let mut read_buf = ReadBuf::new(&mut byte);
        let Poll::Ready(Err(first)) = Pin::new(&mut failed).poll_read(&mut cx, &mut read_buf)
        else {
            panic!("expected AEAD authentication failure");
        };
        assert_eq!(failed.read_count, 0);
        let mut read_buf = ReadBuf::new(&mut byte);
        let Poll::Ready(Err(second)) = Pin::new(&mut failed).poll_read(&mut cx, &mut read_buf)
        else {
            panic!("expected sticky AEAD authentication failure");
        };
        assert_eq!(failed.read_count, 0);
        assert_eq!(first.kind(), second.kind());
        assert_eq!(first.to_string(), second.to_string());
    }

    #[test]
    fn shutdown_drains_data_and_sends_eof_once() {
        let (mut stream, state, _, _) = test_stream(
            [WriteAction::Limit(4), WriteAction::PendingOnce],
            None,
            None,
        );
        let payload = b"pending data";
        let mut cx = test_context();

        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, payload),
            Poll::Ready(Ok(written)) if written == payload.len()
        ));
        assert!(Pin::new(&mut stream).poll_shutdown(&mut cx).is_pending());
        assert!(matches!(
            Pin::new(&mut stream).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            Pin::new(&mut stream).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(stream.write_count, 2);
        let state = state.lock().unwrap();
        assert_eq!(
            decrypt_frames(&state.wire),
            vec![payload.to_vec(), Vec::new()]
        );
        assert_eq!(state.flushes, 1);
        assert_eq!(state.shutdowns, 1);
    }

    #[test]
    fn shutdown_resumes_a_partial_eof_frame_without_reencoding() {
        let (mut stream, state, _, _) = test_stream(
            [WriteAction::Limit(4), WriteAction::PendingOnce],
            None,
            None,
        );
        let mut cx = test_context();

        assert!(Pin::new(&mut stream).poll_shutdown(&mut cx).is_pending());
        assert_eq!(stream.write_count, 1);
        assert!(matches!(
            Pin::new(&mut stream).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            Pin::new(&mut stream).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(stream.write_count, 1);
        assert_eq!(
            decrypt_frames(&state.lock().unwrap().wire),
            vec![Vec::<u8>::new()]
        );
    }

    #[test]
    fn shutdown_propagates_write_flush_and_shutdown_errors() {
        let mut cx = test_context();
        let (mut write_error, _, _, _) =
            test_stream([WriteAction::Error(io::ErrorKind::BrokenPipe)], None, None);
        let Poll::Ready(Err(error)) = Pin::new(&mut write_error).poll_shutdown(&mut cx) else {
            panic!("expected EOF write error");
        };
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);

        let (mut flush_error, _, _, _) =
            test_stream([], Some(io::ErrorKind::ConnectionReset), None);
        let Poll::Ready(Err(error)) = Pin::new(&mut flush_error).poll_shutdown(&mut cx) else {
            panic!("expected flush error");
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);

        let (mut shutdown_error, _, _, _) =
            test_stream([], None, Some(io::ErrorKind::NotConnected));
        let Poll::Ready(Err(error)) = Pin::new(&mut shutdown_error).poll_shutdown(&mut cx) else {
            panic!("expected shutdown error");
        };
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    }

    #[tokio::test]
    async fn permanently_pending_write_is_abortable() {
        let (mut stream, _, write_polled, dropped) =
            test_stream([WriteAction::PendingForever], None, None);
        let task = tokio::spawn(async move {
            stream.write_all(b"accepted").await?;
            stream.flush().await
        });

        tokio::time::timeout(Duration::from_millis(250), write_polled.notified())
            .await
            .expect("write was not polled");
        task.abort();
        let error = tokio::time::timeout(Duration::from_millis(250), task)
            .await
            .expect("aborted write did not join")
            .expect_err("aborted write unexpectedly completed");
        assert!(error.is_cancelled());
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn legacy_handshake_and_response_flow() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // A tiny transport forces both the request and response through
        // partial reads/writes instead of hiding state-machine bugs.
        let (client, mut server) = tokio::io::duplex(8);
        let uuid = [0x02u8, 0x33, 0xd1, 0x1c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let client_task = tokio::spawn(async move {
            let mut stream = dial_vmess_legacy_over_cmd(
                AnyStream::new(client),
                &uuid,
                "origin.test",
                443,
                CMD_TCP,
            )
            .await
            .unwrap();
            // Echo a payload and read the response.
            stream.write_all(b"ping").await.unwrap();
            let mut out = [0u8; 8];
            let n = stream.read(&mut out).await.unwrap();
            stream.shutdown().await.unwrap();
            (out[..n].to_vec(), n)
        });

        // 1. Read the 16-byte authentication ID and CFB-encrypted header/body.
        let mut auth_id = [0u8; 16];
        server.read_exact(&mut auth_id).await.unwrap();
        let mut enc = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            match tokio::time::timeout(
                std::time::Duration::from_millis(200),
                server.read(&mut chunk),
            )
            .await
            {
                Ok(Ok(n)) if n > 0 => enc.extend_from_slice(&chunk[..n]),
                _ => break,
            }
        }
        assert!(enc.len() >= 42, "header too short: {}", enc.len());

        // Recover the request key/iv from the decrypted header.
        let cmd_key = cmd_key(&uuid);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap();
        let mut header = None;
        for candidate in [
            ts.saturating_sub(2),
            ts.saturating_sub(1),
            ts,
            ts.saturating_add(1),
            ts.saturating_add(2),
        ] {
            if auth_id != legacy_auth_id(&uuid, candidate) {
                continue;
            }
            let mut h = Md5::new();
            for _ in 0..4 {
                h.update(candidate.to_be_bytes());
            }
            let iv: [u8; 16] = h.finalize().into();
            let mut try_header = enc.clone();
            Cfb128::new(&cmd_key, &iv).apply(&mut try_header, false);
            if try_header[0] == 1 && try_header.len() >= 42 {
                // Header layout: version(1)+iv(16)+key(16)+resp(1)+opt(1)
                // +sec(1)+reserved(1)+cmd(1)+port(2)+addr(1+1+11)
                // = 53 bytes, then padding, then the fnv1a checksum (4).
                let padding = (try_header[35] >> 4) as usize;
                let body_end = 53 + padding;
                if body_end + 4 <= try_header.len() {
                    let stored =
                        u32::from_be_bytes(try_header[body_end..body_end + 4].try_into().unwrap());
                    if stored == fnv1a32(&try_header[..body_end]) {
                        header = Some(try_header[..body_end + 4].to_vec());
                        break;
                    }
                }
            }
        }
        let header = header.expect("failed to decrypt legacy header");
        assert_eq!(header[0], 1, "version");
        assert_eq!(header[34], OPT_S, "option");
        assert_eq!(header[35] & 0x0f, SEC_LEGACY, "security");
        assert_eq!(header[37], CMD_TCP, "command");
        assert_eq!(&header[38..40], &443u16.to_be_bytes());
        assert_eq!(header[40], ADDR_DOMAIN);
        assert_eq!(header[41], 11); // domain length
        assert_eq!(&header[42..42 + 11], b"origin.test");

        let mut request_body = enc[header.len()..].to_vec();
        let req_key: [u8; 16] = header[17..33].try_into().unwrap();
        let req_iv: [u8; 16] = header[1..17].try_into().unwrap();
        let mut request_cfb = Cfb128::new(&req_key, &req_iv);
        request_cfb.apply(&mut request_body, false);
        assert_eq!(u16::from_be_bytes(request_body[..2].try_into().unwrap()), 8);
        assert_eq!(
            u32::from_be_bytes(request_body[2..6].try_into().unwrap()),
            fnv1a32(b"ping")
        );
        assert_eq!(&request_body[6..10], b"ping");

        // 2. Write a response: CFB(resp_key=md5(req_key), resp_iv=md5(req_iv))
        //    with the 4B header then a checksummed standard-format chunk.
        let mut resp_key = Md5::new();
        resp_key.update(req_key);
        let resp_key: [u8; 16] = resp_key.finalize().into();
        let mut resp_iv = Md5::new();
        resp_iv.update(req_iv);
        let resp_iv: [u8; 16] = resp_iv.finalize().into();
        let mut resp_cfb = Cfb128::new(&resp_key, &resp_iv);
        let mut wire = Vec::new();
        let mut hdr = [header[33], 0x00, 0x00, 0x00]; // client's resp byte + reserved + cmd len 0
        resp_cfb.apply(&mut hdr, true);
        wire.extend_from_slice(&hdr);
        let mut body = Vec::new();
        body.extend_from_slice(&8u16.to_be_bytes());
        body.extend_from_slice(&fnv1a32(b"pong").to_be_bytes());
        body.extend_from_slice(b"pong");
        resp_cfb.apply(&mut body, true);
        wire.extend_from_slice(&body);
        for byte in wire {
            server.write_all(&[byte]).await.unwrap();
            tokio::task::yield_now().await;
        }

        let (out, n) = client_task.await.unwrap();
        assert_eq!(n, 4);
        assert_eq!(out, b"pong");

        let mut eof = [0u8; 6];
        server.read_exact(&mut eof).await.unwrap();
        request_cfb.apply(&mut eof, false);
        assert_eq!(u16::from_be_bytes(eof[..2].try_into().unwrap()), 4);
        assert_eq!(
            u32::from_be_bytes(eof[2..].try_into().unwrap()),
            fnv1a32(&[])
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
            None,
            None,
            false,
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

/// Benchmark-only access to the private framing hot paths.
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    use super::*;
    use aes_gcm::aead::Aead;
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

    fn bench_stream(inner_data: Vec<u8>, read_state: ReadState) -> VmessStream {
        VmessStream {
            inner: AnyStream::new(SliceIo {
                data: inner_data,
                pos: 0,
            }),
            write_aead: VmessAead::new(VmessSecurity::Aes128Gcm, &[0x11; 16]),
            read_aead: VmessAead::new(VmessSecurity::Aes128Gcm, &RESP_KEY),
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

    pub fn encode_frames(payload: &[u8], repeat: usize) -> usize {
        let mut stream = bench_stream(Vec::new(), ReadState::Eof);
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

    pub fn wire_frames(payload: &[u8], repeat: usize) -> Vec<u8> {
        let aead = Aes128Gcm::new_from_slice(&RESP_KEY).unwrap();
        let mut wire = Vec::new();
        for count in 0..=repeat {
            let body: &[u8] = if count < repeat { payload } else { &[] };
            let nonce = VmessStream::aead_nonce(count as u16, &RESP_IV);
            let ct = aead.encrypt((&nonce).into(), body).unwrap();
            wire.extend_from_slice(&(ct.len() as u16).to_be_bytes());
            wire.extend_from_slice(&ct);
        }
        wire
    }

    pub fn decode_frames(wire: Vec<u8>) -> usize {
        let mut stream = bench_stream(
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
