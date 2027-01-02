//! Snell v6 record layer: raw / unshaped / shaped decoders, encoders, readers, and writers.
//!
//! A record is: optional salt block (first, default/unshaped modes), a
//! variable-length shaped prefix (default mode only), an authenticated header
//! (7 plain bytes + tag), optional padding, and an authenticated payload.
//! `raw` mode has no encryption; `unshaped` fixes record payloads up to 0xffff;
//! `default` shapes sizes per-record from the PSK-derived profile.
use super::crypto::{V6Aead, derive_key};
use super::profile::Profile;
use super::{
    AEAD_TAG_LEN, HEADER_CIPHER_LEN, HEADER_PLAIN_LEN, HEADER_VERSION, MAX_PAYLOAD, SALT_LEN,
    put_header,
};
use anyhow::{Context, Result, bail};
use bytes::{Buf, BufMut, BytesMut};
use spike_transport::AnyStream;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Minimum read-ahead window (fits a full max-size shaped record plus prefix/padding/tag).
pub(crate) const RX_MIN_READ_CHUNK: usize = 20 * 1024;
/// Upper read-ahead window (fits two max-size shaped records or one 32 KiB unshaped record).
pub(crate) const RX_MAX_READ_CHUNK: usize = 36 * 1024;
/// Upper bound on plaintext encoded into a single TX buffer flush batch.
pub(crate) const MAX_WRITE_BATCH: usize = 64 * 1024;

#[allow(clippy::large_enum_variant)]
pub(crate) enum Reader {
    Raw(RawReader),
    Unshaped(UnshapedReader),
    Shaped(ShapedReader),
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum Writer {
    Raw(RawWriter),
    Unshaped(UnshapedWriter),
    Shaped(ShapedWriter),
}

/// Opaque record reader used by the connection and reuse adapters.
pub struct RecordReader(Reader);

impl RecordReader {
    pub async fn read_record(&mut self) -> Result<Option<Vec<u8>>> {
        self.0.read_record().await
    }
}

/// Opaque record writer used by the connection and reuse adapters.
pub struct RecordWriter(Writer);

impl RecordWriter {
    pub async fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        self.0.write_bytes(data).await
    }

    pub async fn write_zero_chunk(&mut self) -> Result<()> {
        self.0.write_zero_chunk().await
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.0.flush().await
    }

    pub(crate) async fn write_packet(&mut self, data: &[u8]) -> Result<()> {
        self.0.write_packet(data).await
    }
}

impl From<Reader> for RecordReader {
    fn from(reader: Reader) -> Self {
        Self(reader)
    }
}

impl From<Writer> for RecordWriter {
    fn from(writer: Writer) -> Self {
        Self(writer)
    }
}

impl Reader {
    pub(crate) async fn read_record(&mut self) -> Result<Option<Vec<u8>>> {
        match self {
            Reader::Raw(r) => r.read_record().await,
            Reader::Unshaped(r) => r.read_record().await,
            Reader::Shaped(r) => r.read_record().await,
        }
    }
}

impl Writer {
    pub(crate) async fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        match self {
            Writer::Raw(w) => w.write_bytes(data).await,
            Writer::Unshaped(w) => w.write_bytes(data).await,
            Writer::Shaped(w) => w.write_bytes(data).await,
        }
    }

    pub(crate) async fn write_zero_chunk(&mut self) -> Result<()> {
        match self {
            Writer::Raw(w) => w.write_zero_chunk().await,
            Writer::Unshaped(w) => w.write_zero_chunk().await,
            Writer::Shaped(w) => w.write_zero_chunk().await,
        }
    }

    pub(crate) async fn flush(&mut self) -> Result<()> {
        match self {
            Writer::Raw(w) => w.flush().await,
            Writer::Unshaped(w) => w.flush().await,
            Writer::Shaped(w) => w.flush().await,
        }
    }

    pub(crate) async fn write_packet(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > MAX_PAYLOAD {
            bail!("snell v6 packet too large");
        }
        match self {
            Writer::Shaped(w) => w.write_packet(data).await,
            Writer::Raw(w) => w.write_packet(data).await,
            Writer::Unshaped(w) => w.write_packet(data).await,
        }
    }
}

pub(crate) fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).expect("random salt");
    salt
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn parse_header(header: &[u8]) -> Result<(usize, usize)> {
    if header[0] != HEADER_VERSION {
        bail!("snell v6 bad header version {}", header[0]);
    }
    let padding_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
    Ok((padding_len, payload_len))
}

/// Choose the next chunk size bounded by `limit` while avoiding tiny tail
/// fragments (such as a 2-byte remainder when splitting 32 KiB on `0x3fff`
/// boundaries or a 1-byte remainder when splitting 64 KiB on `0xffff`).
pub(crate) fn choose_chunk_len(remaining: usize, limit: usize) -> usize {
    if remaining <= limit {
        return remaining;
    }
    let min_tail = (limit / 4).min(1024);
    if remaining - limit < min_tail {
        remaining / 2
    } else {
        limit
    }
}

fn poll_read_into_bytes_mut<R: AsyncRead + Unpin>(
    stream: &mut R,
    cx: &mut TaskContext<'_>,
    buf: &mut BytesMut,
    min_needed: usize,
    target_window: usize,
) -> Poll<io::Result<usize>> {
    // Request only enough additional space to cover `target_window` (or at
    // least `min_needed` bytes beyond what is buffered) so `BytesMut::reserve`
    // reclaims consumed head space in place instead of reallocating when a
    // short partial frame sits at the tail.
    let additional = target_window.saturating_sub(buf.len()).max(min_needed);
    buf.reserve(additional);
    let chunk = buf.chunk_mut();
    // SAFETY: reinterpreting the unfilled tail of `BytesMut` as `MaybeUninit`
    // for `ReadBuf`; `poll_read` only writes initialized bytes into the prefix
    // reported by `rb.filled().len()`.
    let spare = unsafe {
        std::slice::from_raw_parts_mut(
            chunk.as_mut_ptr().cast::<std::mem::MaybeUninit<u8>>(),
            chunk.len(),
        )
    };
    let mut rb = ReadBuf::uninit(spare);
    match Pin::new(stream).poll_read(cx, &mut rb) {
        Poll::Ready(Ok(())) => {
            let n = rb.filled().len();
            // SAFETY: `poll_read` initialized the first `n` bytes of `spare`.
            unsafe { buf.advance_mut(n) };
            Poll::Ready(Ok(n))
        }
        Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        Poll::Pending => Poll::Pending,
    }
}

// ---------------------------------------------------------------------------
// Persistent RX record decoder (zero-alloc steady-state in-place decryption)
// ---------------------------------------------------------------------------

#[allow(clippy::large_enum_variant)]
enum RxMode {
    Raw,
    Unshaped {
        psk: Vec<u8>,
        aead: Option<V6Aead>,
    },
    Shaped {
        psk: Vec<u8>,
        profile: Profile,
        aead: Option<V6Aead>,
        seq: u32,
    },
}

#[derive(Clone, Copy)]
enum RxPhase {
    NeedSalt,
    NeedHeader,
    NeedBody {
        seq: u32,
        padding_len: usize,
        payload_len: usize,
    },
    Plain {
        plain_len: usize,
        trailing_skip: usize,
    },
}

pub(crate) enum DecodeStep {
    /// Decrypted plaintext sits at the front of the read-ahead buffer.
    PlainReady,
    /// Protocol zero-chunk (logical EOF) was decoded and consumed.
    ZeroChunk,
    /// Need at least `usize` more wire bytes before the next state transition.
    NeedMore(usize),
}

pub(crate) struct RxDecoder {
    mode: RxMode,
    phase: RxPhase,
    raw: BytesMut,
}

impl RxDecoder {
    pub(crate) fn new_raw() -> Self {
        Self {
            mode: RxMode::Raw,
            phase: RxPhase::NeedHeader,
            raw: BytesMut::new(),
        }
    }

    pub(crate) fn new_unshaped_pending(psk: Vec<u8>) -> Self {
        Self {
            mode: RxMode::Unshaped { psk, aead: None },
            phase: RxPhase::NeedSalt,
            raw: BytesMut::new(),
        }
    }

    pub(crate) fn new_unshaped_ready(key: [u8; 16]) -> Self {
        Self {
            mode: RxMode::Unshaped {
                psk: Vec::new(),
                aead: Some(V6Aead::new(&key)),
            },
            phase: RxPhase::NeedHeader,
            raw: BytesMut::new(),
        }
    }

    pub(crate) fn new_shaped(psk: Vec<u8>, profile: Profile) -> Self {
        Self {
            mode: RxMode::Shaped {
                psk,
                profile,
                aead: None,
                seq: 0,
            },
            phase: RxPhase::NeedSalt,
            raw: BytesMut::new(),
        }
    }

    #[cfg(feature = "bench-internals")]
    fn new_shaped_ready(profile: Profile, key: [u8; 16]) -> Self {
        Self {
            mode: RxMode::Shaped {
                psk: Vec::new(),
                profile,
                aead: Some(V6Aead::new(&key)),
                seq: 0,
            },
            phase: RxPhase::NeedHeader,
            raw: BytesMut::new(),
        }
    }

    pub(crate) fn has_plain(&self) -> bool {
        matches!(self.phase, RxPhase::Plain { .. })
    }

    pub(crate) fn plain_slice(&self) -> &[u8] {
        match self.phase {
            RxPhase::Plain { plain_len, .. } => &self.raw[..plain_len],
            _ => &[],
        }
    }

    pub(crate) fn consume_plain(&mut self, n: usize) {
        if let RxPhase::Plain {
            plain_len,
            trailing_skip,
        } = self.phase
        {
            debug_assert!(n <= plain_len);
            self.raw.advance(n);
            let rem = plain_len - n;
            if rem == 0 {
                self.raw.advance(trailing_skip);
                self.phase = RxPhase::NeedHeader;
            } else {
                self.phase = RxPhase::Plain {
                    plain_len: rem,
                    trailing_skip,
                };
            }
        }
    }

    pub(crate) fn copy_plain_into(&mut self, buf: &mut ReadBuf<'_>) -> usize {
        let plain_len = match self.phase {
            RxPhase::Plain { plain_len, .. } => plain_len,
            _ => return 0,
        };
        let n = buf.remaining().min(plain_len);
        buf.put_slice(&self.raw[..n]);
        self.consume_plain(n);
        n
    }

    pub(crate) fn take_plain_vec(&mut self) -> Vec<u8> {
        let plain_len = match self.phase {
            RxPhase::Plain { plain_len, .. } => plain_len,
            _ => return Vec::new(),
        };
        let out = self.raw[..plain_len].to_vec();
        self.consume_plain(plain_len);
        out
    }

    pub(crate) fn is_clean_boundary(&self) -> bool {
        self.raw.is_empty() && matches!(self.phase, RxPhase::NeedHeader)
    }

    pub(crate) fn is_empty_before_salt(&self) -> bool {
        self.raw.is_empty() && matches!(self.phase, RxPhase::NeedSalt)
    }

    pub(crate) fn eof_error_message(&self) -> &'static str {
        match (&self.mode, self.phase) {
            (RxMode::Unshaped { .. }, RxPhase::NeedSalt) => "read unshaped salt: unexpected eof",
            (RxMode::Shaped { .. }, RxPhase::NeedSalt) => "read salt block: unexpected eof",
            (RxMode::Raw, RxPhase::NeedHeader) => "read raw header: truncated",
            (RxMode::Unshaped { .. }, RxPhase::NeedHeader) => "read unshaped header: truncated",
            (RxMode::Shaped { .. }, RxPhase::NeedHeader) => "read shaped header: truncated",
            (RxMode::Raw, RxPhase::NeedBody { .. }) => "read raw payload: unexpected eof",
            (RxMode::Unshaped { .. }, RxPhase::NeedBody { .. }) => {
                "read unshaped payload: unexpected eof"
            }
            (RxMode::Shaped { .. }, RxPhase::NeedBody { .. }) => {
                "read shaped payload: unexpected eof"
            }
            (_, RxPhase::Plain { .. }) => "read v6 record: unexpected eof",
            (RxMode::Raw, RxPhase::NeedSalt) => "read raw header: unexpected eof",
        }
    }

    pub(crate) fn poll_read_more<R: AsyncRead + Unpin>(
        &mut self,
        stream: &mut R,
        cx: &mut TaskContext<'_>,
        min_needed: usize,
        target_window: usize,
    ) -> Poll<io::Result<usize>> {
        poll_read_into_bytes_mut(stream, cx, &mut self.raw, min_needed, target_window)
    }

    /// Advance the decoder purely over bytes already buffered in `self.raw`.
    pub(crate) fn step_decode(&mut self) -> Result<DecodeStep> {
        loop {
            match self.phase {
                RxPhase::Plain { .. } => return Ok(DecodeStep::PlainReady),
                RxPhase::NeedSalt => match &mut self.mode {
                    RxMode::Raw => {
                        self.phase = RxPhase::NeedHeader;
                    }
                    RxMode::Unshaped { psk, aead } => {
                        if self.raw.len() < SALT_LEN {
                            return Ok(DecodeStep::NeedMore(SALT_LEN - self.raw.len()));
                        }
                        let key = derive_key(psk, &self.raw[..SALT_LEN])?;
                        self.raw.advance(SALT_LEN);
                        *aead = Some(V6Aead::new(&key));
                        self.phase = RxPhase::NeedHeader;
                    }
                    RxMode::Shaped {
                        psk, profile, aead, ..
                    } => {
                        let need = profile.salt_block_len;
                        if self.raw.len() < need {
                            return Ok(DecodeStep::NeedMore(need - self.raw.len()));
                        }
                        let salt = profile.extract_salt(&self.raw[..need]);
                        let key = derive_key(psk, &salt)?;
                        self.raw.advance(need);
                        *aead = Some(V6Aead::new(&key));
                        self.phase = RxPhase::NeedHeader;
                    }
                },
                RxPhase::NeedHeader => match &mut self.mode {
                    RxMode::Raw => {
                        if self.raw.len() < HEADER_PLAIN_LEN {
                            return Ok(DecodeStep::NeedMore(HEADER_PLAIN_LEN - self.raw.len()));
                        }
                        let (padding_len, payload_len) =
                            parse_header(&self.raw[..HEADER_PLAIN_LEN])?;
                        if padding_len != 0 {
                            bail!("snell v6 unexpected padding in raw mode");
                        }
                        self.raw.advance(HEADER_PLAIN_LEN);
                        if payload_len == 0 {
                            return Ok(DecodeStep::ZeroChunk);
                        }
                        self.phase = RxPhase::NeedBody {
                            seq: 0,
                            padding_len: 0,
                            payload_len,
                        };
                    }
                    RxMode::Unshaped { aead, .. } => {
                        if self.raw.len() < HEADER_CIPHER_LEN {
                            return Ok(DecodeStep::NeedMore(HEADER_CIPHER_LEN - self.raw.len()));
                        }
                        let aead = aead.as_mut().expect("unshaped rx aead initialized");
                        aead.open_in_place(&mut self.raw[..HEADER_CIPHER_LEN], &[])?;
                        let (padding_len, payload_len) =
                            parse_header(&self.raw[..HEADER_PLAIN_LEN])?;
                        if padding_len != 0 {
                            bail!("snell v6 unexpected padding in unshaped mode");
                        }
                        self.raw.advance(HEADER_CIPHER_LEN);
                        if payload_len == 0 {
                            return Ok(DecodeStep::ZeroChunk);
                        }
                        self.phase = RxPhase::NeedBody {
                            seq: 0,
                            padding_len: 0,
                            payload_len,
                        };
                    }
                    RxMode::Shaped {
                        profile, aead, seq, ..
                    } => {
                        let prefix_len = profile.record_prefix_len(*seq);
                        let need = prefix_len + HEADER_CIPHER_LEN;
                        if self.raw.len() < need {
                            return Ok(DecodeStep::NeedMore(need - self.raw.len()));
                        }
                        let aead = aead.as_mut().expect("shaped rx aead initialized");
                        let (prefix, header_cipher) = self.raw[..need].split_at_mut(prefix_len);
                        aead.open_in_place(header_cipher, prefix)?;
                        let (padding_len, payload_len) =
                            parse_header(&header_cipher[..HEADER_PLAIN_LEN])?;
                        self.raw.advance(need);
                        let rec_seq = *seq;
                        *seq = seq.wrapping_add(1);
                        if payload_len == 0 && padding_len == 0 {
                            return Ok(DecodeStep::ZeroChunk);
                        }
                        self.phase = RxPhase::NeedBody {
                            seq: rec_seq,
                            padding_len,
                            payload_len,
                        };
                    }
                },
                RxPhase::NeedBody {
                    seq,
                    padding_len,
                    payload_len,
                } => {
                    if payload_len == 0 {
                        if self.raw.len() < padding_len {
                            return Ok(DecodeStep::NeedMore(padding_len - self.raw.len()));
                        }
                        self.raw.advance(padding_len);
                        self.phase = RxPhase::NeedHeader;
                        return Ok(DecodeStep::ZeroChunk);
                    }
                    match &mut self.mode {
                        RxMode::Raw => {
                            if self.raw.len() < payload_len {
                                return Ok(DecodeStep::NeedMore(payload_len - self.raw.len()));
                            }
                            self.phase = RxPhase::Plain {
                                plain_len: payload_len,
                                trailing_skip: 0,
                            };
                            return Ok(DecodeStep::PlainReady);
                        }
                        RxMode::Unshaped { aead, .. } => {
                            let body_len = payload_len + AEAD_TAG_LEN;
                            if self.raw.len() < body_len {
                                return Ok(DecodeStep::NeedMore(body_len - self.raw.len()));
                            }
                            let aead = aead.as_mut().expect("unshaped rx aead initialized");
                            aead.open_in_place(&mut self.raw[..body_len], &[])?;
                            self.phase = RxPhase::Plain {
                                plain_len: payload_len,
                                trailing_skip: AEAD_TAG_LEN,
                            };
                            return Ok(DecodeStep::PlainReady);
                        }
                        RxMode::Shaped { profile, aead, .. } => {
                            let body_len = payload_len + AEAD_TAG_LEN;
                            let total = padding_len + body_len;
                            if self.raw.len() < total {
                                return Ok(DecodeStep::NeedMore(total - self.raw.len()));
                            }
                            let aead = aead.as_mut().expect("shaped rx aead initialized");
                            let (padding, body) = self.raw[..total].split_at_mut(padding_len);
                            profile.mix_padding_payload(seq, padding, body);
                            aead.open_in_place(body, padding)?;
                            self.raw.advance(padding_len);
                            self.phase = RxPhase::Plain {
                                plain_len: payload_len,
                                trailing_skip: AEAD_TAG_LEN,
                            };
                            return Ok(DecodeStep::PlainReady);
                        }
                    }
                }
            }
        }
    }

    pub(crate) async fn read_record_async<R: AsyncRead + Unpin>(
        &mut self,
        stream: &mut R,
    ) -> Result<Option<Vec<u8>>> {
        loop {
            match self.step_decode()? {
                DecodeStep::PlainReady => return Ok(Some(self.take_plain_vec())),
                DecodeStep::ZeroChunk => return Ok(Some(Vec::new())),
                DecodeStep::NeedMore(min_needed) => {
                    let n = std::future::poll_fn(|cx| {
                        self.poll_read_more(stream, cx, min_needed, RX_MIN_READ_CHUNK)
                    })
                    .await
                    .context("read snell v6 record")?;
                    if n == 0 {
                        if self.is_clean_boundary() {
                            return Ok(None);
                        }
                        bail!("{}", self.eof_error_message());
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Persistent TX record encoder (coalesced buffer + reused seal scratch)
// ---------------------------------------------------------------------------

#[allow(clippy::large_enum_variant)]
enum TxMode {
    Raw,
    Unshaped {
        psk: Vec<u8>,
        aead: Option<V6Aead>,
    },
    Shaped {
        psk: Vec<u8>,
        profile: Profile,
        aead: Option<V6Aead>,
        salt: [u8; SALT_LEN],
        seq: u32,
        salt_sent: bool,
        chunk_size: usize,
        last_write_unix: i64,
    },
}

pub(crate) struct TxEncoder {
    mode: TxMode,
    buf: Vec<u8>,
    pos: usize,
}

impl TxEncoder {
    pub(crate) fn new_raw() -> Self {
        Self {
            mode: TxMode::Raw,
            buf: Vec::new(),
            pos: 0,
        }
    }

    pub(crate) fn new_unshaped_lazy(psk: Vec<u8>) -> Self {
        Self {
            mode: TxMode::Unshaped { psk, aead: None },
            buf: Vec::new(),
            pos: 0,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn new_unshaped_with_aead(aead: V6Aead) -> Self {
        Self {
            mode: TxMode::Unshaped {
                psk: Vec::new(),
                aead: Some(aead),
            },
            buf: Vec::new(),
            pos: 0,
        }
    }

    pub(crate) fn new_shaped_lazy(psk: Vec<u8>, profile: Profile) -> Self {
        Self {
            mode: TxMode::Shaped {
                psk,
                profile,
                aead: None,
                salt: [0u8; SALT_LEN],
                seq: 0,
                salt_sent: false,
                chunk_size: 0,
                last_write_unix: 0,
            },
            buf: Vec::new(),
            pos: 0,
        }
    }

    pub(crate) fn new_shaped_with_key(
        profile: Profile,
        salt: [u8; SALT_LEN],
        key: [u8; 16],
    ) -> Self {
        Self {
            mode: TxMode::Shaped {
                psk: Vec::new(),
                profile,
                aead: Some(V6Aead::new(&key)),
                salt,
                seq: 0,
                salt_sent: false,
                chunk_size: 0,
                last_write_unix: 0,
            },
            buf: Vec::new(),
            pos: 0,
        }
    }

    #[cfg(feature = "bench-internals")]
    fn new_shaped_steady(profile: Profile, salt: [u8; SALT_LEN], key: [u8; 16]) -> Self {
        Self {
            mode: TxMode::Shaped {
                psk: Vec::new(),
                profile,
                aead: Some(V6Aead::new(&key)),
                salt,
                seq: 0,
                salt_sent: true,
                chunk_size: 0,
                last_write_unix: 0,
            },
            buf: Vec::new(),
            pos: 0,
        }
    }

    pub(crate) fn is_initialized(&self) -> bool {
        match &self.mode {
            TxMode::Raw => true,
            TxMode::Unshaped { aead, .. } => aead.is_some(),
            TxMode::Shaped { salt_sent, .. } => *salt_sent,
        }
    }

    pub(crate) fn has_pending(&self) -> bool {
        self.pos < self.buf.len()
    }

    #[cfg(test)]
    pub(crate) fn buffer_metrics(&self) -> (*const u8, usize) {
        (self.buf.as_ptr(), self.buf.capacity())
    }

    fn ensure_tx_ready(&mut self) -> Result<()> {
        match &mut self.mode {
            TxMode::Raw => Ok(()),
            TxMode::Unshaped { psk, aead } => {
                if aead.is_none() {
                    let salt = random_salt();
                    let key = derive_key(psk, &salt)?;
                    self.buf.extend_from_slice(&salt);
                    *aead = Some(V6Aead::new(&key));
                }
                Ok(())
            }
            TxMode::Shaped {
                psk, aead, salt, ..
            } => {
                if aead.is_none() {
                    let generated = random_salt();
                    let key = derive_key(psk, &generated)?;
                    *salt = generated;
                    *aead = Some(V6Aead::new(&key));
                }
                Ok(())
            }
        }
    }

    fn shaped_payload_limit(&mut self, now: i64) -> usize {
        let TxMode::Shaped {
            profile,
            seq,
            chunk_size,
            last_write_unix,
            ..
        } = &mut self.mode
        else {
            unreachable!("shaped_payload_limit called on non-shaped encoder");
        };
        if *last_write_unix == 0 || now - *last_write_unix > profile.idle_reset_sec as i64 {
            *chunk_size = profile.chunk_initial;
        }
        if *chunk_size == 0 {
            *chunk_size = profile.chunk_initial;
        }
        let mut payload_limit = profile.chunk_payload_limit(*seq, *chunk_size);
        if *seq == 0 {
            payload_limit = payload_limit.min(profile.first_record_cap);
        }
        *chunk_size = profile.next_chunk_size(*chunk_size);
        *last_write_unix = now;
        (1).max(payload_limit.min(MAX_PAYLOAD))
    }

    fn encode_shaped_record(&mut self, payload: &[u8]) -> Result<()> {
        let TxMode::Shaped {
            profile,
            aead,
            salt,
            seq,
            salt_sent,
            ..
        } = &mut self.mode
        else {
            unreachable!("encode_shaped_record called on non-shaped encoder");
        };
        let aead = aead.as_mut().expect("shaped tx aead initialized");
        let rec_seq = *seq;
        let prefix_len = profile.record_prefix_len(rec_seq);
        let (salt_block_len, salt_prefix_len) = if !*salt_sent {
            (profile.salt_block_len, profile.salt_block_len - SALT_LEN)
        } else {
            (0, 0)
        };
        let padding_len = profile.padding_len(
            rec_seq,
            payload.len(),
            prefix_len,
            salt_prefix_len,
            salt_block_len,
        );
        let payload_cipher_len = if payload.is_empty() {
            0
        } else {
            payload.len() + AEAD_TAG_LEN
        };
        let record_len =
            salt_block_len + prefix_len + HEADER_CIPHER_LEN + padding_len + payload_cipher_len;
        self.buf.reserve(record_len);

        if salt_block_len > 0 {
            let start = self.buf.len();
            self.buf.resize(start + salt_block_len, 0);
            profile.fill_padding(0xffff_ffff, &mut self.buf[start..]);
            profile.write_salt_block(salt, &mut self.buf[start..]);
            *salt_sent = true;
        }

        let prefix_start = self.buf.len();
        self.buf.resize(prefix_start + prefix_len, 0);
        profile.fill_padding(rec_seq, &mut self.buf[prefix_start..]);

        let mut plain = [0u8; HEADER_PLAIN_LEN];
        put_header(&mut plain, padding_len, payload.len());
        let header_start = self.buf.len();
        self.buf.extend_from_slice(&plain);
        let tag = {
            let (head, header_buf) = self.buf.split_at_mut(header_start);
            aead.seal_in_place_slice(header_buf, &head[prefix_start..prefix_start + prefix_len])?
        };
        self.buf.extend_from_slice(tag.as_ref());

        let padding_start = self.buf.len();
        self.buf.resize(padding_start + padding_len, 0);
        profile.fill_padding(rec_seq, &mut self.buf[padding_start..]);

        if !payload.is_empty() {
            let payload_start = self.buf.len();
            self.buf.extend_from_slice(payload);
            let tag = {
                let (head, payload_buf) = self.buf.split_at_mut(payload_start);
                aead.seal_in_place_slice(
                    payload_buf,
                    &head[padding_start..padding_start + padding_len],
                )?
            };
            self.buf.extend_from_slice(tag.as_ref());
            let (left, right) = self.buf.split_at_mut(payload_start);
            profile.mix_padding_payload(
                rec_seq,
                &mut left[padding_start..padding_start + padding_len],
                right,
            );
        }
        *seq = rec_seq.wrapping_add(1);
        Ok(())
    }

    pub(crate) fn encode_first_record(&mut self, payload: &[u8]) -> Result<()> {
        if payload.is_empty() {
            self.encode_zero_chunk()
        } else {
            self.encode_bytes(payload)
        }
    }

    pub(crate) fn encode_bytes(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.ensure_tx_ready()?;
        match &mut self.mode {
            TxMode::Raw => {
                let mut offset = 0;
                while offset < data.len() {
                    let chunk_len = choose_chunk_len(data.len() - offset, MAX_PAYLOAD);
                    let chunk = &data[offset..offset + chunk_len];
                    let mut header = [0u8; HEADER_PLAIN_LEN];
                    put_header(&mut header, 0, chunk_len);
                    self.buf.reserve(HEADER_PLAIN_LEN + chunk_len);
                    self.buf.extend_from_slice(&header);
                    self.buf.extend_from_slice(chunk);
                    offset += chunk_len;
                }
                Ok(())
            }
            TxMode::Unshaped { aead, .. } => {
                let aead = aead.as_mut().expect("unshaped tx aead initialized");
                let mut offset = 0;
                while offset < data.len() {
                    let chunk_len = choose_chunk_len(data.len() - offset, MAX_PAYLOAD);
                    let chunk = &data[offset..offset + chunk_len];
                    let mut plain = [0u8; HEADER_PLAIN_LEN];
                    put_header(&mut plain, 0, chunk_len);
                    self.buf
                        .reserve(HEADER_CIPHER_LEN + chunk_len + AEAD_TAG_LEN);
                    let header_start = self.buf.len();
                    self.buf.extend_from_slice(&plain);
                    let header_tag =
                        aead.seal_in_place_slice(&mut self.buf[header_start..], &[])?;
                    self.buf.extend_from_slice(header_tag.as_ref());
                    let payload_start = self.buf.len();
                    self.buf.extend_from_slice(chunk);
                    let payload_tag =
                        aead.seal_in_place_slice(&mut self.buf[payload_start..], &[])?;
                    self.buf.extend_from_slice(payload_tag.as_ref());
                    offset += chunk_len;
                }
                Ok(())
            }
            TxMode::Shaped { .. } => {
                let now = now_unix();
                let mut offset = 0;
                while offset < data.len() {
                    let limit = self.shaped_payload_limit(now);
                    let chunk_len = choose_chunk_len(data.len() - offset, limit);
                    self.encode_shaped_record(&data[offset..offset + chunk_len])?;
                    offset += chunk_len;
                }
                Ok(())
            }
        }
    }

    pub(crate) fn encode_zero_chunk(&mut self) -> Result<()> {
        self.ensure_tx_ready()?;
        match &mut self.mode {
            TxMode::Raw => {
                let mut header = [0u8; HEADER_PLAIN_LEN];
                put_header(&mut header, 0, 0);
                self.buf.extend_from_slice(&header);
                Ok(())
            }
            TxMode::Unshaped { aead, .. } => {
                let aead = aead.as_mut().expect("unshaped tx aead initialized");
                let mut plain = [0u8; HEADER_PLAIN_LEN];
                put_header(&mut plain, 0, 0);
                self.buf.reserve(HEADER_CIPHER_LEN);
                let header_start = self.buf.len();
                self.buf.extend_from_slice(&plain);
                let tag = aead.seal_in_place_slice(&mut self.buf[header_start..], &[])?;
                self.buf.extend_from_slice(tag.as_ref());
                Ok(())
            }
            TxMode::Shaped { .. } => {
                let _ = self.shaped_payload_limit(now_unix());
                self.encode_shaped_record(&[])
            }
        }
    }

    pub(crate) fn encode_packet(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > MAX_PAYLOAD {
            bail!("snell v6 packet too large");
        }
        self.ensure_tx_ready()?;
        match &self.mode {
            TxMode::Shaped { .. } => {
                let _ = self.shaped_payload_limit(now_unix());
                self.encode_shaped_record(data)
            }
            TxMode::Raw | TxMode::Unshaped { .. } => self.encode_bytes(data),
        }
    }

    pub(crate) fn poll_flush_buf<W: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut W,
        cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        while self.pos < self.buf.len() {
            match Pin::new(&mut *stream).poll_write(cx, &self.buf[self.pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "snell v6 write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.pos += n,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            }
        }
        self.buf.clear();
        self.pos = 0;
        Poll::Ready(Ok(()))
    }

    pub(crate) async fn flush_buf_async<W: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut W,
    ) -> Result<()> {
        std::future::poll_fn(|cx| self.poll_flush_buf(stream, cx)).await?;
        Ok(())
    }

    async fn write_bytes_batched<W: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut W,
        data: &[u8],
    ) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut offset = 0;
        while offset < data.len() {
            let batch = choose_chunk_len(data.len() - offset, MAX_WRITE_BATCH);
            self.encode_bytes(&data[offset..offset + batch])?;
            self.flush_buf_async(stream).await?;
            offset += batch;
        }
        Ok(())
    }

    async fn write_first_batched<W: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut W,
        payload: &[u8],
    ) -> Result<()> {
        if payload.is_empty() {
            self.encode_first_record(&[])?;
            self.flush_buf_async(stream).await?;
            return Ok(());
        }
        let mut offset = 0;
        while offset < payload.len() {
            let batch = choose_chunk_len(payload.len() - offset, MAX_WRITE_BATCH);
            if offset == 0 {
                self.encode_first_record(&payload[..batch])?;
            } else {
                self.encode_bytes(&payload[offset..offset + batch])?;
            }
            self.flush_buf_async(stream).await?;
            offset += batch;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// raw mode: plaintext, 7-byte header
// ---------------------------------------------------------------------------

pub struct RawReader {
    upstream: tokio::io::ReadHalf<AnyStream>,
    decoder: RxDecoder,
}

impl RawReader {
    pub fn new(upstream: tokio::io::ReadHalf<AnyStream>) -> Self {
        Self {
            upstream,
            decoder: RxDecoder::new_raw(),
        }
    }

    pub async fn read_record(&mut self) -> Result<Option<Vec<u8>>> {
        self.decoder.read_record_async(&mut self.upstream).await
    }
}

pub struct RawWriter {
    upstream: tokio::io::WriteHalf<AnyStream>,
    encoder: TxEncoder,
}

impl RawWriter {
    pub fn new(upstream: tokio::io::WriteHalf<AnyStream>) -> Self {
        Self {
            upstream,
            encoder: TxEncoder::new_raw(),
        }
    }

    pub async fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        self.encoder
            .write_bytes_batched(&mut self.upstream, data)
            .await
    }

    pub async fn write_zero_chunk(&mut self) -> Result<()> {
        self.encoder.encode_zero_chunk()?;
        self.encoder.flush_buf_async(&mut self.upstream).await?;
        self.upstream.flush().await?;
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.encoder.flush_buf_async(&mut self.upstream).await?;
        self.upstream.flush().await?;
        Ok(())
    }

    pub(crate) async fn write_first(&mut self, payload: &[u8]) -> Result<()> {
        self.encoder
            .write_first_batched(&mut self.upstream, payload)
            .await
    }

    pub(crate) async fn write_packet(&mut self, data: &[u8]) -> Result<()> {
        self.encoder.encode_packet(data)?;
        self.encoder.flush_buf_async(&mut self.upstream).await?;
        self.upstream.flush().await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// unshaped mode: salt + AES-GCM records, no shaping
// ---------------------------------------------------------------------------

pub(crate) struct UnshapedReader {
    upstream: tokio::io::ReadHalf<AnyStream>,
    decoder: RxDecoder,
}

impl UnshapedReader {
    pub(crate) fn new(upstream: tokio::io::ReadHalf<AnyStream>, key: [u8; 16]) -> Self {
        Self {
            upstream,
            decoder: RxDecoder::new_unshaped_ready(key),
        }
    }

    pub(crate) async fn read_record(&mut self) -> Result<Option<Vec<u8>>> {
        self.decoder.read_record_async(&mut self.upstream).await
    }
}

pub(crate) struct UnshapedWriter {
    upstream: tokio::io::WriteHalf<AnyStream>,
    encoder: TxEncoder,
}

impl UnshapedWriter {
    pub(crate) fn new_lazy(upstream: tokio::io::WriteHalf<AnyStream>, psk: Vec<u8>) -> Self {
        Self {
            upstream,
            encoder: TxEncoder::new_unshaped_lazy(psk),
        }
    }

    /// Build over an existing AEAD whose nonce is already advanced (used
    /// after the handshake assembled the first record set in place).
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_aead(upstream: tokio::io::WriteHalf<AnyStream>, aead: V6Aead) -> Self {
        Self {
            upstream,
            encoder: TxEncoder::new_unshaped_with_aead(aead),
        }
    }

    pub(crate) async fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        self.encoder
            .write_bytes_batched(&mut self.upstream, data)
            .await
    }

    pub(crate) async fn write_first(&mut self, payload: &[u8]) -> Result<()> {
        self.encoder
            .write_first_batched(&mut self.upstream, payload)
            .await
    }

    pub(crate) async fn write_zero_chunk(&mut self) -> Result<()> {
        self.encoder.encode_zero_chunk()?;
        self.encoder.flush_buf_async(&mut self.upstream).await?;
        self.upstream.flush().await?;
        Ok(())
    }

    pub(crate) async fn flush(&mut self) -> Result<()> {
        self.encoder.flush_buf_async(&mut self.upstream).await?;
        self.upstream.flush().await?;
        Ok(())
    }

    pub(crate) async fn write_packet(&mut self, data: &[u8]) -> Result<()> {
        self.encoder.encode_packet(data)?;
        self.encoder.flush_buf_async(&mut self.upstream).await?;
        self.upstream.flush().await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// shaped mode: salt block + prefix + padding + mixing
// ---------------------------------------------------------------------------

pub(crate) struct ShapedReader {
    upstream: tokio::io::ReadHalf<AnyStream>,
    decoder: RxDecoder,
}

impl ShapedReader {
    pub(crate) fn new(
        upstream: tokio::io::ReadHalf<AnyStream>,
        psk: &[u8],
        profile: Profile,
    ) -> Self {
        Self {
            upstream,
            decoder: RxDecoder::new_shaped(psk.to_vec(), profile),
        }
    }

    pub(crate) async fn read_record(&mut self) -> Result<Option<Vec<u8>>> {
        self.decoder.read_record_async(&mut self.upstream).await
    }
}

pub(crate) struct ShapedWriter {
    upstream: tokio::io::WriteHalf<AnyStream>,
    encoder: TxEncoder,
}

impl ShapedWriter {
    pub(crate) fn new(
        upstream: tokio::io::WriteHalf<AnyStream>,
        profile: Profile,
        salt: [u8; SALT_LEN],
        key: [u8; 16],
    ) -> Self {
        Self {
            upstream,
            encoder: TxEncoder::new_shaped_with_key(profile, salt, key),
        }
    }

    pub(crate) async fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        self.encoder
            .write_bytes_batched(&mut self.upstream, data)
            .await
    }

    pub(crate) async fn write_first(&mut self, payload: &[u8]) -> Result<()> {
        self.encoder
            .write_first_batched(&mut self.upstream, payload)
            .await
    }

    pub(crate) async fn write_zero_chunk(&mut self) -> Result<()> {
        self.encoder.encode_zero_chunk()?;
        self.encoder.flush_buf_async(&mut self.upstream).await?;
        self.upstream.flush().await?;
        Ok(())
    }

    pub(crate) async fn flush(&mut self) -> Result<()> {
        self.encoder.flush_buf_async(&mut self.upstream).await?;
        self.upstream.flush().await?;
        Ok(())
    }

    pub(crate) async fn write_packet(&mut self, data: &[u8]) -> Result<()> {
        self.encoder.encode_packet(data)?;
        self.encoder.flush_buf_async(&mut self.upstream).await?;
        self.upstream.flush().await?;
        Ok(())
    }
}

#[cfg(feature = "bench-internals")]
pub mod bench {
    use super::*;
    use crate::bench::{MemoryIo, ready};
    use crate::v6::profile::new_profile;
    use std::sync::{Arc, LazyLock};

    const KEY: [u8; 16] = [0x11; 16];
    static PROFILE: LazyLock<Profile> = LazyLock::new(|| new_profile(b"bench-psk"));

    /// Default-mode writer whose salt block is already on the wire, so every
    /// record is a steady-state record.
    fn writer(io: MemoryIo) -> ShapedWriter {
        let (_, write) = tokio::io::split(AnyStream::new(io));
        ShapedWriter {
            upstream: write,
            encoder: TxEncoder::new_shaped_steady(PROFILE.clone(), [0; SALT_LEN], KEY),
        }
    }

    fn write_all(writer: &mut ShapedWriter, payload: &[u8], writes: usize) -> usize {
        for _ in 0..writes {
            ready(writer.write_bytes(payload)).unwrap();
        }
        payload.len() * writes
    }

    /// Writes `payload` `writes` times; the profile splits each write into
    /// records and pads them.
    pub fn encode_records(payload: &[u8], writes: usize) -> usize {
        write_all(&mut writer(MemoryIo::sink()), payload, writes)
    }

    /// The wire `encode_records` produces, as input for `decode_records`.
    pub fn wire_records(payload: &[u8], writes: usize) -> Arc<[u8]> {
        let (io, wire) = MemoryIo::recorder();
        write_all(&mut writer(io), payload, writes);
        Arc::from(wire.lock().unwrap().as_slice())
    }

    /// Reads records from `wire` until EOF into a steady-state caller buffer.
    pub fn decode_records(wire: Arc<[u8]>) -> usize {
        let mut stream = AnyStream::new(MemoryIo::source(wire));
        let mut decoder = RxDecoder::new_shaped_ready(PROFILE.clone(), KEY);
        let mut scratch = [0u8; 32 * 1024];
        let mut total = 0;
        loop {
            match decoder.step_decode().unwrap() {
                DecodeStep::PlainReady => {
                    let mut rb = ReadBuf::new(&mut scratch);
                    total += decoder.copy_plain_into(&mut rb);
                }
                DecodeStep::ZeroChunk => {}
                DecodeStep::NeedMore(min_needed) => {
                    let n = ready(std::future::poll_fn(|cx| {
                        decoder.poll_read_more(&mut stream, cx, min_needed, RX_MAX_READ_CHUNK)
                    }))
                    .unwrap();
                    if n == 0 {
                        assert!(decoder.is_clean_boundary(), "truncated bench wire");
                        break;
                    }
                }
            }
        }
        total
    }

    pub fn mix_padding_payload(
        mode: u32,
        stride: usize,
        block: usize,
        padding: &mut [u8],
        payload_cipher: &mut [u8],
    ) -> u8 {
        Profile::bench_mix(mode, stride, block, padding, payload_cipher);
        padding.first().copied().unwrap_or(0) ^ payload_cipher.first().copied().unwrap_or(0)
    }
}
