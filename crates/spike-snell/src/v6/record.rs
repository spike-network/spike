//! Snell v6 record layer: raw / unshaped / shaped readers and writers.
//!
//! A record is: optional salt block (first, default/unshaped modes), a
//! variable-length shaped prefix (default mode only), an authenticated header
//! (7 plain bytes + tag), optional padding, and an authenticated payload.
//! `raw` mode has no encryption; `unshaped` fixes record payloads at 0xffff;
//! `default` shapes sizes per-record from the PSK-derived profile.
use super::crypto::V6Aead;
use super::profile::Profile;
use super::{
    AEAD_TAG_LEN, HEADER_CIPHER_LEN, HEADER_PLAIN_LEN, HEADER_VERSION, MAX_PAYLOAD, SALT_LEN,
    put_header,
};
use anyhow::{Context, Result, bail};
use spike_transport::AnyStream;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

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
            Writer::Raw(w) => {
                w.write_bytes(data).await?;
                w.flush().await
            }
            Writer::Unshaped(w) => {
                w.write_bytes(data).await?;
                w.flush().await
            }
        }
    }
}

async fn read_exact<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    what: &str,
) -> Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader
            .read(&mut buf[filled..])
            .await
            .with_context(|| format!("read {what}"))?;
        if n == 0 {
            bail!("read {what}: unexpected eof");
        }
        filled += n;
    }
    Ok(())
}

/// Read up to `buf.len()` bytes, tolerating a clean EOF before any data
/// (returns 0). Partial reads followed by EOF are an error.
async fn read_header_or_eof<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    what: &str,
) -> Result<usize> {
    let mut filled = 0;
    loop {
        let n = reader
            .read(&mut buf[filled..])
            .await
            .with_context(|| format!("read {what}"))?;
        if n == 0 {
            if filled == 0 {
                return Ok(0);
            }
            bail!("read {what}: truncated");
        }
        filled += n;
        if filled == buf.len() {
            return Ok(filled);
        }
    }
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

// ---------------------------------------------------------------------------
// raw mode: plaintext, 7-byte header
// ---------------------------------------------------------------------------

pub struct RawReader {
    upstream: tokio::io::ReadHalf<AnyStream>,
    header: [u8; HEADER_PLAIN_LEN],
}

impl RawReader {
    pub fn new(upstream: tokio::io::ReadHalf<AnyStream>) -> Self {
        Self {
            upstream,
            header: [0u8; HEADER_PLAIN_LEN],
        }
    }

    pub async fn read_record(&mut self) -> Result<Option<Vec<u8>>> {
        if read_header_or_eof(&mut self.upstream, &mut self.header, "raw header").await? == 0 {
            return Ok(None);
        }
        let (padding_len, payload_len) = parse_header(&self.header)?;
        if padding_len != 0 {
            bail!("snell v6 unexpected padding in raw mode");
        }
        if payload_len == 0 {
            // Zero-chunk record: logical (reuse) EOF, not the TCP stream end.
            return Ok(Some(Vec::new()));
        }
        let mut body = vec![0u8; payload_len];
        read_exact(&mut self.upstream, &mut body, "raw payload").await?;
        Ok(Some(body))
    }
}

pub struct RawWriter {
    upstream: tokio::io::WriteHalf<AnyStream>,
}

impl RawWriter {
    pub fn new(upstream: tokio::io::WriteHalf<AnyStream>) -> Self {
        Self { upstream }
    }

    pub async fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(MAX_PAYLOAD) {
            let mut header = [0u8; HEADER_PLAIN_LEN];
            put_header(&mut header, 0, chunk.len());
            self.upstream.write_all(&header).await?;
            self.upstream.write_all(chunk).await?;
        }
        Ok(())
    }

    pub async fn write_zero_chunk(&mut self) -> Result<()> {
        let mut header = [0u8; HEADER_PLAIN_LEN];
        put_header(&mut header, 0, 0);
        self.upstream.write_all(&header).await?;
        self.upstream.flush().await?;
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.upstream.flush().await?;
        Ok(())
    }

    /// Write raw bytes without record framing (handshake assembly).
    pub(crate) async fn write_all_raw(&mut self, data: &[u8]) -> Result<()> {
        self.upstream.write_all(data).await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// unshaped mode: salt + AES-GCM records, no shaping
// ---------------------------------------------------------------------------

pub(crate) struct UnshapedReader {
    upstream: tokio::io::ReadHalf<AnyStream>,
    aead: V6Aead,
}

impl UnshapedReader {
    pub(crate) fn new(upstream: tokio::io::ReadHalf<AnyStream>, key: [u8; 16]) -> Self {
        Self {
            upstream,
            aead: V6Aead::new(&key),
        }
    }

    pub(crate) async fn read_record(&mut self) -> Result<Option<Vec<u8>>> {
        let mut header_cipher = vec![0u8; HEADER_CIPHER_LEN];
        if read_header_or_eof(&mut self.upstream, &mut header_cipher, "unshaped header").await? == 0
        {
            return Ok(None);
        }
        self.aead.open_in_place(&mut header_cipher, &[])?;
        let (padding_len, payload_len) = parse_header(&header_cipher)?;
        if padding_len != 0 {
            bail!("snell v6 unexpected padding in unshaped mode");
        }
        if payload_len == 0 {
            return Ok(Some(Vec::new()));
        }
        let mut body = vec![0u8; payload_len + AEAD_TAG_LEN];
        read_exact(&mut self.upstream, &mut body, "unshaped payload").await?;
        self.aead.open_in_place(&mut body, &[])?;
        body.truncate(payload_len);
        Ok(Some(body))
    }
}

pub(crate) struct UnshapedWriter {
    upstream: tokio::io::WriteHalf<AnyStream>,
    aead: V6Aead,
}

impl UnshapedWriter {
    /// Build over an existing AEAD whose nonce is already advanced (used
    /// after the handshake assembled the first record set in place).
    pub(crate) fn with_aead(upstream: tokio::io::WriteHalf<AnyStream>, aead: V6Aead) -> Self {
        Self { upstream, aead }
    }

    fn seal_header(&mut self, payload_len: usize) -> Result<[u8; HEADER_CIPHER_LEN]> {
        let mut plain = [0u8; HEADER_PLAIN_LEN];
        put_header(&mut plain, 0, payload_len);
        let mut sealed = plain.to_vec();
        self.aead.seal_in_place(&mut sealed, &[])?;
        Ok(sealed.try_into().unwrap())
    }

    pub(crate) async fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(MAX_PAYLOAD) {
            let header = self.seal_header(chunk.len())?;
            self.upstream.write_all(&header).await?;
            if !chunk.is_empty() {
                let mut body = chunk.to_vec();
                self.aead.seal_in_place(&mut body, &[])?;
                self.upstream.write_all(&body).await?;
            }
        }
        Ok(())
    }

    pub(crate) async fn write_zero_chunk(&mut self) -> Result<()> {
        let header = self.seal_header(0)?;
        self.upstream.write_all(&header).await?;
        self.upstream.flush().await?;
        Ok(())
    }

    pub(crate) async fn flush(&mut self) -> Result<()> {
        self.upstream.flush().await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// shaped mode: salt block + prefix + padding + mixing
// ---------------------------------------------------------------------------

pub(crate) struct ShapedReader {
    upstream: tokio::io::ReadHalf<AnyStream>,
    psk: Vec<u8>,
    profile: Profile,
    aead: Option<V6Aead>,
    seq: u32,
}

impl ShapedReader {
    pub(crate) fn new(
        upstream: tokio::io::ReadHalf<AnyStream>,
        psk: &[u8],
        profile: Profile,
    ) -> Self {
        Self {
            upstream,
            psk: psk.to_vec(),
            profile,
            aead: None,
            seq: 0,
        }
    }

    pub(crate) async fn read_record(&mut self) -> Result<Option<Vec<u8>>> {
        if self.aead.is_none() {
            let mut block = vec![0u8; self.profile.salt_block_len];
            read_exact(&mut self.upstream, &mut block, "salt block").await?;
            let salt = self.profile.extract_salt(&block);
            let key = super::crypto::derive_key(&self.psk, &salt)?;
            self.aead = Some(V6Aead::new(&key));
        }
        let aead = self.aead.as_mut().unwrap();

        let prefix_len = self.profile.record_prefix_len(self.seq);
        let mut head = vec![0u8; prefix_len + HEADER_CIPHER_LEN];
        if read_header_or_eof(&mut self.upstream, &mut head, "shaped header").await? == 0 {
            return Ok(None);
        }
        let (prefix, header_cipher) = head.split_at_mut(prefix_len);
        aead.open_in_place(header_cipher, prefix)?;
        let (padding_len, payload_len) = parse_header(header_cipher)?;
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);

        if payload_len == 0 {
            if padding_len > 0 {
                let mut discard = vec![0u8; padding_len];
                read_exact(&mut self.upstream, &mut discard, "shaped padding").await?;
            }
            return Ok(Some(Vec::new()));
        }

        let mut padding = vec![0u8; padding_len];
        if padding_len > 0 {
            read_exact(&mut self.upstream, &mut padding, "shaped padding").await?;
        }
        let mut body = vec![0u8; payload_len + AEAD_TAG_LEN];
        read_exact(&mut self.upstream, &mut body, "shaped payload").await?;
        self.profile
            .mix_padding_payload(seq, &mut padding, &mut body);
        aead.open_in_place(&mut body, &padding)?;
        body.truncate(payload_len);
        Ok(Some(body))
    }
}

pub(crate) struct ShapedWriter {
    upstream: tokio::io::WriteHalf<AnyStream>,
    profile: Profile,
    aead: V6Aead,
    salt: [u8; SALT_LEN],
    seq: u32,
    salt_sent: bool,
    chunk_size: usize,
    last_write_unix: i64,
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
            profile,
            aead: V6Aead::new(&key),
            salt,
            seq: 0,
            salt_sent: false,
            chunk_size: 0,
            last_write_unix: 0,
        }
    }

    fn payload_limit_for(&mut self) -> usize {
        let now = now_unix();
        if self.last_write_unix == 0
            || now - self.last_write_unix > self.profile.idle_reset_sec as i64
        {
            self.chunk_size = self.profile.chunk_initial;
        }
        if self.chunk_size == 0 {
            self.chunk_size = self.profile.chunk_initial;
        }
        let mut payload_limit = self.profile.chunk_payload_limit(self.seq, self.chunk_size);
        if self.seq == 0 {
            payload_limit = payload_limit.min(self.profile.first_record_cap);
        }
        self.chunk_size = self.profile.next_chunk_size(self.chunk_size);
        self.last_write_unix = now;
        (1).max(payload_limit.min(MAX_PAYLOAD))
    }

    fn make_record(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let prefix_len = self.profile.record_prefix_len(self.seq);
        let (salt_block_len, salt_prefix_len) = if !self.salt_sent {
            (
                self.profile.salt_block_len,
                self.profile.salt_block_len - SALT_LEN,
            )
        } else {
            (0, 0)
        };
        let padding_len = self.profile.padding_len(
            self.seq,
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
        let mut out = Vec::with_capacity(
            salt_block_len + prefix_len + HEADER_CIPHER_LEN + padding_len + payload_cipher_len,
        );

        if salt_block_len > 0 {
            let start = out.len();
            out.resize(start + salt_block_len, 0);
            self.profile.fill_padding(0xffff_ffff, &mut out[start..]);
            self.profile.write_salt_block(&self.salt, &mut out[start..]);
            self.salt_sent = true;
        }
        let prefix_start = out.len();
        out.resize(prefix_start + prefix_len, 0);
        self.profile
            .fill_padding(self.seq, &mut out[prefix_start..]);

        let header_start = out.len();
        out.resize(header_start + HEADER_CIPHER_LEN, 0);
        let mut plain = [0u8; HEADER_PLAIN_LEN];
        put_header(&mut plain, padding_len, payload.len());
        let mut sealed = plain.to_vec();
        self.aead
            .seal_in_place(&mut sealed, &out[prefix_start..prefix_start + prefix_len])?;
        out[header_start..header_start + HEADER_CIPHER_LEN].copy_from_slice(&sealed);

        let padding_start = out.len();
        out.resize(padding_start + padding_len, 0);
        self.profile
            .fill_padding(self.seq, &mut out[padding_start..]);

        if !payload.is_empty() {
            let mut body = payload.to_vec();
            self.aead
                .seal_in_place(&mut body, &out[padding_start..padding_start + padding_len])?;
            let payload_start = out.len();
            out.extend_from_slice(&body);
            let (left, right) = out.split_at_mut(payload_start);
            self.profile.mix_padding_payload(
                self.seq,
                &mut left[padding_start..padding_start + padding_len],
                right,
            );
        }
        self.seq = self.seq.wrapping_add(1);
        Ok(out)
    }

    pub(crate) async fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut offset = 0;
        while offset < data.len() {
            let limit = self.payload_limit_for();
            let end = (offset + limit).min(data.len());
            let record = self.make_record(&data[offset..end])?;
            self.upstream.write_all(&record).await?;
            offset = end;
        }
        Ok(())
    }

    pub(crate) async fn write_zero_chunk(&mut self) -> Result<()> {
        let _ = self.payload_limit_for();
        let record = self.make_record(&[])?;
        self.upstream.write_all(&record).await?;
        self.upstream.flush().await?;
        Ok(())
    }

    pub(crate) async fn flush(&mut self) -> Result<()> {
        self.upstream.flush().await?;
        Ok(())
    }

    pub(crate) async fn write_packet(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > MAX_PAYLOAD {
            bail!("snell v6 packet too large");
        }
        let _ = self.payload_limit_for();
        let record = self.make_record(data)?;
        self.upstream.write_all(&record).await?;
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
            salt_sent: true,
            ..ShapedWriter::new(write, PROFILE.clone(), [0; SALT_LEN], KEY)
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

    /// Reads records from `wire` until EOF.
    pub fn decode_records(wire: Arc<[u8]>) -> usize {
        let (read, _) = tokio::io::split(AnyStream::new(MemoryIo::source(wire)));
        let mut reader = ShapedReader {
            upstream: read,
            psk: Vec::new(),
            profile: PROFILE.clone(),
            aead: Some(V6Aead::new(&KEY)),
            seq: 0,
        };
        let mut total = 0;
        while let Some(record) = ready(reader.read_record()).unwrap() {
            total += record.len();
        }
        total
    }
}
