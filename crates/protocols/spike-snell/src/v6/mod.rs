//! Snell v6 framing and connection clients.

mod client;
mod crypto;
mod profile;
mod record;

pub use client::{SnellV6Client, V6Conn, V6UdpConn, build_tcp_reader, parse_reply, reply_io_error};
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub use record::bench;
pub use record::{RecordReader, RecordWriter};

pub(crate) const HEADER_VERSION: u8 = 0x04;
pub(crate) const HEADER_PLAIN_LEN: usize = 7;
pub(crate) const AEAD_TAG_LEN: usize = 16;
pub(crate) const HEADER_CIPHER_LEN: usize = HEADER_PLAIN_LEN + AEAD_TAG_LEN;
pub(crate) const SALT_LEN: usize = 16;
pub(crate) const NONCE_LEN: usize = 12;
pub(crate) const MAX_PAYLOAD: usize = 0xffff;

pub(crate) const REQUEST_VERSION: u8 = 0x01;
pub(crate) const CMD_CONNECT_V2: u8 = 0x05;
pub(crate) const CMD_UDP: u8 = 0x06;

pub(crate) const REPLY_TUNNEL: u8 = 0x00;
pub(crate) const REPLY_PONG: u8 = 0x01;
pub(crate) const REPLY_ERROR: u8 = 0x02;

pub(crate) const UDP_CMD_FORWARD: u8 = 0x01;
pub(crate) const ADDR_TYPE_IPV4: u8 = 0x04;
pub(crate) const ADDR_TYPE_IPV6: u8 = 0x06;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Mode {
    Default,
    Unshaped,
    UnsafeRaw,
}

impl Mode {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "" | "default" => Some(Self::Default),
            "unshaped" => Some(Self::Unshaped),
            "unsafe-raw" => Some(Self::UnsafeRaw),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Unshaped => "unshaped",
            Self::UnsafeRaw => "unsafe-raw",
        }
    }
}

pub(crate) fn put_header(header: &mut [u8], padding_len: usize, payload_len: usize) {
    header[0] = HEADER_VERSION;
    header[1] = 0;
    header[2] = 0;
    header[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
    header[5..7].copy_from_slice(&(payload_len as u16).to_be_bytes());
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use super::client::random_salt;
    use super::crypto::{V6Aead, derive_key};
    use super::profile::new_profile;
    use super::record::{
        Reader, ShapedReader, ShapedWriter, UnshapedReader, UnshapedWriter, Writer,
    };
    use super::{Mode, SALT_LEN};
    use anyhow::{Result, bail};
    use spike_transport::AnyStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pub use super::record::{RawReader, RawWriter};
    pub const REQUEST_VERSION: u8 = super::REQUEST_VERSION;
    pub const CMD_CONNECT_V2: u8 = super::CMD_CONNECT_V2;
    pub const REPLY_TUNNEL: u8 = super::REPLY_TUNNEL;

    /// Serve a reuse-capable v6 session for core's reuse tests.
    pub async fn serve_reuse_session(
        stream: AnyStream,
        psk: &[u8],
        mode: Mode,
        max_connections: u32,
    ) -> Result<u32> {
        let profile = (mode == Mode::Default).then(|| new_profile(psk));
        let (read, write) = tokio::io::split(stream);
        let mut reader = match mode {
            Mode::UnsafeRaw => Reader::Raw(RawReader::new(read)),
            Mode::Unshaped => {
                let mut read = read;
                let mut salt = [0u8; SALT_LEN];
                read.read_exact(&mut salt).await?;
                let key = derive_key(psk, &salt)?;
                Reader::Unshaped(UnshapedReader::new(read, key))
            }
            Mode::Default => Reader::Shaped(ShapedReader::new(read, psk, profile.unwrap())),
        };
        let mut writer = match mode {
            Mode::UnsafeRaw => Writer::Raw(RawWriter::new(write)),
            Mode::Unshaped => {
                let salt = random_salt();
                let key = derive_key(psk, &salt)?;
                let mut write = write;
                write.write_all(&salt).await?;
                Writer::Unshaped(UnshapedWriter::with_aead(write, V6Aead::new(&key)))
            }
            Mode::Default => {
                let salt = random_salt();
                let key = derive_key(psk, &salt)?;
                Writer::Shaped(ShapedWriter::new(write, new_profile(psk), salt, key))
            }
        };
        let mut connections = 0u32;
        loop {
            if connections >= max_connections {
                return Ok(connections);
            }
            let request = match reader.read_record().await? {
                Some(record) if !record.is_empty() => record,
                _ => break,
            };
            assert_eq!(request[0], REQUEST_VERSION);
            assert_eq!(request[1], CMD_CONNECT_V2);
            connections += 1;
            writer.write_bytes(&[REPLY_TUNNEL]).await?;
            loop {
                match reader.read_record().await? {
                    Some(record) if record.is_empty() => break,
                    Some(record) => writer.write_bytes(&record).await?,
                    None => return Ok(connections),
                }
            }
            writer.write_zero_chunk().await?;
        }
        Ok(connections)
    }

    /// Read one request followed by application records until the client
    /// emits its zero chunk.
    pub async fn collect_backpressured_write(
        stream: AnyStream,
        psk: &[u8],
        mode: Mode,
    ) -> Result<Vec<u8>> {
        let profile = (mode == Mode::Default).then(|| new_profile(psk));
        let (read, _write) = tokio::io::split(stream);
        let mut reader = match mode {
            Mode::UnsafeRaw => Reader::Raw(RawReader::new(read)),
            Mode::Unshaped => {
                let mut read = read;
                let mut salt = [0u8; SALT_LEN];
                read.read_exact(&mut salt).await?;
                let key = derive_key(psk, &salt)?;
                Reader::Unshaped(UnshapedReader::new(read, key))
            }
            Mode::Default => Reader::Shaped(ShapedReader::new(read, psk, profile.unwrap())),
        };
        let request = reader
            .read_record()
            .await?
            .ok_or_else(|| anyhow::anyhow!("request eof"))?;
        assert_eq!(request[0], REQUEST_VERSION);
        assert_eq!(request[1], CMD_CONNECT_V2);

        let mut data = Vec::new();
        loop {
            match reader.read_record().await? {
                Some(record) if record.is_empty() => return Ok(data),
                Some(record) => data.extend_from_slice(&record),
                None => bail!("data eof before zero chunk"),
            }
        }
    }
}
