//! Snell v6 client (reference: sing-box `sing-snell/snellv6`, protocol
//! reverse-engineered by Surge; not open-sourced, but the sing-box port is
//! GPL and serves as the wire-format reference).
//!
//! v6 derives a deployment-specific protocol profile from the PSK (splitmix64
//! PRFs over BLAKE2b namespaces) and encrypts with AES-128-GCM keys derived
//! via Argon2id. Three transport modes share the profile:
//!
//! - `default`: traffic shaping (salt blocks, padding, payload mixing)
//! - `unshaped`: encryption without shaping, fixed 0xffff records
//! - `unsafe-raw`: no encryption, no shaping (debug/secure-tunnel only)

pub(crate) mod client;
pub(crate) mod crypto;
pub(crate) mod profile;
pub(crate) mod record;

pub(crate) const HEADER_VERSION: u8 = 0x04;
/// Plain header: version(1) + reserved(2) + padding_len(2) + payload_len(2).
pub(crate) const HEADER_PLAIN_LEN: usize = 7;
pub(crate) const AEAD_TAG_LEN: usize = 16;
pub(crate) const HEADER_CIPHER_LEN: usize = HEADER_PLAIN_LEN + AEAD_TAG_LEN;
pub(crate) const SALT_LEN: usize = 16;
pub(crate) const NONCE_LEN: usize = 12;
pub(crate) const MAX_PAYLOAD: usize = 0xffff;

pub(crate) const REQUEST_VERSION: u8 = 0x01;
pub(crate) const CMD_CONNECT_V2: u8 = 0x05;
#[allow(dead_code)] // wired with UDP relay
pub(crate) const CMD_UDP: u8 = 0x06;

pub(crate) const REPLY_TUNNEL: u8 = 0x00;
pub(crate) const REPLY_PONG: u8 = 0x01;
pub(crate) const REPLY_ERROR: u8 = 0x02;

#[allow(dead_code)] // wired with UDP relay
pub(crate) const UDP_CMD_FORWARD: u8 = 0x01;
#[allow(dead_code)] // wired with UDP relay
pub(crate) const ADDR_TYPE_IPV4: u8 = 0x04;
#[allow(dead_code)] // wired with UDP relay
pub(crate) const ADDR_TYPE_IPV6: u8 = 0x06;

/// Transport mode (`mode=`), v6 only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Default,
    Unshaped,
    UnsafeRaw,
}

impl Mode {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "" | "default" => Some(Self::Default),
            "unshaped" => Some(Self::Unshaped),
            "unsafe-raw" => Some(Self::UnsafeRaw),
            _ => None,
        }
    }

    #[allow(dead_code)] // diagnostics
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Unshaped => "unshaped",
            Self::UnsafeRaw => "unsafe-raw",
        }
    }
}

/// Put the 7-byte plain header (big-endian lengths).
pub(crate) fn put_header(header: &mut [u8], padding_len: usize, payload_len: usize) {
    header[0] = HEADER_VERSION;
    header[1] = 0;
    header[2] = 0;
    header[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
    header[5..7].copy_from_slice(&(payload_len as u16).to_be_bytes());
}
