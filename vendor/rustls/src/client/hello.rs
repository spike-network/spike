//! Local, opt-in ClientHello customization. Certificate entries accept only
//! the extra extensions a custom hello offered (see tls13.rs).
use alloc::vec::Vec;

use super::client_conn::{ClientHelloRewriter, ClientHelloSessionIdHook};
use crate::enums::{CipherSuite, HandshakeType};
use crate::error::Error;
use crate::msgs::codec::{Codec, Reader, u24};
use crate::msgs::enums::ExtensionType;
use crate::msgs::handshake::{ClientHelloPayload, SessionId};

pub(super) struct CustomHello {
    pub(super) encoded: Vec<u8>,
    pub(super) session_id: SessionId,
    pub(super) cipher_suites: Vec<CipherSuite>,
    pub(super) extensions: Vec<ExtensionType>,
}

fn invalid() -> Error {
    Error::General("ClientHello customization rejected".into())
}

fn parse(raw: &[u8]) -> Result<(ClientHelloPayload, Vec<ExtensionType>), Error> {
    if raw.len() > usize::from(u16::MAX) {
        return Err(invalid());
    }
    let mut input = Reader::init(raw);
    if HandshakeType::read(&mut input)? != HandshakeType::ClientHello {
        return Err(invalid());
    }
    let len = u24::read(&mut input)?.0 as usize;
    let mut body = input.sub(len)?;
    input.expect_empty("custom ClientHello")?;
    let hello = ClientHelloPayload::read(&mut body)?;

    // The upstream decoder validates known extension bodies. Retain unknown
    // extension types as well, so replies are checked against the actual wire.
    let offset = 4
        + 2
        + 32
        + 1
        + hello.session_id.as_ref().len()
        + 2
        + 2 * hello.cipher_suites.len()
        + 1
        + hello.compression_methods.len();
    let mut input = Reader::init(raw.get(offset..).ok_or_else(invalid)?);
    let len = usize::from(u16::read(&mut input)?);
    let mut body = input.sub(len)?;
    input.expect_empty("custom ClientHello extensions")?;
    let mut extensions = Vec::new();
    while body.any_left() {
        let kind = ExtensionType::read(&mut body)?;
        let len = usize::from(u16::read(&mut body)?);
        body.sub(len)?;
        if extensions.contains(&kind) {
            return Err(invalid());
        }
        extensions.push(kind);
    }
    Ok((hello, extensions))
}

pub(super) fn customize(
    original: &[u8],
    rewriter: Option<&dyn ClientHelloRewriter>,
    authenticator: Option<&dyn ClientHelloSessionIdHook>,
    key_share_public: Option<&[u8]>,
    retry: bool,
) -> Result<CustomHello, Error> {
    let (before, _) = parse(original)?;
    let mut encoded = match rewriter {
        Some(hook) => hook
            .rewrite(original, retry)
            .ok_or_else(invalid)?,
        None => original.to_vec(),
    };
    let (mut after, extensions) = parse(&encoded)?;
    if before.client_version != after.client_version
        || before.random.0 != after.random.0
        || before.session_id != after.session_id
        || before.compression_methods != after.compression_methods
        || before
            .server_name
            .as_ref()
            .map(Codec::get_encoding)
            != after
                .server_name
                .as_ref()
                .map(Codec::get_encoding)
        || before
            .protocols
            .as_ref()
            .map(Codec::get_encoding)
            != after
                .protocols
                .as_ref()
                .map(Codec::get_encoding)
        || after.preshared_key_offer.is_some()
        || after.early_data_request.is_some()
        || after.has_keyshare_extension_with_duplicates()
    {
        return Err(invalid());
    }
    let original_shares = before
        .key_shares
        .as_deref()
        .unwrap_or_default();
    let shares = after
        .key_shares
        .as_deref()
        .unwrap_or_default();
    for share in original_shares {
        if !shares
            .iter()
            .any(|s| s.group == share.group && s.payload.0 == share.payload.0)
        {
            return Err(invalid());
        }
    }
    for share in shares {
        let id = u16::from(share.group);
        let grease = id & 0x0f0f == 0x0a0a && id >> 8 == id & 255;
        if !grease
            && !original_shares
                .iter()
                .any(|s| s.group == share.group)
        {
            return Err(invalid());
        }
    }
    if let Some(hook) = authenticator.filter(|_| !retry) {
        if after.session_id.as_ref().len() != 32 {
            return Err(invalid());
        }
        encoded
            .get_mut(39..71)
            .ok_or_else(invalid)?
            .fill(0);
        let chosen = hook
            .session_id(&after.random.0, key_share_public, &encoded)
            .ok_or_else(invalid)?;
        encoded[39..71].copy_from_slice(&chosen);
        let mut sid = Vec::with_capacity(33);
        sid.push(32);
        sid.extend_from_slice(&chosen);
        after.session_id = SessionId::read_bytes(&sid)?;
    }
    Ok(CustomHello {
        encoded,
        session_id: after.session_id,
        cipher_suites: after.cipher_suites,
        extensions,
    })
}
