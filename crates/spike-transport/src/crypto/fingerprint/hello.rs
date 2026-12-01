//! Frozen ClientHello templates. Random, session id, SNI, ALPN, cookie and
//! key shares stay those used by the TLS key schedule; the template supplies
//! everything else. Templates do not track browser releases.
use super::ClientFingerprint;
use anyhow::{Context, Result};
use ring::hkdf;
use rustls::client::ClientHelloRewriter;

struct Template {
    ciphers: &'static [u16],
    groups: &'static [u16],
    signatures: &'static [u16],
    compression: u8,
    chromium: bool,
}

const APPLE_26: Template = Template {
    ciphers: &[
        0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009,
        0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
    ],
    groups: &[0x11ec, 29, 23, 24, 25],
    // The repeated rsa_pss_rsae_sha384 is part of the captured wire format.
    signatures: &[
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
    ],
    compression: 1,
    chromium: false,
};
/// Fixed extension order; the cookie appears only after HelloRetryRequest.
const APPLE_26_ORDER: &[u16] = &[0, 23, 0xff01, 10, 11, 16, 5, 13, 18, 51, 45, 43, 44, 27];

const CHROMIUM_155: Template = Template {
    ciphers: &[
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ],
    groups: &[0x11ec, 29, 23, 24],
    signatures: &[
        0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ],
    compression: 2,
    chromium: true,
};
/// The extension table that Chromium permutes once per connection. The
/// permutation covers every entry; absent extensions are then skipped.
const CHROMIUM_TABLE: &[u16] = &[
    0, 0xfe0d, 23, 0xff01, 10, 11, 35, 16, 5, 13, 0x3374, 18, 0x7550, 14, 51, 45, 42, 43, 44, 57,
    0xffa5, 27, 34, 0x44cd, 0x4469, 47, 0x8a3b, 0xca34,
];
const ALPS: u16 = 0x44cd;
const TRUST_ANCHORS: u16 = 0xca34;
/// Trust anchor IDs (relative OIDs), grouped by their common prefix.
pub(super) const TRUST_ANCHOR_IDS: &[(&[u8], &[u8])] = &[
    (&[0x82, 0xdf, 0x13, 0x02], &[1, 6, 13, 14, 15, 18, 19, 20]),
    (
        &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01],
        &[7, 8, 9, 10, 11, 12, 13, 18, 19],
    ),
    (&[0xd6, 0x79, 0x09], &[1, 4, 5, 6, 7, 8, 10, 11, 12, 13, 15]),
];

/// Per-connection choices are derived from the ClientHello random, so a
/// cached configuration still varies per connection while HelloRetryRequest
/// repeats the first hello's GREASE, ECH GREASE and extension order.
pub(super) struct Hello {
    fingerprint: ClientFingerprint,
    key: [u8; 32],
}

impl std::fmt::Debug for Hello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hello")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl Hello {
    pub(super) fn new(fingerprint: ClientFingerprint) -> Result<Self> {
        let mut key = [0; 32];
        getrandom::fill(&mut key).context("TLS client fingerprint entropy unavailable")?;
        Ok(Self { fingerprint, key })
    }

    fn entropy(&self, random: &[u8]) -> Option<[u8; 512]> {
        struct Len;
        impl hkdf::KeyType for Len {
            fn len(&self) -> usize {
                512
            }
        }
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &self.key).extract(random);
        let mut out = [0; 512];
        prk.expand(&[b"spike client fingerprint"], Len)
            .ok()?
            .fill(&mut out)
            .ok()?;
        Some(out)
    }
}

impl ClientHelloRewriter for Hello {
    fn rewrite(&self, raw: &[u8], retry: bool) -> Option<Vec<u8>> {
        let entropy = self.entropy(raw.get(6..38)?)?;
        rewrite(self.fingerprint, raw, retry, &entropy)
    }
}

pub(crate) fn extensions(raw: &[u8]) -> Option<Vec<(u16, Vec<u8>)>> {
    if raw.first() != Some(&1) || raw.len() < 39 {
        return None;
    }
    let mut pos = 39 + usize::from(raw[38]);
    let suites = u16::from_be_bytes(raw.get(pos..pos + 2)?.try_into().ok()?) as usize;
    pos += 2 + suites;
    pos += 1 + usize::from(*raw.get(pos)?);
    let size = u16::from_be_bytes(raw.get(pos..pos + 2)?.try_into().ok()?) as usize;
    pos += 2;
    if pos + size != raw.len() {
        return None;
    }
    let mut result = Vec::new();
    while pos < raw.len() {
        let id = u16::from_be_bytes(raw.get(pos..pos + 2)?.try_into().ok()?);
        let len = u16::from_be_bytes(raw.get(pos + 2..pos + 4)?.try_into().ok()?) as usize;
        pos += 4;
        result.push((id, raw.get(pos..pos + len)?.to_vec()));
        pos += len;
    }
    Some(result)
}

pub(super) fn grease(byte: u8) -> u16 {
    0x0a0a + u16::from(byte & 15) * 0x1010
}

fn list(grease: Option<u16>, values: &[u16]) -> Vec<u8> {
    let count = values.len() + usize::from(grease.is_some());
    let mut out = Vec::with_capacity(2 + count * 2);
    out.extend_from_slice(&((count * 2) as u16).to_be_bytes());
    for value in grease.iter().chain(values) {
        out.extend_from_slice(&value.to_be_bytes());
    }
    out
}

fn offers_h2(alpn: &[u8]) -> bool {
    let mut protocols = alpn.get(2..).unwrap_or_default();
    while let Some((&len, rest)) = protocols.split_first() {
        let Some((protocol, rest)) = rest.split_at_checked(usize::from(len)) else {
            return false;
        };
        if protocol == b"h2" {
            return true;
        }
        protocols = rest;
    }
    false
}

/// A GREASE ECH outer extension, not an encrypted inner ClientHello.
fn ech_grease(entropy: &[u8; 512]) -> Vec<u8> {
    let size = [128, 160, 192, 224][usize::from(entropy[4] & 3)] + 16;
    let mut ech = vec![0, 0, 1, 0, 1, entropy[5], 0, 32];
    ech.extend_from_slice(&entropy[6..38]);
    ech.extend_from_slice(&(size as u16).to_be_bytes());
    ech.extend_from_slice(&entropy[128..128 + size]);
    ech
}

fn trust_anchors() -> Vec<u8> {
    let mut ids = Vec::new();
    for (prefix, suffixes) in TRUST_ANCHOR_IDS {
        for suffix in *suffixes {
            ids.push((prefix.len() + 1) as u8);
            ids.extend_from_slice(prefix);
            ids.push(*suffix);
        }
    }
    let mut out = (ids.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&ids);
    out
}

/// Fisher-Yates over the whole table, with rejection sampling.
fn permuted(table: &[u16], entropy: &[u8]) -> Option<Vec<u16>> {
    let mut order = table.to_vec();
    let mut bytes = entropy.iter();
    for i in (1..order.len()).rev() {
        let bound = i + 1;
        let ceiling = 256 - 256 % bound;
        let index = loop {
            let byte = usize::from(*bytes.next()?);
            if byte < ceiling {
                break byte % bound;
            }
        };
        order.swap(i, index);
    }
    Some(order)
}

/// Entropy layout: 0 group GREASE, 1 and 2 extension GREASE, 3 version
/// GREASE, 4..38 ECH GREASE header, 38 cipher GREASE, 64..128 extension
/// order, 128..368 ECH GREASE payload.
pub(super) fn rewrite(
    fingerprint: ClientFingerprint,
    raw: &[u8],
    retry: bool,
    entropy: &[u8; 512],
) -> Option<Vec<u8>> {
    let template = match fingerprint {
        ClientFingerprint::None => return None,
        ClientFingerprint::Apple26 => &APPLE_26,
        ClientFingerprint::Chromium155 => &CHROMIUM_155,
    };
    let original = extensions(raw)?;
    // Resumption is disabled; never emit a shape with a stale PSK binder.
    if original.iter().any(|(id, _)| matches!(id, 41 | 42)) {
        return None;
    }
    let get = |id| {
        original
            .iter()
            .find(|(key, _)| *key == id)
            .map(|(_, data)| data.clone())
    };
    let group = grease(entropy[0]);
    let first = grease(entropy[1]);
    let mut last = grease(entropy[2]);
    if last == first {
        last ^= 0x1010;
    }
    let mut shares = Vec::new();
    if !retry {
        shares.extend_from_slice(&group.to_be_bytes());
        shares.extend_from_slice(&[0, 1, 0]);
    }
    shares.extend_from_slice(get(51)?.get(2..)?);
    let mut key_share = (shares.len() as u16).to_be_bytes().to_vec();
    key_share.extend_from_slice(&shares);
    let version = grease(entropy[3]).to_be_bytes();
    let alpn = get(16);

    let mut exts = vec![
        (23, vec![]),
        (0xff01, vec![0]),
        (10, list(Some(group), template.groups)),
        (11, vec![1, 0]),
        (5, vec![1, 0, 0, 0, 0]),
        (13, list(None, template.signatures)),
        (18, vec![]),
        (51, key_share),
        (45, vec![1, 1]),
        (43, vec![6, version[0], version[1], 3, 4, 3, 3]),
        (27, vec![2, 0, template.compression]),
    ];
    // SNI, ALPN and the retry cookie are copied verbatim, or stay absent.
    for id in [0, 44] {
        if let Some(data) = get(id) {
            exts.push((id, data));
        }
    }
    let order = if template.chromium {
        exts.push((35, vec![]));
        exts.push((0xfe0d, ech_grease(entropy)));
        exts.push((TRUST_ANCHORS, trust_anchors()));
        if alpn.as_deref().is_some_and(offers_h2) {
            exts.push((ALPS, vec![0, 3, 2, b'h', b'2']));
        }
        permuted(CHROMIUM_TABLE, &entropy[64..128])?
    } else {
        APPLE_26_ORDER.to_vec()
    };
    if let Some(alpn) = alpn {
        exts.push((16, alpn));
    }

    let mut encoded = Vec::new();
    let mut append = |id: u16, data: &[u8]| {
        encoded.extend_from_slice(&id.to_be_bytes());
        encoded.extend_from_slice(&(data.len() as u16).to_be_bytes());
        encoded.extend_from_slice(data);
    };
    append(first, &[]);
    for id in order {
        if let Some(index) = exts.iter().position(|(key, _)| *key == id) {
            let (_, data) = exts.swap_remove(index);
            append(id, &data);
        }
    }
    append(last, &[0]);
    // Every template extension must have a place in the order.
    if !exts.is_empty() {
        return None;
    }

    let mut body = raw.get(4..39 + usize::from(raw[38]))?.to_vec();
    body.extend_from_slice(&list(Some(grease(entropy[38])), template.ciphers));
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(encoded.len() as u16).to_be_bytes());
    body.extend_from_slice(&encoded);
    let mut message = vec![1];
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend_from_slice(&body);
    Some(message)
}
