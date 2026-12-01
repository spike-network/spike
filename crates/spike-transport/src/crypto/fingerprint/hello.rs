//! Frozen uTLS HelloChrome_133 wire parameters (BSD-3-Clause uTLS reference).
//! Dynamic key shares, SNI and random remain those used by the TLS key schedule.
use anyhow::{Context, Result};
use rustls::client::ClientHelloRewriter;
use std::sync::{Arc, atomic::Ordering};

const CIPHERS: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];
const SIGNATURES: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];
#[derive(Debug)]
pub(super) struct Chrome {
    entropy: [u8; 512],
    state: Arc<super::State>,
}
impl Chrome {
    pub fn new(state: Arc<super::State>) -> Result<Self> {
        let mut entropy = [0; 512];
        getrandom::fill(&mut entropy).context("Chrome ClientHello entropy unavailable")?;
        Ok(Self { entropy, state })
    }

    #[cfg(test)]
    pub(super) fn from_entropy_for_test(entropy: [u8; 512], state: Arc<super::State>) -> Self {
        Self { entropy, state }
    }
}
pub(super) fn extensions(raw: &[u8]) -> Option<Vec<(u16, Vec<u8>)>> {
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
fn grease(byte: u8) -> u16 {
    0x0a0a + u16::from(byte & 15) * 0x1010
}
fn list(values: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + values.len() * 2);
    out.extend_from_slice(&((values.len() * 2) as u16).to_be_bytes());
    for value in values {
        out.extend_from_slice(&value.to_be_bytes());
    }
    out
}
impl ClientHelloRewriter for Chrome {
    fn rewrite(&self, raw: &[u8], retry: bool) -> Option<Vec<u8>> {
        self.state.1.store(false, Ordering::Release);
        // Resumption is disabled; never emit a shape with a stale PSK binder.
        let original = extensions(raw)?;
        if original.iter().any(|(id, _)| matches!(id, 41 | 42)) {
            return None;
        }
        let get = |id| {
            original
                .iter()
                .find(|(key, _)| *key == id)
                .map(|(_, data)| data.clone())
        };
        let sni = get(0)?;
        let group = grease(self.entropy[0]);
        let first = grease(self.entropy[1]);
        let mut last = grease(self.entropy[2]);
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
        let version = grease(self.entropy[3]).to_be_bytes();
        let size = [128, 160, 192, 224][usize::from(self.entropy[4] & 3)] + 16;
        let mut ech = vec![0, 0, 1, 0, 1, self.entropy[5], 0, 32];
        ech.extend_from_slice(&self.entropy[6..38]);
        ech.extend_from_slice(&(size as u16).to_be_bytes());
        // This is GREASE, not an encrypted inner ClientHello.
        ech.extend_from_slice(&self.entropy[128..128 + size]);
        let mut exts = vec![
            (0, sni),
            (23, vec![]),
            (0xff01, vec![0]),
            (10, list(&[group, 0x11ec, 29, 23, 24])),
            (11, vec![1, 0]),
            (35, vec![]),
            (16, get(16)?),
            (5, vec![1, 0, 0, 0, 0]),
            (13, list(SIGNATURES)),
            (18, vec![]),
            (51, key_share),
            (45, vec![1, 1]),
            (43, vec![6, version[0], version[1], 3, 4, 3, 3]),
            (27, vec![2, 0, 2]),
            (17613, vec![0, 3, 2, b'h', b'2']),
            (0xfe0d, ech),
        ];
        // A fresh, stable-per-connection permutation; HRR keeps its ordering.
        let mut entropy = self.entropy[64..128].iter();
        for i in (1..exts.len()).rev() {
            let bound = i + 1;
            let ceiling = 256 - 256 % bound;
            let index = loop {
                let byte = usize::from(*entropy.next()?);
                if byte < ceiling {
                    break byte % bound;
                }
            };
            exts.swap(i, index);
        }
        if let Some(cookie) = get(44) {
            exts.push((44, cookie));
        }
        exts.insert(0, (first, vec![]));
        exts.push((last, vec![0]));
        let mut body = raw.get(4..39 + usize::from(raw[38]))?.to_vec();
        let mut ciphers = vec![grease(self.entropy[38])];
        ciphers.extend_from_slice(CIPHERS);
        body.extend_from_slice(&list(&ciphers));
        body.extend_from_slice(&[1, 0]);
        let mut encoded = Vec::new();
        for (id, data) in exts {
            encoded.extend_from_slice(&id.to_be_bytes());
            encoded.extend_from_slice(&(data.len() as u16).to_be_bytes());
            encoded.extend_from_slice(&data);
        }
        body.extend_from_slice(&(encoded.len() as u16).to_be_bytes());
        body.extend_from_slice(&encoded);
        let mut message = vec![
            1,
            ((body.len() >> 16) & 255) as u8,
            ((body.len() >> 8) & 255) as u8,
            (body.len() & 255) as u8,
        ];
        message.extend_from_slice(&body);
        self.state.1.store(true, Ordering::Release);
        Some(message)
    }
}
