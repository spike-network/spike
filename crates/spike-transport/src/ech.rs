//! Authenticated ECH-only TLS transport. No GREASE or non-ECH retry path.

use crate::{AnyStream, hpke::SUITES, tls::cached_ech_config};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use rustls::internal::msgs::codec::Codec as _;
use rustls::{
    client::{EchConfig, EchStatus},
    pki_types::{EchConfigListBytes, ServerName},
};
use std::{future::Future, sync::Mutex};
use tokio_rustls::TlsConnector;

pub const ALPN: &[u8] = b"snell-ech/1";
const EXPORTER_LABEL: &[u8] = b"EXPORTER-Dler-Snell-Identity-v2";
const MAX_CONFIG: usize = 65536;

pub(crate) fn parse(bytes: &[u8]) -> Result<EchConfig> {
    ensure!(
        (4..=MAX_CONFIG).contains(&bytes.len()),
        "ECH config list size is invalid"
    );
    ensure!(
        usize::from(u16::from_be_bytes([bytes[0], bytes[1]])) == bytes.len() - 2,
        "ECH config list length does not match"
    );
    EchConfig::new(EchConfigListBytes::from(bytes), SUITES)
        .map_err(|_| anyhow::anyhow!("ECH config list is unsupported"))
}

/// Only authenticated server retry configurations replace the in-memory offer.
pub struct EchClient {
    config: Mutex<Vec<u8>>,
}

impl EchClient {
    pub fn new(encoded: &str) -> Result<Self> {
        ensure!(
            !encoded.is_empty() && encoded.len() <= MAX_CONFIG.div_ceil(3) * 4,
            "ECH config size is invalid"
        );
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| anyhow::anyhow!("ECH config is not valid standard Base64"))?;
        parse(&bytes)?;
        Ok(Self {
            config: Mutex::new(bytes),
        })
    }

    pub async fn connect<F, Fut>(
        &self,
        name: &str,
        skip_verify: bool,
        fingerprint: Option<[u8; 32]>,
        mut dial: F,
    ) -> Result<(AnyStream, [u8; 32])>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<AnyStream>>,
    {
        let name =
            ServerName::try_from(name.to_owned()).context("invalid ECH inner server name")?;
        let tls = self
            .retry(|offer| {
                // Stock rustls mirrors this ALPN in ClientHelloOuter. Keep the
                // configuration centralized here until an outer-ALPN API is available.
                let config = cached_ech_config(&offer, skip_verify, fingerprint);
                let raw = dial();
                let name = name.clone();
                async move {
                    let config = config.map_err(std::io::Error::other)?;
                    let raw = raw.await.map_err(std::io::Error::other)?;
                    TlsConnector::from(config).connect(name, raw).await
                }
            })
            .await?;
        let connection = tls.get_ref().1;
        verify_negotiation(
            connection.ech_status(),
            connection.protocol_version(),
            connection.alpn_protocol(),
        )?;
        let exporter = connection
            .export_keying_material([0; 32], EXPORTER_LABEL, None)
            .context("export ECH-TLS identity material")?;
        Ok((AnyStream::new(tls), exporter))
    }

    async fn retry<T, F, Fut>(&self, mut handshake: F) -> Result<T>
    where
        F: FnMut(Vec<u8>) -> Fut,
        Fut: Future<Output = std::io::Result<T>>,
    {
        let mut offer = self.config.lock().unwrap().clone();
        for attempt in 0..=1 {
            match handshake(offer.clone()).await {
                Ok(value) => return Ok(value),
                Err(error) => {
                    if attempt == 0
                        && let Some(retry) = retry_config(&error)
                    {
                        offer = retry;
                        *self.config.lock().unwrap() = offer.clone();
                        continue;
                    }
                    return Err(error).context("ECH-TLS handshake failed");
                }
            }
        }
        bail!("ECH-TLS retry exhausted")
    }
}

fn verify_negotiation(
    status: EchStatus,
    version: Option<rustls::ProtocolVersion>,
    alpn: Option<&[u8]>,
) -> Result<()> {
    ensure!(
        status == EchStatus::Accepted,
        "TLS server did not accept ECH"
    );
    ensure!(
        version == Some(rustls::ProtocolVersion::TLSv1_3),
        "ECH transport did not negotiate TLS 1.3"
    );
    ensure!(
        alpn == Some(ALPN),
        "ECH transport negotiated an unexpected ALPN"
    );
    Ok(())
}

fn retry_config(error: &std::io::Error) -> Option<Vec<u8>> {
    let rustls::Error::PeerIncompatible(
        rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(Some(configs)),
    ) = error.get_ref()?.downcast_ref::<rustls::Error>()?
    else {
        return None;
    };
    let bytes = configs.get_encoding();
    parse(&bytes).ok()?;
    Some(bytes)
}

#[cfg(test)]
mod tests;
