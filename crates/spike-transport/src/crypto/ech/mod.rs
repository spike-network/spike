//! Authenticated ECH-only TLS transport. No GREASE or non-ECH retry path.

use crate::AnyStream;
use crate::tls::{MAX_ECH_CONFIG_LIST, cached_ech_config, parse_ech_config_list};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use rustls::internal::msgs::codec::Codec as _;
use rustls::{client::EchStatus, pki_types::ServerName};
use std::{future::Future, sync::Mutex};
use tokio_rustls::TlsConnector;

pub const ALPN: &[u8] = b"snell-ech/1";
const EXPORTER_LABEL: &[u8] = b"EXPORTER-Dler-Snell-Identity-v2";
/// Only authenticated server retry configurations replace the in-memory offer.
pub struct EchClient {
    config: Mutex<Vec<u8>>,
}

impl EchClient {
    pub fn new(encoded: &str) -> Result<Self> {
        ensure!(
            !encoded.is_empty() && encoded.len() <= MAX_ECH_CONFIG_LIST.div_ceil(3) * 4,
            "ECH config size is invalid"
        );
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| anyhow::anyhow!("ECH config is not valid standard Base64"))?;
        parse_ech_config_list(&bytes)?;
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
            .retry(
                !skip_verify,
                |offer| {
                    // Stock rustls mirrors this ALPN in ClientHelloOuter. Keep the
                    // configuration centralized here until an outer-ALPN API is available.
                    let config = cached_ech_config(&offer, ALPN, skip_verify, fingerprint);
                    let raw = dial();
                    let name = name.clone();
                    async move {
                        let config = config.map_err(std::io::Error::other)?;
                        let raw = raw.await.map_err(std::io::Error::other)?;
                        TlsConnector::from(config).connect(name, raw).await
                    }
                },
                |tls| {
                    let connection = tls.get_ref().1;
                    verify_negotiation(
                        connection.ech_status(),
                        connection.protocol_version(),
                        connection.alpn_protocol(),
                    )
                },
            )
            .await?;
        let connection = tls.get_ref().1;
        let exporter = connection
            .export_keying_material([0; 32], EXPORTER_LABEL, None)
            .context("export ECH-TLS identity material")?;
        Ok((AnyStream::new(tls), exporter))
    }

    async fn retry<T, F, Fut, V>(
        &self,
        allow_retry: bool,
        mut handshake: F,
        mut verify: V,
    ) -> Result<T>
    where
        F: FnMut(Vec<u8>) -> Fut,
        Fut: Future<Output = std::io::Result<T>>,
        V: FnMut(&T) -> Result<()>,
    {
        let mut offer = self
            .config
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let mut retried = false;
        for attempt in 0..=1 {
            match handshake(offer.clone()).await {
                Ok(value) => {
                    verify(&value)?;
                    if retried {
                        *self
                            .config
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) = offer;
                    }
                    return Ok(value);
                }
                Err(error) => {
                    if attempt == 0
                        && allow_retry
                        && let Some(retry) = retry_config(&error)
                    {
                        offer = retry;
                        retried = true;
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
    parse_ech_config_list(&bytes).ok()?;
    Some(bytes)
}

#[cfg(test)]
mod tests;
