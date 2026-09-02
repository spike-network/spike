//! GEOIP lookup for rule matching.
//!
//! Uses MaxMind MMDB when available (`geoip-maxmind-url` download or
//! `$SPIKE_GEOIP_DB` / cache path). Falls back to a small built-in CN
//! private/special range set for offline unit tests (not full CN coverage).

use anyhow::{Context, Result};
use maxminddb::geoip2;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{info, warn};

/// GeoIP database handle.
pub struct GeoDb {
    reader: Option<maxminddb::Reader<Vec<u8>>>,
}

impl GeoDb {
    /// Empty DB (only built-in private/test helpers).
    pub fn empty() -> Arc<Self> {
        Arc::new(Self { reader: None })
    }

    pub fn loaded(&self) -> bool {
        self.reader.is_some()
    }

    /// Load from path if present.
    pub fn open(path: &Path) -> Result<Arc<Self>> {
        let data = std::fs::read(path).with_context(|| format!("read geoip {}", path.display()))?;
        let reader = maxminddb::Reader::from_source(data)
            .with_context(|| format!("parse geoip {}", path.display()))?;
        info!(path = %path.display(), "geoip database loaded");
        Ok(Arc::new(Self {
            reader: Some(reader),
        }))
    }

    /// ISO country code uppercase, e.g. `CN`, `US`.
    pub fn country_code(&self, ip: IpAddr) -> Option<String> {
        if let Some(ref reader) = self.reader
            && let Ok(result) = reader.lookup(ip)
            && let Ok(Some(country)) = result.decode::<geoip2::Country>()
            && let Some(c) = country.country.iso_code
        {
            return Some(c.to_ascii_uppercase());
        }
        // Built-in: private/loopback → no country (match neither CN nor foreign)
        if is_privateish(ip) {
            return None;
        }
        None
    }

    /// Autonomous System organization for `$utils.ipaso`.
    #[cfg_attr(not(feature = "scripting"), allow(dead_code))]
    pub fn aso(&self, ip: IpAddr) -> Option<String> {
        let reader = self.reader.as_ref()?;
        if let Ok(result) = reader.lookup(ip)
            && let Ok(Some(asn)) = result.decode::<geoip2::Asn>()
        {
            return asn.autonomous_system_organization.map(ToOwned::to_owned);
        }
        None
    }

    /// Autonomous System Number for `IP-ASN` rules (needs ASN-capable MMDB).
    pub fn asn(&self, ip: IpAddr) -> Option<u32> {
        let reader = self.reader.as_ref()?;
        // GeoLite2-ASN or Country DB may not have ASN; try Asn type.
        if let Ok(result) = reader.lookup(ip)
            && let Ok(Some(asn)) = result.decode::<geoip2::Asn>()
        {
            return asn.autonomous_system_number;
        }
        None
    }
}

fn is_privateish(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified()
        }
        IpAddr::V6(v) => v.is_loopback() || v.is_unspecified(),
    }
}

/// Resolve the GeoIP database path from its file override or the configured cache root.
pub fn db_path(cache_root: &Path) -> PathBuf {
    if let Ok(p) = std::env::var("SPIKE_GEOIP_DB") {
        let path = PathBuf::from(p);
        if path.is_absolute() {
            return path;
        }
        warn!("ignoring relative SPIKE_GEOIP_DB; file override must be absolute");
    }
    cache_root.join("GeoLite2-Country.mmdb")
}

/// Load geoip: env path → cache path → optional download from URL.
pub async fn load_geoip(
    maxmind_url: Option<&str>,
    disable_auto_update: bool,
    cache_root: &Path,
    fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
) -> Arc<GeoDb> {
    let path = db_path(cache_root);
    if path.is_file() {
        match GeoDb::open(&path) {
            Ok(db) => return db,
            Err(e) => warn!(error = %e, "geoip open failed"),
        }
    }

    if !disable_auto_update
        && let Some(url) = maxmind_url
        && !url.is_empty()
    {
        match download_db(url, &path, fetch_policy).await {
            Ok(()) => {
                if let Ok(db) = GeoDb::open(&path) {
                    return db;
                }
            }
            Err(e) => {
                warn!(error = %e, url = %crate::runtime::provider::remote_cache::redact_remote_url(url), "geoip download failed")
            }
        }
    }

    warn!(
        "geoip database not available; GEOIP rules will not match until MMDB is installed (SPIKE_GEOIP_DB or geoip-maxmind-url)"
    );
    GeoDb::empty()
}

async fn download_db(
    url: &str,
    dest: &Path,
    fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
) -> Result<()> {
    if let Some(parent) = dest.parent() {
        crate::runtime::directories::ensure_private_directory(parent)?;
    }
    let safe_url = crate::runtime::provider::remote_cache::redact_remote_url(url);
    info!(url = %safe_url, path = %dest.display(), "downloading geoip database");
    const MAX_GEOIP_SIZE: usize = 100 * 1024 * 1024; // 100 MiB
    let fetch_options = crate::runtime::provider::remote_cache::RemoteCacheOptions {
        timeout: std::time::Duration::from_secs(120),
        max_bytes: MAX_GEOIP_SIZE,
        ..Default::default()
    };
    let bytes = crate::runtime::provider::remote_cache::fetch_bytes_with_policy(
        url,
        "geoip",
        &fetch_options,
        fetch_policy,
    )
    .await?;
    // Accept raw mmdb or gzip — MaxMind often serves .mmdb or .tar.gz
    if url.ends_with(".gz") || bytes.starts_with(&[0x1f, 0x8b]) {
        bail_gzip_hint(dest, &bytes)?;
    } else {
        std::fs::write(dest, &bytes)?;
    }
    Ok(())
}

fn bail_gzip_hint(dest: &Path, bytes: &[u8]) -> Result<()> {
    // Only raw MMDB payloads are accepted here; an HTTP Content-Encoding gzip
    // layer has already been decoded by the shared fetcher.
    if bytes.len() > 16 && !bytes.starts_with(&[0x1f, 0x8b]) {
        std::fs::write(dest, bytes)?;
        return Ok(());
    }
    anyhow::bail!(
        "geoip URL returned compressed data; point geoip-maxmind-url at a raw .mmdb file \
         or place GeoLite2-Country.mmdb at {}",
        dest.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_db_no_country() {
        let db = GeoDb::empty();
        assert!(db.country_code("8.8.8.8".parse().unwrap()).is_none());
    }

    #[test]
    fn private_no_country() {
        let db = GeoDb::empty();
        assert!(db.country_code("10.0.0.1".parse().unwrap()).is_none());
    }
}
