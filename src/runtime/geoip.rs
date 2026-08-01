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
use std::time::Duration;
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
            && let Ok(country) = reader.lookup::<geoip2::Country>(ip)
            && let Some(c) = country.country.and_then(|c| c.iso_code)
        {
            return Some(c.to_ascii_uppercase());
        }
        // Built-in: private/loopback → no country (match neither CN nor foreign)
        if is_privateish(ip) {
            return None;
        }
        None
    }

    /// Match Surge `GEOIP,CC,POLICY` — `cc` is country code or empty for unknown.
    pub fn matches_rule(&self, ip: IpAddr, code: &str) -> bool {
        let want = code.trim().to_ascii_uppercase();
        if want.is_empty() {
            return false;
        }
        match self.country_code(ip) {
            Some(c) => c == want,
            None => false,
        }
    }

    /// Autonomous System Number for `IP-ASN` rules (needs ASN-capable MMDB).
    pub fn asn(&self, ip: IpAddr) -> Option<u32> {
        let reader = self.reader.as_ref()?;
        // GeoLite2-ASN or Country DB may not have ASN; try Asn type.
        if let Ok(asn) = reader.lookup::<geoip2::Asn>(ip) {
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
        match download_db(url, &path).await {
            Ok(()) => {
                if let Ok(db) = GeoDb::open(&path) {
                    return db;
                }
            }
            Err(e) => warn!(error = %e, %url, "geoip download failed"),
        }
    }

    warn!(
        "geoip database not available; GEOIP rules will not match until MMDB is installed (SPIKE_GEOIP_DB or geoip-maxmind-url)"
    );
    GeoDb::empty()
}

async fn download_db(url: &str, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        crate::runtime::directories::ensure_private_directory(parent)?;
    }
    info!(%url, path = %dest.display(), "downloading geoip database");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()?;
    let resp = client.get(url).send().await?.error_for_status()?;
    const MAX_GEOIP_SIZE: u64 = 100 * 1024 * 1024; // 100 MiB
    if let Some(len) = resp.content_length()
        && len > MAX_GEOIP_SIZE
    {
        anyhow::bail!("geoip download too large: {len} bytes (max {MAX_GEOIP_SIZE})");
    }
    let bytes = resp.bytes().await?;
    if bytes.len() as u64 > MAX_GEOIP_SIZE {
        anyhow::bail!("geoip download exceeded size limit");
    }
    // Accept raw mmdb or gzip — MaxMind often serves .mmdb or .tar.gz
    if url.ends_with(".gz") || bytes.starts_with(&[0x1f, 0x8b]) {
        bail_gzip_hint(dest, &bytes)?;
    } else {
        std::fs::write(dest, &bytes)?;
    }
    Ok(())
}

fn bail_gzip_hint(dest: &Path, bytes: &[u8]) -> Result<()> {
    // Try gunzip if flate2 available — we don't have flate2. Write raw if looks like mmdb.
    // MaxMind DB magic: first bytes aren't gzip for .mmdb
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
        assert!(!db.matches_rule("8.8.8.8".parse().unwrap(), "US"));
    }

    #[test]
    fn private_no_country() {
        let db = GeoDb::empty();
        assert!(db.country_code("10.0.0.1".parse().unwrap()).is_none());
    }
}
