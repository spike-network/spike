//! GEOIP lookup for rule matching.
//!
//! Uses MaxMind MMDB when available (`geoip-maxmind-url` download or
//! `$SPIKE_GEOIP_DB` / cache path / read-only host resources). Falls back to a small built-in CN
//! private/special range set for offline unit tests (not full CN coverage).

use anyhow::{Context, Result};
use maxminddb::geoip2;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{info, warn};

pub(crate) const GEOIP_REFRESH_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(7 * 24 * 60 * 60);
const MAX_GEOIP_SIZE: usize = 100 * 1024 * 1024;

/// Read-only host resources, never used as download destinations.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundledGeodata {
    pub country: Option<PathBuf>,
    pub asn: Option<PathBuf>,
}

impl BundledGeodata {
    fn read_paths(&self, cache_root: &Path) -> Result<(PathBuf, PathBuf)> {
        anyhow::ensure!(
            self.country
                .iter()
                .chain(&self.asn)
                .all(|path| path.is_absolute()),
            "Bundled geodata paths must be absolute"
        );
        Ok((
            Self::choose_path(
                cache_root.join("GeoLite2-Country.mmdb"),
                self.country.as_ref(),
                absolute_override("SPIKE_GEOIP_DB"),
            ),
            Self::choose_path(
                cache_root.join("GeoLite2-ASN.mmdb"),
                self.asn.as_ref(),
                absolute_override("SPIKE_ASN_DB"),
            ),
        ))
    }

    fn choose_path(
        primary: PathBuf,
        bundled: Option<&PathBuf>,
        explicit: Option<PathBuf>,
    ) -> PathBuf {
        if let Some(explicit) = explicit {
            return explicit;
        }
        if std::fs::symlink_metadata(&primary)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            && let Some(bundled) = bundled
        {
            return bundled.clone();
        }
        primary
    }
}

pub(crate) fn database_status(
    database: Option<(String, u64)>,
    update_source: Option<&str>,
    path: &Path,
) -> crate::runtime::ControlGeodataDatabaseStatus {
    let cache_modified_unix = std::fs::metadata(path)
        .ok()
        .filter(|metadata| metadata.is_file())
        .and_then(|metadata| metadata.modified().ok())
        .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs());
    crate::runtime::ControlGeodataDatabaseStatus {
        loaded: database.is_some(),
        update_source_configured: update_source.is_some_and(|source| !source.is_empty()),
        database_type: database.as_ref().map(|(kind, _)| kind.clone()),
        database_build_unix: database.map(|(_, build)| build),
        cache_modified_unix,
    }
}

/// GeoIP database handle.
pub struct GeoDb {
    reader: Option<maxminddb::Reader<Vec<u8>>>,
    asn_reader: Option<maxminddb::Reader<Vec<u8>>>,
    country_path: Option<PathBuf>,
    asn_path: Option<PathBuf>,
    editor_source_binding: Option<blake3::Hash>,
    bundled: BundledGeodata,
}

impl GeoDb {
    /// Empty DB (only built-in private/test helpers).
    pub fn empty() -> Arc<Self> {
        Arc::new(Self {
            reader: None,
            asn_reader: None,
            country_path: None,
            asn_path: None,
            editor_source_binding: None,
            bundled: BundledGeodata::default(),
        })
    }

    pub fn loaded(&self) -> bool {
        self.reader.is_some()
    }

    pub(crate) fn country_loaded(&self) -> bool {
        self.reader.as_ref().is_some_and(|reader| {
            let kind = &reader.metadata().database_type;
            kind.ends_with("-Country") || kind.ends_with("-City") || kind == "GeoIP2-Enterprise"
        })
    }

    pub(crate) fn asn_loaded(&self) -> bool {
        self.asn_reader.is_some()
            || self.reader.as_ref().is_some_and(|reader| {
                let kind = &reader.metadata().database_type;
                kind.ends_with("-ASN") || kind.ends_with("-ISP")
            })
    }

    pub fn database_info(&self) -> Option<(String, u64)> {
        let metadata = self.reader.as_ref()?.metadata();
        Some((metadata.database_type.clone(), metadata.build_epoch))
    }

    pub fn asn_database_info(&self) -> Option<(String, u64)> {
        let metadata = self.asn_reader.as_ref()?.metadata();
        Some((metadata.database_type.clone(), metadata.build_epoch))
    }

    /// Load from path if present.
    pub fn open(path: &Path) -> Result<Arc<Self>> {
        let data = std::fs::read(path).with_context(|| format!("read geoip {}", path.display()))?;
        let mut database = Self::from_bytes(data, &path.display().to_string())?;
        Arc::get_mut(&mut database).unwrap().country_path = Some(path.to_path_buf());
        info!(path = %path.display(), "geoip database loaded");
        Ok(database)
    }

    fn from_bytes(data: Vec<u8>, source: &str) -> Result<Arc<Self>> {
        let reader = maxminddb::Reader::from_source(data)
            .with_context(|| format!("parse geoip {source}"))?;
        Ok(Arc::new(Self {
            reader: Some(reader),
            asn_reader: None,
            country_path: None,
            asn_path: None,
            editor_source_binding: None,
            bundled: BundledGeodata::default(),
        }))
    }

    pub(crate) fn editor_source_binding(&self) -> Option<blake3::Hash> {
        self.editor_source_binding
    }

    pub(crate) fn bundled(&self) -> &BundledGeodata {
        &self.bundled
    }

    pub(crate) fn source_path(
        &self,
        database: crate::runtime::ControlGeodataDatabase,
    ) -> Option<&Path> {
        match database {
            crate::runtime::ControlGeodataDatabase::Country => self.country_path.as_deref(),
            crate::runtime::ControlGeodataDatabase::Asn => self.asn_path.as_deref(),
        }
    }

    fn with_bundled(mut db: Arc<Self>, bundled: &BundledGeodata) -> Arc<Self> {
        Arc::get_mut(&mut db)
            .expect("new GeoDB has one owner")
            .bundled = bundled.clone();
        db
    }

    fn with_asn_path(mut db: Arc<Self>, path: &Path) -> Arc<Self> {
        if path.is_file() {
            match std::fs::read(path)
                .with_context(|| format!("read ASN database {}", path.display()))
                .and_then(|data| maxminddb::Reader::from_source(data).context("parse ASN database"))
            {
                Ok(reader) => {
                    let database = Arc::get_mut(&mut db).expect("new GeoDB has one owner");
                    database.asn_reader = Some(reader);
                    database.asn_path = Some(path.to_path_buf());
                    info!(path = %path.display(), "ASN database loaded");
                }
                Err(error) => warn!(%error, "ASN database open failed"),
            }
        }
        db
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
        let reader = self.asn_reader.as_ref().or(self.reader.as_ref())?;
        if let Ok(result) = reader.lookup(ip)
            && let Ok(Some(asn)) = result.decode::<geoip2::Asn>()
        {
            return asn.autonomous_system_organization.map(ToOwned::to_owned);
        }
        None
    }

    /// Autonomous System Number for `IP-ASN` rules (needs ASN-capable MMDB).
    pub fn asn(&self, ip: IpAddr) -> Option<u32> {
        let reader = self.asn_reader.as_ref().or(self.reader.as_ref())?;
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
    absolute_override("SPIKE_GEOIP_DB").unwrap_or_else(|| cache_root.join("GeoLite2-Country.mmdb"))
}

fn absolute_override(key: &str) -> Option<PathBuf> {
    if let Ok(p) = std::env::var(key) {
        let path = PathBuf::from(p);
        if path.is_absolute() {
            return Some(path);
        }
        warn!(
            key,
            "ignoring relative geodata file override; file override must be absolute"
        );
    }
    None
}

pub fn asn_db_path(cache_root: &Path) -> PathBuf {
    absolute_override("SPIKE_ASN_DB").unwrap_or_else(|| cache_root.join("GeoLite2-ASN.mmdb"))
}

const MAX_EDITOR_DATABASE_BYTES: usize = 100 * 1024 * 1024;

fn load_editor_geoip_paths(country: &Path, asn: &Path) -> Result<Arc<GeoDb>> {
    let mut hash = blake3::Hasher::new();
    hash.update(b"spike-editor-geodata-v1");
    let mut readers = Vec::with_capacity(2);
    for path in [country, asn] {
        let logical = path.as_os_str().as_encoded_bytes();
        hash.update(&(logical.len() as u64).to_le_bytes());
        hash.update(logical);
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                hash.update(&[0]);
                readers.push(None);
            }
            Err(error) => return Err(error.into()),
            Ok(_) => {
                let canonical = path.canonicalize()?;
                let mut options = std::fs::OpenOptions::new();
                options.read(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
                }
                let file = options.open(&canonical)?;
                let metadata = file.metadata()?;
                anyhow::ensure!(
                    metadata.is_file() && metadata.len() <= MAX_EDITOR_DATABASE_BYTES as u64,
                    "Editor geodata source is invalid or exceeds the size limit"
                );
                let mut bytes = Vec::with_capacity(64 * 1024);
                file.take(MAX_EDITOR_DATABASE_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)?;
                anyhow::ensure!(
                    bytes.len() <= MAX_EDITOR_DATABASE_BYTES,
                    "Editor geodata source exceeds the size limit"
                );
                anyhow::ensure!(
                    path.canonicalize()? == canonical,
                    "Editor geodata sources changed; reload the sources"
                );
                hash.update(&[1]);
                let physical = canonical.as_os_str().as_encoded_bytes();
                hash.update(&(physical.len() as u64).to_le_bytes());
                hash.update(physical);
                hash.update(&(bytes.len() as u64).to_le_bytes());
                hash.update(blake3::hash(&bytes).as_bytes());
                readers.push(Some(maxminddb::Reader::from_source(bytes)?));
            }
        }
    }
    let mut readers = readers.into_iter();
    let reader = readers.next().flatten();
    let asn_reader = readers.next().flatten();
    Ok(Arc::new(GeoDb {
        country_path: reader.as_ref().map(|_| country.to_path_buf()),
        asn_path: asn_reader.as_ref().map(|_| asn.to_path_buf()),
        reader,
        asn_reader,
        editor_source_binding: Some(hash.finalize()),
        bundled: BundledGeodata::default(),
    }))
}

/// Load exact local bytes without downloads, cache writes or silent parse fallback.
pub(crate) async fn load_editor_geoip(
    cache_root: &Path,
    bundled: &BundledGeodata,
) -> Result<Arc<GeoDb>> {
    let (country, asn) = bundled.read_paths(cache_root)?;
    let expected_country = country.clone();
    let expected_asn = asn.clone();
    let database = tokio::task::spawn_blocking(move || load_editor_geoip_paths(&country, &asn))
        .await
        .map_err(|_| {
            anyhow::anyhow!("Editor geodata sources are unavailable or invalid; reload the sources")
        })?
        .map_err(|_| {
            anyhow::anyhow!("Editor geodata sources are unavailable or invalid; reload the sources")
        })?;
    anyhow::ensure!(
        bundled.read_paths(cache_root)? == (expected_country, expected_asn),
        "Editor geodata sources changed; reload the sources"
    );
    Ok(GeoDb::with_bundled(database, bundled))
}

pub(crate) async fn read_editor_geoip_binding(
    cache_root: &Path,
    bundled: &BundledGeodata,
) -> Result<blake3::Hash> {
    let first = load_editor_geoip(cache_root, bundled)
        .await?
        .editor_source_binding();
    let second = load_editor_geoip(cache_root, bundled)
        .await?
        .editor_source_binding();
    anyhow::ensure!(
        first == second,
        "Editor geodata sources changed; reload the sources"
    );
    first.ok_or_else(|| {
        anyhow::anyhow!("Editor geodata sources are unavailable; reload the sources")
    })
}

/// Load geoip: env path → cache path → optional download from URL.
#[cfg(test)]
pub async fn load_geoip(
    maxmind_url: Option<&str>,
    asn_url: Option<&str>,
    disable_auto_update: bool,
    cache_root: &Path,
    refresh_if_due: bool,
    force_refresh: bool,
    fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
) -> Result<Arc<GeoDb>> {
    load_geoip_with_bundled(
        maxmind_url,
        asn_url,
        disable_auto_update,
        cache_root,
        refresh_if_due,
        force_refresh,
        fetch_policy,
        &BundledGeodata::default(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn load_geoip_with_bundled(
    maxmind_url: Option<&str>,
    asn_url: Option<&str>,
    disable_auto_update: bool,
    cache_root: &Path,
    refresh_if_due: bool,
    force_refresh: bool,
    fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
    bundled: &BundledGeodata,
) -> Result<Arc<GeoDb>> {
    let path = db_path(cache_root);
    let asn_path = asn_db_path(cache_root);
    let (read_country, _) = bundled.read_paths(cache_root)?;
    let cached = read_country
        .is_file()
        .then(|| GeoDb::open(&read_country))
        .transpose();
    let mut cached = match cached {
        Ok(cached) => cached,
        Err(error) => {
            warn!(%error, "geoip open failed");
            None
        }
    };

    let refresh_due =
        cached.is_none() || cache_refresh_after(&path, GEOIP_REFRESH_INTERVAL).is_zero();
    if refresh_if_due
        && !disable_auto_update
        && let Some(url) = maxmind_url.filter(|url| !url.is_empty())
        && (force_refresh || refresh_due)
    {
        match download_db(url, &path, "GeoLite2-Country.mmdb", fetch_policy).await {
            Ok(db) => cached = Some(db),
            Err(error) => {
                warn!(%error, url = %crate::runtime::provider::remote_cache::display_remote_resource(url), "geoip download failed");
                return Err(error).context("refresh geoip database");
            }
        }
    }

    if refresh_if_due
        && !disable_auto_update
        && let Some(url) = asn_url.filter(|url| !url.is_empty())
        && (force_refresh || cache_refresh_after(&asn_path, GEOIP_REFRESH_INTERVAL).is_zero())
        && let Err(error) = download_db(url, &asn_path, "GeoLite2-ASN.mmdb", fetch_policy).await
    {
        warn!(%error, url = %crate::runtime::provider::remote_cache::display_remote_resource(url), "ASN database download failed");
        return Err(error).context("refresh ASN database");
    }

    let (_, read_asn) = bundled.read_paths(cache_root)?;
    if let Some(cached) = cached {
        return Ok(GeoDb::with_bundled(
            GeoDb::with_asn_path(cached, &read_asn),
            bundled,
        ));
    }

    warn!(
        "geoip database not available; GEOIP rules will not match until MMDB is installed (SPIKE_GEOIP_DB or geoip-maxmind-url)"
    );
    Ok(GeoDb::with_bundled(
        GeoDb::with_asn_path(GeoDb::empty(), &read_asn),
        bundled,
    ))
}

#[cfg(test)]
pub(crate) async fn update_database(
    database: crate::runtime::ControlGeodataDatabase,
    source: &str,
    cache_root: &Path,
    fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
) -> Result<()> {
    let (path, name) = match database {
        crate::runtime::ControlGeodataDatabase::Country => {
            (db_path(cache_root), "GeoLite2-Country.mmdb")
        }
        crate::runtime::ControlGeodataDatabase::Asn => {
            (asn_db_path(cache_root), "GeoLite2-ASN.mmdb")
        }
    };
    download_db(source, &path, name, fetch_policy)
        .await
        .context("update selected geodata database")?;
    Ok(())
}

async fn download_db(
    url: &str,
    dest: &Path,
    database_name: &'static str,
    fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
) -> Result<Arc<GeoDb>> {
    if let Some(parent) = dest.parent() {
        crate::runtime::directories::ensure_private_directory(parent)?;
    }
    let safe_url = crate::runtime::provider::remote_cache::display_remote_resource(url);
    info!(url = %safe_url, path = %dest.display(), "downloading geoip database");
    let bytes = fetch_database_contents(url, database_name, fetch_policy).await?;
    let dest = dest.to_path_buf();
    let database = tokio::task::spawn_blocking(move || {
        cache_database_download(bytes, database_name, &dest, &safe_url)
    })
    .await
    .context("geoip cache writer task failed")
    .and_then(|result| result);
    if let Some(generation) = &fetch_policy.cache_generation {
        generation.provider_loads().record(
            "geoip",
            url,
            database.as_ref().err().map(|error| format!("{error:#}")),
        );
    }
    database
}

pub(crate) async fn fetch_database_contents(
    url: &str,
    database_name: &'static str,
    fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
) -> Result<Vec<u8>> {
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
    let result = tokio::task::spawn_blocking(move || {
        let bytes = decode_database_download(bytes, database_name, MAX_GEOIP_SIZE)?;
        GeoDb::from_bytes(bytes.clone(), "external geodata")?;
        Ok(bytes)
    })
    .await
    .context("geodata decoder task failed")
    .and_then(|result| result);
    if let Some(generation) = &fetch_policy.cache_generation {
        generation.provider_loads().record(
            "geoip",
            url,
            result.as_ref().err().map(|error| format!("{error:#}")),
        );
    }
    result
}

fn cache_database_download(
    bytes: Vec<u8>,
    database_name: &str,
    dest: &Path,
    source: &str,
) -> Result<Arc<GeoDb>> {
    let bytes = decode_database_download(bytes, database_name, MAX_GEOIP_SIZE)?;
    let mut database = GeoDb::from_bytes(bytes.clone(), source)?;
    crate::runtime::provider::remote_cache::write_cache_atomic(dest, &bytes)?;
    Arc::get_mut(&mut database).unwrap().country_path = Some(dest.to_path_buf());
    Ok(database)
}

fn decode_database_download(
    bytes: Vec<u8>,
    database_name: &str,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let bytes = if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(bytes.as_slice())
            .take(max_bytes.saturating_add(1) as u64)
            .read_to_end(&mut decoded)
            .context("decode compressed geodata")?;
        decoded
    } else {
        bytes
    };
    anyhow::ensure!(bytes.len() <= max_bytes, "geodata exceeds the size limit");
    // HTTP Content-Encoding may already have removed gzip; inspect the payload rather than the URL.
    let mut archive = tar::Archive::new(bytes.as_slice());
    let mut entries = archive.entries().context("read geodata archive")?;
    let first = match entries.next() {
        Some(Ok(entry)) => entry,
        Some(Err(_)) | None => return Ok(bytes),
    };
    let mut database = None;
    for entry in std::iter::once(Ok(first)).chain(entries) {
        let mut entry = entry.context("read geodata archive entry")?;
        if entry.path()?.file_name() != Some(std::ffi::OsStr::new(database_name)) {
            continue;
        }
        anyhow::ensure!(
            entry.header().entry_type().is_file(),
            "geodata archive database is not a regular file"
        );
        anyhow::ensure!(
            database.is_none(),
            "geodata archive contains multiple databases of the requested type"
        );
        anyhow::ensure!(
            entry.size() <= max_bytes as u64,
            "geodata exceeds the size limit"
        );
        let mut contents = Vec::new();
        entry
            .read_to_end(&mut contents)
            .context("read archived geodata database")?;
        database = Some(contents);
    }
    database
        .ok_or_else(|| anyhow::anyhow!("geodata archive does not contain the requested database"))
}

pub(crate) fn cache_refresh_after(
    path: &Path,
    interval: std::time::Duration,
) -> std::time::Duration {
    let Ok(modified) = path.metadata().and_then(|metadata| metadata.modified()) else {
        return std::time::Duration::ZERO;
    };
    let age = std::time::SystemTime::now()
        .duration_since(modified)
        .unwrap_or_default();
    interval.saturating_sub(age)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_geodata_preserves_explicit_paths_even_when_absent() {
        let root = std::env::temp_dir().join(format!(
            "spike-geodata-paths-{:032x}",
            rand::random::<u128>()
        ));
        let primary = root.join("cache.mmdb");
        let bundled = root.join("bundled.mmdb");
        let explicit = root.join("explicit.mmdb");
        assert_eq!(
            BundledGeodata::choose_path(primary.clone(), Some(&bundled), None),
            bundled
        );
        assert_eq!(
            BundledGeodata::choose_path(primary.clone(), Some(&bundled), Some(explicit.clone())),
            explicit
        );
        assert_eq!(
            BundledGeodata::choose_path(primary.clone(), Some(&bundled), Some(primary.clone())),
            primary
        );
        assert!(!root.exists());
    }

    #[tokio::test]
    async fn bundled_geodata_loads_without_writing_resources_and_binds_cache_precedence() {
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let fixture = Fixture(std::env::temp_dir().join(format!(
            "spike-bundled-geodata-{:032x}",
            rand::random::<u128>()
        )));
        std::fs::create_dir_all(&fixture.0).unwrap();
        let resources = fixture.0.join("resources");
        std::fs::create_dir(&resources).unwrap();
        let cache = fixture.0.join("cache");
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures");
        let country_bytes = std::fs::read(fixtures.join("GeoLite2-Country-Test.mmdb")).unwrap();
        let asn_bytes = std::fs::read(fixtures.join("GeoLite2-ASN-Test.mmdb")).unwrap();
        let country = resources.join("Country.mmdb");
        let asn = resources.join("ASN.mmdb");
        std::fs::write(&country, &country_bytes).unwrap();
        std::fs::write(&asn, &asn_bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&country, &asn] {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444)).unwrap();
            }
        }
        let bundled = BundledGeodata {
            country: Some(country.clone()),
            asn: Some(asn.clone()),
        };
        let policy = crate::runtime::provider::remote_cache::RemoteFetchPolicy::default();
        let loaded =
            load_geoip_with_bundled(None, None, false, &cache, true, false, &policy, &bundled)
                .await
                .unwrap();
        assert_eq!(loaded.database_info().unwrap().0, "GeoLite2-Country");
        assert_eq!(loaded.asn_database_info().unwrap().0, "GeoLite2-ASN");
        assert_eq!(loaded.bundled(), &bundled);
        assert_eq!(
            loaded.source_path(crate::runtime::ControlGeodataDatabase::Country),
            Some(country.as_path())
        );
        assert_eq!(
            loaded.source_path(crate::runtime::ControlGeodataDatabase::Asn),
            Some(asn.as_path())
        );
        assert!(!cache.exists());
        let first = read_editor_geoip_binding(&cache, &bundled).await.unwrap();
        let draft = load_editor_geoip(&cache, &bundled).await.unwrap();
        assert_eq!(draft.editor_source_binding(), Some(first));
        assert_eq!(draft.bundled(), &bundled);
        std::fs::create_dir(&cache).unwrap();
        cache_database_download(
            country_bytes.clone(),
            "GeoLite2-Country.mmdb",
            &db_path(&cache),
            "mock cache",
        )
        .unwrap();
        cache_database_download(
            asn_bytes.clone(),
            "GeoLite2-ASN.mmdb",
            &asn_db_path(&cache),
            "mock cache",
        )
        .unwrap();
        assert_eq!(
            bundled.read_paths(&cache).unwrap(),
            (db_path(&cache), asn_db_path(&cache))
        );
        assert_ne!(
            read_editor_geoip_binding(&cache, &bundled).await.unwrap(),
            first
        );
        assert_eq!(draft.editor_source_binding(), Some(first));
        assert_eq!(std::fs::read(&country).unwrap(), country_bytes);
        assert_eq!(std::fs::read(&asn).unwrap(), asn_bytes);
        let cached =
            load_geoip_with_bundled(None, None, false, &cache, false, false, &policy, &bundled)
                .await
                .unwrap();
        assert_eq!(
            cached.source_path(crate::runtime::ControlGeodataDatabase::Country),
            Some(db_path(&cache).as_path())
        );
        assert_eq!(
            cached.source_path(crate::runtime::ControlGeodataDatabase::Asn),
            Some(asn_db_path(&cache).as_path())
        );
        // The older snapshot retains its actual source, not the newly selected cache path.
        assert_eq!(
            loaded.source_path(crate::runtime::ControlGeodataDatabase::Country),
            Some(country.as_path())
        );
        let relative = BundledGeodata {
            country: Some("relative.mmdb".into()),
            asn: None,
        };
        assert!(load_editor_geoip(&cache, &relative).await.is_err());
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn automatic_database_refresh_uses_weekly_cache_age() {
        let day = std::time::Duration::from_secs(24 * 60 * 60);
        let path = std::env::temp_dir().join(format!(
            "spike-geodata-weekly-{:032x}.mmdb",
            rand::random::<u128>()
        ));
        let file = std::fs::File::create(&path).unwrap();
        let now = std::time::SystemTime::now();
        let remaining: Vec<_> = [2, 7, 8]
            .into_iter()
            .map(|days| {
                file.set_modified(now - day * days).unwrap();
                cache_refresh_after(&path, GEOIP_REFRESH_INTERVAL)
            })
            .collect();
        drop(file);
        std::fs::remove_file(path).unwrap();

        assert_eq!(GEOIP_REFRESH_INTERVAL, day * 7);
        assert!(remaining[0] > day * 4);
        assert!(remaining[0] <= day * 5);
        assert_eq!(remaining[1], std::time::Duration::ZERO);
        assert_eq!(remaining[2], std::time::Duration::ZERO);
    }

    #[test]
    fn database_status_keeps_build_and_cache_times_distinct_without_writes() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/fixtures/GeoLite2-Country-Test.mmdb");
        let before = std::fs::read(&path).unwrap();
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        let database = GeoDb::open(&path).unwrap();
        let status = database_status(database.database_info(), Some("mock-source"), &path);
        assert!(status.loaded);
        assert!(status.update_source_configured);
        assert_eq!(status.database_type.as_deref(), Some("GeoLite2-Country"));
        assert_eq!(
            status.database_build_unix,
            database.database_info().map(|(_, time)| time)
        );
        assert_eq!(
            status.cache_modified_unix,
            Some(
                modified
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
            )
        );
        let value = serde_json::to_string(&status).unwrap();
        assert!(!value.contains("mock-source"));
        assert!(!value.contains(&path.display().to_string()));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            modified
        );
    }

    #[test]
    fn database_status_handles_missing_cache_and_reader_independently() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        for source in [None, Some("")] {
            let status = database_status(None, source, root);
            assert!(!status.loaded);
            assert!(!status.update_source_configured);
            assert!(status.database_type.is_none());
            assert!(status.database_build_unix.is_none());
            assert!(status.cache_modified_unix.is_none());
        }
        let status = database_status(
            Some(("mock-db".into(), 123)),
            Some("mock-source"),
            &root.join("missing-geodata.mmdb"),
        );
        assert!(status.loaded);
        assert!(status.update_source_configured);
        assert_eq!(status.database_build_unix, Some(123));
        assert!(status.cache_modified_unix.is_none());
    }

    #[test]
    fn archived_database_is_validated_before_replacing_the_cache() {
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let fixture = Fixture(std::env::temp_dir().join(format!(
            "spike-geodata-archive-{:032x}",
            rand::random::<u128>()
        )));
        crate::runtime::directories::ensure_private_directory(&fixture.0).unwrap();
        let dest = fixture.0.join("Custom.mmdb");
        let bytes = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("testdata/fixtures/GeoLite2-Country-Test.mmdb"),
        )
        .unwrap();
        std::fs::write(&dest, &bytes).unwrap();
        let modified = std::fs::metadata(&dest).unwrap().modified().unwrap();
        for payload in [
            b"invalid database".to_vec(),
            gzip(b"invalid database"),
            database_archive(&[(
                "GeoLite2-Country.mmdb",
                b"invalid database",
                tar::EntryType::Regular,
            )]),
        ] {
            assert!(
                cache_database_download(
                    payload,
                    "GeoLite2-Country.mmdb",
                    &dest,
                    "synthetic fixture"
                )
                .is_err()
            );
            assert_eq!(std::fs::read(&dest).unwrap(), bytes);
            assert_eq!(
                std::fs::metadata(&dest).unwrap().modified().unwrap(),
                modified
            );
        }
        let archive = database_archive(&[(
            "release/GeoLite2-Country.mmdb",
            &bytes,
            tar::EntryType::Regular,
        )]);
        let database = cache_database_download(
            gzip(&archive),
            "GeoLite2-Country.mmdb",
            &dest,
            "synthetic fixture",
        )
        .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), bytes);
        assert_eq!(database.database_info().unwrap().0, "GeoLite2-Country");
        assert_eq!(
            database
                .country_code("2.125.160.216".parse().unwrap())
                .as_deref(),
            Some("GB")
        );
    }

    #[test]
    fn database_download_accepts_raw_gzip_and_archived_mmdb() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures");
        let country = std::fs::read(fixtures.join("GeoLite2-Country-Test.mmdb")).unwrap();
        let asn = std::fs::read(fixtures.join("GeoLite2-ASN-Test.mmdb")).unwrap();
        let archive = database_archive(&[
            (
                "release/GeoLite2-Country.mmdb",
                &country,
                tar::EntryType::Regular,
            ),
            ("release/GeoLite2-ASN.mmdb", &asn, tar::EntryType::Regular),
            (
                "release/README.txt",
                b"Synthetic database fixture",
                tar::EntryType::Regular,
            ),
        ]);
        for (name, expected) in [
            ("GeoLite2-Country.mmdb", country),
            ("GeoLite2-ASN.mmdb", asn),
        ] {
            for payload in [
                expected.clone(),
                gzip(&expected),
                archive.clone(),
                gzip(&archive),
            ] {
                let decoded = decode_database_download(payload, name, 1024 * 1024).unwrap();
                assert_eq!(decoded, expected);
                assert!(GeoDb::from_bytes(decoded, "synthetic fixture").is_ok());
            }
        }
    }

    #[test]
    fn database_archive_requires_one_regular_file_of_the_requested_type() {
        for entries in [
            vec![(
                "release/Other.mmdb",
                b"fixture".as_slice(),
                tar::EntryType::Regular,
            )],
            vec![
                (
                    "one/GeoLite2-Country.mmdb",
                    b"fixture".as_slice(),
                    tar::EntryType::Regular,
                ),
                (
                    "two/GeoLite2-Country.mmdb",
                    b"fixture".as_slice(),
                    tar::EntryType::Regular,
                ),
            ],
            vec![(
                "GeoLite2-Country.mmdb",
                b"".as_slice(),
                tar::EntryType::Symlink,
            )],
        ] {
            let archive = database_archive(&entries);
            assert!(decode_database_download(archive, "GeoLite2-Country.mmdb", 4096).is_err());
        }
    }

    #[test]
    fn database_download_rejects_truncation_and_expanded_size_overflow() {
        let archive =
            database_archive(&[("GeoLite2-Country.mmdb", b"fixture", tar::EntryType::Regular)]);
        assert!(
            decode_database_download(archive[..515].to_vec(), "GeoLite2-Country.mmdb", 4096)
                .is_err()
        );
        let mut compressed = gzip(&archive);
        compressed.truncate(compressed.len() - 4);
        assert!(decode_database_download(compressed, "GeoLite2-Country.mmdb", 4096).is_err());
        assert!(decode_database_download(gzip(&[0; 64]), "GeoLite2-Country.mmdb", 32).is_err());
        assert!(decode_database_download(vec![0; 64], "GeoLite2-Country.mmdb", 32).is_err());
    }

    fn database_archive(entries: &[(&str, &[u8], tar::EntryType)]) -> Vec<u8> {
        let mut archive = tar::Builder::new(Vec::new());
        for (path, bytes, kind) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o600);
            header.set_entry_type(*kind);
            if kind.is_symlink() {
                header.set_link_name("Other.mmdb").unwrap();
            }
            header.set_cksum();
            archive.append_data(&mut header, path, *bytes).unwrap();
        }
        archive.into_inner().unwrap()
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut encoder, bytes).unwrap();
        encoder.finish().unwrap()
    }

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

    #[test]
    fn editor_geodata_binds_absence_raw_contents_and_rejects_invalid_or_oversized_files() {
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let fixture = Fixture(std::env::temp_dir().join(format!(
            "spike-editor-geodata-{:032x}",
            rand::random::<u128>()
        )));
        crate::runtime::directories::ensure_private_directory(&fixture.0).unwrap();
        let country = fixture.0.join("Country.mmdb");
        let asn = fixture.0.join("ASN.mmdb");
        let absent = load_editor_geoip_paths(&country, &asn).unwrap();
        assert!(!absent.loaded());
        assert!(absent.asn_database_info().is_none());
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures");
        let country_bytes = std::fs::read(fixtures.join("GeoLite2-Country-Test.mmdb")).unwrap();
        let asn_bytes = std::fs::read(fixtures.join("GeoLite2-ASN-Test.mmdb")).unwrap();
        std::fs::write(&country, &country_bytes).unwrap();
        std::fs::write(&asn, &asn_bytes).unwrap();
        let loaded = load_editor_geoip_paths(&country, &asn).unwrap();
        assert_ne!(
            loaded.editor_source_binding(),
            absent.editor_source_binding()
        );
        assert_eq!(loaded.database_info().unwrap().0, "GeoLite2-Country");
        assert_eq!(loaded.asn_database_info().unwrap().0, "GeoLite2-ASN");
        std::fs::write(&country, &asn_bytes).unwrap();
        let changed = load_editor_geoip_paths(&country, &asn).unwrap();
        assert_ne!(
            changed.editor_source_binding(),
            loaded.editor_source_binding()
        );
        assert_eq!(loaded.database_info().unwrap().0, "GeoLite2-Country");
        std::fs::write(&country, &country_bytes).unwrap();
        std::fs::write(&asn, b"invalid MMDB mock-secret").unwrap();
        assert!(load_editor_geoip_paths(&country, &asn).is_err());
        let ordinary = GeoDb::with_asn_path(GeoDb::open(&country).unwrap(), &asn);
        assert!(ordinary.asn_database_info().is_none());
        assert_eq!(ordinary.database_info().unwrap().0, "GeoLite2-Country");
        let file = std::fs::File::create(&asn).unwrap();
        file.set_len(MAX_EDITOR_DATABASE_BYTES as u64 + 1).unwrap();
        assert!(
            load_editor_geoip_paths(&country, &asn)
                .err()
                .unwrap()
                .to_string()
                .contains("size limit")
        );
        assert_eq!(
            std::fs::metadata(&asn).unwrap().len(),
            MAX_EDITOR_DATABASE_BYTES as u64 + 1
        );
        assert_eq!(std::fs::read(&country).unwrap(), country_bytes);
    }

    #[cfg(unix)]
    #[test]
    fn editor_geodata_binds_symlink_destinations_and_rejects_non_files() {
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let fixture = Fixture(std::env::temp_dir().join(format!(
            "spike-editor-geo-paths-{:032x}",
            rand::random::<u128>()
        )));
        crate::runtime::directories::ensure_private_directory(&fixture.0).unwrap();
        let bytes = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("testdata/fixtures/GeoLite2-Country-Test.mmdb"),
        )
        .unwrap();
        let first = fixture.0.join("First.mmdb");
        let second = fixture.0.join("Second.mmdb");
        std::fs::write(&first, &bytes).unwrap();
        std::fs::write(&second, &bytes).unwrap();
        let alias = fixture.0.join("Alias.mmdb");
        let asn = fixture.0.join("Missing.mmdb");
        std::os::unix::fs::symlink(&first, &alias).unwrap();
        let before = load_editor_geoip_paths(&alias, &asn).unwrap();
        std::fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink(&second, &alias).unwrap();
        let after = load_editor_geoip_paths(&alias, &asn).unwrap();
        assert_ne!(
            before.editor_source_binding(),
            after.editor_source_binding()
        );
        std::fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink(&asn, &alias).unwrap();
        assert!(load_editor_geoip_paths(&alias, &asn).is_err());
        assert!(load_editor_geoip_paths(&fixture.0, &asn).is_err());
        let fifo = fixture.0.join("Pipe.mmdb");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        assert!(load_editor_geoip_paths(&fifo, &asn).is_err());
        assert_eq!(std::fs::read(&first).unwrap(), bytes);
        assert_eq!(std::fs::read(&second).unwrap(), bytes);
    }

    #[test]
    fn invalid_asn_database_does_not_break_country_lookup() {
        let path = std::env::temp_dir().join(format!(
            "spike-invalid-asn-{:032x}.mmdb",
            rand::random::<u128>()
        ));
        std::fs::write(&path, b"invalid MMDB").unwrap();
        let db = GeoDb::with_asn_path(GeoDb::empty(), &path);
        assert!(db.asn_database_info().is_none());
        assert!(db.asn("8.8.8.8".parse().unwrap()).is_none());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn country_and_asn_databases_are_queried_independently() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures");
        let db = GeoDb::open(&fixtures.join("GeoLite2-Country-Test.mmdb")).unwrap();
        let db = GeoDb::with_asn_path(db, &fixtures.join("GeoLite2-ASN-Test.mmdb"));

        assert_eq!(
            db.country_code("2.125.160.216".parse().unwrap()).as_deref(),
            Some("GB")
        );
        assert_eq!(db.asn("1.0.0.1".parse().unwrap()), Some(15169));
        assert_eq!(
            db.aso("1.0.0.1".parse().unwrap()).as_deref(),
            Some("Google Inc.")
        );
        assert_eq!(db.database_info().unwrap().0, "GeoLite2-Country");
        assert_eq!(db.asn_database_info().unwrap().0, "GeoLite2-ASN");
    }

    #[tokio::test]
    async fn manual_database_update_downloads_only_the_selected_cache() {
        // Bind before creating files so an unavailable loopback leaves no intermediate files.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let root = Fixture(std::env::temp_dir().join(format!(
            "spike-geodata-selected-{:032x}",
            rand::random::<u128>()
        )));
        std::fs::create_dir_all(&root.0).unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures");
        let country = std::fs::read(fixtures.join("GeoLite2-Country-Test.mmdb")).unwrap();
        let asn = std::fs::read(fixtures.join("GeoLite2-ASN-Test.mmdb")).unwrap();
        let country_path = db_path(&root.0);
        let asn_path = asn_db_path(&root.0);
        std::fs::write(&country_path, &country).unwrap();
        std::fs::write(&asn_path, &asn).unwrap();
        let url = format!("http://{}/database.mmdb", listener.local_addr().unwrap());
        let responses = [country.clone(), asn.clone()];
        let server = tokio::spawn(async move {
            for bytes in responses {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0_u8; 1024];
                let _ = socket.read(&mut request).await.unwrap();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                socket.write_all(header.as_bytes()).await.unwrap();
                socket.write_all(&bytes).await.unwrap();
            }
        });
        for (database, untouched, bytes) in [
            (
                crate::runtime::ControlGeodataDatabase::Country,
                &asn_path,
                &asn,
            ),
            (
                crate::runtime::ControlGeodataDatabase::Asn,
                &country_path,
                &country,
            ),
        ] {
            let modified = std::fs::metadata(untouched).unwrap().modified().unwrap();
            update_database(
                database,
                &url,
                &root.0,
                &crate::runtime::provider::remote_cache::RemoteFetchPolicy::default(),
            )
            .await
            .unwrap();
            assert_eq!(std::fs::read(untouched).unwrap(), *bytes);
            assert_eq!(
                std::fs::metadata(untouched).unwrap().modified().unwrap(),
                modified
            );
        }
        server.await.unwrap();
        let db = load_geoip(
            None,
            None,
            true,
            &root.0,
            false,
            false,
            &crate::runtime::provider::remote_cache::RemoteFetchPolicy::default(),
        )
        .await
        .unwrap();
        assert!(db.loaded());
        assert_eq!(db.asn_database_info().unwrap().0, "GeoLite2-ASN");
    }

    #[tokio::test]
    async fn forced_background_geodata_refresh_respects_disabled_automatic_updates() {
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let fixture = Fixture(std::env::temp_dir().join(format!(
            "spike-geodata-manual-{:032x}",
            rand::random::<u128>()
        )));
        std::fs::create_dir_all(&fixture.0).unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures");
        let country = std::fs::read(fixtures.join("GeoLite2-Country-Test.mmdb")).unwrap();
        let asn = std::fs::read(fixtures.join("GeoLite2-ASN-Test.mmdb")).unwrap();
        std::fs::write(db_path(&fixture.0), &country).unwrap();
        std::fs::write(asn_db_path(&fixture.0), &asn).unwrap();
        let policy = crate::runtime::provider::remote_cache::RemoteFetchPolicy::default();
        // A guard regression would fail on this unsupported scheme without making a network request.
        for (country_url, asn_url) in [
            (Some("file:///mock-country.mmdb"), None),
            (None, Some("file:///mock-asn.mmdb")),
        ] {
            let cached = load_geoip(country_url, asn_url, true, &fixture.0, true, false, &policy)
                .await
                .unwrap();
            assert!(cached.loaded());
            assert!(cached.asn_database_info().is_some());
            assert!(
                load_geoip(country_url, asn_url, true, &fixture.0, false, true, &policy)
                    .await
                    .unwrap()
                    .loaded()
            );
            let forced = load_geoip(country_url, asn_url, true, &fixture.0, true, true, &policy)
                .await
                .unwrap();
            assert!(forced.loaded());
            assert!(forced.asn_database_info().is_some());
            assert_eq!(std::fs::read(db_path(&fixture.0)).unwrap(), country);
            assert_eq!(std::fs::read(asn_db_path(&fixture.0)).unwrap(), asn);
        }
    }

    #[tokio::test]
    async fn asn_database_download_is_used_for_lookups() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures");
        let root = std::env::temp_dir().join(format!(
            "spike-asn-download-{:032x}",
            rand::random::<u128>()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::copy(fixtures.join("GeoLite2-Country-Test.mmdb"), db_path(&root)).unwrap();

        let bytes = std::fs::read(fixtures.join("GeoLite2-ASN-Test.mmdb")).unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let url = format!("http://{}/asn.mmdb", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = socket.read(&mut request).await.unwrap();
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            );
            socket.write_all(header.as_bytes()).await.unwrap();
            socket.write_all(&bytes).await.unwrap();
        });

        let db = load_geoip(
            None,
            Some(&url),
            false,
            &root,
            true,
            false,
            &crate::runtime::provider::remote_cache::RemoteFetchPolicy::default(),
        )
        .await
        .unwrap();
        server.await.unwrap();
        assert_eq!(
            db.country_code("2.125.160.216".parse().unwrap()).as_deref(),
            Some("GB")
        );
        assert_eq!(db.asn("1.0.0.1".parse().unwrap()), Some(15169));
        assert!(asn_db_path(&root).is_file());
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn startup_with_missing_database_never_waits_for_the_network() {
        let root = std::env::temp_dir().join(format!(
            "spike-geoip-cached-startup-{:032x}",
            rand::random::<u128>()
        ));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let url = format!("http://{}/country.mmdb", listener.local_addr().unwrap());

        let database = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            load_geoip(
                Some(&url),
                None,
                false,
                &root,
                false,
                false,
                &crate::runtime::provider::remote_cache::RemoteFetchPolicy::default(),
            ),
        )
        .await
        .expect("cached startup must not perform network I/O")
        .unwrap();

        assert!(!database.loaded());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        let _ = std::fs::remove_dir_all(root);
    }
}
