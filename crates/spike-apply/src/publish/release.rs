use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use flate2::read::GzDecoder;
use serde::Deserialize;

use crate::configuration::{IoMessage, Session};
use crate::digest::sha256;
use crate::lease::read_regular;
use crate::private_file::{directory, remove};
use crate::snapshot::valid_digest;
use crate::system::value;

use crate::updates::Product;

pub(crate) const API: &str = "https://api.github.com";
const MANIFEST: &str = "RELEASE-MANIFEST.json";
const MAX_ARCHIVE: u64 = 64 << 20;
const MAX_UNPACKED: u64 = 128 << 20;

#[derive(Deserialize)]
pub(crate) struct Metadata {
    pub(crate) tag_name: String,
    #[serde(default)]
    pub(crate) draft: bool,
    pub(crate) prerelease: Option<bool>,
    pub(crate) published_at: Option<String>,
    pub(crate) body: Option<String>,
    assets: Vec<Asset>,
}

impl Metadata {
    pub(crate) fn installable(&self, product: Product, package: &str) -> bool {
        trusted_asset(self, product, MANIFEST).is_some()
            && trusted_asset(self, product, &format!("{package}.tar.gz")).is_some()
    }
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    url: String,
    browser_download_url: Option<String>,
}

#[derive(Deserialize)]
struct Manifest {
    schema_version: Option<u32>,
    commit: Option<String>,
    tag: String,
    version: String,
    artifacts: Vec<Artifact>,
}

#[derive(Deserialize)]
struct Artifact {
    target: String,
    filename: String,
    sha256: String,
}

pub(crate) fn download(
    session: &mut Session<'_>,
    version: &str,
) -> Result<(PathBuf, String), String> {
    let result = download_inner(session, version);
    if result.is_err() {
        let _ = remove(&session.work_path("core"));
    }
    result
}

fn download_inner(session: &mut Session<'_>, version: &str) -> Result<(PathBuf, String), String> {
    const ERROR: &str = "Core download or release verification failed";
    let (package, archive) = verified_archive(session, Product::Core, version)?;
    let candidate = session.work_path("core/spike");
    extract(&archive, &format!("{package}/spike"), &candidate).message(ERROR)?;
    let actual = checked_version(&candidate, "spike", version).message(ERROR)?;
    remove(&archive).message(ERROR)?;
    Ok((candidate, actual))
}

pub(crate) fn checked_version(path: &Path, program: &str, version: &str) -> io::Result<String> {
    let actual = binary_version(path)?;
    let prefix = format!("{program} {version} (");
    let revision = actual
        .strip_prefix(&prefix)
        .and_then(|v| v.strip_suffix(')'));
    if revision.is_none_or(str::is_empty)
        || crate::updates::dev_revision(version).is_some_and(|sha| revision != Some(sha))
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(actual)
}

pub(crate) fn verified_archive(
    session: &mut Session<'_>,
    product: Product,
    version: &str,
) -> Result<(String, PathBuf), String> {
    let error = match product {
        Product::Core => "Core download or release verification failed",
        Product::Luci => "LuCI download or release verification failed",
    };
    product.validate(version)?;
    let target = product.target().ok_or(error)?;
    let repo = product.repo();
    let dir = session.work_path("core");
    directory(&dir).message(error)?;
    let transfer = Transfer::new().message(error)?;
    let package = product.package(version, target);
    let filename = format!("{package}.tar.gz");
    let tag = format!("v{version}");
    session.progress(
        "downloading_metadata",
        "Downloading release metadata from GitHub",
    )?;
    let metadata = dir.join("release.json");
    transfer
        .fetch(
            session,
            &format!("{API}/repos/{repo}/releases/tags/{tag}"),
            &metadata,
            2 << 20,
            90,
            "application/vnd.github+json",
        )
        .message(error)?;
    let release: Metadata = decode(&metadata).message(error)?;
    if release.tag_name != tag
        || release.draft
        || release
            .prerelease
            .is_some_and(|pre| pre != version.split('+').next().unwrap_or("").contains('-'))
    {
        return Err(error.into());
    }
    let manifest_asset = trusted_asset(&release, product, MANIFEST).ok_or(error)?;
    let archive_asset = trusted_asset(&release, product, &filename).ok_or(error)?;
    session.progress(
        "downloading_manifest",
        "Downloading the trusted release manifest",
    )?;
    let manifest = dir.join(MANIFEST);
    transfer
        .fetch(
            session,
            &manifest_asset.url,
            &manifest,
            1 << 20,
            90,
            "application/octet-stream",
        )
        .message(error)?;
    let release_manifest: Manifest = decode(&manifest).message(error)?;
    let expected = artifact(&release_manifest, &tag, version, target, &filename).ok_or(error)?;
    let url = if transfer.mirror {
        let browser = archive_asset.browser_download_url.as_deref().ok_or(error)?;
        if browser != format!("https://github.com/{repo}/releases/download/{tag}/{filename}") {
            return Err(error.into());
        }
        format!("https://ghfast.top/{browser}")
    } else {
        archive_asset.url.clone()
    };
    match product {
        Product::Core => session.progress("downloading_core", "Downloading the release archive")?,
        Product::Luci => {
            session.progress("downloading_luci", "Downloading the LuCI release archive")?
        }
    }
    let archive = dir.join(&filename);
    transfer
        .fetch(
            session,
            &url,
            &archive,
            if product == Product::Core {
                MAX_ARCHIVE
            } else {
                8 << 20
            },
            600,
            "application/octet-stream",
        )
        .message(error)?;
    match product {
        Product::Core => session.progress(
            "verifying_core",
            "Verifying checksum, archive and executable version",
        )?,
        Product::Luci => session.progress("validating_luci", "Validating the LuCI update")?,
    }
    if sha256(read_regular(&archive).message(error)?).message(error)? != expected {
        return Err(error.into());
    }
    Ok((package, archive))
}

pub(crate) struct Transfer {
    config: String,
    source: String,
    mirror: bool,
}

impl Transfer {
    pub(crate) fn new() -> io::Result<Self> {
        let source = value("core_download_source", None, "auto");
        let token = value("core_github_token", None, "");
        if !matches!(source.as_str(), "auto" | "direct" | "spike" | "ghfast")
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || (source == "ghfast" && !token.is_empty())
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut config = String::from(
            "silent\nfail\nlocation\nconnect-timeout = 15\nuser-agent = \"spike-openwrt\"\n",
        );
        if !token.is_empty() {
            config.push_str(&format!("header = \"Authorization: Bearer {token}\"\n"));
        }
        Ok(Self {
            config,
            mirror: source == "ghfast",
            source,
        })
    }

    pub(crate) fn fetch(
        &self,
        session: &Session<'_>,
        url: &str,
        path: &Path,
        limit: u64,
        seconds: u16,
        accept: &str,
    ) -> io::Result<()> {
        use std::io::Write;
        use std::process::Stdio;
        let attempt = |proxy: Option<&str>| -> io::Result<Option<i32>> {
            if crate::signal::interrupted() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            remove(path)?;
            let mut child = Command::new("curl")
                .args([
                    "--disable",
                    "--config",
                    "-",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--max-filesize",
                    &limit.to_string(),
                    "--max-time",
                    &seconds.to_string(),
                    "--header",
                    &format!("Accept: {accept}"),
                    "--output",
                ])
                .arg(path)
                .arg(url)
                .stdin(Stdio::piped())
                .stderr(Stdio::null())
                .stdout(Stdio::null())
                .spawn()?;
            // Avoid credentials in argv, the operation log and on-disk staging.
            let mut input = child.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?;
            let write = input.write_all(self.config.as_bytes()).and_then(|()| {
                input.write_all(
                    proxy
                        .unwrap_or("proxy = \"\"\nnoproxy = \"*\"\n")
                        .as_bytes(),
                )
            });
            drop(input);
            if let Err(error) = write {
                let _ = child.kill();
                child.wait()?;
                return Err(error);
            }
            let status = loop {
                if crate::signal::interrupted() {
                    let _ = child.kill();
                    child.wait()?;
                    return Err(io::ErrorKind::Interrupted.into());
                }
                if let Some(status) = child.try_wait()? {
                    break status;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            };
            Ok(status.code())
        };
        let proxy = match self.source.as_str() {
            "spike" => Some(active_proxy(session)?),
            "auto" => active_proxy(session).ok(),
            _ => None,
        };
        let mut code = attempt(proxy.as_deref())?;
        if self.source == "auto"
            && proxy.is_some()
            && matches!(
                code,
                Some(5 | 6 | 7 | 16 | 18 | 28 | 35 | 52 | 55 | 56 | 92 | 97)
            )
        {
            code = attempt(None)?;
        }
        if code != Some(0) || read_regular(path)?.metadata()?.len() > limit {
            return Err(io::Error::other("asset transfer was incomplete"));
        }
        Ok(())
    }
}

fn active_proxy(session: &Session<'_>) -> io::Result<String> {
    let (address, auth) = session.update_proxy()?;
    let mut config = format!("noproxy = \"\"\nproxy = \"http://{address}\"\n");
    if !auth.is_empty() {
        let escaped = auth.replace('\\', "\\\\").replace('"', "\\\"");
        config.push_str(&format!("proxy-user = \"{escaped}\"\n"));
    }
    Ok(config)
}

pub(crate) fn decode<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<T> {
    Ok(serde_json::from_reader(read_regular(path)?)?)
}

fn trusted_asset<'a>(
    metadata: &'a Metadata,
    product: Product,
    filename: &str,
) -> Option<&'a Asset> {
    let mut matching = metadata
        .assets
        .iter()
        .filter(|asset| asset.name == filename);
    let asset = matching.next()?;
    let id = asset
        .url
        .strip_prefix(&format!("{API}/repos/{}/releases/assets/", product.repo()))?;
    if matching.next().is_some() || id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(asset)
}

fn artifact<'a>(
    manifest: &'a Manifest,
    tag: &str,
    version: &str,
    target: &str,
    filename: &str,
) -> Option<&'a str> {
    if manifest.tag != tag
        || manifest.version != version
        || manifest.schema_version.is_some_and(|s| s != 1)
    {
        return None;
    }
    if let Some(short) = crate::updates::dev_revision(version) {
        let commit = manifest.commit.as_deref()?;
        if !commit.starts_with(short)
            || commit.len() != 40
            || !commit.bytes().all(|c| c.is_ascii_hexdigit())
        {
            return None;
        }
    }
    let mut matches = manifest
        .artifacts
        .iter()
        .filter(|artifact| artifact.target == target);
    let artifact = matches.next()?;
    (matches.next().is_none() && artifact.filename == filename && valid_digest(&artifact.sha256))
        .then_some(artifact.sha256.as_str())
}

#[test]
fn development_archives_must_match_the_tag_revision() {
    let version = "0.1.0-20261231195930-3dc506c7";
    let tag = format!("v{version}");
    let mut manifest = Manifest {
        schema_version: Some(1),
        commit: Some(format!("3dc506c7{}", "0".repeat(32))),
        tag: tag.clone(),
        version: version.into(),
        artifacts: vec![Artifact {
            target: "luci-all".into(),
            filename: "mock-archive".into(),
            sha256: "1".repeat(64),
        }],
    };
    let valid = |m: &Manifest| artifact(m, &tag, version, "luci-all", "mock-archive").is_some();
    assert!(valid(&manifest));
    manifest.schema_version = Some(2);
    assert!(!valid(&manifest));
    manifest.schema_version = Some(1);
    manifest.commit = Some("0".repeat(40));
    assert!(!valid(&manifest));
    manifest.commit = None;
    assert!(!valid(&manifest));
}

fn extract(archive: &Path, wanted: &str, destination: &Path) -> io::Result<()> {
    let mut unpack =
        tar::Archive::new(GzDecoder::new(read_regular(archive)?).take(MAX_UNPACKED + 1));
    let mut found = false;
    for entry in unpack.entries()? {
        let mut entry = entry?;
        if entry.path_bytes() != wanted.as_bytes() {
            continue;
        }
        if found || !entry.header().entry_type().is_file() || entry.size() > MAX_ARCHIVE {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(destination)?;
        if io::copy(&mut entry, &mut output)? != entry.size() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        found = true;
    }
    let reader = unpack.into_inner();
    if !found || reader.limit() == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    fs::set_permissions(destination, fs::Permissions::from_mode(0o755))
}

pub(crate) fn binary_version(binary: &Path) -> io::Result<String> {
    let output = Command::new(binary).arg("--version").output()?;
    let version = std::str::from_utf8(&output.stdout)
        .map_err(|_| io::ErrorKind::InvalidData)?
        .trim_end_matches('\n');
    if !output.status.success()
        || version.is_empty()
        || version.len() > 1024
        || version.chars().any(char::is_control)
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(version.into())
}

pub(crate) fn target() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some("x86_64-unknown-linux-musl"),
        "aarch64" => Some("aarch64-unknown-linux-musl"),
        _ => None,
    }
}

/// A `MAJOR.MINOR.PATCH` release version with optional pre-release and build
/// suffixes made of dot- or dash-separated alphanumeric parts.
pub(crate) fn valid_version(version: &str) -> bool {
    let suffix = |suffix: &str| {
        suffix
            .split(['.', '-'])
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_alphanumeric()))
    };
    let version = match version.split_once('+') {
        Some((version, metadata)) if suffix(metadata) => version,
        Some(_) => return false,
        None => version,
    };
    let version = match version.split_once('-') {
        Some((version, prerelease)) if suffix(prerelease) => version,
        Some(_) => return false,
        None => version,
    };
    let parts: Vec<_> = version.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}
