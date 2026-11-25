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
use crate::private_file::{directory, remove, sibling_write};
use crate::snapshot::valid_digest;
use crate::system::value;

const API: &str = "https://api.github.com";
const REPOSITORY: &str = "spike-network/spike";
const MANIFEST: &str = "RELEASE-MANIFEST.json";
const MAX_ARCHIVE: u64 = 64 << 20;
const MAX_UNPACKED: u64 = 128 << 20;

#[derive(Deserialize)]
struct Metadata {
    tag_name: String,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    url: String,
    browser_download_url: Option<String>,
}

#[derive(Deserialize)]
struct Manifest {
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
        let _ = remove(&session.host.dir.join("core"));
    }
    result
}

fn download_inner(session: &mut Session<'_>, version: &str) -> Result<(PathBuf, String), String> {
    const ERROR: &str = "Core download or release verification failed";
    if !valid_version(version) {
        return Err(ERROR.into());
    }
    let target = target().ok_or(ERROR)?;
    let dir = session.host.dir.join("core");
    directory(&dir).message(ERROR)?;
    let config = dir.join("curl.conf");
    let source = value("core_download_source", None, "direct");
    prepare_curl(session, &config, &source).message(ERROR)?;
    let package = format!("spike-v{version}-{target}");
    let filename = format!("{package}.tar.gz");
    let tag = format!("v{version}");

    session.progress(
        "downloading_metadata",
        "Downloading release metadata from GitHub",
    )?;
    let metadata = dir.join("release.json");
    fetch(
        &config,
        &format!("{API}/repos/{REPOSITORY}/releases/tags/{tag}"),
        &metadata,
        2 << 20,
        90,
        "application/vnd.github+json",
    )
    .message(ERROR)?;
    let release: Metadata = decode(&metadata).message(ERROR)?;
    if release.tag_name != tag {
        return Err(ERROR.into());
    }
    let manifest_asset = trusted_asset(&release, MANIFEST).ok_or(ERROR)?;
    let archive_asset = trusted_asset(&release, &filename).ok_or(ERROR)?;

    session.progress(
        "downloading_manifest",
        "Downloading the trusted release manifest",
    )?;
    let manifest = dir.join(MANIFEST);
    fetch(
        &config,
        &manifest_asset.url,
        &manifest,
        1 << 20,
        90,
        "application/octet-stream",
    )
    .message(ERROR)?;
    let release_manifest: Manifest = decode(&manifest).message(ERROR)?;
    let expected = artifact(&release_manifest, &tag, version, target, &filename).ok_or(ERROR)?;
    let url = if source == "ghfast" {
        let browser = archive_asset.browser_download_url.as_deref().ok_or(ERROR)?;
        if browser != format!("https://github.com/{REPOSITORY}/releases/download/{tag}/{filename}")
        {
            return Err(ERROR.into());
        }
        format!("https://ghfast.top/{browser}")
    } else {
        archive_asset.url.clone()
    };

    session.progress("downloading_core", "Downloading the release archive")?;
    let archive = dir.join(&filename);
    fetch(
        &config,
        &url,
        &archive,
        MAX_ARCHIVE,
        600,
        "application/octet-stream",
    )
    .message(ERROR)?;
    remove(&config).message(ERROR)?;
    session.progress(
        "verifying_core",
        "Verifying checksum, archive and executable version",
    )?;
    if sha256(read_regular(&archive).message(ERROR)?).message(ERROR)? != expected {
        return Err(ERROR.into());
    }
    let candidate = dir.join("spike");
    extract(&archive, &format!("{package}/spike"), &candidate).message(ERROR)?;
    let actual = binary_version(&candidate).message(ERROR)?;
    if !actual.starts_with(&format!("spike {version} (")) {
        return Err(ERROR.into());
    }
    for path in [&metadata, &manifest, &archive] {
        remove(path).message(ERROR)?;
    }
    Ok((candidate, actual))
}

fn prepare_curl(session: &Session<'_>, config: &Path, source: &str) -> io::Result<()> {
    let token = value("core_github_token", None, "");
    if !matches!(source, "direct" | "spike" | "ghfast")
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        || (source == "ghfast" && !token.is_empty())
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut contents = String::from(
        "silent\nshow-error\nfail\nlocation\nconnect-timeout = 20\nretry = 2\nuser-agent = \"spike-openwrt\"\n",
    );
    use std::fmt::Write;
    if !token.is_empty() {
        let _ = writeln!(contents, "header = \"Authorization: Bearer {token}\"");
    }
    if source == "spike" {
        let port = value("mixed_port", None, "6152");
        if session.host.pids()?.is_empty()
            || port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let _ = writeln!(contents, "proxy = \"http://127.0.0.1:{port}\"");
        let auth = value("proxy_auth", None, "");
        if auth.chars().any(char::is_control) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if !auth.is_empty() {
            let escaped = auth.replace('\\', "\\\\").replace('"', "\\\"");
            let _ = writeln!(contents, "proxy-user = \"{escaped}\"");
        }
    }
    sibling_write(config, contents.as_bytes())
}

fn fetch(
    config: &Path,
    url: &str,
    path: &Path,
    limit: u64,
    seconds: u16,
    accept: &str,
) -> io::Result<()> {
    let status = Command::new("curl")
        .arg("--disable")
        .arg("--config")
        .arg(config)
        .args([
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-filesize",
        ])
        .arg(limit.to_string())
        .arg("--max-time")
        .arg(seconds.to_string())
        .arg("--header")
        .arg(format!("Accept: {accept}"))
        .arg("--output")
        .arg(path)
        .arg(url)
        .status()?;
    if !status.success() || read_regular(path)?.metadata()?.len() > limit {
        return Err(io::Error::other("Core asset transfer was incomplete"));
    }
    Ok(())
}

fn decode<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<T> {
    Ok(serde_json::from_reader(read_regular(path)?)?)
}

fn trusted_asset<'a>(metadata: &'a Metadata, filename: &str) -> Option<&'a Asset> {
    let mut matching = metadata
        .assets
        .iter()
        .filter(|asset| asset.name == filename);
    let asset = matching.next()?;
    let id = asset
        .url
        .strip_prefix(&format!("{API}/repos/{REPOSITORY}/releases/assets/"))?;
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
    if manifest.tag != tag || manifest.version != version {
        return None;
    }
    let mut matches = manifest
        .artifacts
        .iter()
        .filter(|artifact| artifact.target == target);
    let artifact = matches.next()?;
    (matches.next().is_none() && artifact.filename == filename && valid_digest(&artifact.sha256))
        .then_some(artifact.sha256.as_str())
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

fn target() -> Option<&'static str> {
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
