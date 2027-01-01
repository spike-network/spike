use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use serde::Deserialize;

use crate::configuration::{IoMessage, Session};
use crate::digest::sha256;
use crate::lease::read_regular;
use crate::private_file::{directory, remove};
use crate::snapshot::valid_digest;
use crate::system::value;

use crate::product::Product;

#[path = "release_ranges.rs"]
mod ranges;

pub(crate) const API: &str = "https://api.github.com";
const MANIFEST: &str = "RELEASE-MANIFEST.json";
const MAX_ARCHIVE: u64 = 64 << 20;
const MAX_UNPACKED: u64 = 128 << 20;
const MAX_RESUME_REQUESTS: u8 = 4;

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
    size: Option<u64>,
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
        || crate::product::dev_revision(version).is_some_and(|sha| revision != Some(sha))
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
        Product::Apply => "Coordinator download or release verification failed",
    };
    product.validate(version)?;
    let target = product.target(session.paths()).ok_or(error)?;
    let repo = product.repo();
    let dir = session.work_path("core");
    directory(&dir).message(error)?;
    let transfer = Transfer::new().message(error)?;
    let package = product.package(version, &target);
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
            Download::Metadata,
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
        .fetch(session, &manifest_asset.url, &manifest, Download::Manifest)
        .message(error)?;
    let release_manifest: Manifest = decode(&manifest).message(error)?;
    let expected = artifact(&release_manifest, &tag, version, &target, &filename).ok_or(error)?;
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
        Product::Apply => session.progress(
            "downloading_coordinator",
            "Downloading the coordinator archive",
        )?,
    }
    let archive = dir.join(&filename);
    transfer
        .fetch(
            session,
            &url,
            &archive,
            Download::Archive {
                limit: if product == Product::Luci {
                    8 << 20
                } else {
                    MAX_ARCHIVE
                },
                size: archive_asset.size,
            },
        )
        .message(error)?;
    match product {
        Product::Core => session.progress(
            "verifying_core",
            "Verifying checksum, archive and executable version",
        )?,
        Product::Luci => session.progress("validating_luci", "Validating the LuCI update")?,
        Product::Apply => session.progress(
            "validating_coordinator",
            "Validating the coordinator update",
        )?,
    }
    if sha256(read_regular(&archive).message(error)?).message(error)? != expected {
        return Err(error.into());
    }
    Ok((package, archive))
}

pub(crate) enum Download {
    Catalogue,
    Metadata,
    Manifest,
    Archive { limit: u64, size: Option<u64> },
}

pub(crate) struct Transfer {
    config: String,
    source: String,
    mirror: bool,
}

fn curl_request(limit: u64, seconds: u64, accept: &str) -> Command {
    let mut curl = Command::new("curl");
    curl.args([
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
    ]);
    curl
}

fn resumable(status: std::process::ExitStatus) -> bool {
    matches!(status.code(), Some(16 | 18 | 28 | 52 | 55 | 56 | 92))
}

fn watch_transfer(curl: &mut Command, resume: u8, reconnect_rate: u64) {
    // On the last attempt there is no connection left to try. Keep the
    // deadline and stall detection, but let a slow transfer make progress.
    let rate = if resume == MAX_RESUME_REQUESTS {
        1
    } else {
        reconnect_rate
    };
    curl.args(["--speed-time", "30", "--speed-limit", &rate.to_string()]);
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
        download: Download,
    ) -> io::Result<()> {
        let (limit, seconds, accept) = match download {
            Download::Catalogue => (4 << 20, 30_u64, "application/vnd.github+json"),
            Download::Metadata => (2 << 20, 90, "application/vnd.github+json"),
            Download::Manifest => (1 << 20, 90, "application/octet-stream"),
            Download::Archive { limit, size } => {
                if size.is_some_and(|n| n == 0 || n > limit) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                (limit, 600, "application/octet-stream")
            }
        };
        let attempt = |proxy: Option<&str>, offset: u64, remaining: u64, resume: u8| {
            if crate::signal::interrupted() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let mut curl = curl_request(limit - offset, remaining, accept);
            if let Download::Archive { size, .. } = download {
                // Reconnect when a sustained stall would exhaust the archive budget.
                let rate = size
                    .unwrap_or(1)
                    .saturating_sub(offset)
                    .div_ceil(remaining)
                    .max(1024);
                watch_transfer(&mut curl, resume, rate);
            }
            if offset == 0 {
                remove(path)?;
            } else {
                curl.arg("--continue-at").arg(offset.to_string());
            }
            curl.args(["--write-out", "%{http_connect}", "--output"])
                .arg(path)
                .arg(url);
            self.run_curl(curl, proxy, None)
        };
        let mut started = Instant::now();
        let mut proxy = match self.source.as_str() {
            "spike" => Some(active_proxy(session)?),
            "auto" => active_proxy(session).ok(),
            _ => None,
        };
        let mut output = attempt(proxy.as_deref(), 0, seconds, 0)?;
        let transport_failed = match output.status.code() {
            Some(5 | 6 | 7 | 16 | 18 | 28 | 35 | 52 | 55 | 56 | 92 | 97) => true,
            // --fail also returns 22 for origin errors after a successful CONNECT.
            Some(22) => matches!(output.stdout.as_slice(), b"502" | b"503" | b"504"),
            _ => false,
        };
        if self.source == "auto" && proxy.is_some() && transport_failed {
            // Do not carry partial bytes or proxy credentials across routes.
            proxy = None;
            started = Instant::now();
            output = attempt(None, 0, seconds, 0)?;
        }
        let mut complete = output.status.success();
        if let Download::Archive { size, .. } = download {
            let mut offset = 0;
            for resume in 1..=MAX_RESUME_REQUESTS {
                if !resumable(output.status) {
                    break;
                }
                let remaining = seconds.saturating_sub(started.elapsed().as_secs());
                let written = read_regular(path)?.metadata()?.len();
                if remaining == 0 || written <= offset || written >= size.unwrap_or(limit) {
                    break;
                }
                if proxy.is_none()
                    && !self.mirror
                    && let Some(end) = size
                    && end - written >= 4 << 20
                {
                    self.resume_ranges(
                        url,
                        path,
                        written..end,
                        started + Duration::from_secs(seconds),
                    )?;
                    complete = true;
                    break;
                }
                offset = written;
                output = attempt(proxy.as_deref(), offset, remaining, resume)?;
                complete = output.status.success();
            }
        }
        if !complete {
            return Err(io::Error::other("asset transfer was incomplete"));
        }
        let length = read_regular(path)?.metadata()?.len();
        if length > limit
            || matches!(download, Download::Archive { size: Some(n), .. } if n != length)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    fn run_curl(
        &self,
        mut curl: Command,
        proxy: Option<&str>,
        cancelled: Option<&AtomicBool>,
    ) -> io::Result<std::process::Output> {
        use std::io::Write;
        use std::process::Stdio;

        let mut child = curl
            .stdin(Stdio::piped())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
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
        loop {
            if crate::signal::interrupted()
                || cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed))
            {
                let _ = child.kill();
                child.wait()?;
                return Err(io::ErrorKind::Interrupted.into());
            }
            if child.try_wait()?.is_some() {
                // Only a three-digit HTTP status goes to stdout.
                return child.wait_with_output();
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }
}

fn active_proxy(session: &Session<'_>) -> io::Result<String> {
    let (address, auth) = crate::update_proxy::resolve(session.paths())?;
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
    if let Some(short) = crate::product::dev_revision(version) {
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

pub(crate) fn extract(archive: &Path, wanted: &str, destination: &Path) -> io::Result<()> {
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
    let output = crate::probe::output(binary, "--version")?;
    let version = std::str::from_utf8(&output)
        .map_err(|_| io::ErrorKind::InvalidData)?
        .trim_end_matches('\n');
    if version.is_empty() || version.len() > 1024 || version.chars().any(char::is_control) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(version.into())
}
