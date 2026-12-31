//! Channel policy, release discovery and the local (network-free) update view.
use std::io;
use std::path::PathBuf;

use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::configuration::{IoMessage, Session, check_interrupted};
use crate::lease::{read_line, read_regular};
use crate::operation::{Paths, Reply, ResultState, env_path, epoch};
use crate::private_file::{directory, sibling_write};
use crate::release::{self, Metadata, Transfer};
use crate::system::value;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Product {
    Core,
    Luci,
    Apply,
}

impl Product {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Luci => "luci",
            Self::Apply => "apply",
        }
    }

    pub(crate) fn repo(self) -> &'static str {
        match self {
            Self::Core | Self::Apply => "spike-network/spike",
            Self::Luci => "spike-network/luci-app-spike",
        }
    }

    /// Core updates keep the allocator of the installed engine.
    pub(crate) fn target(self, paths: &Paths) -> Option<String> {
        let native = release::target();
        match self {
            Self::Core if release::uses_mimalloc(&paths.binary) => {
                native.map(|target| format!("{target}-mimalloc"))
            }
            Self::Core | Self::Apply => native.map(Into::into),
            Self::Luci => Some("luci-all".into()),
        }
    }

    pub(crate) fn package(self, version: &str, target: &str) -> String {
        match self {
            Self::Core | Self::Apply => format!("spike-v{version}-{target}"),
            Self::Luci => format!("luci-app-spike-v{version}-all"),
        }
    }

    pub(crate) fn channel(self) -> String {
        value(&format!("{}_release_channel", self.name()), None, "stable")
    }

    pub(crate) fn validate(self, version: &str) -> Result<(), &'static str> {
        self.allowed(&self.channel(), version).map(|_| ())
    }

    pub(crate) fn allowed(self, channel: &str, version: &str) -> Result<Version, &'static str> {
        let invalid = match self {
            Self::Core => "invalid Core version",
            Self::Luci => "invalid LuCI version",
            Self::Apply => "invalid coordinator version",
        };
        if version.len() > 96 {
            return Err(invalid);
        }
        let parsed = Version::parse(version).map_err(|_| invalid)?;
        match channel {
            "stable" if !parsed.pre.is_empty() || !parsed.build.is_empty() => Err(match self {
                Self::Core => "stable channel requires a stable Core version",
                Self::Luci => "stable channel requires a stable LuCI version",
                Self::Apply => "stable channel requires a stable coordinator version",
            }),
            "beta" if !parsed.build.is_empty() => {
                Err("beta channel does not accept build metadata")
            }
            "beta" if dev_parts(&parsed).is_some() => {
                Err("beta channel does not accept development builds")
            }
            "dev" if development(&parsed).is_none() => {
                Err("dev channel requires a timestamped development version")
            }
            "stable" | "beta" | "dev" | "manual" => Ok(parsed),
            _ => Err(match self {
                Self::Core => "invalid Core release channel",
                Self::Luci => "invalid LuCI release channel",
                Self::Apply => "invalid coordinator release channel",
            }),
        }
    }

    fn cache(self, paths: &Paths) -> PathBuf {
        paths.run.join(format!("{}-updates.json", self.name()))
    }

    fn installed(self, paths: &Paths) -> String {
        match self {
            Self::Core => release::binary_version(&paths.binary)
                .ok()
                .and_then(|line| {
                    line.strip_prefix("spike ")?
                        .split_once(' ')
                        .map(|p| p.0.to_owned())
                }),
            Self::Luci => read_line(&luci_root().join("usr/share/spike/luci-version")).ok(),
            Self::Apply => Some(crate::VERSION.to_owned()),
        }
        .filter(|v| v.len() <= 96 && Version::parse(v).is_ok())
        .unwrap_or_default()
    }

    fn view(self, paths: &Paths) -> Value {
        let channel = self.channel();
        let installed = self.installed(paths);
        let cache: Check = read_regular(&self.cache(paths))
            .ok()
            .and_then(|file| serde_json::from_reader::<_, Check>(file).ok())
            .filter(|c| c.channel == channel)
            .unwrap_or_default();
        let available = self
            .allowed(&channel, &cache.latest)
            .is_ok_and(|latest| newer(&latest, &installed));
        json!({
            "installed": installed, "channel":channel, "checked_at":cache.checked_at,
            "latest":cache.latest, "available":available, "published_at":cache.published_at,
            "notes":cache.notes, "failed":cache.failed, "prepared":self.prepared(paths,&channel),
            "recovery_pending": paths.journal_present(&format!("{}/recovery", self.name())).unwrap_or(true),
            "rollback_available": match self {
                Self::Core => read_regular(&crate::core_journal::slot_path(paths)).is_ok(),
                Self::Luci => paths.state.join("luci/rollback").is_dir(),
                Self::Apply => crate::coordinator::rollback_available(paths),
            }
        })
    }
}

pub(crate) fn luci_root() -> PathBuf {
    env_path("SPIKE_LUCI_ROOT", "/")
}

// Reserve the entire shape, including impossible dates, outside the beta channel.
fn dev_parts(v: &Version) -> Option<(&str, &str)> {
    let (stamp, sha) = v.pre.split_once('-')?;
    if !v.build.is_empty()
        || !matches!(stamp.len(), 12 | 14)
        || !stamp.bytes().all(|b| b.is_ascii_digit())
        || sha.len() != 8
        || !sha
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    Some((stamp, sha))
}

pub(crate) fn dev_revision(version: &str) -> Option<&str> {
    let parsed = Version::parse(version).ok()?;
    dev_parts(&parsed)?;
    version.rsplit_once('-').map(|(_, revision)| revision)
}

// Fixed-width UTC+8 calendar stamps sort chronologically. Git ids are identity,
// never an ordering key, including the rare case of two builds in one second.
fn development(v: &Version) -> Option<u64> {
    let (stamp, _) = dev_parts(v)?;
    let number = stamp.parse::<u64>().ok()? * if stamp.len() == 12 { 100 } else { 1 };
    let year = number / 10_000_000_000;
    let days = match number / 100_000_000 % 100 {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(400) || (year.is_multiple_of(4) && !year.is_multiple_of(100)) => {
            29
        }
        2 => 28,
        _ => return None,
    };
    (year >= 1000
        && (1..=days).contains(&(number / 1_000_000 % 100))
        && number / 10_000 % 100 < 24
        && number / 100 % 100 < 60
        && number % 100 < 60)
        .then_some(number)
}

fn newer(candidate: &Version, current: &str) -> bool {
    let Ok(old) = Version::parse(current) else {
        return true;
    };
    let base = |v: &Version| (v.major, v.minor, v.patch);
    if base(candidate) != base(&old) {
        return base(candidate) > base(&old);
    }
    match (development(candidate), development(&old)) {
        (Some(a), Some(b)) => a > b,
        // Explicitly switching to the development channel is opt-in.
        (Some(_), None) => true,
        _ => candidate.cmp_precedence(&old).is_gt(),
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Check {
    channel: String,
    checked_at: u64,
    latest: String,
    published_at: String,
    notes: String,
    failed: bool,
}

pub(crate) fn status(paths: &Paths) -> Reply {
    Reply::new(
        0,
        json!({"ok":true, "core":Product::Core.view(paths), "luci":Product::Luci.view(paths),
            "apply":Product::Apply.view(paths)}),
    )
}

pub(crate) fn check(session: &mut Session<'_>) -> Result<(), String> {
    const ERROR: &str = "Update check failed";
    session.progress("checking_updates", "Checking for updates")?;
    let dir = session.work_path("core");
    directory(&dir).message(ERROR)?;
    let mut failed = false;
    // Both native programs ship in one archive. Scan the repository only once,
    // even when their selected channels differ.
    for products in [&[Product::Core, Product::Apply][..], &[Product::Luci][..]] {
        check_interrupted()?;
        let mut checks: Vec<_> = products
            .iter()
            .copied()
            .map(|product| {
                (
                    product,
                    Check {
                        channel: product.channel(),
                        checked_at: epoch(),
                        ..Check::default()
                    },
                )
            })
            .filter(|(_, check)| check.channel != "manual")
            .collect();
        if checks.is_empty() {
            continue;
        }
        let unavailable = discover(session, &mut checks).is_err();
        for (product, mut entry) in checks {
            check_interrupted()?;
            if unavailable || !matches!(entry.channel.as_str(), "stable" | "beta" | "dev") {
                entry = Check {
                    channel: entry.channel,
                    checked_at: entry.checked_at,
                    failed: true,
                    ..Check::default()
                };
                failed = true;
            }
            sibling_write(
                &product.cache(session.paths()),
                &serde_json::to_vec(&entry)
                    .map_err(io::Error::from)
                    .message(ERROR)?,
            )
            .message(ERROR)?;
        }
    }
    check_interrupted()?;
    if failed {
        return Err(ERROR.into());
    }
    session.terminal("checked", ResultState::Succeeded, "Update check completed");
    Ok(())
}

fn discover(session: &Session<'_>, checks: &mut [(Product, Check)]) -> io::Result<()> {
    let product = checks[0].0;
    let targets = checks
        .iter()
        .map(|(kind, _)| kind.target(session.paths()))
        .collect::<Option<Vec<_>>>()
        .ok_or(io::ErrorKind::Unsupported)?;
    let dir = session.work_path("core");
    let transfer = Transfer::new()?;
    let listing = dir.join("releases.json");
    // A bounded scan must not report a partial catalogue as authoritative.
    for page in 1..=10 {
        let url = format!(
            "{}/repos/{}/releases?per_page=50&page={page}",
            release::API,
            product.repo()
        );
        transfer.fetch(
            session,
            &url,
            &listing,
            4 << 20,
            30,
            "application/vnd.github+json",
        )?;
        let entries: Vec<Metadata> = release::decode(&listing)?;
        let last = entries.len() < 50;
        for entry in entries {
            let Some(version) = entry.tag_name.strip_prefix('v') else {
                continue;
            };
            if entry.draft {
                continue;
            }
            for ((kind, result), target) in checks.iter_mut().zip(&targets) {
                let Ok(parsed) = kind.allowed(&result.channel, version) else {
                    continue;
                };
                if entry.prerelease != Some(!parsed.pre.is_empty())
                    || !newer(&parsed, &result.latest)
                    || !entry.installable(*kind, &kind.package(version, target))
                {
                    continue;
                }
                result.latest = version.into();
                result.published_at = entry
                    .published_at
                    .as_deref()
                    .unwrap_or_default()
                    .chars()
                    .take(32)
                    .collect();
                result.notes = entry
                    .body
                    .as_deref()
                    .unwrap_or_default()
                    .chars()
                    .take(1024)
                    .collect();
            }
        }
        if last {
            return Ok(());
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn channel_filters_and_version_order() {
        let product = Product::Core;
        assert!(product.allowed("beta", "0.1.0-alpha--1").is_ok());
        assert!(product.allowed("manual", "0.1.0+build--3").is_ok());
        assert!(product.allowed("manual", "0.1.0-alpha..1").is_err());
        let dev = "0.1.0-20261231195930-3dc506c7";
        assert!(product.allowed("dev", dev).is_ok());
        for invalid in [
            "0.1.0-20260229195930-3dc506c7",
            "0.1.0-20261231246000-3dc506c7",
            "0.1.0-20261231195930-3DC506C7",
            "0.1.0-20261231195930-3dc506c7+a",
            "0.1.0-beta.1",
            "0.1.0",
        ] {
            assert!(product.allowed("dev", invalid).is_err());
        }
        assert!(product.allowed("stable", dev).is_err());
        assert!(product.allowed("beta", dev).is_err());
        assert!(
            product
                .allowed("beta", "0.1.0-20260229195930-3dc506c7")
                .is_err()
        );
        let newer_than = |a: &str, b: &str| newer(&Version::parse(a).unwrap(), b);
        assert!(newer_than(dev, "0.1.0-202612311959-ffffffff"));
        assert!(!newer_than(dev, "0.1.0-20261231195930-00000000"));
        assert!(!newer_than(dev, "0.1.1"));
        assert!(newer_than("0.1.0-beta.10", "0.1.0-beta.9"));
        assert!(newer_than("0.1.0", "0.1.0-beta.10"));
        assert!(!newer_than("0.1.0-beta.10", "0.1.0"));
        assert!(newer_than("0.10.0", "0.9.0"));
    }
}
