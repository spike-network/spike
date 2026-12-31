//! Release targets, channels and version ordering shared by update checks and installation.
use std::path::{Path, PathBuf};

use semver::Version;

use crate::operation::{Paths, env_path};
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
        let native = native_target();
        match self {
            Self::Core if uses_mimalloc(&paths.binary) => {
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
}

/// Engines released before the choice existed do not name their allocator.
fn uses_mimalloc(binary: &Path) -> bool {
    crate::probe::output(binary, "api-info")
        .ok()
        .and_then(|output| serde_json::from_slice::<serde_json::Value>(&output).ok())
        .is_some_and(|info| info["allocator"] == "mimalloc")
}

pub(crate) fn native_target() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some("x86_64-unknown-linux-musl"),
        "aarch64" => Some("aarch64-unknown-linux-musl"),
        _ => None,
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

pub(crate) fn newer(candidate: &Version, current: &str) -> bool {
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
