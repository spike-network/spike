//! `#!MANAGED-CONFIG` parsing for hosted profiles.

use crate::profile::ast::Profile;
use anyhow::{Context, Result, bail, ensure};
use std::time::Duration;

const DEFAULT_INTERVAL: Duration = Duration::from_secs(86_400);
const MIN_INTERVAL: Duration = Duration::from_secs(60);
const MAX_INTERVAL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedConfig {
    pub url: String,
    pub interval: Duration,
    pub strict: bool,
}

impl ManagedConfig {
    pub fn from_profile(profile: &Profile) -> Result<Option<Self>> {
        let Some(meta) = profile
            .meta
            .iter()
            .find(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"))
        else {
            return Ok(None);
        };
        Self::parse(&meta.value).map(Some)
    }

    pub fn parse(value: &str) -> Result<Self> {
        let mut parts = value.split_ascii_whitespace();
        let Some(url) = parts.next().filter(|value| !value.is_empty()) else {
            bail!("#!MANAGED-CONFIG requires a URL");
        };
        let mut interval = DEFAULT_INTERVAL;
        let mut strict = false;
        for part in parts {
            let Some((key, raw)) = part.split_once('=') else {
                bail!("invalid managed-config parameter `{part}`");
            };
            match key.trim().to_ascii_lowercase().as_str() {
                "interval" => {
                    let seconds: u64 = raw
                        .trim()
                        .parse()
                        .context("managed-config interval must be an integer")?;
                    interval = Duration::from_secs(
                        seconds.clamp(MIN_INTERVAL.as_secs(), MAX_INTERVAL.as_secs()),
                    );
                }
                "strict" => {
                    strict = matches!(
                        raw.trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    );
                }
                other => bail!("unknown managed-config parameter `{other}`"),
            }
        }
        ensure!(
            url.starts_with("https://")
                || url.starts_with("http://127.0.0.1")
                || url.starts_with("http://localhost")
                || url.starts_with("http://[::1]"),
            "managed-config URL must be HTTPS or loopback HTTP"
        );
        Ok(Self {
            url: url.to_string(),
            interval,
            strict,
        })
    }

    pub fn still_managed(text: &str) -> bool {
        text.lines().any(|line| {
            line.trim()
                .to_ascii_uppercase()
                .starts_with("#!MANAGED-CONFIG")
        })
    }

    pub fn apply_downloaded_text(dest: &std::path::Path, text: &str) -> Result<bool> {
        if !Self::validate_downloaded_text(text)? {
            return Ok(false);
        }
        Self::replace_profile_text(dest, text)
            .with_context(|| format!("write managed profile {}", dest.display()))?;
        Ok(true)
    }

    #[doc(hidden)]
    pub fn validate_downloaded_text(text: &str) -> Result<bool> {
        ensure!(!text.trim().is_empty(), "managed profile download is empty");
        ensure!(
            text.len() <= 8 * 1024 * 1024,
            "managed profile exceeds 8 MiB"
        );
        if !Self::still_managed(text) {
            return Ok(false);
        }
        Self::from_profile_text(text)?;
        Ok(true)
    }

    #[doc(hidden)]
    pub fn replace_profile_text(dest: &std::path::Path, text: &str) -> Result<()> {
        atomic_write(dest, text.as_bytes())
    }

    /// Managed settings from raw profile text without a full parse.
    #[doc(hidden)]
    pub fn from_profile_text(text: &str) -> Result<Self> {
        let line = text
            .lines()
            .map(str::trim)
            .find(|line| line.to_ascii_uppercase().starts_with("#!MANAGED-CONFIG"))
            .context("managed profile is missing #!MANAGED-CONFIG")?;
        let value = line
            .split_once(|ch: char| ch.is_ascii_whitespace())
            .map(|(_, rest)| rest)
            .unwrap_or("");
        Self::parse(value)
    }
}

fn atomic_write(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .context("managed profile path has no parent directory")?;
    std::fs::create_dir_all(parent)?;
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("profile.conf");
    let temp_prefix = format!(".{filename}.tmp-");
    let _ = crate::atomic_file::cleanup_stale_temps(parent, &temp_prefix, "");
    let temp = parent.join(format!(
        "{temp_prefix}{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let result = (|| -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_meta_exposes_managed_config() {
        let profile = crate::profile::parse_str(
            "#!MANAGED-CONFIG https://config.example.test/a.conf interval=90 strict=true\n\
             [Rule]\nFINAL,DIRECT\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let parsed = ManagedConfig::from_profile(&profile).unwrap().unwrap();
        assert_eq!(parsed.url, "https://config.example.test/a.conf");
        assert_eq!(parsed.interval, Duration::from_secs(90));
        assert!(parsed.strict);
    }

    #[test]
    fn parses_defaults_and_parameters() {
        let parsed = ManagedConfig::parse("https://config.example.test/a.conf").unwrap();
        assert_eq!(parsed.url, "https://config.example.test/a.conf");
        assert_eq!(parsed.interval, DEFAULT_INTERVAL);
        assert!(!parsed.strict);

        let parsed =
            ManagedConfig::parse("https://config.example.test/a.conf interval=120 strict=true")
                .unwrap();
        assert_eq!(parsed.interval, Duration::from_secs(120));
        assert!(parsed.strict);
    }

    #[test]
    fn rejects_public_http() {
        let error = ManagedConfig::parse("http://config.example.test/a.conf")
            .unwrap_err()
            .to_string();
        assert!(error.contains("HTTPS"), "{error}");
    }

    #[test]
    fn writes_managed_text_and_rejects_unmanaged_payload() {
        let dir = std::env::temp_dir().join(format!(
            "spike-managed-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("profile.conf");
        let text = "#!MANAGED-CONFIG https://config.example.test/a.conf interval=120\n\
                    [Rule]\nFINAL,DIRECT\n";
        assert!(ManagedConfig::apply_downloaded_text(&dest, text).unwrap());
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), text);
        assert!(!ManagedConfig::apply_downloaded_text(&dest, "[Rule]\nFINAL,DIRECT\n").unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn validates_downloaded_text_without_touching_disk() {
        let text = "#!MANAGED-CONFIG https://config.example.test/a.conf interval=120\n\
                    [Rule]\nFINAL,DIRECT\n";
        assert!(ManagedConfig::validate_downloaded_text(text).unwrap());
        assert!(!ManagedConfig::validate_downloaded_text("[Rule]\nFINAL,DIRECT\n").unwrap());
    }
}
