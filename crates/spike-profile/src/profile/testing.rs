//! Bounded throughput-test settings from `[Testing]`.

use crate::profile::{Entry, Profile};
use anyhow::{Context, Result, ensure};
use spike_control_types::error::{UserError, UserErrorContext, codes};
use std::collections::BTreeMap;
use std::time::Duration;

pub const DEFAULT_THROUGHPUT_CONCURRENCY: usize = 4;
pub const DEFAULT_THROUGHPUT_DURATION: Duration = Duration::from_secs(10);
pub const DEFAULT_THROUGHPUT_UPLOAD_BYTES: u64 = 1_000_000_000;
pub const MAX_THROUGHPUT_CONCURRENCY: usize = 8;
pub const MAX_THROUGHPUT_DURATION: Duration = Duration::from_secs(60);
pub const MAX_THROUGHPUT_TRANSFER_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestingConfig {
    pub download_url: Option<String>,
    pub upload_url: Option<String>,
    pub download_url_proxy: Option<String>,
    pub upload_url_proxy: Option<String>,
    pub download_concurrency: usize,
    pub upload_concurrency: usize,
    pub download_duration_limit: Duration,
    pub upload_size_limit: u64,
    pub upload_duration_limit: Duration,
}

impl Default for TestingConfig {
    fn default() -> Self {
        Self {
            download_url: None,
            upload_url: None,
            download_url_proxy: None,
            upload_url_proxy: None,
            download_concurrency: DEFAULT_THROUGHPUT_CONCURRENCY,
            upload_concurrency: DEFAULT_THROUGHPUT_CONCURRENCY,
            download_duration_limit: DEFAULT_THROUGHPUT_DURATION,
            upload_size_limit: DEFAULT_THROUGHPUT_UPLOAD_BYTES,
            upload_duration_limit: DEFAULT_THROUGHPUT_DURATION,
        }
    }
}

impl TestingConfig {
    pub fn from_profile(profile: &Profile) -> Result<Self> {
        let mut values = BTreeMap::<String, (&str, usize)>::new();
        for section in profile.sections_named("Testing") {
            for entry in &section.entries {
                let Entry::KeyValue {
                    key, value, line, ..
                } = entry
                else {
                    return Err(UserError::new(&codes::PROFILE_SECTION_LINE_INVALID)
                        .arg("section", "Testing")
                        .arg("line", entry.line())
                        .into());
                };
                let key = key.trim().to_ascii_lowercase();
                if values.insert(key.clone(), (value.trim(), *line)).is_some() {
                    return Err(UserError::new(&codes::PROFILE_SECTION_KEY_DUPLICATE)
                        .arg("section", "Testing")
                        .arg("key", &key)
                        .arg("line", line)
                        .into());
                }
            }
        }

        let mut config = Self::default();
        for (key, (value, line)) in values {
            let context = || {
                UserError::new(&codes::PROFILE_SECTION_VALUE_INVALID)
                    .arg("section", "Testing")
                    .arg("key", &key)
                    .arg("line", line)
            };
            match key.as_str() {
                "download-url" => config.download_url = parse_url(value).user_context(context)?,
                "upload-url" => config.upload_url = parse_url(value).user_context(context)?,
                "download-url-proxy" => {
                    config.download_url_proxy = parse_url(value).user_context(context)?
                }
                "upload-url-proxy" => {
                    config.upload_url_proxy = parse_url(value).user_context(context)?
                }
                "download-concurrency" => {
                    config.download_concurrency = parse_concurrency(value).user_context(context)?
                }
                "upload-concurrency" => {
                    config.upload_concurrency = parse_concurrency(value).user_context(context)?
                }
                "download-duration-limit" => {
                    config.download_duration_limit = parse_duration(value).user_context(context)?
                }
                "upload-duration-limit" => {
                    config.upload_duration_limit = parse_duration(value).user_context(context)?
                }
                "upload-size-limit" => {
                    config.upload_size_limit = parse_size(value).user_context(context)?
                }
                _ => {
                    return Err(UserError::new(&codes::PROFILE_SECTION_KEY_UNKNOWN)
                        .arg("section", "Testing")
                        .arg("key", key)
                        .arg("line", line)
                        .into());
                }
            }
        }
        Ok(config)
    }

    pub fn configured_url(&self, upload: bool, policy: &str) -> Option<&str> {
        let direct = policy == "DIRECT";
        match (upload, direct) {
            (false, false) => self
                .download_url_proxy
                .as_deref()
                .or(self.download_url.as_deref()),
            (true, false) => self
                .upload_url_proxy
                .as_deref()
                .or(self.upload_url.as_deref()),
            (false, true) => self.download_url.as_deref(),
            (true, true) => self.upload_url.as_deref(),
        }
    }
}

fn parse_url(value: &str) -> Result<Option<String>> {
    if value.is_empty() {
        return Ok(None);
    }
    let parsed = url::Url::parse(value).context("expected an absolute HTTP(S) URL")?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https"),
        "URL scheme must be http or https"
    );
    ensure!(parsed.host_str().is_some(), "URL must include a host");
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "URL credentials are not allowed"
    );
    Ok(Some(parsed.to_string()))
}

fn parse_concurrency(value: &str) -> Result<usize> {
    let concurrency = value.parse::<usize>().context("expected an integer")?;
    ensure!(
        (1..=MAX_THROUGHPUT_CONCURRENCY).contains(&concurrency),
        "concurrency must be between 1 and {MAX_THROUGHPUT_CONCURRENCY}"
    );
    Ok(concurrency)
}

fn parse_duration(value: &str) -> Result<Duration> {
    let value = value.trim().to_ascii_lowercase();
    let (number, multiplier) = if let Some(number) = value.strip_suffix("ms") {
        (number, 1_u64)
    } else if let Some(number) = value.strip_suffix('s') {
        (number, 1_000)
    } else if let Some(number) = value.strip_suffix('m') {
        (number, 60_000)
    } else {
        (value.as_str(), 1_000)
    };
    let amount = number
        .trim()
        .parse::<u64>()
        .context("expected a duration")?;
    let millis = amount
        .checked_mul(multiplier)
        .context("duration is too large")?;
    let duration = Duration::from_millis(millis);
    ensure!(!duration.is_zero(), "duration must be greater than zero");
    ensure!(
        duration <= MAX_THROUGHPUT_DURATION,
        "duration exceeds {} seconds",
        MAX_THROUGHPUT_DURATION.as_secs()
    );
    Ok(duration)
}

fn parse_size(value: &str) -> Result<u64> {
    let value = value.trim().to_ascii_lowercase();
    let suffixes = [
        ("gib", 1024_u64.pow(3)),
        ("mib", 1024_u64.pow(2)),
        ("kib", 1024_u64),
        ("gb", 1_000_000_000),
        ("mb", 1_000_000),
        ("kb", 1_000),
        ("b", 1),
    ];
    let (number, multiplier) = suffixes
        .iter()
        .find_map(|(suffix, multiplier)| {
            value
                .strip_suffix(suffix)
                .map(|number| (number, *multiplier))
        })
        .unwrap_or((value.as_str(), 1));
    let amount = number
        .trim()
        .parse::<u64>()
        .context("expected a byte size")?;
    let bytes = amount
        .checked_mul(multiplier)
        .context("size is too large")?;
    ensure!(bytes > 0, "size must be greater than zero");
    ensure!(
        bytes <= MAX_THROUGHPUT_TRANSFER_BYTES,
        "size exceeds {MAX_THROUGHPUT_TRANSFER_BYTES} bytes"
    );
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    #[test]
    fn parses_bounded_testing_settings() {
        let profile = parse_str(
            "[Testing]\n\
             download-url = http://download.example.test/data\n\
             upload-url-proxy = https://upload.example.test/put\n\
             download-concurrency = 2\n\
             upload-concurrency = 3\n\
             download-duration-limit = 1500ms\n\
             upload-size-limit = 8MiB\n\
             upload-duration-limit = 2s\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let config = TestingConfig::from_profile(&profile).unwrap();
        assert_eq!(config.download_concurrency, 2);
        assert_eq!(config.upload_concurrency, 3);
        assert_eq!(config.download_duration_limit, Duration::from_millis(1500));
        assert_eq!(config.upload_size_limit, 8 * 1024 * 1024);
        assert_eq!(config.upload_duration_limit, Duration::from_secs(2));
        assert_eq!(
            config.configured_url(false, "DIRECT"),
            Some("http://download.example.test/data")
        );
        assert_eq!(
            config.configured_url(true, "Proxy"),
            Some("https://upload.example.test/put")
        );
    }

    #[test]
    fn rejects_unsafe_or_unbounded_settings() {
        for source in [
            "[Testing]\ndownload-url = file:///tmp/data\n",
            "[Testing]\ndownload-concurrency = 9\n",
            "[Testing]\ndownload-duration-limit = 61s\n",
            "[Testing]\nupload-size-limit = 5GiB\n",
            "[Testing]\nunknown = value\n",
        ] {
            let profile = parse_str(source, &ParseOptions::default()).unwrap();
            assert!(TestingConfig::from_profile(&profile).is_err(), "{source}");
        }
    }

    /// Profile text, expected code, expected args.
    type CodedCase = (
        &'static str,
        &'static str,
        &'static [(&'static str, &'static str)],
    );

    #[test]
    fn testing_errors_carry_codes_and_lines() {
        let cases: [CodedCase; 3] = [
            (
                "[Testing]\nmock-key = 1\n",
                "profile.section_key_unknown",
                &[("section", "Testing"), ("key", "mock-key"), ("line", "2")],
            ),
            (
                "[Testing]\ndownload-concurrency = 2\ndownload-concurrency = 3\n",
                "profile.section_key_duplicate",
                &[
                    ("section", "Testing"),
                    ("key", "download-concurrency"),
                    ("line", "3"),
                ],
            ),
            (
                "[Testing]\ndownload-concurrency = 9\n",
                "profile.section_value_invalid",
                &[
                    ("section", "Testing"),
                    ("key", "download-concurrency"),
                    ("line", "2"),
                ],
            ),
        ];
        for (text, code, args) in cases {
            let profile = parse_str(text, &ParseOptions::default()).unwrap();
            let error = TestingConfig::from_profile(&profile).unwrap_err();
            let user = error.downcast_ref::<UserError>().unwrap();
            assert_eq!(user.code(), code, "{error:#}");
            for (name, value) in args {
                assert_eq!(user.args()[name], *value, "{code} {name}");
            }
        }
    }
}
