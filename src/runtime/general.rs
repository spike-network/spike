//! Typed `[General]` settings consumed by the runtime.
//!
//! Schema recognition lives in `profile::general`; this module turns known keys
//! into values the data plane actually uses. Unimplemented keys are still
//! accepted by the profile whitelist and simply ignored here until wired.

use crate::profile::{Entry, Profile};
use std::time::Duration;
use tracing::warn;

/// Surge `loglevel` values → tracing filter directives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogLevel {
    Verbose,
    #[default]
    Info,
    Notify,
    Warning,
}

impl LogLevel {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "verbose" => Some(Self::Verbose),
            "info" => Some(Self::Info),
            "notify" => Some(Self::Notify),
            "warning" | "warn" => Some(Self::Warning),
            _ => None,
        }
    }

    /// EnvFilter directive when `RUST_LOG` is unset.
    pub fn env_filter(&self) -> &'static str {
        match self {
            // verbose: full debug for spike crates
            Self::Verbose => "spike=debug,warn",
            Self::Info => "info",
            // notify ≈ info but quieter on noisy deps
            Self::Notify => "spike=info,warn",
            Self::Warning => "warn",
        }
    }
}

/// Runtime view of `[General]`.
#[derive(Debug, Clone)]
pub struct GeneralSettings {
    pub loglevel: LogLevel,
}

impl Default for GeneralSettings {
    fn default() -> Self {
        Self {
            loglevel: LogLevel::Info,
        }
    }
}

impl GeneralSettings {
    pub fn from_profile(profile: &Profile) -> Self {
        let mut s = Self::default();
        let Some(section) = profile.first_section("General") else {
            return s;
        };
        for entry in &section.entries {
            let Entry::KeyValue { key, value, .. } = entry else {
                continue;
            };
            let v = value.trim();
            match key.to_ascii_lowercase().as_str() {
                "loglevel" => {
                    if let Some(level) = LogLevel::parse(v) {
                        s.loglevel = level;
                    } else {
                        warn!(value = %v, "unknown [General] loglevel; using info");
                    }
                }
                _ => {}
            }
        }
        s
    }
}

/// Shared helpers for duration/bool parsing used by later General options.
#[allow(dead_code)]
pub(crate) fn parse_bool(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" => Some(false),
        _ => None,
    }
}

#[allow(dead_code)]
pub(crate) fn parse_duration_secs(v: &str) -> Option<Duration> {
    let t = v.trim();
    if let Ok(secs) = t.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    // fractional seconds (e.g. test-timeout = 0.5)
    if let Ok(f) = t.parse::<f64>() {
        if f >= 0.0 && f.is_finite() {
            return Some(Duration::from_secs_f64(f));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{parse_str, ParseOptions};

    #[test]
    fn loglevel_from_profile() {
        let p = parse_str(
            "[General]\nloglevel = warning\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let g = GeneralSettings::from_profile(&p);
        assert_eq!(g.loglevel, LogLevel::Warning);
        assert_eq!(g.loglevel.env_filter(), "warn");
    }

    #[test]
    fn loglevel_default() {
        let p = parse_str(
            "[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let g = GeneralSettings::from_profile(&p);
        assert_eq!(g.loglevel, LogLevel::Info);
    }
}
