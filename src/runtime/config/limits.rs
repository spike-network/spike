//! Spike-native runtime resource and timeout boundaries.

use anyhow::{Result, ensure};
use std::time::Duration;
#[cfg(unix)]
use tracing::{info, warn};

pub const DEFAULT_MAX_CONNECTIONS: usize = 4096;
pub const DEFAULT_MAX_CONTROL_CONNECTIONS: usize = 64;
pub const DEFAULT_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const DEFAULT_UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_SHUTDOWN_DEADLINE: Duration = Duration::from_secs(10);
pub const MAX_CONFIGURED_CONNECTIONS: usize = 1_000_000;
pub const MAX_CONFIGURED_TIMEOUT: Duration = Duration::from_secs(7 * 24 * 60 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeLimits {
    pub max_connections: usize,
    pub max_control_connections: usize,
    pub tcp_idle_timeout: Duration,
    pub udp_session_idle_timeout: Duration,
    pub shutdown_deadline: Duration,
}

impl Default for RuntimeLimits {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_control_connections: DEFAULT_MAX_CONTROL_CONNECTIONS,
            tcp_idle_timeout: DEFAULT_TCP_IDLE_TIMEOUT,
            udp_session_idle_timeout: DEFAULT_UDP_SESSION_IDLE_TIMEOUT,
            shutdown_deadline: DEFAULT_SHUTDOWN_DEADLINE,
        }
    }
}

impl RuntimeLimits {
    pub fn validate(&self) -> Result<()> {
        validate_count("max connections", self.max_connections)?;
        validate_count("max control connections", self.max_control_connections)?;
        validate_timeout("TCP idle timeout", self.tcp_idle_timeout)?;
        validate_timeout("UDP session idle timeout", self.udp_session_idle_timeout)?;
        validate_timeout("shutdown deadline", self.shutdown_deadline)?;
        Ok(())
    }
}

/// Raises the process open-file limit before listeners begin accepting traffic.
///
/// An unprivileged process may raise its soft limit only as far as the hard
/// limit inherited from its service manager. On Linux, the kernel's `nr_open`
/// ceiling is the highest valid finite limit, so requesting `RLIM_INFINITY`
/// would produce a misleading failure even when the process is already at the
/// maximum. Other Unix platforms retain the unlimited target.
pub(crate) fn maximize_open_file_limit() {
    #[cfg(unix)]
    maximize_open_file_limit_unix();
}

#[cfg(unix)]
fn maximize_open_file_limit_unix() {
    let before = match current_open_file_limit() {
        Ok(limit) => limit,
        Err(error) => {
            warn!(error = %error, "cannot inspect process open-file limit");
            return;
        }
    };

    let target = platform_open_file_limit(before);
    let Some(desired) = desired_open_file_limit(before, target) else {
        info!(
            soft_limit = %format_open_file_limit(before.rlim_cur),
            hard_limit = %format_open_file_limit(before.rlim_max),
            target_limit = %format_open_file_limit(target),
            "process open-file limit is already at the available ceiling"
        );
        return;
    };

    match set_open_file_limit(desired) {
        Ok(()) => {
            info!(
                soft_limit = %format_open_file_limit(desired.rlim_cur),
                hard_limit = %format_open_file_limit(desired.rlim_max),
                target_limit = %format_open_file_limit(target),
                "raised process open-file limit to the available ceiling"
            );
        }
        Err(target_error) => {
            let fallback = inherited_hard_limit(before);
            if before.rlim_cur < before.rlim_max {
                match set_open_file_limit(fallback) {
                    Ok(()) => {
                        info!(
                            target_error = %target_error,
                            soft_limit = %format_open_file_limit(fallback.rlim_cur),
                            hard_limit = %format_open_file_limit(fallback.rlim_max),
                            target_limit = %format_open_file_limit(target),
                            "raised process open-file soft limit to the inherited hard limit"
                        );
                    }
                    Err(fallback_error) => {
                        warn!(
                            target_error = %target_error,
                            fallback_error = %fallback_error,
                            soft_limit = %format_open_file_limit(before.rlim_cur),
                            hard_limit = %format_open_file_limit(before.rlim_max),
                            target_limit = %format_open_file_limit(target),
                            "cannot raise process open-file limit; service-manager limit remains in effect"
                        );
                    }
                }
            } else {
                info!(
                    target_error = %target_error,
                    soft_limit = %format_open_file_limit(before.rlim_cur),
                    hard_limit = %format_open_file_limit(before.rlim_max),
                    target_limit = %format_open_file_limit(target),
                    "process open-file limit remains at the inherited hard limit"
                );
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn platform_open_file_limit(before: libc::rlimit) -> libc::rlim_t {
    std::fs::read_to_string("/proc/sys/fs/nr_open")
        .ok()
        .and_then(|value| value.trim().parse::<libc::rlim_t>().ok())
        .filter(|limit| *limit > 0)
        .unwrap_or(before.rlim_max)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn platform_open_file_limit(_before: libc::rlimit) -> libc::rlim_t {
    libc::RLIM_INFINITY
}

#[cfg(unix)]
fn desired_open_file_limit(before: libc::rlimit, target: libc::rlim_t) -> Option<libc::rlimit> {
    if before.rlim_cur >= target {
        return None;
    }

    if before.rlim_max >= target {
        Some(libc::rlimit {
            rlim_cur: target,
            rlim_max: before.rlim_max,
        })
    } else {
        Some(libc::rlimit {
            rlim_cur: target,
            rlim_max: target,
        })
    }
}

#[cfg(unix)]
fn current_open_file_limit() -> std::io::Result<libc::rlimit> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` points to initialized, writable storage of the type
    // required by `getrlimit` for the current process.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0 {
        Ok(limit)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(unix)]
fn set_open_file_limit(limit: libc::rlimit) -> std::io::Result<()> {
    // SAFETY: `limit` is a valid `rlimit` value passed by pointer for the
    // current process, matching the `setrlimit` contract.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(unix)]
fn inherited_hard_limit(limit: libc::rlimit) -> libc::rlimit {
    libc::rlimit {
        rlim_cur: limit.rlim_max,
        rlim_max: limit.rlim_max,
    }
}

#[cfg(unix)]
fn format_open_file_limit(limit: libc::rlim_t) -> String {
    if limit == libc::RLIM_INFINITY {
        "unlimited".to_owned()
    } else {
        limit.to_string()
    }
}

fn validate_count(name: &str, value: usize) -> Result<()> {
    ensure!(value > 0, "{name} must be at least 1");
    ensure!(
        value <= MAX_CONFIGURED_CONNECTIONS,
        "{name} must not exceed {MAX_CONFIGURED_CONNECTIONS}"
    );
    Ok(())
}

fn validate_timeout(name: &str, value: Duration) -> Result<()> {
    ensure!(
        value >= Duration::from_secs(1),
        "{name} must be at least 1 second"
    );
    ensure!(
        value <= MAX_CONFIGURED_TIMEOUT,
        "{name} must not exceed {} seconds",
        MAX_CONFIGURED_TIMEOUT.as_secs()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn inherited_hard_limit_preserves_the_hard_ceiling() {
        let before = libc::rlimit {
            rlim_cur: 256,
            rlim_max: 4096,
        };

        let fallback = inherited_hard_limit(before);
        assert_eq!(fallback.rlim_cur, 4096);
        assert_eq!(fallback.rlim_max, 4096);
    }

    #[cfg(unix)]
    #[test]
    fn finite_platform_ceiling_replaces_an_unlimited_request() {
        let before = libc::rlimit {
            rlim_cur: 4096,
            rlim_max: 4096,
        };

        let desired = desired_open_file_limit(before, 1_048_576).unwrap();
        assert_eq!(desired.rlim_cur, 1_048_576);
        assert_eq!(desired.rlim_max, 1_048_576);
    }

    #[cfg(unix)]
    #[test]
    fn existing_hard_limit_is_preserved_when_only_soft_needs_raising() {
        let before = libc::rlimit {
            rlim_cur: 4096,
            rlim_max: 1_048_576,
        };

        let desired = desired_open_file_limit(before, 1_048_576).unwrap();
        assert_eq!(desired.rlim_cur, 1_048_576);
        assert_eq!(desired.rlim_max, 1_048_576);
    }

    #[cfg(unix)]
    #[test]
    fn no_change_is_needed_at_the_platform_ceiling() {
        let before = libc::rlimit {
            rlim_cur: 1_048_576,
            rlim_max: 1_048_576,
        };

        assert_eq!(desired_open_file_limit(before, 1_048_576), None);
    }

    #[test]
    fn defaults_are_valid_and_stable() {
        let limits = RuntimeLimits::default();
        limits.validate().unwrap();
        assert_eq!(limits.max_connections, 4096);
        assert_eq!(limits.max_control_connections, 64);
        assert_eq!(limits.tcp_idle_timeout, Duration::from_secs(300));
        assert_eq!(limits.udp_session_idle_timeout, Duration::from_secs(120));
        assert_eq!(limits.shutdown_deadline, Duration::from_secs(10));
    }

    #[test]
    fn rejects_zero_and_excessive_boundaries() {
        let invalid = [
            RuntimeLimits {
                max_connections: 0,
                ..RuntimeLimits::default()
            },
            RuntimeLimits {
                max_control_connections: MAX_CONFIGURED_CONNECTIONS + 1,
                ..RuntimeLimits::default()
            },
            RuntimeLimits {
                tcp_idle_timeout: Duration::from_millis(999),
                ..RuntimeLimits::default()
            },
            RuntimeLimits {
                udp_session_idle_timeout: MAX_CONFIGURED_TIMEOUT + Duration::from_secs(1),
                ..RuntimeLimits::default()
            },
            RuntimeLimits {
                shutdown_deadline: MAX_CONFIGURED_TIMEOUT + Duration::from_secs(1),
                ..RuntimeLimits::default()
            },
        ];

        for limits in invalid {
            assert!(limits.validate().is_err(), "accepted invalid {limits:?}");
        }
    }

    #[test]
    fn accepts_documented_upper_boundaries() {
        RuntimeLimits {
            max_connections: MAX_CONFIGURED_CONNECTIONS,
            max_control_connections: MAX_CONFIGURED_CONNECTIONS,
            tcp_idle_timeout: MAX_CONFIGURED_TIMEOUT,
            udp_session_idle_timeout: MAX_CONFIGURED_TIMEOUT,
            shutdown_deadline: MAX_CONFIGURED_TIMEOUT,
        }
        .validate()
        .unwrap();
    }
}
