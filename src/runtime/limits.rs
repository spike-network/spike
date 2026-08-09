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
/// limit inherited from its service manager. We first request an unlimited
/// limit, then fall back to that inherited hard limit when the kernel rejects
/// the unlimited request.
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

    if before.rlim_cur == libc::RLIM_INFINITY && before.rlim_max == libc::RLIM_INFINITY {
        info!("process open-file limit is already unlimited");
        return;
    }

    let unlimited = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    match set_open_file_limit(unlimited) {
        Ok(()) => {
            info!("raised process open-file limit to unlimited");
        }
        Err(unlimited_error) => {
            let fallback = inherited_hard_limit(before);
            if before.rlim_cur < before.rlim_max {
                match set_open_file_limit(fallback) {
                    Ok(()) => {
                        warn!(
                            error = %unlimited_error,
                            soft_limit = %format_open_file_limit(fallback.rlim_cur),
                            hard_limit = %format_open_file_limit(fallback.rlim_max),
                            "open-file limit cannot be made unlimited; raised soft limit to inherited hard limit"
                        );
                    }
                    Err(fallback_error) => {
                        warn!(
                            error = %unlimited_error,
                            fallback_error = %fallback_error,
                            soft_limit = %format_open_file_limit(before.rlim_cur),
                            hard_limit = %format_open_file_limit(before.rlim_max),
                            "cannot raise process open-file limit; service-manager limit remains in effect"
                        );
                    }
                }
            } else {
                warn!(
                    error = %unlimited_error,
                    soft_limit = %format_open_file_limit(before.rlim_cur),
                    hard_limit = %format_open_file_limit(before.rlim_max),
                    "open-file limit cannot be made unlimited; inherited hard limit remains in effect"
                );
            }
        }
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
