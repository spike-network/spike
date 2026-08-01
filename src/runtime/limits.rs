//! Spike-native runtime resource and timeout boundaries.

use anyhow::{Result, ensure};
use std::time::Duration;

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
