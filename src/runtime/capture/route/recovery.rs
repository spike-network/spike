//! Explicit recovery of owner-scoped Linux capture state for supervisors.

#[cfg(target_os = "linux")]
use super::linux_route::LinuxRouteManager;
#[cfg(target_os = "linux")]
use super::linux_tproxy::LinuxTproxyManager;
use anyhow::Result;
use serde::Serialize;
use std::path::Path;

pub const CAPTURE_RECOVERY_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureRecoveryStatus {
    NotFound,
    Recovered,
}

impl CaptureRecoveryStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::Recovered => "recovered",
        }
    }
}

impl From<bool> for CaptureRecoveryStatus {
    fn from(recovered: bool) -> Self {
        if recovered {
            Self::Recovered
        } else {
            Self::NotFound
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaptureRecoveryReport {
    pub schema_version: u32,
    pub recovered: bool,
    pub tun_routes: CaptureRecoveryStatus,
    pub tproxy: CaptureRecoveryStatus,
}

/// Recover only journaled capture resources owned by this profile, namespace,
/// effective UID, and state root. Active runtimes retain the journal lock and
/// therefore make this operation fail without changing host state.
pub fn recover_linux_capture(
    profile_path: &Path,
    state_root: &Path,
) -> Result<CaptureRecoveryReport> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (profile_path, state_root);
        anyhow::bail!("capture recovery is supported only on Linux");
    }
    #[cfg(target_os = "linux")]
    {
        let tun_routes = LinuxRouteManager::recover_owned_state(profile_path, state_root)?.into();
        let tproxy = LinuxTproxyManager::recover_owned_state(profile_path, state_root)?.into();
        Ok(CaptureRecoveryReport {
            schema_version: CAPTURE_RECOVERY_SCHEMA_VERSION,
            recovered: tun_routes == CaptureRecoveryStatus::Recovered
                || tproxy == CaptureRecoveryStatus::Recovered,
            tun_routes,
            tproxy,
        })
    }
}
