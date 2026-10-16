//! Platform dispatch for transactional managed TUN routes.

use crate::profile::Profile;
use crate::runtime::capture::gateway::GatewayPlan;
use crate::runtime::capture::linux_route::LinuxRouteConfig;
#[cfg(target_os = "linux")]
use crate::runtime::capture::linux_route::LinuxRouteManager;
use crate::runtime::capture::tun::TunDeviceConfig;
#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::Result;
use std::path::Path;

pub(crate) enum TunRouteManager {
    #[cfg(target_os = "linux")]
    Linux(LinuxRouteManager),
    #[cfg(target_os = "macos")]
    Macos(super::macos_route::MacosRouteManager),
}

impl TunRouteManager {
    pub(crate) fn activate(
        profile_path: &Path,
        state_root: &Path,
        profile: &Profile,
        tun: TunDeviceConfig,
        config: LinuxRouteConfig,
        gateway: &GatewayPlan,
        physical_interface: Option<&str>,
    ) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let _ = physical_interface;
            LinuxRouteManager::activate(profile_path, state_root, profile, tun, config, gateway)
                .map(Self::Linux)
        }
        #[cfg(target_os = "macos")]
        {
            super::macos_route::MacosRouteManager::activate(
                profile_path,
                state_root,
                profile,
                tun,
                config,
                gateway,
                physical_interface.context("macOS TUN auto-route lost its physical interface")?,
            )
            .map(Self::Macos)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (
                profile_path,
                state_root,
                profile,
                tun,
                config,
                gateway,
                physical_interface,
            );
            anyhow::bail!("TUN auto-route is supported only on Linux and macOS");
        }
    }

    pub(crate) fn reconcile(&mut self, profile: &Profile, gateway: &GatewayPlan) -> Result<()> {
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = (profile, gateway);
        match *self {
            #[cfg(target_os = "linux")]
            Self::Linux(ref mut manager) => manager.reconcile(profile, gateway),
            #[cfg(target_os = "macos")]
            Self::Macos(ref mut manager) => manager.reconcile(profile, gateway),
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn rebind(
        &mut self,
        profile: &Profile,
        gateway: &GatewayPlan,
        physical_interface: &str,
    ) -> Result<()> {
        match self {
            Self::Macos(manager) => manager.rebind(profile, gateway, physical_interface),
        }
    }

    pub(crate) fn rollback(&mut self) -> Result<()> {
        match *self {
            #[cfg(target_os = "linux")]
            Self::Linux(ref mut manager) => manager.rollback(),
            #[cfg(target_os = "macos")]
            Self::Macos(ref mut manager) => manager.rollback(),
        }
    }
}
