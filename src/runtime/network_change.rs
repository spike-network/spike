//! Operating-system network change notifications.

use crate::runtime::control::ControlPlane;
use std::sync::Arc;

#[cfg(target_os = "linux")]
fn subscription_groups() -> u32 {
    // Address and route notifications describe changes that can alter an
    // outbound path. RTMGRP_LINK also reports unrelated veth/tap lifecycle
    // churn, which must not flush every reusable protocol session on a host
    // that runs containers or virtual machines.
    (libc::RTMGRP_IPV4_IFADDR
        | libc::RTMGRP_IPV6_IFADDR
        | libc::RTMGRP_IPV4_ROUTE
        | libc::RTMGRP_IPV6_ROUTE) as u32
}

#[cfg(target_os = "linux")]
pub(crate) async fn run(plane: Arc<ControlPlane>) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::io;
    use std::mem::size_of;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use tokio::io::unix::AsyncFd;
    use tokio::time::{Duration, sleep};

    const DEBOUNCE: Duration = Duration::from_millis(250);
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error()).context("open route netlink socket");
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut address = unsafe { std::mem::zeroed::<libc::sockaddr_nl>() };
    address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    address.nl_pid = 0;
    address.nl_groups = subscription_groups();
    let bound = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const address).cast::<libc::sockaddr>(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if bound < 0 {
        return Err(io::Error::last_os_error()).context("bind route netlink socket");
    }
    let fd = AsyncFd::new(fd).context("register route netlink socket")?;
    let mut buffer = [0_u8; 16 * 1024];

    loop {
        wait_and_drain(&fd, &mut buffer).await?;
        sleep(DEBOUNCE).await;
        drain_ready(&fd, &mut buffer)?;
        crate::runtime::network::invalidate();
        plane.handle_network_change("netlink").await;
    }
}

#[cfg(target_os = "linux")]
async fn wait_and_drain(
    fd: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    buffer: &mut [u8],
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    loop {
        let mut ready = fd.readable().await?;
        match recv_events(fd.get_ref().as_raw_fd(), buffer) {
            Ok(()) => {
                ready.clear_ready();
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                ready.clear_ready();
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(target_os = "linux")]
fn drain_ready(
    fd: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    buffer: &mut [u8],
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    loop {
        match recv_events(fd.get_ref().as_raw_fd(), buffer) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}

#[cfg(target_os = "linux")]
fn recv_events(fd: std::os::fd::RawFd, buffer: &mut [u8]) -> std::io::Result<()> {
    let received = unsafe {
        libc::recv(
            fd,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            libc::MSG_DONTWAIT,
        )
    };
    if received >= 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub(crate) async fn run(_plane: Arc<ControlPlane>) -> anyhow::Result<()> {
    std::future::pending().await
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::subscription_groups;

    #[test]
    fn subscriptions_ignore_link_only_churn() {
        let groups = subscription_groups();
        assert_eq!(groups & libc::RTMGRP_LINK as u32, 0);
        for required in [
            libc::RTMGRP_IPV4_IFADDR,
            libc::RTMGRP_IPV6_IFADDR,
            libc::RTMGRP_IPV4_ROUTE,
            libc::RTMGRP_IPV6_ROUTE,
        ] {
            assert_ne!(groups & required as u32, 0);
        }
    }
}
