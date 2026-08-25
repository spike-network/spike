//! Operating-system network change notifications.

use crate::runtime::control::ControlPlane;
use std::sync::Arc;

#[cfg(target_os = "linux")]
use std::collections::HashSet;

#[cfg(target_os = "linux")]
#[repr(C)]
struct RouteMessage {
    family: u8,
    destination_prefix: u8,
    source_prefix: u8,
    tos: u8,
    table: u8,
    protocol: u8,
    scope: u8,
    kind: u8,
    flags: u32,
}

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
    use tokio::time::{Duration, Instant, timeout_at};

    const DEBOUNCE: Duration = Duration::from_secs(3);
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
        wait_for_path_change(&fd, &mut buffer).await?;
        let deadline = Instant::now() + DEBOUNCE;
        loop {
            match timeout_at(deadline, wait_for_path_change(&fd, &mut buffer)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => return Err(error).context("receive netlink route change"),
                Err(_) => break,
            }
        }
        crate::runtime::network::invalidate();
        plane.handle_network_change("netlink").await;
    }
}

#[cfg(target_os = "linux")]
async fn wait_for_path_change(
    fd: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    buffer: &mut [u8],
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    loop {
        let mut ready = fd.readable().await?;
        match recv_events(fd.get_ref().as_raw_fd(), buffer) {
            Ok(true) => {
                ready.clear_ready();
                return Ok(());
            }
            Ok(false) => ready.clear_ready(),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                ready.clear_ready();
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(target_os = "linux")]
fn recv_events(fd: std::os::fd::RawFd, buffer: &mut [u8]) -> std::io::Result<bool> {
    let received = unsafe {
        libc::recv(
            fd,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            libc::MSG_DONTWAIT,
        )
    };
    if received >= 0 {
        Ok(batch_changes_outbound_path(
            &buffer[..received as usize],
            &default_interface_indices(),
        ))
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn batch_changes_outbound_path(buffer: &[u8], default_interfaces: &HashSet<u32>) -> bool {
    use std::mem::size_of;

    let header_size = size_of::<libc::nlmsghdr>();
    let mut offset = 0usize;
    while buffer.len().saturating_sub(offset) >= header_size {
        let header =
            unsafe { std::ptr::read_unaligned(buffer[offset..].as_ptr().cast::<libc::nlmsghdr>()) };
        let length = header.nlmsg_len as usize;
        if length < header_size || length > buffer.len() - offset {
            break;
        }
        let payload = &buffer[offset + header_size..offset + length];
        let message_type = u32::from(header.nlmsg_type);
        if matches!(
            message_type,
            value if value == libc::RTM_NEWROUTE as u32 || value == libc::RTM_DELROUTE as u32
        ) && route_changes_default_path(payload)
        {
            return true;
        }
        if matches!(
            message_type,
            value if value == libc::RTM_NEWADDR as u32 || value == libc::RTM_DELADDR as u32
        ) && address_changes_default_interface(payload, default_interfaces)
        {
            return true;
        }
        offset = offset.saturating_add(netlink_align(length));
    }
    false
}

#[cfg(target_os = "linux")]
fn route_changes_default_path(payload: &[u8]) -> bool {
    if payload.len() < std::mem::size_of::<RouteMessage>() {
        return false;
    }
    let route = unsafe { std::ptr::read_unaligned(payload.as_ptr().cast::<RouteMessage>()) };
    matches!(route.family as i32, libc::AF_INET | libc::AF_INET6) && route.destination_prefix == 0
}

#[cfg(target_os = "linux")]
fn address_changes_default_interface(payload: &[u8], default_interfaces: &HashSet<u32>) -> bool {
    if payload.len() < std::mem::size_of::<libc::ifaddrmsg>() {
        return false;
    }
    let address = unsafe { std::ptr::read_unaligned(payload.as_ptr().cast::<libc::ifaddrmsg>()) };
    matches!(address.ifa_family as i32, libc::AF_INET | libc::AF_INET6)
        && default_interfaces.contains(&address.ifa_index)
}

#[cfg(target_os = "linux")]
const fn netlink_align(length: usize) -> usize {
    const ALIGNMENT: usize = 4;
    (length + ALIGNMENT - 1) & !(ALIGNMENT - 1)
}

#[cfg(target_os = "linux")]
fn default_interface_indices() -> HashSet<u32> {
    let mut names = HashSet::new();
    if let Ok(routes) = std::fs::read_to_string("/proc/net/route") {
        for line in routes.lines().skip(1) {
            let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
            if fields.len() >= 4
                && fields[1] == "00000000"
                && u16::from_str_radix(fields[3], 16).is_ok_and(|flags| flags & 1 != 0)
            {
                names.insert(fields[0].to_string());
            }
        }
    }
    if let Ok(routes) = std::fs::read_to_string("/proc/net/ipv6_route") {
        for line in routes.lines() {
            let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
            if fields.len() >= 10 && fields[0].bytes().all(|byte| byte == b'0') && fields[1] == "00"
            {
                names.insert(fields[9].to_string());
            }
        }
    }
    names
        .into_iter()
        .filter_map(|name| std::ffi::CString::new(name).ok())
        .filter_map(|name| {
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            (index != 0).then_some(index)
        })
        .collect()
}

#[cfg(target_os = "macos")]
pub(crate) async fn run(plane: Arc<ControlPlane>) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use tokio::io::unix::AsyncFd;
    use tokio::time::{Duration, Instant, timeout_at};

    const DEBOUNCE: Duration = Duration::from_secs(3);
    let raw = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error()).context("open macOS route socket");
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let receive_buffer_bytes: libc::c_int = 256 * 1024;
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw const receive_buffer_bytes).cast(),
            std::mem::size_of_val(&receive_buffer_bytes) as libc::socklen_t,
        )
    } < 0
    {
        tracing::warn!(
            error = %io::Error::last_os_error(),
            "failed to enlarge macOS route socket receive buffer"
        );
    }
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0
        || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0
    {
        return Err(io::Error::last_os_error()).context("configure macOS route socket");
    }
    let fd = AsyncFd::new(fd).context("register macOS route socket")?;
    let mut buffer = [0_u8; 16 * 1024];

    loop {
        wait_for_macos_path_change(&fd, &mut buffer).await?;
        let deadline = Instant::now() + DEBOUNCE;
        loop {
            match timeout_at(deadline, wait_for_macos_path_change(&fd, &mut buffer)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => return Err(error).context("receive macOS route change"),
                Err(_) => break,
            }
        }
        crate::runtime::network::invalidate();
        plane.handle_network_change("route-socket").await;
    }
}

#[cfg(target_os = "macos")]
async fn wait_for_macos_path_change(
    fd: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    buffer: &mut [u8],
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    loop {
        let mut ready = fd.readable().await?;
        match recv_macos_events(fd.get_ref().as_raw_fd(), buffer) {
            Ok(true) => {
                ready.clear_ready();
                return Ok(());
            }
            Ok(false) => ready.clear_ready(),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                ready.clear_ready();
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(target_os = "macos")]
fn recv_macos_events(fd: std::os::fd::RawFd, buffer: &mut [u8]) -> std::io::Result<bool> {
    const MAX_BATCHES: usize = 256;

    let mut changed = false;
    for _ in 0..MAX_BATCHES {
        let received = unsafe {
            libc::recv(
                fd,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if received > 0 {
            changed |= macos_batch_changes_outbound_path(&buffer[..received as usize]);
            continue;
        }
        if received == 0 {
            return Ok(changed);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            return Ok(changed);
        }
        if error.raw_os_error() == Some(libc::ENOBUFS) {
            return Ok(true);
        }
        return Err(error);
    }
    Ok(changed)
}

#[cfg(target_os = "macos")]
fn macos_batch_changes_outbound_path(buffer: &[u8]) -> bool {
    const MIN_HEADER: usize = 4;
    const ROUTE_FLAGS_OFFSET: usize = 8;
    const ROUTE_FLAGS_END: usize = ROUTE_FLAGS_OFFSET + std::mem::size_of::<i32>();

    let mut offset = 0;
    while buffer.len().saturating_sub(offset) >= MIN_HEADER {
        let length = u16::from_ne_bytes([buffer[offset], buffer[offset + 1]]) as usize;
        if length < MIN_HEADER || length > buffer.len() - offset {
            break;
        }
        let message_type = buffer[offset + 3] as i32;
        if matches!(
            message_type,
            libc::RTM_NEWADDR | libc::RTM_DELADDR | libc::RTM_IFINFO
        ) {
            return true;
        }
        if matches!(
            message_type,
            libc::RTM_ADD | libc::RTM_DELETE | libc::RTM_CHANGE
        ) && length >= ROUTE_FLAGS_END
        {
            let flags = i32::from_ne_bytes(
                buffer[offset + ROUTE_FLAGS_OFFSET..offset + ROUTE_FLAGS_END]
                    .try_into()
                    .expect("route flag slice has fixed length"),
            );
            if flags & (libc::RTF_PROTO1 | libc::RTF_WASCLONED) == 0 {
                return true;
            }
        }
        offset = offset.saturating_add(length);
    }
    false
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[allow(dead_code)]
pub(crate) async fn run(_plane: Arc<ControlPlane>) -> anyhow::Result<()> {
    std::future::pending().await
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::macos_batch_changes_outbound_path;

    #[test]
    fn filters_owned_and_cloned_route_events() {
        assert!(macos_batch_changes_outbound_path(&message(
            libc::RTM_ADD,
            0
        )));
        assert!(!macos_batch_changes_outbound_path(&message(
            libc::RTM_ADD,
            libc::RTF_PROTO1
        )));
        assert!(!macos_batch_changes_outbound_path(&message(
            libc::RTM_DELETE,
            libc::RTF_WASCLONED
        )));
        assert!(macos_batch_changes_outbound_path(&message(
            libc::RTM_NEWADDR,
            0
        )));
        assert!(!macos_batch_changes_outbound_path(&message(
            libc::RTM_GET,
            0
        )));
    }

    fn message(message_type: i32, flags: i32) -> Vec<u8> {
        let mut message = vec![0_u8; 12];
        let length = message.len() as u16;
        message[..2].copy_from_slice(&length.to_ne_bytes());
        message[2] = libc::RTM_VERSION as u8;
        message[3] = message_type as u8;
        message[8..12].copy_from_slice(&flags.to_ne_bytes());
        message
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{RouteMessage, batch_changes_outbound_path, netlink_align, subscription_groups};
    use std::collections::HashSet;
    use std::mem::size_of;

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

    #[test]
    fn event_filter_ignores_container_churn_and_keeps_path_changes() {
        let mut default_interfaces = HashSet::new();
        default_interfaces.insert(7);

        assert!(batch_changes_outbound_path(
            &route_message(libc::RTM_NEWROUTE as u16, 0),
            &default_interfaces,
        ));
        assert!(!batch_changes_outbound_path(
            &route_message(libc::RTM_NEWROUTE as u16, 24),
            &default_interfaces,
        ));
        assert!(batch_changes_outbound_path(
            &address_message(libc::RTM_NEWADDR as u16, 7),
            &default_interfaces,
        ));
        assert!(!batch_changes_outbound_path(
            &address_message(libc::RTM_NEWADDR as u16, 19),
            &default_interfaces,
        ));
        assert!(!batch_changes_outbound_path(
            &header_only_message(libc::RTM_NEWLINK as u16),
            &default_interfaces,
        ));
    }

    fn route_message(message_type: u16, destination_prefix: u8) -> Vec<u8> {
        let mut route = unsafe { std::mem::zeroed::<RouteMessage>() };
        route.family = libc::AF_INET as u8;
        route.destination_prefix = destination_prefix;
        message(message_type, &route)
    }

    fn address_message(message_type: u16, interface: u32) -> Vec<u8> {
        let mut address = unsafe { std::mem::zeroed::<libc::ifaddrmsg>() };
        address.ifa_family = libc::AF_INET as u8;
        address.ifa_index = interface;
        message(message_type, &address)
    }

    fn header_only_message(message_type: u16) -> Vec<u8> {
        message(message_type, &())
    }

    fn message<T>(message_type: u16, payload: &T) -> Vec<u8> {
        let length = size_of::<libc::nlmsghdr>() + size_of::<T>();
        let mut buffer = vec![0_u8; netlink_align(length)];
        let mut header = unsafe { std::mem::zeroed::<libc::nlmsghdr>() };
        header.nlmsg_len = length as u32;
        header.nlmsg_type = message_type;
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&raw const header).cast::<u8>(),
                buffer.as_mut_ptr(),
                size_of::<libc::nlmsghdr>(),
            );
            std::ptr::copy_nonoverlapping(
                (payload as *const T).cast::<u8>(),
                buffer.as_mut_ptr().add(size_of::<libc::nlmsghdr>()),
                size_of::<T>(),
            );
        }
        buffer
    }
}
