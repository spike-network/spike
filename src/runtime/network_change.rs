//! Operating-system network change notifications.

use crate::runtime::control::ControlPlane;
use std::sync::Arc;

#[cfg(any(target_os = "macos", windows))]
mod power;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::current_path_fingerprint;

#[cfg(any(target_os = "macos", windows))]
static TRANSPORT_WAKE_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub(crate) fn transport_wake_epoch() -> u64 {
    #[cfg(any(target_os = "macos", windows))]
    {
        TRANSPORT_WAKE_EPOCH.load(std::sync::atomic::Ordering::Acquire)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        0
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use std::collections::HashSet;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct NetworkPathFingerprint {
    digest: blake3::Hash,
    routes: usize,
    addresses: usize,
    interfaces: usize,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl NetworkPathFingerprint {
    fn from_records(
        mut routes: Vec<Vec<u8>>,
        mut addresses: Vec<Vec<u8>>,
        interfaces: &HashSet<u32>,
    ) -> Self {
        routes.sort_unstable();
        routes.dedup();
        addresses.sort_unstable();
        addresses.dedup();
        let mut interface_records = interfaces
            .iter()
            .map(|index| index.to_ne_bytes().to_vec())
            .collect::<Vec<_>>();
        interface_records.sort_unstable();

        let mut hasher = blake3::Hasher::new();
        hash_path_records(&mut hasher, b"route", &routes);
        hash_path_records(&mut hasher, b"address", &addresses);
        hash_path_records(&mut hasher, b"interface", &interface_records);
        Self {
            digest: hasher.finalize(),
            routes: routes.len(),
            addresses: addresses.len(),
            interfaces: interface_records.len(),
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn hash_path_records(hasher: &mut blake3::Hasher, kind: &[u8], records: &[Vec<u8>]) {
    hasher.update(&(kind.len() as u64).to_ne_bytes());
    hasher.update(kind);
    hasher.update(&(records.len() as u64).to_ne_bytes());
    for record in records {
        hasher.update(&(record.len() as u64).to_ne_bytes());
        hasher.update(record);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn initial_path_fingerprint(source: &str) -> Option<NetworkPathFingerprint> {
    match current_path_fingerprint() {
        Ok(fingerprint) => {
            tracing::debug!(
                source,
                fingerprint = %fingerprint.digest,
                routes = fingerprint.routes,
                addresses = fingerprint.addresses,
                interfaces = fingerprint.interfaces,
                "captured initial default network path fingerprint"
            );
            Some(fingerprint)
        }
        Err(error) => {
            tracing::warn!(
                source,
                %error,
                "failed to capture initial default network path fingerprint; candidate notifications will fail safe"
            );
            None
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn confirm_path_fingerprint_change(
    previous: &mut Option<NetworkPathFingerprint>,
    source: &str,
) -> bool {
    let next = match current_path_fingerprint() {
        Ok(next) => next,
        Err(error) => {
            tracing::warn!(
                source,
                %error,
                "failed to refresh default network path fingerprint; invalidating runtime state conservatively"
            );
            return true;
        }
    };
    if previous.as_ref() == Some(&next) {
        tracing::debug!(
            source,
            fingerprint = %next.digest,
            routes = next.routes,
            addresses = next.addresses,
            interfaces = next.interfaces,
            "suppressed duplicate network path notification"
        );
        return false;
    }

    let prior = previous
        .as_ref()
        .map(|fingerprint| fingerprint.digest.to_string())
        .unwrap_or_else(|| "unavailable".into());
    tracing::debug!(
        source,
        previous_fingerprint = prior,
        fingerprint = %next.digest,
        routes = next.routes,
        addresses = next.addresses,
        interfaces = next.interfaces,
        "confirmed default network path fingerprint change"
    );
    *previous = Some(next);
    true
}

/// One burst of path notifications. A lone change settles after a short quiet
/// period, so a lost path invalidates state promptly; notifications that keep
/// arriving are cut off at the cap, so a chatty source cannot postpone the
/// reaction indefinitely.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(Clone, Copy, Debug)]
struct ChangeBurst {
    started: tokio::time::Instant,
    last: tokio::time::Instant,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl ChangeBurst {
    const QUIET: std::time::Duration = std::time::Duration::from_millis(500);
    const CAP: std::time::Duration = std::time::Duration::from_secs(3);

    fn new(now: tokio::time::Instant) -> Self {
        Self {
            started: now,
            last: now,
        }
    }

    fn record(&mut self, now: tokio::time::Instant) {
        self.last = now;
    }

    fn deadline(&self) -> tokio::time::Instant {
        (self.last + Self::QUIET).min(self.started + Self::CAP)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn interface_address_records(interfaces: &HashSet<u32>) -> std::io::Result<Vec<Vec<u8>>> {
    use std::ffi::CStr;

    let mut head = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut records = Vec::new();
    let mut current = head;
    while !current.is_null() {
        let address = unsafe { &*current };
        if !address.ifa_name.is_null() && !address.ifa_addr.is_null() {
            let name = unsafe { CStr::from_ptr(address.ifa_name) };
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            let family = unsafe { (*address.ifa_addr).sa_family as i32 };
            if interfaces.contains(&index) && matches!(family, libc::AF_INET | libc::AF_INET6) {
                let mut record = Vec::new();
                record.extend_from_slice(&index.to_ne_bytes());
                record.extend_from_slice(&family.to_ne_bytes());
                let path_flags = address.ifa_flags
                    & u32::try_from(libc::IFF_UP | libc::IFF_RUNNING).unwrap_or_default();
                record.extend_from_slice(&path_flags.to_ne_bytes());
                match family {
                    libc::AF_INET => {
                        let socket = unsafe { &*address.ifa_addr.cast::<libc::sockaddr_in>() };
                        record.extend_from_slice(&socket.sin_addr.s_addr.to_ne_bytes());
                        if !address.ifa_netmask.is_null() {
                            let mask = unsafe { &*address.ifa_netmask.cast::<libc::sockaddr_in>() };
                            record.extend_from_slice(&mask.sin_addr.s_addr.to_ne_bytes());
                        }
                    }
                    libc::AF_INET6 => {
                        let socket = unsafe { &*address.ifa_addr.cast::<libc::sockaddr_in6>() };
                        record.extend_from_slice(&socket.sin6_addr.s6_addr);
                        record.extend_from_slice(&socket.sin6_scope_id.to_ne_bytes());
                        if !address.ifa_netmask.is_null() {
                            let mask =
                                unsafe { &*address.ifa_netmask.cast::<libc::sockaddr_in6>() };
                            record.extend_from_slice(&mask.sin6_addr.s6_addr);
                        }
                    }
                    _ => unreachable!("address family was filtered"),
                }
                records.push(record);
            }
        }
        current = address.ifa_next;
    }
    unsafe { libc::freeifaddrs(head) };
    Ok(records)
}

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
    use tokio::time::{Instant, timeout_at};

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
    let receive_buffer_bytes: libc::c_int = 256 * 1024;
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw const receive_buffer_bytes).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    } < 0
    {
        tracing::warn!(
            error = %io::Error::last_os_error(),
            "failed to enlarge route netlink receive buffer"
        );
    }
    // SAFETY: the socket is owned by `fd`, which the `AsyncFd` keeps open
    // and unchanged until it drops.
    let fd = unsafe { AsyncFd::register(fd) }.context("register route netlink socket")?;
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut path_fingerprint = initial_path_fingerprint("netlink");

    loop {
        wait_for_path_change(&fd, &mut buffer).await?;
        let mut burst = ChangeBurst::new(Instant::now());
        loop {
            match timeout_at(burst.deadline(), wait_for_path_change(&fd, &mut buffer)).await {
                Ok(Ok(())) => burst.record(Instant::now()),
                Ok(Err(error)) => return Err(error).context("receive netlink route change"),
                Err(_) => break,
            }
        }
        if !confirm_path_fingerprint_change(&mut path_fingerprint, "netlink") {
            continue;
        }
        crate::runtime::network::invalidate();
        plane.handle_network_change("netlink").await;
    }
}

#[cfg(target_os = "linux")]
fn current_path_fingerprint() -> std::io::Result<NetworkPathFingerprint> {
    let mut route_records = Vec::new();
    let mut interfaces = HashSet::new();

    let ipv4 = std::fs::read_to_string("/proc/net/route")?;
    for line in ipv4.lines().skip(1) {
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        if fields.len() < 11
            || fields[1] != "00000000"
            || !u16::from_str_radix(fields[3], 16).is_ok_and(|flags| flags & 1 != 0)
        {
            continue;
        }
        let name = std::ffi::CString::new(fields[0]).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid route interface")
        })?;
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index != 0 {
            interfaces.insert(index);
        }
        route_records.push(
            [
                "ipv4", fields[0], fields[1], fields[2], fields[3], fields[6], fields[7],
                fields[8], fields[9], fields[10],
            ]
            .join("\0")
            .into_bytes(),
        );
    }

    match std::fs::read_to_string("/proc/net/ipv6_route") {
        Ok(ipv6) => {
            for line in ipv6.lines() {
                let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
                if fields.len() < 10
                    || fields[0].bytes().any(|byte| byte != b'0')
                    || fields[1] != "00"
                {
                    continue;
                }
                let name = std::ffi::CString::new(fields[9]).map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid IPv6 route interface",
                    )
                })?;
                let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
                if index != 0 {
                    interfaces.insert(index);
                }
                route_records.push(
                    [
                        "ipv6", fields[0], fields[1], fields[2], fields[3], fields[4], fields[5],
                        fields[8], fields[9],
                    ]
                    .join("\0")
                    .into_bytes(),
                );
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let addresses = interface_address_records(&interfaces)?;
    Ok(NetworkPathFingerprint::from_records(
        route_records,
        addresses,
        &interfaces,
    ))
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
            Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                ready.clear_ready();
                tracing::warn!(
                    %error,
                    "route netlink receive queue overflowed; resynchronizing network path state"
                );
                return Ok(());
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
            libc::MSG_DONTWAIT | libc::MSG_TRUNC,
        )
    };
    if received >= 0 {
        let received = received as usize;
        if received > buffer.len() {
            tracing::warn!(
                received_bytes = received,
                buffer_bytes = buffer.len(),
                "route netlink datagram was truncated; resynchronizing network path state"
            );
            return Ok(true);
        }
        Ok(batch_changes_outbound_path(
            &buffer[..received],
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
    let routes = async {
        if let Err(error) = run_macos_routes(Arc::clone(&plane)).await {
            tracing::error!(%error, "macOS route listener exited");
        }
    };
    let power = async {
        if let Err(error) = power::run(Arc::clone(&plane)).await {
            tracing::error!(%error, "macOS power listener exited; wake recovery unavailable");
        }
    };
    tokio::join!(routes, power);
    Ok(())
}

#[cfg(target_os = "macos")]
async fn run_macos_routes(plane: Arc<ControlPlane>) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use tokio::io::unix::AsyncFd;
    use tokio::time::{Instant, timeout_at};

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
    // SAFETY: the socket is owned by `fd`, which the `AsyncFd` keeps open
    // and unchanged until it drops.
    let fd = unsafe { AsyncFd::register(fd) }.context("register macOS route socket")?;
    let mut buffer = [0_u8; 16 * 1024];
    let mut path_fingerprint = initial_path_fingerprint("route-socket");

    loop {
        let mut batch = wait_for_macos_path_change(&fd, &mut buffer).await?;
        let mut burst = ChangeBurst::new(Instant::now());
        loop {
            match timeout_at(
                burst.deadline(),
                wait_for_macos_path_change(&fd, &mut buffer),
            )
            .await
            {
                Ok(Ok(next)) => {
                    batch.merge(next);
                    burst.record(Instant::now());
                }
                Ok(Err(error)) => return Err(error).context("receive macOS route change"),
                Err(_) => break,
            }
        }
        tracing::debug!(
            messages = batch.messages,
            default_routes = batch.default_route_messages,
            ignored_routes = batch
                .route_messages
                .saturating_sub(batch.default_route_messages),
            address_messages = batch.address_messages,
            interface_messages = batch.interface_messages,
            other_messages = batch.other_messages,
            malformed_messages = batch.malformed_messages,
            overflowed = batch.overflowed,
            burst_ms = burst.last.duration_since(burst.started).as_millis(),
            "coalesced macOS network path candidate notifications"
        );
        if !confirm_path_fingerprint_change(&mut path_fingerprint, "route-socket") {
            continue;
        }
        crate::runtime::network::invalidate();
        plane.handle_network_change("route-socket").await;
    }
}

#[cfg(target_os = "macos")]
async fn wait_for_macos_path_change(
    fd: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    buffer: &mut [u8],
) -> std::io::Result<MacosRouteBatch> {
    use std::os::fd::AsRawFd;

    loop {
        let mut ready = fd.readable().await?;
        match recv_macos_events(fd.get_ref().as_raw_fd(), buffer) {
            Ok(batch) if batch.changed => {
                ready.clear_ready();
                return Ok(batch);
            }
            Ok(batch) => {
                if batch.route_messages > 0
                    || batch.other_messages > 0
                    || batch.malformed_messages > 0
                {
                    tracing::debug!(
                        messages = batch.messages,
                        ignored_routes = batch.route_messages,
                        address_messages = batch.address_messages,
                        interface_messages = batch.interface_messages,
                        other_messages = batch.other_messages,
                        malformed_messages = batch.malformed_messages,
                        "ignored macOS route notifications without a default-path change"
                    );
                }
                ready.clear_ready();
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                ready.clear_ready();
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(target_os = "macos")]
fn recv_macos_events(
    fd: std::os::fd::RawFd,
    buffer: &mut [u8],
) -> std::io::Result<MacosRouteBatch> {
    const MAX_BATCHES: usize = 256;

    let mut batch = MacosRouteBatch::default();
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
            batch.merge(macos_batch_changes_outbound_path(
                &buffer[..received as usize],
            ));
            continue;
        }
        if received == 0 {
            return Ok(batch);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            return Ok(batch);
        }
        if error.raw_os_error() == Some(libc::ENOBUFS) {
            batch.changed = true;
            batch.overflowed = true;
            return Ok(batch);
        }
        return Err(error);
    }
    Ok(batch)
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct MacosRouteBatch {
    changed: bool,
    messages: usize,
    route_messages: usize,
    default_route_messages: usize,
    address_messages: usize,
    interface_messages: usize,
    other_messages: usize,
    malformed_messages: usize,
    overflowed: bool,
}

#[cfg(target_os = "macos")]
impl MacosRouteBatch {
    fn merge(&mut self, other: Self) {
        self.changed |= other.changed;
        self.messages = self.messages.saturating_add(other.messages);
        self.route_messages = self.route_messages.saturating_add(other.route_messages);
        self.default_route_messages = self
            .default_route_messages
            .saturating_add(other.default_route_messages);
        self.address_messages = self.address_messages.saturating_add(other.address_messages);
        self.interface_messages = self
            .interface_messages
            .saturating_add(other.interface_messages);
        self.other_messages = self.other_messages.saturating_add(other.other_messages);
        self.malformed_messages = self
            .malformed_messages
            .saturating_add(other.malformed_messages);
        self.overflowed |= other.overflowed;
    }
}

#[cfg(target_os = "macos")]
fn macos_batch_changes_outbound_path(buffer: &[u8]) -> MacosRouteBatch {
    const MIN_HEADER: usize = 4;
    const ROUTE_FLAGS_OFFSET: usize = 8;
    const ROUTE_FLAGS_END: usize = ROUTE_FLAGS_OFFSET + std::mem::size_of::<i32>();

    let mut batch = MacosRouteBatch::default();
    let mut offset = 0;
    while buffer.len().saturating_sub(offset) >= MIN_HEADER {
        let length = u16::from_ne_bytes([buffer[offset], buffer[offset + 1]]) as usize;
        if length < MIN_HEADER || length > buffer.len() - offset {
            batch.malformed_messages = batch.malformed_messages.saturating_add(1);
            break;
        }
        batch.messages = batch.messages.saturating_add(1);
        let message_type = buffer[offset + 3] as i32;
        match message_type {
            libc::RTM_ADD | libc::RTM_DELETE | libc::RTM_CHANGE => {
                batch.route_messages = batch.route_messages.saturating_add(1);
                if length >= ROUTE_FLAGS_END {
                    let message = &buffer[offset..offset + length];
                    let flags = i32::from_ne_bytes(
                        message[ROUTE_FLAGS_OFFSET..ROUTE_FLAGS_END]
                            .try_into()
                            .expect("route flag slice has fixed length"),
                    );
                    if flags & (libc::RTF_PROTO1 | libc::RTF_WASCLONED | libc::RTF_HOST) == 0
                        && macos_route_is_default(message)
                    {
                        batch.changed = true;
                        batch.default_route_messages =
                            batch.default_route_messages.saturating_add(1);
                    }
                }
            }
            libc::RTM_NEWADDR | libc::RTM_DELADDR => {
                // The fingerprint decides whether this address belongs to a
                // current default interface and whether its value changed.
                batch.address_messages = batch.address_messages.saturating_add(1);
                batch.changed = true;
            }
            libc::RTM_IFINFO => {
                // RTM_IFINFO includes link statistics churn. Keep it as a
                // candidate, then suppress it unless the default path's stable
                // route/interface/address fingerprint changed.
                batch.interface_messages = batch.interface_messages.saturating_add(1);
                batch.changed = true;
            }
            // Route queries and lookup misses do not describe a path change.
            // They are frequent background traffic on macOS routing sockets.
            libc::RTM_GET | libc::RTM_MISS => {}
            _ => batch.other_messages = batch.other_messages.saturating_add(1),
        }
        offset = offset.saturating_add(length);
    }
    batch
}

#[cfg(target_os = "macos")]
fn macos_route_is_default(message: &[u8]) -> bool {
    const ROUTE_ADDRS_OFFSET: usize = 12;
    const ROUTE_ADDRS_END: usize = ROUTE_ADDRS_OFFSET + std::mem::size_of::<i32>();

    if message.len() < std::mem::size_of::<libc::rt_msghdr>() || message.len() < ROUTE_ADDRS_END {
        return false;
    }
    let addrs = i32::from_ne_bytes(
        message[ROUTE_ADDRS_OFFSET..ROUTE_ADDRS_END]
            .try_into()
            .expect("route address slice has fixed length"),
    );
    let Some(destination) = macos_route_sockaddr(message, addrs, libc::RTAX_DST as usize) else {
        return false;
    };
    if !macos_sockaddr_is_unspecified(destination) {
        return false;
    }
    macos_route_sockaddr(message, addrs, libc::RTAX_NETMASK as usize)
        .is_none_or(macos_sockaddr_mask_is_default)
}

#[cfg(target_os = "macos")]
pub(crate) fn macos_route_sockaddr(message: &[u8], addrs: i32, wanted: usize) -> Option<&[u8]> {
    let mut offset = std::mem::size_of::<libc::rt_msghdr>();
    for index in 0..libc::RTAX_MAX as usize {
        if addrs & (1_i32 << index) == 0 {
            continue;
        }
        let declared = usize::from(*message.get(offset)?);
        let occupied = macos_sockaddr_aligned_len(declared);
        let end = offset.checked_add(occupied)?;
        let sockaddr = message.get(offset..end)?;
        if index == wanted {
            return Some(sockaddr);
        }
        offset = end;
    }
    None
}

#[cfg(target_os = "macos")]
fn macos_sockaddr_aligned_len(length: usize) -> usize {
    let alignment = std::mem::size_of::<libc::c_long>();
    if length == 0 {
        alignment
    } else {
        length.saturating_add(alignment - 1) & !(alignment - 1)
    }
}

#[cfg(target_os = "macos")]
fn macos_sockaddr_is_unspecified(sockaddr: &[u8]) -> bool {
    let declared = usize::from(sockaddr.first().copied().unwrap_or_default());
    let family = i32::from(sockaddr.get(1).copied().unwrap_or_default());
    let usable = declared.min(sockaddr.len());
    match family {
        libc::AF_INET if usable >= 8 => sockaddr[4..8].iter().all(|byte| *byte == 0),
        libc::AF_INET6 if usable >= 24 => sockaddr[8..24].iter().all(|byte| *byte == 0),
        _ => false,
    }
}

#[cfg(target_os = "macos")]
fn macos_sockaddr_mask_is_default(sockaddr: &[u8]) -> bool {
    let declared = usize::from(sockaddr.first().copied().unwrap_or_default());
    let usable = if declared == 0 {
        sockaddr.len()
    } else {
        declared.min(sockaddr.len())
    };
    sockaddr
        .get(2..usable)
        .is_some_and(|mask| mask.iter().all(|byte| *byte == 0))
}

#[cfg(target_os = "macos")]
fn current_path_fingerprint() -> std::io::Result<NetworkPathFingerprint> {
    const ROUTE_INDEX_OFFSET: usize = 4;
    const ROUTE_INDEX_END: usize = ROUTE_INDEX_OFFSET + std::mem::size_of::<u16>();
    const ROUTE_FLAGS_OFFSET: usize = 8;
    const ROUTE_FLAGS_END: usize = ROUTE_FLAGS_OFFSET + std::mem::size_of::<i32>();

    let dump = macos_route_dump()?;
    let mut route_records = Vec::new();
    let mut interfaces = HashSet::new();
    let mut offset = 0usize;
    while dump.len().saturating_sub(offset) >= 4 {
        let length = u16::from_ne_bytes([dump[offset], dump[offset + 1]]) as usize;
        if length < std::mem::size_of::<libc::rt_msghdr>() || length > dump.len() - offset {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "malformed macOS route table dump",
            ));
        }
        let message = &dump[offset..offset + length];
        if macos_route_is_default(message) {
            let index = u16::from_ne_bytes(
                message[ROUTE_INDEX_OFFSET..ROUTE_INDEX_END]
                    .try_into()
                    .expect("route index slice has fixed length"),
            );
            let flags = i32::from_ne_bytes(
                message[ROUTE_FLAGS_OFFSET..ROUTE_FLAGS_END]
                    .try_into()
                    .expect("route flag slice has fixed length"),
            );
            let addrs = i32::from_ne_bytes(
                message[12..16]
                    .try_into()
                    .expect("route address slice has fixed length"),
            );
            let mut record = Vec::new();
            record.extend_from_slice(&index.to_ne_bytes());
            record.extend_from_slice(&flags.to_ne_bytes());
            if let Some(destination) = macos_route_sockaddr(message, addrs, libc::RTAX_DST as usize)
            {
                record.extend_from_slice(destination);
            }
            if let Some(gateway) = macos_route_sockaddr(message, addrs, libc::RTAX_GATEWAY as usize)
            {
                record.extend_from_slice(gateway);
            }
            if let Some(netmask) = macos_route_sockaddr(message, addrs, libc::RTAX_NETMASK as usize)
            {
                record.extend_from_slice(netmask);
            }
            route_records.push(record);
            if index != 0 {
                interfaces.insert(u32::from(index));
            }
        }
        offset = offset.saturating_add(length);
    }

    let addresses = interface_address_records(&interfaces)?;
    Ok(NetworkPathFingerprint::from_records(
        route_records,
        addresses,
        &interfaces,
    ))
}

#[cfg(target_os = "macos")]
pub(crate) fn macos_route_dump() -> std::io::Result<Vec<u8>> {
    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_UNSPEC,
        libc::NET_RT_DUMP,
        0,
    ];
    for _ in 0..3 {
        let mut length = 0usize;
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                std::ptr::null_mut(),
                &mut length,
                std::ptr::null_mut(),
                0,
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let mut dump = vec![0_u8; length.saturating_add(4096)];
        let mut received = dump.len();
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                dump.as_mut_ptr().cast(),
                &mut received,
                std::ptr::null_mut(),
                0,
            )
        } == 0
        {
            dump.truncate(received);
            return Ok(dump);
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOMEM) {
            return Err(error);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::OutOfMemory,
        "macOS route table changed while capturing a fingerprint",
    ))
}

#[cfg(windows)]
pub(crate) async fn run(plane: Arc<ControlPlane>) -> anyhow::Result<()> {
    let routes = async {
        if let Err(error) = windows::run(Arc::clone(&plane)).await {
            tracing::error!(%error, "Windows network listener exited");
        }
    };
    let power = async {
        if let Err(error) = power::run(Arc::clone(&plane)).await {
            tracing::error!(%error, "Windows power listener exited; wake recovery unavailable");
        }
    };
    tokio::join!(routes, power);
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
#[allow(dead_code)]
pub(crate) async fn run(_plane: Arc<ControlPlane>) -> anyhow::Result<()> {
    std::future::pending().await
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::macos_batch_changes_outbound_path;

    #[test]
    fn accepts_only_default_route_changes() {
        let default = route_message(libc::RTM_ADD, 0, [0; 4], [0; 4]);
        let default_batch = macos_batch_changes_outbound_path(&default);
        assert!(default_batch.changed);
        assert_eq!(default_batch.default_route_messages, 1);

        for ignored in [
            route_message(libc::RTM_ADD, libc::RTF_PROTO1, [0; 4], [0; 4]),
            route_message(libc::RTM_DELETE, libc::RTF_WASCLONED, [0; 4], [0; 4]),
            route_message(libc::RTM_ADD, libc::RTF_HOST, [203, 0, 113, 7], [255; 4]),
            route_message(libc::RTM_CHANGE, 0, [10, 0, 0, 0], [255, 0, 0, 0]),
            message(libc::RTM_GET, 0),
        ] {
            assert!(!macos_batch_changes_outbound_path(&ignored).changed);
        }
        assert!(macos_batch_changes_outbound_path(&message(libc::RTM_NEWADDR, 0)).changed);
        assert!(macos_batch_changes_outbound_path(&message(libc::RTM_IFINFO, 0)).changed);
    }

    #[test]
    fn reports_candidate_notification_categories() {
        let mut batch = message(libc::RTM_IFINFO, 0);
        batch.extend(message(libc::RTM_NEWADDR, 0));
        batch.extend(route_message(
            libc::RTM_ADD,
            libc::RTF_HOST,
            [203, 0, 113, 8],
            [255; 4],
        ));

        let result = macos_batch_changes_outbound_path(&batch);
        assert!(result.changed);
        assert_eq!(result.messages, 3);
        assert_eq!(result.interface_messages, 1);
        assert_eq!(result.address_messages, 1);
        assert_eq!(result.route_messages, 1);
        assert_eq!(result.default_route_messages, 0);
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

    fn route_message(
        message_type: i32,
        flags: i32,
        destination: [u8; 4],
        netmask: [u8; 4],
    ) -> Vec<u8> {
        const ROUTE_ADDRS_OFFSET: usize = 12;
        const IPV4_ADDRESS_OFFSET: usize = 4;

        let header_length = std::mem::size_of::<libc::rt_msghdr>();
        let sockaddr_length = std::mem::size_of::<libc::sockaddr_in>();
        let aligned_length = super::macos_sockaddr_aligned_len(sockaddr_length);
        let mut message = vec![0_u8; header_length + aligned_length * 2];
        let length = message.len() as u16;
        message[..2].copy_from_slice(&length.to_ne_bytes());
        message[2] = libc::RTM_VERSION as u8;
        message[3] = message_type as u8;
        message[8..12].copy_from_slice(&flags.to_ne_bytes());
        let addrs = libc::RTA_DST | libc::RTA_NETMASK;
        message[ROUTE_ADDRS_OFFSET..ROUTE_ADDRS_OFFSET + 4].copy_from_slice(&addrs.to_ne_bytes());

        let destination_offset = header_length;
        message[destination_offset] = sockaddr_length as u8;
        message[destination_offset + 1] = libc::AF_INET as u8;
        message[destination_offset + IPV4_ADDRESS_OFFSET
            ..destination_offset + IPV4_ADDRESS_OFFSET + destination.len()]
            .copy_from_slice(&destination);

        let netmask_offset = destination_offset + aligned_length;
        message[netmask_offset] = sockaddr_length as u8;
        message[netmask_offset + 1] = libc::AF_INET as u8;
        message[netmask_offset + IPV4_ADDRESS_OFFSET
            ..netmask_offset + IPV4_ADDRESS_OFFSET + netmask.len()]
            .copy_from_slice(&netmask);
        message
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod fingerprint_tests {
    use super::{ChangeBurst, NetworkPathFingerprint};
    use std::collections::HashSet;
    use std::time::Duration;
    use tokio::time::Instant;

    #[test]
    fn a_lone_change_settles_after_the_quiet_period() {
        let start = Instant::now();
        let burst = ChangeBurst::new(start);
        assert_eq!(burst.deadline(), start + ChangeBurst::QUIET);
        assert!(ChangeBurst::QUIET < Duration::from_secs(1));
    }

    #[test]
    fn continued_changes_extend_the_burst_only_up_to_the_cap() {
        let start = Instant::now();
        let mut burst = ChangeBurst::new(start);
        burst.record(start + Duration::from_millis(400));
        assert_eq!(
            burst.deadline(),
            start + Duration::from_millis(400) + ChangeBurst::QUIET
        );
        burst.record(start + ChangeBurst::CAP - Duration::from_millis(100));
        assert_eq!(burst.deadline(), start + ChangeBurst::CAP);
        burst.record(start + ChangeBurst::CAP + Duration::from_secs(5));
        assert_eq!(burst.deadline(), start + ChangeBurst::CAP);
    }

    #[test]
    fn path_fingerprint_is_order_independent_and_deduplicated() {
        let interfaces = HashSet::from([7, 11]);
        let left = NetworkPathFingerprint::from_records(
            vec![b"route-b".to_vec(), b"route-a".to_vec()],
            vec![b"address-b".to_vec(), b"address-a".to_vec()],
            &interfaces,
        );
        let right = NetworkPathFingerprint::from_records(
            vec![
                b"route-a".to_vec(),
                b"route-b".to_vec(),
                b"route-a".to_vec(),
            ],
            vec![b"address-a".to_vec(), b"address-b".to_vec()],
            &interfaces,
        );
        assert_eq!(left, right);
    }

    #[test]
    fn path_fingerprint_changes_with_route_or_address_state() {
        let interfaces = HashSet::from([7]);
        let baseline = NetworkPathFingerprint::from_records(
            vec![b"gateway-a".to_vec()],
            vec![b"address-a".to_vec()],
            &interfaces,
        );
        let route_changed = NetworkPathFingerprint::from_records(
            vec![b"gateway-b".to_vec()],
            vec![b"address-a".to_vec()],
            &interfaces,
        );
        let address_changed = NetworkPathFingerprint::from_records(
            vec![b"gateway-a".to_vec()],
            vec![b"address-b".to_vec()],
            &interfaces,
        );
        assert_ne!(baseline, route_changed);
        assert_ne!(baseline, address_changed);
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
            &route_message(libc::RTM_NEWROUTE, 0),
            &default_interfaces,
        ));
        assert!(!batch_changes_outbound_path(
            &route_message(libc::RTM_NEWROUTE, 24),
            &default_interfaces,
        ));
        assert!(batch_changes_outbound_path(
            &address_message(libc::RTM_NEWADDR, 7),
            &default_interfaces,
        ));
        assert!(!batch_changes_outbound_path(
            &address_message(libc::RTM_NEWADDR, 19),
            &default_interfaces,
        ));
        assert!(!batch_changes_outbound_path(
            &header_only_message(libc::RTM_NEWLINK),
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
