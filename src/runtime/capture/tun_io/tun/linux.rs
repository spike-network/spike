//! Linux `/dev/net/tun` device creation, `IFF_VNET_HDR` / `TUNSETOFFLOAD`
//! negotiation, and link configuration helpers.

use super::{LinkOps, LinkSnapshot, TunIpv4Address, TunIpv6Address, prefix_mask, vnet};
use anyhow::{Context, Result, ensure};
use std::ffi::CStr;
use std::fs::OpenOptions;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::Command;

pub(super) struct LinuxLinkOps;

pub(super) struct OpenedLinuxTun {
    file: std::fs::File,
    created: bool,
    vnet_hdr: bool,
    vnet_offload: u32,
}

impl OpenedLinuxTun {
    pub(super) fn into_parts(self) -> (std::fs::File, bool, bool, u32) {
        (self.file, self.created, self.vnet_hdr, self.vnet_offload)
    }
}

impl LinkOps for LinuxLinkOps {
    fn snapshot(&self, name: &str) -> Result<LinkSnapshot> {
        let root = PathBuf::from("/sys/class/net").join(name);
        let mtu = std::fs::read_to_string(root.join("mtu"))
            .with_context(|| format!("read MTU for {name}"))?
            .trim()
            .parse::<u32>()
            .with_context(|| format!("parse MTU for {name}"))?;
        let flags = std::fs::read_to_string(root.join("flags"))
            .with_context(|| format!("read flags for {name}"))?;
        let flags = flags.trim().trim_start_matches("0x");
        let flags = u32::from_str_radix(flags, 16)
            .with_context(|| format!("parse link flags for {name}"))?;
        let mut ipv4_addresses = ipv4_addresses(name)?;
        ipv4_addresses.sort_unstable();
        ipv4_addresses.dedup();
        let mut ipv6_addresses = ipv6_addresses(name)?;
        ipv6_addresses.sort_unstable();
        ipv6_addresses.dedup();
        Ok(LinkSnapshot {
            mtu,
            up: flags & libc::IFF_UP as u32 != 0,
            ipv4_addresses,
            ipv6_addresses,
        })
    }

    fn set_mtu(&self, name: &str, mtu: u32) -> Result<()> {
        let socket = control_socket()?;
        let mut request = named_ifreq(name);
        request.ifr_ifru.ifru_mtu = mtu as libc::c_int;
        ioctl_ifreq(
            socket.as_raw_fd(),
            libc::SIOCSIFMTU as libc::c_ulong,
            &mut request,
        )
        .with_context(|| format!("SIOCSIFMTU {name} {mtu}"))
    }

    fn set_ipv4_address(&self, name: &str, address: TunIpv4Address) -> Result<()> {
        let socket = control_socket()?;
        set_sockaddr(
            socket.as_raw_fd(),
            name,
            libc::SIOCSIFADDR as libc::c_ulong,
            address.address(),
        )
        .with_context(|| format!("SIOCSIFADDR {name} {address}"))?;
        set_sockaddr(
            socket.as_raw_fd(),
            name,
            libc::SIOCSIFNETMASK as libc::c_ulong,
            address.netmask(),
        )
        .with_context(|| format!("SIOCSIFNETMASK {name} {address}"))
    }

    fn set_ipv6_address(&self, name: &str, address: TunIpv6Address) -> Result<()> {
        let output = Command::new("ip")
            .env("LC_ALL", "C")
            .args(["-6", "address", "add", &address.to_string(), "dev", name])
            .output()
            .with_context(|| {
                format!("run ip -6 address add {address} dev {name} (install iproute2)")
            })?;
        ensure!(
            output.status.success(),
            "ip -6 address add {address} dev {name} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(4096)]).trim()
        );
        Ok(())
    }

    fn set_up(&self, name: &str) -> Result<()> {
        let socket = control_socket()?;
        let mut request = named_ifreq(name);
        ioctl_ifreq(
            socket.as_raw_fd(),
            libc::SIOCGIFFLAGS as libc::c_ulong,
            &mut request,
        )
        .with_context(|| format!("SIOCGIFFLAGS {name}"))?;
        let flags = unsafe { request.ifr_ifru.ifru_flags };
        request.ifr_ifru.ifru_flags = flags | libc::IFF_UP as libc::c_short;
        ioctl_ifreq(
            socket.as_raw_fd(),
            libc::SIOCSIFFLAGS as libc::c_ulong,
            &mut request,
        )
        .with_context(|| format!("SIOCSIFFLAGS {name} UP"))
    }
}

const MAX_LINUX_TUN_QUEUES: usize = 8;

pub(super) fn default_tun_queue_count() -> usize {
    std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .clamp(1, MAX_LINUX_TUN_QUEUES)
}

pub(super) fn open_named_tun_queues(
    name: &str,
    desired_queues: usize,
) -> Result<Vec<OpenedLinuxTun>> {
    let desired_queues = desired_queues.max(1);
    let file = open_tun_fd()?;
    let (created, vnet_hdr, multi_queue) = if desired_queues > 1 {
        attach_or_create_multi_queue_tun(&file, name)?
    } else {
        let (created, vnet_hdr) = attach_or_create_tun(&file, name)?;
        (created, vnet_hdr, false)
    };
    let vnet_offload = if vnet_hdr {
        configure_vnet_offloads(&file, name)
    } else {
        0
    };
    let mut queues = Vec::with_capacity(if multi_queue { desired_queues } else { 1 });
    queues.push(OpenedLinuxTun {
        file,
        created,
        vnet_hdr,
        vnet_offload,
    });
    if multi_queue && desired_queues > 1 {
        let extra_flags = libc::IFF_TUN
            | libc::IFF_NO_PI
            | libc::IFF_MULTI_QUEUE
            | if vnet_hdr { libc::IFF_VNET_HDR } else { 0 };
        for queue_index in 1..desired_queues {
            let extra_file = match open_tun_fd() {
                Ok(file) => file,
                Err(error) => {
                    tracing::debug!(
                        interface = %name,
                        queue_index,
                        error = %error,
                        "stopping Linux TUN multi-queue attachment after /dev/net/tun open error"
                    );
                    break;
                }
            };
            match set_tun_interface(&extra_file, name, extra_flags) {
                Ok(actual_name) if actual_name == name => {
                    let offload = if vnet_hdr {
                        configure_vnet_offloads(&extra_file, name)
                    } else {
                        0
                    };
                    queues.push(OpenedLinuxTun {
                        file: extra_file,
                        created: false,
                        vnet_hdr,
                        vnet_offload: offload,
                    });
                }
                Ok(actual_name) => {
                    tracing::debug!(
                        interface = %name,
                        actual_name = %actual_name,
                        queue_index,
                        "stopping Linux TUN multi-queue attachment after unexpected interface name"
                    );
                    break;
                }
                Err(error) => {
                    tracing::debug!(
                        interface = %name,
                        queue_index,
                        %error,
                        "stopping Linux TUN multi-queue attachment after TUNSETIFF error"
                    );
                    break;
                }
            }
        }
    }
    Ok(queues)
}

fn open_tun_fd() -> Result<std::fs::File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/net/tun")
        .context("open /dev/net/tun (expose the device and grant the process read/write access)")
}

fn attach_or_create_multi_queue_tun(
    file: &std::fs::File,
    name: &str,
) -> Result<(bool, bool, bool)> {
    let base_mq = libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_MULTI_QUEUE;
    let create_mq_vnet = base_mq | libc::IFF_TUN_EXCL | libc::IFF_VNET_HDR;
    match set_tun_interface(file, name, create_mq_vnet) {
        Ok(actual_name) => {
            ensure!(actual_name == name, "kernel created unexpected TUN {actual_name}");
            Ok((true, true, true))
        }
        Err(error) if is_already_exists(&error) => attach_existing_multi_queue_tun(file, name),
        Err(error) if is_vnet_unsupported(&error) => {
            match set_tun_interface(file, name, base_mq | libc::IFF_TUN_EXCL) {
                Ok(actual_name) => {
                    ensure!(actual_name == name, "kernel created unexpected TUN {actual_name}");
                    Ok((true, false, true))
                }
                Err(plain_err) if is_already_exists(&plain_err) => {
                    attach_existing_multi_queue_tun(file, name)
                }
                Err(_) => {
                    tracing::debug!(
                        interface = %name,
                        %error,
                        "TUNSETIFF with IFF_MULTI_QUEUE unsupported; falling back to single queue"
                    );
                    let (created, vnet_hdr) = attach_or_create_tun(file, name)?;
                    Ok((created, vnet_hdr, false))
                }
            }
        }
        Err(error) => Err(error).with_context(|| {
            format!(
                "create TUN {name} with TUNSETIFF (CAP_NET_ADMIN is required in this network namespace)"
            )
        }),
    }
}

fn attach_existing_multi_queue_tun(file: &std::fs::File, name: &str) -> Result<(bool, bool, bool)> {
    let base_mq = libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_MULTI_QUEUE;
    if let Ok(actual_name) = set_tun_interface(file, name, base_mq | libc::IFF_VNET_HDR) {
        ensure!(
            actual_name == name,
            "kernel attached unexpected TUN {actual_name}"
        );
        return Ok((false, true, true));
    }
    if let Ok(actual_name) = set_tun_interface(file, name, base_mq) {
        ensure!(
            actual_name == name,
            "kernel attached unexpected TUN {actual_name}"
        );
        return Ok((false, false, true));
    }
    let (created, vnet_hdr) = attach_existing_tun(file, name, true)?;
    Ok((created, vnet_hdr, false))
}

fn attach_or_create_tun(file: &std::fs::File, name: &str) -> Result<(bool, bool)> {
    let base_flags = libc::IFF_TUN | libc::IFF_NO_PI;
    let create_vnet_flags = base_flags | libc::IFF_TUN_EXCL | libc::IFF_VNET_HDR;
    match set_tun_interface(file, name, create_vnet_flags) {
        Ok(actual_name) => {
            ensure!(actual_name == name, "kernel created unexpected TUN {actual_name}");
            Ok((true, true))
        }
        Err(error) if is_already_exists(&error) => attach_existing_tun(file, name, true),
        Err(error) if is_vnet_unsupported(&error) => {
            tracing::debug!(
                interface = %name,
                %error,
                "TUNSETIFF with IFF_VNET_HDR unsupported; falling back to IFF_TUN | IFF_NO_PI"
            );
            create_or_attach_plain_tun(file, name)
        }
        Err(error) => Err(error).with_context(|| {
            format!(
                "create TUN {name} with TUNSETIFF (CAP_NET_ADMIN is required in this network namespace)"
            )
        }),
    }
}

fn create_or_attach_plain_tun(file: &std::fs::File, name: &str) -> Result<(bool, bool)> {
    let create_flags = libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL;
    match set_tun_interface(file, name, create_flags) {
        Ok(actual_name) => {
            ensure!(actual_name == name, "kernel created unexpected TUN {actual_name}");
            Ok((true, false))
        }
        Err(error) if is_already_exists(&error) => attach_existing_tun(file, name, false),
        Err(error) => Err(error).with_context(|| {
            format!(
                "create TUN {name} with TUNSETIFF (CAP_NET_ADMIN is required in this network namespace)"
            )
        }),
    }
}

fn attach_existing_tun(file: &std::fs::File, name: &str, try_vnet: bool) -> Result<(bool, bool)> {
    let base_flags = libc::IFF_TUN | libc::IFF_NO_PI;
    if try_vnet {
        match set_tun_interface(file, name, base_flags | libc::IFF_VNET_HDR) {
            Ok(actual_name) => {
                ensure!(
                    actual_name == name,
                    "kernel attached unexpected TUN {actual_name}"
                );
                return Ok((false, true));
            }
            Err(error) if is_vnet_unsupported(&error) => {
                tracing::debug!(
                    interface = %name,
                    %error,
                    "TUNSETIFF with IFF_VNET_HDR unsupported on reused TUN; falling back to IFF_TUN | IFF_NO_PI"
                );
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "attach existing TUN {name} (it must be persistent, unattached, and accessible to this process)"
                    )
                });
            }
        }
    }
    let actual_name = set_tun_interface(file, name, base_flags).with_context(|| {
        format!(
            "attach existing TUN {name} (it must be persistent, unattached, and accessible to this process)"
        )
    })?;
    ensure!(
        actual_name == name,
        "kernel attached unexpected TUN {actual_name}"
    );
    Ok((false, false))
}

fn configure_vnet_offloads(file: &std::fs::File, name: &str) -> u32 {
    let hdr_sz = vnet::VIRTIO_NET_HDR_LEN as libc::c_int;
    if let Err(error) = set_tun_vnet_hdr_sz(file, hdr_sz) {
        tracing::debug!(
            interface = %name,
            hdr_sz,
            %error,
            "TUNSETVNETHDRSZ failed; continuing with kernel default virtio_net_hdr size"
        );
    }

    let candidates = [
        libc::TUN_F_CSUM | libc::TUN_F_TSO4 | libc::TUN_F_TSO6,
        libc::TUN_F_CSUM,
        0,
    ];
    match vnet::negotiate_offload(&candidates, |mask| set_tun_offload(file, mask)) {
        Some(offload) => {
            tracing::debug!(
                interface = %name,
                offload = format_args!("{offload:#x}"),
                "configured Linux TUN vnet offload features"
            );
            offload
        }
        None => {
            tracing::debug!(
                interface = %name,
                "TUNSETOFFLOAD failed for all masks; continuing with vnet header and no offloads"
            );
            0
        }
    }
}

fn is_already_exists(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::EBUSY) | Some(libc::EEXIST))
}

fn is_vnet_unsupported(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) | Some(libc::EPERM)
    )
}

fn set_tun_interface(file: &std::fs::File, name: &str, flags: libc::c_int) -> io::Result<String> {
    let mut request = named_ifreq(name);
    request.ifr_ifru.ifru_flags = flags as libc::c_short;
    let result = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    let actual = unsafe { CStr::from_ptr(request.ifr_name.as_ptr()) };
    actual.to_str().map(str::to_string).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned non-UTF-8 TUN name",
        )
    })
}

fn set_tun_vnet_hdr_sz(file: &std::fs::File, hdr_sz: libc::c_int) -> io::Result<()> {
    // SAFETY: `TUNSETVNETHDRSZ` reads one `c_int` from the passed pointer.
    let result = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETVNETHDRSZ, &hdr_sz) };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn set_tun_offload(file: &std::fs::File, offload_flags: u32) -> io::Result<()> {
    // SAFETY: Linux `TUNSETOFFLOAD` accepts the offload bitmask directly by
    // value (`unsigned long`), not via pointer.
    let result = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            libc::TUNSETOFFLOAD,
            offload_flags as libc::c_ulong,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn control_socket() -> Result<OwnedFd> {
    let descriptor =
        unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if descriptor < 0 {
        return Err(io::Error::last_os_error()).context("open network control socket");
    }
    Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
}

fn named_ifreq(name: &str) -> libc::ifreq {
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (target, source) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *target = source as libc::c_char;
    }
    request
}

fn ioctl_ifreq(
    descriptor: libc::c_int,
    operation: libc::c_ulong,
    request: &mut libc::ifreq,
) -> io::Result<()> {
    #[cfg(target_env = "musl")]
    let operation = libc::c_int::try_from(operation).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "network interface ioctl request exceeds musl c_int",
        )
    })?;
    let result = unsafe { libc::ioctl(descriptor, operation, request) };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn set_sockaddr(
    descriptor: libc::c_int,
    name: &str,
    operation: libc::c_ulong,
    address: Ipv4Addr,
) -> io::Result<()> {
    let mut request = named_ifreq(name);
    let mut socket_address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    socket_address.sin_family = libc::AF_INET as libc::sa_family_t;
    socket_address.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(address.octets()),
    };
    let socket_address =
        unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(socket_address) };
    request.ifr_ifru.ifru_addr = socket_address;
    ioctl_ifreq(descriptor, operation, &mut request)
}

fn ipv4_addresses(name: &str) -> Result<Vec<TunIpv4Address>> {
    let mut head = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error()).context("getifaddrs");
    }
    let addresses = IfAddrs(head);
    let mut output = Vec::new();
    let mut current = addresses.0;
    while !current.is_null() {
        let entry = unsafe { &*current };
        let matches_name = !entry.ifa_name.is_null()
            && unsafe { CStr::from_ptr(entry.ifa_name) }.to_bytes() == name.as_bytes();
        if matches_name
            && !entry.ifa_addr.is_null()
            && unsafe { (*entry.ifa_addr).sa_family as libc::c_int } == libc::AF_INET
            && !entry.ifa_netmask.is_null()
        {
            let address = unsafe { &*(entry.ifa_addr.cast::<libc::sockaddr_in>()) };
            let netmask = unsafe { &*(entry.ifa_netmask.cast::<libc::sockaddr_in>()) };
            let address = Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes());
            let mask = u32::from(Ipv4Addr::from(netmask.sin_addr.s_addr.to_ne_bytes()));
            let prefix = contiguous_prefix(mask)
                .with_context(|| format!("non-contiguous netmask on {name}"))?;
            output.push(
                TunIpv4Address::new(address, prefix)
                    .map_err(anyhow::Error::msg)
                    .with_context(|| format!("invalid IPv4 address reported for {name}"))?,
            );
        }
        current = entry.ifa_next;
    }
    Ok(output)
}

fn ipv6_addresses(name: &str) -> Result<Vec<TunIpv6Address>> {
    let mut head = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error()).context("getifaddrs");
    }
    let addresses = IfAddrs(head);
    let mut output = Vec::new();
    let mut current = addresses.0;
    while !current.is_null() {
        let entry = unsafe { &*current };
        let matches_name = !entry.ifa_name.is_null()
            && unsafe { CStr::from_ptr(entry.ifa_name) }.to_bytes() == name.as_bytes();
        if matches_name
            && !entry.ifa_addr.is_null()
            && unsafe { (*entry.ifa_addr).sa_family as libc::c_int } == libc::AF_INET6
            && !entry.ifa_netmask.is_null()
        {
            let address = unsafe { &*(entry.ifa_addr.cast::<libc::sockaddr_in6>()) };
            let netmask = unsafe { &*(entry.ifa_netmask.cast::<libc::sockaddr_in6>()) };
            let address = Ipv6Addr::from(address.sin6_addr.s6_addr);
            let mask = u128::from_be_bytes(netmask.sin6_addr.s6_addr);
            let prefix = contiguous_ipv6_prefix(mask)
                .with_context(|| format!("non-contiguous IPv6 netmask on {name}"))?;
            output.push(
                TunIpv6Address::new(address, prefix)
                    .map_err(anyhow::Error::msg)
                    .with_context(|| format!("invalid IPv6 address reported for {name}"))?,
            );
        }
        current = entry.ifa_next;
    }
    Ok(output)
}

struct IfAddrs(*mut libc::ifaddrs);

impl Drop for IfAddrs {
    fn drop(&mut self) {
        unsafe { libc::freeifaddrs(self.0) };
    }
}

fn contiguous_prefix(mask: u32) -> Result<u8> {
    let prefix = mask.leading_ones() as u8;
    ensure!(mask == prefix_mask(prefix), "netmask is not contiguous");
    Ok(prefix)
}

fn contiguous_ipv6_prefix(mask: u128) -> Result<u8> {
    let prefix = mask.leading_ones() as u8;
    let expected = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    ensure!(mask == expected, "IPv6 netmask is not contiguous");
    Ok(prefix)
}
