//! Per-adapter DNS servers through IP Helper. Adapters are named by alias,
//! the same name interface bindings resolve.

use super::AdapterDns;
use anyhow::{Result, bail};
use std::net::{Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses,
    IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};

/// `NDIS_IFALIAS_MAXLEN`; DNS suffixes are far shorter.
const MAX_NAME_UNITS: usize = 256;

/// DNS settings of every adapter that is up, loopback excluded.
pub(in crate::runtime::dns) fn adapters() -> Result<Vec<AdapterDns>> {
    let mut size = 16 * 1024_u32;
    for _ in 0..4 {
        let mut buffer = vec![0_u64; (size as usize).div_ceil(8)];
        // SAFETY: the buffer is 8-byte aligned and `size` is its byte length;
        // on success it holds a list that lives as long as `buffer`.
        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                std::ptr::null(),
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };
        match status {
            // SAFETY: the list was just written into `buffer`.
            NO_ERROR => return Ok(unsafe { collect(buffer.as_ptr().cast()) }),
            ERROR_NO_DATA => return Ok(Vec::new()),
            ERROR_BUFFER_OVERFLOW => continue,
            _ => bail!("enumerate network adapters failed with status {status}"),
        }
    }
    bail!("network adapter list kept growing while it was read")
}

/// # Safety
/// `current` must be the head of a live `GetAdaptersAddresses` list.
unsafe fn collect(mut current: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<AdapterDns> {
    let mut adapters = Vec::new();
    // SAFETY (all dereferences): every pointer is null or points into the
    // same live list.
    while let Some(adapter) = unsafe { current.as_ref() } {
        current = adapter.Next;
        if adapter.OperStatus != IfOperStatusUp || adapter.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }
        let Some(alias) = (unsafe { wide(adapter.FriendlyName) }) else {
            continue;
        };
        let mut servers = Vec::new();
        let mut server = adapter.FirstDnsServerAddress;
        while let Some(entry) = unsafe { server.as_ref() } {
            server = entry.Next;
            if let Some(address) = unsafe { socket_address(&entry.Address) } {
                servers.push(address);
            }
        }
        adapters.push(AdapterDns {
            alias,
            servers,
            suffix: unsafe { wide(adapter.DnsSuffix) },
            order: adapter.Ipv4Metric,
        });
    }
    adapters
}

/// A server as `ip` or `ip%scope`. Windows lists the deprecated site-local
/// `fec0:0:0:ffff::` servers on adapters without IPv6 DNS; they never answer.
///
/// # Safety
/// `address` must describe a live socket address of the stated length.
unsafe fn socket_address(address: &SOCKET_ADDRESS) -> Option<String> {
    let sockaddr = address.lpSockaddr;
    let length = usize::try_from(address.iSockaddrLength).ok()?;
    if sockaddr.is_null() {
        return None;
    }
    // SAFETY: the family and length select the initialized layout.
    unsafe {
        match (*sockaddr).sa_family {
            AF_INET if length >= size_of::<SOCKADDR_IN>() => {
                let v4 = &*sockaddr.cast::<SOCKADDR_IN>();
                Some(Ipv4Addr::from(v4.sin_addr.S_un.S_addr.to_ne_bytes()).to_string())
            }
            AF_INET6 if length >= size_of::<SOCKADDR_IN6>() => {
                let v6 = &*sockaddr.cast::<SOCKADDR_IN6>();
                let ip = Ipv6Addr::from(v6.sin6_addr.u.Byte);
                if ip.segments()[0] & 0xffc0 == 0xfec0 {
                    return None;
                }
                let scope = v6.Anonymous.sin6_scope_id;
                Some(if ip.is_unicast_link_local() && scope != 0 {
                    format!("{ip}%{scope}")
                } else {
                    ip.to_string()
                })
            }
            _ => None,
        }
    }
}

/// # Safety
/// `value` must be null or a NUL-terminated UTF-16 string.
unsafe fn wide(value: *const u16) -> Option<String> {
    if value.is_null() {
        return None;
    }
    let mut length = 0;
    // SAFETY: the caller guarantees termination; the bound stops early.
    while unsafe { *value.add(length) } != 0 {
        length += 1;
        if length > MAX_NAME_UNITS {
            return None;
        }
    }
    // SAFETY: `length` units were just read.
    let units = unsafe { std::slice::from_raw_parts(value, length) };
    String::from_utf16(units)
        .ok()
        .filter(|name| !name.is_empty())
}
