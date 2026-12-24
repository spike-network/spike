//! IP Helper route decisions, not observations of transmitted packets.

use crate::SocketInterface;
use crate::route_cache::RouteCache;
use crate::windows_interface_policy::{RouteKey, binding_index};
use std::io;
use std::mem::size_of;
use std::net::SocketAddr;
use std::os::windows::io::{AsRawSocket, BorrowedSocket};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2};
use windows_sys::Win32::Networking::WinSock::*;

fn cache() -> &'static Mutex<RouteCache<RouteKey, Option<SocketInterface>>> {
    static CACHE: OnceLock<Mutex<RouteCache<RouteKey, Option<SocketInterface>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(RouteCache::new(Duration::from_secs(1), 4096)))
}

/// Honor an explicit unicast interface before consulting the kernel route with
/// the socket's local and destination addresses. Cache successes and misses for
/// one second per key. No interface is invented when the lookup is unavailable.
pub fn routed_interface(
    socket: BorrowedSocket<'_>,
    destination: Option<SocketAddr>,
) -> io::Result<Option<SocketInterface>> {
    let reference = socket2::SockRef::from(&socket);
    let Some(source) = reference.local_addr()?.as_socket() else {
        return Ok(None);
    };
    let destination = match destination {
        Some(destination) => destination,
        None => match reference.peer_addr() {
            Ok(peer) => match peer.as_socket() {
                Some(peer) => peer,
                None => return Ok(None),
            },
            Err(error) if error.raw_os_error() == Some(WSAENOTCONN) => return Ok(None),
            Err(error) => return Err(error),
        },
    };
    let Some(mut key) = RouteKey::new(source, destination, 0) else {
        return Ok(None);
    };
    // Dual-stack sockets use IPv4 options for IPv4-mapped destinations.
    let ipv4 = key.destination.is_ipv4();
    let (level, option) = if ipv4 {
        (IPPROTO_IP, IP_UNICAST_IF)
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF)
    };
    let mut raw_index = 0u32;
    let mut length = size_of::<u32>() as i32;
    // SAFETY: the borrowed socket is live; the selected option returns one DWORD.
    if unsafe {
        getsockopt(
            socket.as_raw_socket() as SOCKET,
            level,
            option,
            (&mut raw_index as *mut u32).cast(),
            &mut length,
        )
    } != 0
    {
        // SAFETY: WSAGetLastError reads the current thread's Winsock error.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    if length != size_of::<u32>() as i32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unicast interface index has an invalid length",
        ));
    }
    key.bound_index = binding_index(raw_index, ipv4);
    let now = tokio::time::Instant::now();
    if let Some(interface) = cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key, now)
    {
        return Ok(interface);
    }
    let index = key.interface_index(|key| query_route(key).ok());
    let interface = index.and_then(|index| {
        crate::socket_interface::interface_from_index(index)
            .ok()
            .flatten()
    });
    cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(key, interface.clone(), now);
    Ok(interface)
}

fn query_route(key: RouteKey) -> io::Result<u32> {
    let destination = native_address(key.destination);
    let source = native_address(key.source);
    let source = if key.source.ip().is_unspecified() {
        std::ptr::null()
    } else {
        &source
    };
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut best_source = SOCKADDR_INET::default();
    // SAFETY: all addresses and output rows use SDK types with the family set;
    // no settings are changed. A null source asks IP Helper to select one.
    let status = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            source,
            &destination,
            0,
            &mut route,
            &mut best_source,
        )
    };
    if status == 0 {
        Ok(route.InterfaceIndex)
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

fn native_address(address: SocketAddr) -> SOCKADDR_INET {
    let address = socket2::SockAddr::from(address);
    let mut result = SOCKADDR_INET::default();
    // SAFETY: SockAddr contains a valid sockaddr_in or sockaddr_in6 and the
    // SOCKADDR_INET union is large/aligned enough for either native type.
    unsafe {
        std::ptr::copy_nonoverlapping(
            address.as_ptr().cast::<u8>(),
            (&mut result as *mut SOCKADDR_INET).cast(),
            address.len() as usize,
        )
    };
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_addresses_match_sdk_families_and_network_order() {
        let ipv4 = native_address("192.0.2.1:443".parse().unwrap());
        let ipv6 = native_address("[2001:db8::1%7]:53".parse().unwrap());
        // SAFETY: the constructors select the corresponding initialized variant.
        unsafe {
            assert_eq!(ipv4.Ipv4.sin_family, AF_INET);
            assert_eq!(u16::from_be(ipv4.Ipv4.sin_port), 443);
            assert_eq!(ipv4.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(), [192, 0, 2, 1]);
            assert_eq!(ipv6.Ipv6.sin6_family, AF_INET6);
            assert_eq!(ipv6.Ipv6.Anonymous.sin6_scope_id, 7);
        }
    }
}
