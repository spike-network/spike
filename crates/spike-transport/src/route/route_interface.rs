//! Linux egress interface attribution from the kernel's own route decision.
//!
//! Linux keeps no per-socket record of the last outbound interface. A socket
//! pinned with SO_BINDTODEVICE is reported as that device. Otherwise the kernel
//! FIB is asked with the socket's own source, destination, fwmark, owner UID,
//! protocol and ports, so policy rules see the same keys as the socket's
//! route. Lookups are cached briefly per key, including the fwmark. This is a
//! route decision, not an observation of a transmitted packet: netfilter
//! rerouting is not reflected, and a route change shows up only after the short
//! cache entry expires. A transparent socket's local address is its client's
//! original destination, which the kernel rejects as a route source; such a
//! socket is routed by its remaining keys, so source-based policy rules are not
//! applied to it.

use crate::SocketInterface;
use crate::route_cache::RouteCache;
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

const CACHE_TTL: Duration = Duration::from_secs(1);
// Keys are per socket; the cap covers a busy gateway's live connections.
const CACHE_CAPACITY: usize = 4096;

const NLMSG_HEADER_LEN: usize = 16;
const RTMSG_LEN: usize = 12;
const RTATTR_HEADER_LEN: usize = 4;
const NLMSG_ERROR: u16 = 2;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const NLM_F_REQUEST: u16 = 0x01;
const RTA_DST: u16 = 1;
const RTA_SRC: u16 = 2;
const RTA_OIF: u16 = 4;
const RTA_MARK: u16 = 16;
// linux/rtnetlink.h; libc only exports some of these for glibc targets.
const RTA_UID: u16 = 25;
const RTA_IP_PROTO: u16 = 27;
const RTA_SPORT: u16 = 28;
const RTA_DPORT: u16 = 29;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct RouteKey {
    datagram: bool,
    source: SocketAddr,
    destination: SocketAddr,
    mark: u32,
}

fn cache() -> &'static Mutex<RouteCache<RouteKey, Option<SocketInterface>>> {
    static CACHE: OnceLock<Mutex<RouteCache<RouteKey, Option<SocketInterface>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(RouteCache::new(CACHE_TTL, CACHE_CAPACITY)))
}

/// Resolve the interface for this socket's traffic to `destination`, or to its
/// connected peer when `destination` is `None`. Unconnected sockets without a
/// destination, and lookups the kernel rejects, return `None` rather than a
/// default-route guess. The socket is borrowed, never duplicated or retained.
pub fn routed_interface(
    socket: BorrowedFd<'_>,
    destination: Option<SocketAddr>,
) -> io::Result<Option<SocketInterface>> {
    let socket = socket2::SockRef::from(&socket);
    let Some(source) = socket.local_addr()?.as_socket() else {
        return Ok(None);
    };
    let destination = match destination {
        Some(destination) => destination,
        None => match peer_name(&socket, source.is_ipv4())? {
            Some(peer) => peer,
            None => return Ok(None),
        },
    };
    let key = RouteKey {
        datagram: socket.r#type()? == socket2::Type::DGRAM,
        source: unmapped(source),
        destination: unmapped(destination),
        mark: socket.mark()?,
    };
    let now = tokio::time::Instant::now();
    if let Some(cached) = cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key, now)
    {
        return Ok(cached);
    }
    let interface = match socket.device()? {
        Some(device) => bound_device(&device)?,
        None => query_route(key)
            .or_else(|error| match transparent_source(&socket, key)? {
                Some(key) => query_route(key),
                None => Err(error),
            })
            .ok()
            .flatten()
            .and_then(|index| crate::socket_interface::interface_from_index(index).ok())
            .flatten(),
    };
    cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(key, interface.clone(), now);
    Ok(interface)
}

/// SO_PEERNAME, unlike getpeername, still answers after a TCP connection has
/// closed, so bytes read after the peer's FIN keep their route. Unconnected
/// sockets still report ENOTCONN. The kernel rejects a buffer longer than the
/// family's address, so the requested length must match the socket's family.
fn peer_name(socket: &socket2::SockRef<'_>, ipv4: bool) -> io::Result<Option<SocketAddr>> {
    let fd = socket.as_raw_fd();
    let wanted = if ipv4 {
        size_of::<libc::sockaddr_in>()
    } else {
        size_of::<libc::sockaddr_in6>()
    } as libc::socklen_t;
    // SAFETY: the kernel writes exactly `wanted` bytes of socket address into
    // the larger storage socket2 provides.
    let result = unsafe {
        socket2::SockAddr::try_init(|storage, length| {
            *length = wanted;
            if libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERNAME,
                storage.cast(),
                length,
            ) == -1
            {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        })
    };
    match result {
        Ok(((), address)) => Ok(address.as_socket()),
        Err(error) if error.raw_os_error() == Some(libc::ENOTCONN) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The key without its source address when the socket is transparent.
fn transparent_source(
    socket: &socket2::SockRef<'_>,
    key: RouteKey,
) -> io::Result<Option<RouteKey>> {
    if key.source.ip().is_unspecified() {
        return Ok(None);
    }
    let (level, option) = if socket.domain()? == socket2::Domain::IPV6 {
        (libc::SOL_IPV6, libc::IPV6_TRANSPARENT)
    } else {
        (libc::SOL_IP, libc::IP_TRANSPARENT)
    };
    let mut enabled: libc::c_int = 0;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the descriptor is live and both outputs have the declared size.
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (&raw mut enabled).cast(),
            &raw mut length,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let unspecified = match key.source.ip() {
        IpAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    };
    Ok((enabled != 0).then(|| RouteKey {
        source: SocketAddr::new(unspecified, key.source.port()),
        ..key
    }))
}

fn unmapped(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

fn bound_device(name: &[u8]) -> io::Result<Option<SocketInterface>> {
    let name = std::ffi::CString::new(name)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    // SAFETY: `name` is a live NUL-terminated string for the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    crate::socket_interface::interface_from_index(index)
}

fn query_route(key: RouteKey) -> io::Result<Option<u32>> {
    let request = route_request(key, current_uid());
    // SAFETY: socket has no pointer arguments; ownership moves to OwnedFd.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a freshly created descriptor owned by nothing else.
    let netlink = unsafe { OwnedFd::from_raw_fd(raw) };
    let timeout = libc::timeval {
        tv_sec: 0,
        tv_usec: 100_000,
    };
    // SAFETY: the descriptor is live and `timeout` has the declared size.
    if unsafe {
        libc::setsockopt(
            netlink.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const timeout).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: an all-zero sockaddr_nl addresses the kernel.
    let mut kernel = unsafe { std::mem::zeroed::<libc::sockaddr_nl>() };
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: the request and kernel address remain live for the call.
    if unsafe {
        libc::sendto(
            netlink.as_raw_fd(),
            request.as_ptr().cast(),
            request.len(),
            0,
            (&raw const kernel).cast::<libc::sockaddr>(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut response = [0_u8; 4096];
    // SAFETY: the buffer is exclusively borrowed with its declared length.
    let received = unsafe {
        libc::recv(
            netlink.as_raw_fd(),
            response.as_mut_ptr().cast(),
            response.len(),
            0,
        )
    };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    parse_route_response(&response[..received as usize])
}

fn current_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and does not mutate process state.
    unsafe { libc::geteuid() }
}

fn route_request(key: RouteKey, uid: u32) -> Vec<u8> {
    let (family, address_bits) = match key.destination.ip() {
        IpAddr::V4(_) => (libc::AF_INET as u8, 32),
        IpAddr::V6(_) => (libc::AF_INET6 as u8, 128),
    };
    let source_matches =
        key.source.is_ipv4() == key.destination.is_ipv4() && !key.source.ip().is_unspecified();
    let mut request = vec![0_u8; NLMSG_HEADER_LEN + RTMSG_LEN];
    request[4..6].copy_from_slice(&RTM_GETROUTE.to_ne_bytes());
    request[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    request[8..12].copy_from_slice(&1_u32.to_ne_bytes());
    let header = NLMSG_HEADER_LEN;
    request[header] = family;
    request[header + 1] = address_bits;
    request[header + 2] = if source_matches { address_bits } else { 0 };
    push_address(&mut request, RTA_DST, key.destination.ip());
    if source_matches {
        push_address(&mut request, RTA_SRC, key.source.ip());
    }
    if key.mark != 0 {
        push_attribute(&mut request, RTA_MARK, &key.mark.to_ne_bytes());
    }
    push_attribute(&mut request, RTA_UID, &uid.to_ne_bytes());
    let protocol = if key.datagram {
        libc::IPPROTO_UDP
    } else {
        libc::IPPROTO_TCP
    } as u8;
    push_attribute(&mut request, RTA_IP_PROTO, &[protocol]);
    if key.source.port() != 0 {
        push_attribute(&mut request, RTA_SPORT, &key.source.port().to_be_bytes());
    }
    push_attribute(
        &mut request,
        RTA_DPORT,
        &key.destination.port().to_be_bytes(),
    );
    let length = request.len() as u32;
    request[0..4].copy_from_slice(&length.to_ne_bytes());
    request
}

fn push_address(request: &mut Vec<u8>, kind: u16, address: IpAddr) {
    match address {
        IpAddr::V4(address) => push_attribute(request, kind, &address.octets()),
        IpAddr::V6(address) => push_attribute(request, kind, &address.octets()),
    }
}

fn push_attribute(request: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let length = (RTATTR_HEADER_LEN + value.len()) as u16;
    request.extend_from_slice(&length.to_ne_bytes());
    request.extend_from_slice(&kind.to_ne_bytes());
    request.extend_from_slice(value);
    request.resize(align4(request.len()), 0);
}

fn parse_route_response(buffer: &[u8]) -> io::Result<Option<u32>> {
    let malformed = || io::Error::new(io::ErrorKind::InvalidData, "malformed route reply");
    if buffer.len() < NLMSG_HEADER_LEN {
        return Err(malformed());
    }
    let length = read_u32(&buffer[0..4]) as usize;
    if length < NLMSG_HEADER_LEN || length > buffer.len() {
        return Err(malformed());
    }
    let payload = &buffer[NLMSG_HEADER_LEN..length];
    match read_u16(&buffer[4..6]) {
        NLMSG_ERROR => {
            let code = payload.get(0..4).map(read_u32).ok_or_else(malformed)? as i32;
            return Err(io::Error::from_raw_os_error(code.saturating_neg()));
        }
        RTM_NEWROUTE => {}
        _ => return Err(malformed()),
    }
    if payload.len() < RTMSG_LEN {
        return Err(malformed());
    }
    let mut offset = align4(RTMSG_LEN);
    while offset + RTATTR_HEADER_LEN <= payload.len() {
        let attribute_length = read_u16(&payload[offset..offset + 2]) as usize;
        if attribute_length < RTATTR_HEADER_LEN || offset + attribute_length > payload.len() {
            return Err(malformed());
        }
        let value = &payload[offset + RTATTR_HEADER_LEN..offset + attribute_length];
        if read_u16(&payload[offset + 2..offset + 4]) == RTA_OIF && value.len() == 4 {
            return Ok(Some(read_u32(value)).filter(|index| *index != 0));
        }
        offset += align4(attribute_length);
    }
    Ok(None)
}

fn align4(length: usize) -> usize {
    (length + 3) & !3
}

fn read_u16(bytes: &[u8]) -> u16 {
    u16::from_ne_bytes([bytes[0], bytes[1]])
}

fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::fd::AsFd;

    fn attributes(request: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut offset = NLMSG_HEADER_LEN + RTMSG_LEN;
        let mut found = Vec::new();
        while offset < request.len() {
            let length = read_u16(&request[offset..]) as usize;
            found.push((
                read_u16(&request[offset + 2..]),
                request[offset + RTATTR_HEADER_LEN..offset + length].to_vec(),
            ));
            offset += align4(length);
        }
        found
    }

    #[test]
    fn requests_carry_the_sockets_own_policy_keys() {
        let key = RouteKey {
            datagram: false,
            source: "192.0.2.10:40000".parse().unwrap(),
            destination: "198.51.100.20:443".parse().unwrap(),
            mark: 0x2a,
        };
        let request = route_request(key, 501);
        assert_eq!(read_u32(&request) as usize, request.len());
        assert_eq!(read_u16(&request[4..]), RTM_GETROUTE);
        assert_eq!(request[NLMSG_HEADER_LEN], libc::AF_INET as u8);
        assert_eq!(request[NLMSG_HEADER_LEN + 1], 32);
        assert_eq!(request[NLMSG_HEADER_LEN + 2], 32);
        assert_eq!(
            attributes(&request),
            vec![
                (RTA_DST, vec![198, 51, 100, 20]),
                (RTA_SRC, vec![192, 0, 2, 10]),
                (RTA_MARK, 0x2a_u32.to_ne_bytes().to_vec()),
                (RTA_UID, 501_u32.to_ne_bytes().to_vec()),
                (RTA_IP_PROTO, vec![libc::IPPROTO_TCP as u8]),
                (RTA_SPORT, 40000_u16.to_be_bytes().to_vec()),
                (RTA_DPORT, 443_u16.to_be_bytes().to_vec()),
            ]
        );
    }

    #[test]
    fn unbound_or_mismatched_sources_are_left_to_the_kernel() {
        let key = RouteKey {
            datagram: true,
            source: "0.0.0.0:0".parse().unwrap(),
            destination: "[2001:db8::1]:53".parse().unwrap(),
            mark: 0,
        };
        let request = route_request(key, 0);
        assert_eq!(request[NLMSG_HEADER_LEN], libc::AF_INET6 as u8);
        assert_eq!(request[NLMSG_HEADER_LEN + 2], 0);
        let found = attributes(&request);
        assert!(
            found
                .iter()
                .all(|(kind, _)| ![RTA_SRC, RTA_MARK, RTA_SPORT].contains(kind))
        );
        assert!(found.contains(&(RTA_IP_PROTO, vec![libc::IPPROTO_UDP as u8])));
    }

    #[test]
    fn replies_yield_the_output_interface_or_the_kernel_error() {
        let mut reply = vec![0_u8; NLMSG_HEADER_LEN + RTMSG_LEN];
        reply[4..6].copy_from_slice(&RTM_NEWROUTE.to_ne_bytes());
        push_attribute(&mut reply, RTA_DST, &[198, 51, 100, 20]);
        push_attribute(&mut reply, RTA_OIF, &7_u32.to_ne_bytes());
        let length = reply.len() as u32;
        reply[0..4].copy_from_slice(&length.to_ne_bytes());
        assert_eq!(parse_route_response(&reply).unwrap(), Some(7));

        let mut error = vec![0_u8; NLMSG_HEADER_LEN + 4];
        let length = error.len() as u32;
        error[0..4].copy_from_slice(&length.to_ne_bytes());
        error[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        error[NLMSG_HEADER_LEN..].copy_from_slice(&(-libc::ENETUNREACH).to_ne_bytes());
        assert_eq!(
            parse_route_response(&error).unwrap_err().raw_os_error(),
            Some(libc::ENETUNREACH)
        );
        assert!(parse_route_response(&reply[..NLMSG_HEADER_LEN - 1]).is_err());
    }

    #[tokio::test]
    async fn loopback_sockets_resolve_to_the_loopback_device() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let routed = routed_interface(stream.as_fd(), None).unwrap().unwrap();
        assert_eq!(routed.name, "lo");

        let udp = tokio::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
            .await
            .unwrap();
        assert_eq!(routed_interface(udp.as_fd(), None).unwrap(), None);
        let routed = routed_interface(udp.as_fd(), Some((Ipv6Addr::LOCALHOST, 9).into()))
            .unwrap()
            .unwrap();
        assert_eq!(routed.name, "lo");
    }

    #[tokio::test]
    async fn a_closed_stream_keeps_its_peer_route() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let mut stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        stream.shutdown().await.unwrap();
        peer.write_all(b"late").await.unwrap();
        drop(peer);
        let mut buffered = Vec::new();
        stream.read_to_end(&mut buffered).await.unwrap();
        assert_eq!(buffered, b"late");
        assert_eq!(
            stream.peer_addr().unwrap_err().raw_os_error(),
            Some(libc::ENOTCONN)
        );
        let routed = routed_interface(stream.as_fd(), None).unwrap().unwrap();
        assert_eq!(routed.name, "lo");
    }

    #[tokio::test]
    async fn a_bound_device_is_reported_without_a_route_query() {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        if let Err(error) = socket.bind_device(Some(b"lo")) {
            // Binding a device needs CAP_NET_RAW on older kernels.
            assert_eq!(error.raw_os_error(), Some(libc::EPERM));
            return;
        }
        socket
            .bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
            .unwrap();
        let routed = routed_interface(socket.as_fd(), Some(([192, 0, 2, 1], 53).into()))
            .unwrap()
            .unwrap();
        assert_eq!(routed.name, "lo");
    }

    #[tokio::test]
    async fn a_transparent_non_local_source_routes_without_its_source() {
        for (domain, source, destination) in [
            (
                socket2::Domain::IPV4,
                SocketAddr::from(([198, 51, 100, 77], 53)),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
            ),
            (
                socket2::Domain::IPV6,
                SocketAddr::from(([0x2001, 0xdb8, 0x198, 0, 0, 0, 0, 0x77], 53)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, 9)),
            ),
        ] {
            let socket =
                socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
                    .unwrap();
            let transparent = if domain == socket2::Domain::IPV6 {
                socket.set_ip_transparent_v6(true)
            } else {
                socket.set_ip_transparent_v4(true)
            };
            if let Err(error) = transparent {
                // IP_TRANSPARENT needs CAP_NET_ADMIN.
                assert_eq!(error.raw_os_error(), Some(libc::EPERM));
                return;
            }
            socket.bind(&source.into()).unwrap();
            let routed = routed_interface(socket.as_fd(), Some(destination))
                .unwrap()
                .unwrap();
            assert_eq!(routed.name, "lo");
        }
    }
}
