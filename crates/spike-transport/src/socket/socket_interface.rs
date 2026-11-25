//! OS observations of a socket's last outbound interface, not route guesses.

use std::io;
use std::num::NonZeroU32;
#[cfg(unix)]
use std::os::fd::BorrowedFd;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketInterface {
    pub index: NonZeroU32,
    pub name: String,
}

/// Query the kernel without duplicating or retaining the socket. macOS reports
/// its last outbound interface, including for unconnected UDP after a send.
/// `None` means the kernel has not recorded an outbound interface. This does
/// not identify an individual received datagram's ingress interface, or predict
/// where a future send will go. Other platforms return `Unsupported`.
#[cfg(unix)]
pub fn last_outbound_interface(socket: BorrowedFd<'_>) -> io::Result<Option<SocketInterface>> {
    #[cfg(target_os = "macos")]
    {
        macos::query(socket)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = socket;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "socket outbound interface observation is not implemented on this platform",
        ))
    }
}

#[cfg(windows)]
pub(crate) fn interface_from_index(index: u32) -> io::Result<Option<SocketInterface>> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToAlias,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    let Some(index) = NonZeroU32::new(index) else {
        return Ok(None);
    };
    let mut luid = NET_LUID_LH::default();
    // SAFETY: both the index and output storage have the documented native types.
    let status = unsafe { ConvertInterfaceIndexToLuid(index.get(), &mut luid) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let mut alias = [0u16; 257];
    // SAFETY: alias has the supplied capacity in UTF-16 code units; luid is initialized.
    let status = unsafe { ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let end = alias.iter().position(|&unit| unit == 0).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "interface alias is not terminated",
        )
    })?;
    let name = String::from_utf16_lossy(&alias[..end]);
    Ok((!name.is_empty()).then_some(SocketInterface { index, name }))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn interface_from_index(index: u32) -> io::Result<Option<SocketInterface>> {
    use std::ffi::CStr;
    let Some(index) = NonZeroU32::new(index) else {
        return Ok(None);
    };
    let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: `name` has IF_NAMESIZE bytes, as required by if_indextoname.
    if unsafe { libc::if_indextoname(index.get(), name.as_mut_ptr()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful if_indextoname writes a NUL-terminated string.
    let name = unsafe { CStr::from_ptr(name.as_ptr()) }
        .to_str()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
        .to_owned();
    Ok(Some(SocketInterface { index, name }))
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::os::fd::AsRawFd;

    // XNU bsd/sys/socket_private.h: so_cinforeq; bsd/sys/sockio_private.h:
    // SIOCGCONNINFO. This private ioctl is isolated here and may be unavailable.
    // bsd/netinet/in.c and netinet6/in6.c return inp_last_outifp, not IP_BOUND_IF.
    #[repr(C)]
    struct ConnectionInfoRequest {
        connection_id: u32,
        flags: u32,
        interface_index: u32,
        socket_error: i32,
        source: *mut libc::sockaddr,
        source_len: libc::socklen_t,
        destination: *mut libc::sockaddr,
        destination_len: libc::socklen_t,
        auxiliary_type: u32,
        auxiliary_data: *mut libc::c_void,
        auxiliary_len: u32,
    }

    const SIOCGCONNINFO: libc::c_ulong = 0xc000_0000
        | ((std::mem::size_of::<ConnectionInfoRequest>() as libc::c_ulong) << 16)
        | ((b's' as libc::c_ulong) << 8)
        | 152;
    const _: () = assert!(std::mem::size_of::<ConnectionInfoRequest>() == 64);

    pub(super) fn query(socket: BorrowedFd<'_>) -> io::Result<Option<SocketInterface>> {
        // SAFETY: all-zero integers and null pointers are valid for this C
        // request. Null output pointers request lengths only, never copyout.
        let mut request: ConnectionInfoRequest = unsafe { std::mem::zeroed() };
        request.connection_id = libc::SAE_CONNID_ANY;
        // SAFETY: the borrowed descriptor is live and the ioctl's read/write
        // buffer has the exact native ABI layout and remains valid throughout.
        if unsafe { libc::ioctl(socket.as_raw_fd(), SIOCGCONNINFO, &mut request) } != 0 {
            return Err(io::Error::last_os_error());
        }
        interface_from_index(request.interface_index)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn native_connection_info_layout_matches_xnu() {
            assert_eq!(SIOCGCONNINFO, 0xc040_7398);
            assert_eq!(std::mem::align_of::<ConnectionInfoRequest>(), 8);
            assert_eq!(std::mem::offset_of!(ConnectionInfoRequest, source), 16);
            assert_eq!(std::mem::offset_of!(ConnectionInfoRequest, source_len), 24);
            assert_eq!(std::mem::offset_of!(ConnectionInfoRequest, destination), 32);
            assert_eq!(
                std::mem::offset_of!(ConnectionInfoRequest, destination_len),
                40
            );
            assert_eq!(
                std::mem::offset_of!(ConnectionInfoRequest, auxiliary_type),
                44
            );
            assert_eq!(
                std::mem::offset_of!(ConnectionInfoRequest, auxiliary_data),
                48
            );
            assert_eq!(
                std::mem::offset_of!(ConnectionInfoRequest, auxiliary_len),
                56
            );
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::{DialOptions, InterfaceBinding, bind_udp_socket, connect_candidates};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::AsFd;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    fn assert_loopback(socket: BorrowedFd<'_>) {
        let interface = last_outbound_interface(socket).unwrap().unwrap();
        assert_eq!(interface.name, "lo0");
        // SAFETY: the literal is a NUL-terminated interface name.
        assert_eq!(interface.index.get(), unsafe {
            libc::if_nametoindex(c"lo0".as_ptr())
        });
    }

    async fn tcp_round_trip(address: IpAddr) {
        tokio::time::timeout(Duration::from_secs(3), async {
            let listener = TcpListener::bind(SocketAddr::new(address, 0))
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let mut client = connect_candidates(
                "loopback.example.test",
                address.port(),
                vec![address],
                DialOptions {
                    ipv6: true,
                    ..DialOptions::default()
                },
            )
            .await
            .unwrap();
            let (mut server, _) = listener.accept().await.unwrap();
            assert_loopback(client.as_fd());
            client.write_all(b"request").await.unwrap();
            let mut request = [0; 7];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"request");
            server.write_all(b"response").await.unwrap();
            let mut response = [0; 8];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"response");
            assert_loopback(server.as_fd());
            assert_loopback(client.as_fd());
            client.shutdown().await.unwrap();
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn observes_unbound_ipv4_tcp_and_accepted_socket() {
        tcp_round_trip(Ipv4Addr::LOCALHOST.into()).await;
    }

    #[tokio::test]
    async fn observes_unbound_ipv6_tcp_and_accepted_socket() {
        tcp_round_trip(Ipv6Addr::LOCALHOST.into()).await;
    }

    async fn udp_round_trip(ipv6: bool, interface: Option<InterfaceBinding>) {
        tokio::time::timeout(Duration::from_secs(3), async {
            let socket = bind_udp_socket(
                ipv6,
                DialOptions {
                    ipv6,
                    interface,
                    ..DialOptions::default()
                },
            )
            .unwrap();
            assert_eq!(last_outbound_interface(socket.as_fd()).unwrap(), None);
            let localhost: IpAddr = if ipv6 {
                Ipv6Addr::LOCALHOST.into()
            } else {
                Ipv4Addr::LOCALHOST.into()
            };
            let peer = UdpSocket::bind(SocketAddr::new(localhost, 0))
                .await
                .unwrap();
            let peer_address = peer.local_addr().unwrap();
            socket.send_to(b"request", peer_address).await.unwrap();
            assert_loopback(socket.as_fd());
            let mut buffer = [0; 16];
            let (bytes, address) = peer.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..bytes], b"request");
            peer.send_to(b"response", address).await.unwrap();
            let (bytes, _) = socket.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..bytes], b"response");
            assert_loopback(socket.as_fd());
            socket.connect(peer_address).await.unwrap();
            socket.send(b"connected").await.unwrap();
            assert_loopback(socket.as_fd());
            let (bytes, _) = peer.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..bytes], b"connected");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn observes_ipv4_udp_only_after_a_send() {
        udp_round_trip(false, None).await;
    }

    #[tokio::test]
    async fn observes_ipv6_udp_only_after_a_send() {
        udp_round_trip(true, None).await;
    }

    #[tokio::test]
    async fn observes_udp_fallback_instead_of_the_unavailable_configured_interface() {
        let binding = InterfaceBinding::new("spike-missing-test-interface", true, false).unwrap();
        udp_round_trip(false, Some(binding)).await;
    }

    #[test]
    fn a_wildcard_listener_has_no_outbound_interface() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        assert_eq!(last_outbound_interface(listener.as_fd()).unwrap(), None);
    }

    #[tokio::test]
    async fn observes_udp_with_a_strict_interface_binding() {
        let binding = InterfaceBinding::new("lo0", false, false).unwrap();
        udp_round_trip(false, Some(binding)).await;
    }

    #[tokio::test]
    async fn connection_to_own_network_address_uses_loopback_not_the_address_owner() {
        let Some(address) = non_loopback_address() else {
            eprintln!("no active non-loopback IPv4 address; local-address route test unavailable");
            return;
        };
        tcp_round_trip(address.into()).await;
    }

    fn non_loopback_address() -> Option<Ipv4Addr> {
        struct Addresses(*mut libc::ifaddrs);
        impl Drop for Addresses {
            fn drop(&mut self) {
                // SAFETY: this list was returned by getifaddrs and freed once.
                unsafe { libc::freeifaddrs(self.0) };
            }
        }

        let mut head = std::ptr::null_mut();
        // SAFETY: getifaddrs initializes this pointer to its owned list.
        assert_eq!(unsafe { libc::getifaddrs(&mut head) }, 0);
        let addresses = Addresses(head);
        let mut next = addresses.0;
        while !next.is_null() {
            // SAFETY: all entries and sockaddr pointers belong to the live list.
            let entry = unsafe { &*next };
            next = entry.ifa_next;
            if entry.ifa_addr.is_null()
                || entry.ifa_flags & (libc::IFF_UP as u32) == 0
                || entry.ifa_flags & (libc::IFF_LOOPBACK as u32) != 0
            {
                continue;
            }
            // SAFETY: checked non-null; the family determines the sockaddr type.
            if unsafe { (*entry.ifa_addr).sa_family } as i32 != libc::AF_INET {
                continue;
            }
            // SAFETY: an AF_INET getifaddrs entry contains a sockaddr_in.
            let address = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
            let address = Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes());
            if !address.is_unspecified() && !address.is_loopback() {
                return Some(address);
            }
        }
        None
    }

    #[test]
    fn non_ip_socket_errors_are_visible_without_affecting_socket_lifetime() {
        let (mut socket, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(last_outbound_interface(socket.as_fd()).is_err());
        use std::io::{Read, Write};
        socket.write_all(b"a").unwrap();
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"a");
        drop(socket);
        assert_eq!(peer.read(&mut byte).unwrap(), 0);
    }
}
