//! Per-packet UDP ingress observations, separate from a socket's last send.

use crate::SocketInterface;
use std::io;
use std::net::{IpAddr, SocketAddr};
use tokio::net::UdpSocket;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedUdpPacket {
    /// Bytes copied into the buffer, not the original length of a truncated payload.
    pub bytes: usize,
    pub source: SocketAddr,
    pub interface: Option<SocketInterface>,
    /// The kernel-reported destination, when packet-info collection is enabled.
    pub destination: Option<IpAddr>,
    /// Full DSCP/ECN byte; observing it does not change socket traffic policy.
    pub traffic_class: Option<u8>,
    pub payload_truncated: bool,
    pub metadata_truncated: bool,
}

/// Borrows a physical socket without retaining or duplicating its descriptor.
/// Construction enables ingress metadata and leaves it enabled after drop.
/// Destination and traffic-class observations use options enabled by the caller;
/// construction does not add new destination/ECN socket requirements.
/// Missing metadata or a retired interface produces `None`, not a route guess.
/// This receiver does not select routes or maintain traffic counters.
#[derive(Debug)]
pub struct UdpInterfaceReceiver<'a> {
    socket: &'a UdpSocket,
}

impl<'a> UdpInterfaceReceiver<'a> {
    /// Other Unix platforms explicitly return `Unsupported` without consuming I/O.
    pub fn new(socket: &'a UdpSocket) -> io::Result<Self> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            native::enable(socket)?;
            Ok(Self { socket })
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = socket;
            Err(unsupported())
        }
    }

    pub async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<ReceivedUdpPacket> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            self.socket
                .async_io(tokio::io::Interest::READABLE, || {
                    native::receive(self.socket, buffer)
                })
                .await
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (self.socket, buffer);
            Err(unsupported())
        }
    }

    pub fn try_recv_from(&self, buffer: &mut [u8]) -> io::Result<ReceivedUdpPacket> {
        Self::try_recv_from_prepared(self.socket, buffer)
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) fn try_recv_from_interface_name(
        &self,
        buffer: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<std::sync::Arc<str>>)> {
        self.socket.try_io(tokio::io::Interest::READABLE, || {
            native::receive_interface_name(self.socket, buffer)
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn try_recv_from_batch_interface_names(
        &self,
        buffers: &mut [Vec<u8>],
        out: &mut Vec<(usize, SocketAddr, Option<std::sync::Arc<str>>)>,
    ) -> io::Result<usize> {
        self.socket.try_io(tokio::io::Interest::READABLE, || {
            native::receive_batch_interface_names(self.socket, buffers, out)
        })
    }

    /// Borrow a socket already prepared by `new`, without repeating setsockopt.
    /// Socket options remain enabled when the preparing receiver is dropped.
    pub fn try_recv_from_prepared(
        socket: &UdpSocket,
        buffer: &mut [u8],
    ) -> io::Result<ReceivedUdpPacket> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            socket.try_io(tokio::io::Interest::READABLE, || {
                native::receive(socket, buffer)
            })
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (socket, buffer);
            Err(unsupported())
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "UDP ingress interface observation is not implemented on this platform",
    )
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod native {
    use super::*;
    use socket2::{SockAddr, SockAddrStorage};
    use std::mem::{offset_of, size_of, size_of_val};
    use std::os::fd::AsRawFd;

    pub(super) fn enable(socket: &UdpSocket) -> io::Result<()> {
        // Linux IP_PKTINFO also reports the header destination; macOS needs
        // IP_RECVDSTADDR, which callers enable separately.
        #[cfg(target_os = "macos")]
        const IPV4_INTERFACE: libc::c_int = libc::IP_RECVIF;
        #[cfg(target_os = "linux")]
        const IPV4_INTERFACE: libc::c_int = libc::IP_PKTINFO;
        let (level, option) = if socket.local_addr()?.is_ipv6() {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
        } else {
            (libc::IPPROTO_IP, IPV4_INTERFACE)
        };
        let enabled: libc::c_int = 1;
        // SAFETY: the borrowed socket is live and the option takes one C int.
        if unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                option,
                (&enabled as *const libc::c_int).cast(),
                size_of_val(&enabled) as libc::socklen_t,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn receive(socket: &UdpSocket, buffer: &mut [u8]) -> io::Result<ReceivedUdpPacket> {
        let mut control = [0_usize; 32];
        receive_with_control(socket, buffer, &mut control)
    }

    pub(super) fn receive_interface_name(
        socket: &UdpSocket,
        buffer: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<std::sync::Arc<str>>)> {
        let mut control = [0_usize; 32];
        let raw = receive_raw(socket, buffer, &mut control)?;
        let interface = raw.interface_index.and_then(|index| {
            crate::socket_interface::interface_name_from_index(index)
                .ok()
                .flatten()
        });
        Ok((raw.bytes, raw.source, interface))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn receive_batch_interface_names(
        socket: &UdpSocket,
        buffers: &mut [Vec<u8>],
        out: &mut Vec<(usize, SocketAddr, Option<std::sync::Arc<str>>)>,
    ) -> io::Result<usize> {
        const MAX_BATCH: usize = 32;
        let count = buffers.len().min(MAX_BATCH);
        if count == 0 {
            return Ok(0);
        }
        let mut sources: [SockAddrStorage; MAX_BATCH] =
            std::array::from_fn(|_| SockAddrStorage::zeroed());
        let mut controls = [[0_usize; 32]; MAX_BATCH];
        let mut iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; MAX_BATCH];
        // SAFETY: all-zero mmsghdr is valid before initializing fields.
        let mut headers: [libc::mmsghdr; MAX_BATCH] = unsafe { std::mem::zeroed() };
        for i in 0..count {
            iovecs[i] = libc::iovec {
                iov_base: buffers[i].as_mut_ptr().cast(),
                iov_len: buffers[i].len(),
            };
            let hdr = &mut headers[i].msg_hdr;
            hdr.msg_name = (&mut sources[i] as *mut SockAddrStorage).cast();
            hdr.msg_namelen = sources[i].size_of();
            hdr.msg_iov = &mut iovecs[i];
            hdr.msg_iovlen = 1 as _;
            hdr.msg_control = controls[i].as_mut_ptr().cast();
            hdr.msg_controllen = size_of_val(&controls[i]) as _;
        }
        // SAFETY: all arrays live for the duration of recvmmsg and hold at
        // least `count` initialized entries.
        let received = unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                headers.as_mut_ptr(),
                count as libc::c_uint,
                libc::MSG_DONTWAIT as _,
                std::ptr::null_mut(),
            )
        };
        if received < 0 {
            return Err(io::Error::last_os_error());
        }
        let received = received as usize;
        out.clear();
        let mut last_index: Option<(u32, Option<std::sync::Arc<str>>)> = None;
        for i in 0..received {
            let hdr = &headers[i].msg_hdr;
            let bytes = headers[i].msg_len as usize;
            let source_storage = std::mem::replace(&mut sources[i], SockAddrStorage::zeroed());
            // SAFETY: recvmmsg populated source sockaddr up to msg_namelen.
            let Some(source) =
                (unsafe { SockAddr::new(source_storage, hdr.msg_namelen) }).as_socket()
            else {
                continue;
            };
            let interface = if hdr.msg_flags & libc::MSG_CTRUNC != 0 {
                None
            } else {
                // SAFETY: kernel wrote valid ancillary records into controls[i].
                let metadata = unsafe { packet_metadata(hdr) };
                metadata.interface_index.and_then(|index| {
                    if let Some((cached_idx, cached_name)) = &last_index
                        && *cached_idx == index
                    {
                        return cached_name.clone();
                    }
                    let resolved = crate::socket_interface::interface_name_from_index(index)
                        .ok()
                        .flatten();
                    last_index = Some((index, resolved.clone()));
                    resolved
                })
            };
            out.push((bytes, source, interface));
        }
        Ok(out.len())
    }

    pub(super) fn receive_with_control(
        socket: &UdpSocket,
        buffer: &mut [u8],
        control: &mut [usize],
    ) -> io::Result<ReceivedUdpPacket> {
        let raw = receive_raw(socket, buffer, control)?;
        let interface = raw.interface_index.and_then(|index| {
            let non_zero = std::num::NonZeroU32::new(index)?;
            let name = crate::socket_interface::interface_name_from_index(index)
                .ok()
                .flatten()?;
            Some(SocketInterface {
                index: non_zero,
                name: name.as_ref().to_owned(),
            })
        });
        Ok(ReceivedUdpPacket {
            bytes: raw.bytes,
            source: raw.source,
            interface,
            destination: raw.destination,
            traffic_class: raw.traffic_class,
            payload_truncated: raw.payload_truncated,
            metadata_truncated: raw.metadata_truncated,
        })
    }

    struct RawReceivedUdpPacket {
        bytes: usize,
        source: SocketAddr,
        interface_index: Option<u32>,
        destination: Option<IpAddr>,
        traffic_class: Option<u8>,
        payload_truncated: bool,
        metadata_truncated: bool,
    }

    fn receive_raw(
        socket: &UdpSocket,
        buffer: &mut [u8],
        control: &mut [usize],
    ) -> io::Result<RawReceivedUdpPacket> {
        let mut source = SockAddrStorage::zeroed();
        let mut vector = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        // SAFETY: all-zero pointers and integers are valid for this C header.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_name = (&mut source as *mut SockAddrStorage).cast();
        message.msg_namelen = source.size_of();
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = size_of_val(control) as _;
        // SAFETY: all buffers have their declared sizes and remain exclusively
        // borrowed for the call. recvmsg consumes at most one datagram.
        let bytes = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, 0) };
        if bytes < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: recvmsg initialized the source sockaddr and its exact length.
        let source = unsafe { SockAddr::new(source, message.msg_namelen) }
            .as_socket()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "UDP source is not IP"))?;
        let metadata_truncated = message.msg_flags & libc::MSG_CTRUNC != 0;
        let metadata = if metadata_truncated {
            PacketMetadata::default()
        } else {
            // SAFETY: the kernel populated complete ancillary messages in the
            // aligned control buffer, which remains live throughout traversal.
            unsafe { packet_metadata(&message) }
        };
        Ok(RawReceivedUdpPacket {
            bytes: bytes as usize,
            source,
            interface_index: metadata.interface_index,
            destination: metadata.destination,
            traffic_class: metadata.traffic_class,
            payload_truncated: message.msg_flags & libc::MSG_TRUNC != 0,
            metadata_truncated,
        })
    }

    #[derive(Default)]
    struct PacketMetadata {
        interface_index: Option<u32>,
        destination: Option<IpAddr>,
        traffic_class: Option<u8>,
    }

    unsafe fn packet_metadata(message: &libc::msghdr) -> PacketMetadata {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let mut metadata = PacketMetadata::default();
        // SAFETY: caller supplies a live, kernel-populated control buffer.
        let mut control = unsafe { libc::CMSG_FIRSTHDR(message) };
        while !control.is_null() {
            // SAFETY: CMSG traversal returns a header within that buffer.
            let header = unsafe { &*control };
            let interface_offset = match (header.cmsg_level, header.cmsg_type) {
                #[cfg(target_os = "macos")]
                (libc::IPPROTO_IP, libc::IP_RECVIF) => {
                    Some((offset_of!(libc::sockaddr_dl, sdl_index), size_of::<u16>()))
                }
                #[cfg(target_os = "linux")]
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => Some((
                    offset_of!(libc::in_pktinfo, ipi_ifindex),
                    size_of::<libc::c_int>(),
                )),
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => Some((
                    offset_of!(libc::in6_pktinfo, ipi6_ifindex),
                    size_of::<u32>(),
                )),
                _ => None,
            };
            // SAFETY: CMSG_LEN only computes the native header/payload size.
            if let Some(offset) = interface_offset
                && header.cmsg_len as usize
                    >= unsafe { libc::CMSG_LEN((offset.0 + offset.1) as u32) } as usize
            {
                // SAFETY: the checked payload includes the entire index field;
                // CMSG_DATA's payload alignment need not match a Rust struct.
                let data = unsafe { libc::CMSG_DATA(control).add(offset.0) };
                metadata.interface_index = Some(if offset.1 == size_of::<u16>() {
                    u32::from(unsafe { data.cast::<u16>().read_unaligned() })
                } else {
                    unsafe { data.cast::<u32>().read_unaligned() }
                });
            }
            // SAFETY: the kernel owns these headers; each read checks the
            // complete native payload size and does not require its alignment.
            unsafe {
                let data = libc::CMSG_DATA(control);
                let length = header.cmsg_len as usize;
                let fits = |payload: usize| length >= libc::CMSG_LEN(payload as u32) as usize;
                match (header.cmsg_level, header.cmsg_type) {
                    #[cfg(target_os = "macos")]
                    (libc::IPPROTO_IP, libc::IP_RECVDSTADDR) if fits(size_of::<libc::in_addr>()) => {
                        let address = data.cast::<libc::in_addr>().read_unaligned();
                        metadata.destination =
                            Some(Ipv4Addr::from(address.s_addr.to_ne_bytes()).into());
                    }
                    #[cfg(target_os = "linux")]
                    (libc::IPPROTO_IP, libc::IP_PKTINFO) if fits(size_of::<libc::in_pktinfo>()) => {
                        let packet = data.cast::<libc::in_pktinfo>().read_unaligned();
                        metadata.destination =
                            Some(Ipv4Addr::from(packet.ipi_addr.s_addr.to_ne_bytes()).into());
                    }
                    (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
                        if fits(size_of::<libc::in6_pktinfo>()) =>
                    {
                        let packet = data.cast::<libc::in6_pktinfo>().read_unaligned();
                        metadata.destination =
                            Some(Ipv6Addr::from(packet.ipi6_addr.s6_addr).into());
                    }
                    (libc::IPPROTO_IP, libc::IP_TOS | libc::IP_RECVTOS) if fits(size_of::<u8>()) => {
                        metadata.traffic_class = Some(data.read());
                    }
                    (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
                        // Apple may return a one-byte payload rather than c_int.
                        if length == libc::CMSG_LEN(size_of::<u8>() as u32) as usize {
                            metadata.traffic_class = Some(data.read());
                        } else if fits(size_of::<libc::c_int>()) {
                            metadata.traffic_class =
                                Some(data.cast::<libc::c_int>().read_unaligned() as u8);
                        }
                    }
                    _ => {}
                }
            }
            // SAFETY: same live control buffer and current header.
            control = unsafe { libc::CMSG_NXTHDR(message, control) };
        }
        metadata
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn ipv6_traffic_class_accepts_byte_and_native_int_payloads() {
            let native_int = (0xab as libc::c_int).to_ne_bytes();
            for payload in [&[0xab][..], &native_int[..]] {
                let mut buffer = [0_usize; 8];
                // SAFETY: the aligned buffer holds the entire native header
                // and either ABI payload; both remain live during decoding.
                let metadata = unsafe {
                    let mut message: libc::msghdr = std::mem::zeroed();
                    message.msg_control = buffer.as_mut_ptr().cast();
                    message.msg_controllen = libc::CMSG_SPACE(payload.len() as u32) as _;
                    let header = libc::CMSG_FIRSTHDR(&message);
                    (*header).cmsg_level = libc::IPPROTO_IPV6;
                    (*header).cmsg_type = libc::IPV6_TCLASS;
                    (*header).cmsg_len = libc::CMSG_LEN(payload.len() as u32) as _;
                    std::ptr::copy_nonoverlapping(
                        payload.as_ptr(),
                        libc::CMSG_DATA(header),
                        payload.len(),
                    );
                    packet_metadata(&message)
                };
                assert_eq!(metadata.traffic_class, Some(0xab));
                assert_eq!(metadata.destination, None);
                assert_eq!(metadata.interface_index, None);
            }
        }
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    #[cfg(target_os = "macos")]
    use std::os::fd::AsFd;
    use std::time::Duration;

    #[cfg(target_os = "macos")]
    const LOOPBACK: &str = "lo0";
    #[cfg(target_os = "linux")]
    const LOOPBACK: &str = "lo";

    fn enable_option(socket: &UdpSocket, level: libc::c_int, option: libc::c_int) {
        use std::os::fd::AsRawFd;
        let enabled: libc::c_int = 1;
        // SAFETY: this live socket accepts one C int for these metadata options.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                option,
                (&enabled as *const libc::c_int).cast(),
                std::mem::size_of_val(&enabled) as libc::socklen_t,
            )
        };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
    }

    async fn destination_and_traffic_class(address: IpAddr) {
        tokio::time::timeout(Duration::from_secs(3), async {
            let wildcard = if address.is_ipv4() {
                Ipv4Addr::UNSPECIFIED.into()
            } else {
                Ipv6Addr::UNSPECIFIED.into()
            };
            let socket = UdpSocket::bind(SocketAddr::new(wildcard, 0)).await.unwrap();
            let receiver = UdpInterfaceReceiver::new(&socket).unwrap();
            if address.is_ipv4() {
                enable_option(&socket, libc::IPPROTO_IP, libc::IP_RECVTOS);
                #[cfg(target_os = "macos")]
                enable_option(&socket, libc::IPPROTO_IP, libc::IP_RECVDSTADDR);
            } else {
                enable_option(&socket, libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS);
            }
            let destination = SocketAddr::new(address, socket.local_addr().unwrap().port());
            let peer = UdpSocket::bind(SocketAddr::new(address, 0)).await.unwrap();
            for traffic_class in [0x02_u8, 0x01, 0x03, 0x28] {
                if address.is_ipv4() {
                    peer.set_tos_v4(u32::from(traffic_class)).unwrap();
                } else {
                    peer.set_tclass_v6(u32::from(traffic_class)).unwrap();
                }
                peer.send_to(b"marked", destination).await.unwrap();
                let mut buffer = [0; 32];
                let packet = receiver.recv_from(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..packet.bytes], b"marked");
                assert_eq!(packet.source, peer.local_addr().unwrap());
                assert_eq!(packet.destination, Some(address));
                assert_eq!(packet.traffic_class, Some(traffic_class));
                assert_loopback(&packet);
                assert!(!packet.payload_truncated);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn ipv4_keeps_destination_and_each_packets_dscp_and_ecn() {
        destination_and_traffic_class(Ipv4Addr::LOCALHOST.into()).await;
    }

    #[tokio::test]
    async fn ipv6_keeps_destination_and_each_packets_dscp_and_ecn() {
        destination_and_traffic_class(Ipv6Addr::LOCALHOST.into()).await;
    }

    fn assert_loopback(packet: &ReceivedUdpPacket) {
        assert_eq!(packet.interface.as_ref().unwrap().name, LOOPBACK);
        assert!(!packet.metadata_truncated);
    }

    async fn first_packet(address: IpAddr) {
        tokio::time::timeout(Duration::from_secs(3), async {
            let unspecified = match address {
                IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
                IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
            };
            let socket = UdpSocket::bind(SocketAddr::new(unspecified, 0))
                .await
                .unwrap();
            let receiver = UdpInterfaceReceiver::new(&socket).unwrap();
            let peer = UdpSocket::bind(SocketAddr::new(address, 0)).await.unwrap();
            #[cfg(target_os = "macos")]
            assert_eq!(
                crate::last_outbound_interface(socket.as_fd()).unwrap(),
                None
            );
            peer.send_to(
                b"first",
                SocketAddr::new(address, socket.local_addr().unwrap().port()),
            )
            .await
            .unwrap();
            let mut buffer = [0; 32];
            let packet = receiver.recv_from(&mut buffer).await.unwrap();
            assert_eq!(packet.bytes, 5);
            assert_eq!(&buffer[..packet.bytes], b"first");
            assert_eq!(packet.source, peer.local_addr().unwrap());
            assert_loopback(&packet);
            assert!(!packet.payload_truncated);
            #[cfg(target_os = "macos")]
            assert_eq!(
                crate::last_outbound_interface(socket.as_fd()).unwrap(),
                None
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn first_ipv4_packet_identifies_ingress_before_the_receiver_sends() {
        first_packet(Ipv4Addr::LOCALHOST.into()).await;
    }

    #[tokio::test]
    async fn first_ipv6_packet_identifies_ingress_before_the_receiver_sends() {
        first_packet(Ipv6Addr::LOCALHOST.into()).await;
    }

    #[tokio::test]
    async fn a_dual_stack_socket_keeps_each_packets_ingress_and_source() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let socket = socket2::Socket::new(
                socket2::Domain::IPV6,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )
            .unwrap();
            socket.set_nonblocking(true).unwrap();
            socket.set_only_v6(false).unwrap();
            socket
                .bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0).into())
                .unwrap();
            let socket = UdpSocket::from_std(socket.into()).unwrap();
            let receiver = UdpInterfaceReceiver::new(&socket).unwrap();
            let port = socket.local_addr().unwrap().port();
            for address in [
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ] {
                let peer = UdpSocket::bind(SocketAddr::new(address, 0)).await.unwrap();
                peer.send_to(b"dual", SocketAddr::new(address, port))
                    .await
                    .unwrap();
                let mut buffer = [0; 16];
                let packet = receiver.recv_from(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..packet.bytes], b"dual");
                assert_eq!(packet.source.port(), peer.local_addr().unwrap().port());
                assert_loopback(&packet);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn missing_metadata_does_not_guess_an_interface_or_discard_the_packet() {
        let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer.send_to(
            b"unknown",
            (Ipv4Addr::LOCALHOST, socket.local_addr().unwrap().port()),
        )
        .await
        .unwrap();
        let mut buffer = [0; 16];
        let packet = tokio::time::timeout(
            Duration::from_secs(3),
            socket.async_io(tokio::io::Interest::READABLE, || {
                native::receive(&socket, &mut buffer)
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buffer[..packet.bytes], b"unknown");
        assert_eq!(packet.source, peer.local_addr().unwrap());
        assert_eq!(packet.interface, None);
        assert!(!packet.metadata_truncated);
        assert_eq!(packet.destination, None);
        assert_eq!(packet.traffic_class, None);
    }

    #[tokio::test]
    async fn control_truncation_preserves_the_payload_but_not_an_interface_guess() {
        let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let _receiver = UdpInterfaceReceiver::new(&socket).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer.send_to(
            b"payload",
            (Ipv4Addr::LOCALHOST, socket.local_addr().unwrap().port()),
        )
        .await
        .unwrap();
        let mut buffer = [0; 16];
        let mut control = [0_usize; 1];
        let packet = tokio::time::timeout(
            Duration::from_secs(3),
            socket.async_io(tokio::io::Interest::READABLE, || {
                native::receive_with_control(&socket, &mut buffer, &mut control)
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buffer[..packet.bytes], b"payload");
        assert_eq!(packet.source, peer.local_addr().unwrap());
        assert_eq!(packet.interface, None);
        assert!(packet.metadata_truncated);
        assert!(!packet.payload_truncated);
        assert_eq!(packet.destination, None);
        assert_eq!(packet.traffic_class, None);
    }

    #[tokio::test]
    async fn connected_sockets_keep_packet_metadata_with_readiness_based_receive() {
        tokio::time::timeout(Duration::from_secs(3), async {
            for address in [
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ] {
                let socket = UdpSocket::bind(SocketAddr::new(address, 0)).await.unwrap();
                let peer = UdpSocket::bind(SocketAddr::new(address, 0)).await.unwrap();
                socket.connect(peer.local_addr().unwrap()).await.unwrap();
                let receiver = UdpInterfaceReceiver::new(&socket).unwrap();
                peer.send_to(b"connected", socket.local_addr().unwrap())
                    .await
                    .unwrap();
                socket.readable().await.unwrap();
                let mut buffer = [0; 32];
                let packet = receiver.try_recv_from(&mut buffer).unwrap();
                assert_eq!(&buffer[..packet.bytes], b"connected");
                assert_eq!(packet.source, peer.local_addr().unwrap());
                assert_loopback(&packet);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancellation_and_empty_datagrams_preserve_message_boundaries() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver = UdpInterfaceReceiver::new(&socket).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buffer = [0; 32];
        let mut pending = Box::pin(receiver.recv_from(&mut buffer));
        assert!(futures_util::poll!(&mut pending).is_pending());
        drop(pending);
        for payload in [b"".as_slice(), b"next".as_slice()] {
            peer.send_to(payload, socket.local_addr().unwrap())
                .await
                .unwrap();
            let packet =
                tokio::time::timeout(Duration::from_secs(3), receiver.recv_from(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buffer[..packet.bytes], payload);
            assert_loopback(&packet);
        }
        assert_eq!(
            receiver.try_recv_from(&mut buffer).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn payload_truncation_does_not_spill_into_the_next_packet() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver = UdpInterfaceReceiver::new(&socket).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for payload in [b"long".as_slice(), b"ok".as_slice()] {
            peer.send_to(payload, socket.local_addr().unwrap())
                .await
                .unwrap();
        }
        let mut buffer = [0; 2];
        let packet = tokio::time::timeout(Duration::from_secs(3), receiver.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet.bytes, 2);
        assert_eq!(&buffer, b"lo");
        assert!(packet.payload_truncated);
        assert_loopback(&packet);
        let packet = tokio::time::timeout(Duration::from_secs(3), receiver.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer, b"ok");
        assert!(!packet.payload_truncated);
        assert_loopback(&packet);
    }

    #[tokio::test]
    async fn interface_name_receive_reuses_cached_arc_across_datagrams() {
        async fn recv_name(
            socket: &UdpSocket,
            receiver: &UdpInterfaceReceiver<'_>,
            buffer: &mut [u8],
        ) -> (usize, SocketAddr, Option<std::sync::Arc<str>>) {
            loop {
                socket.readable().await.unwrap();
                match receiver.try_recv_from_interface_name(buffer) {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    result => return result.unwrap(),
                }
            }
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let receiver = UdpInterfaceReceiver::new(&socket).unwrap();
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target = socket.local_addr().unwrap();
            let mut buffer = [0; 16];

            peer.send_to(b"one", target).await.unwrap();
            let (bytes, source, first) = recv_name(&socket, &receiver, &mut buffer).await;
            assert_eq!(&buffer[..bytes], b"one");
            assert_eq!(source, peer.local_addr().unwrap());

            peer.send_to(b"two", target).await.unwrap();
            let (bytes, _, second) = recv_name(&socket, &receiver, &mut buffer).await;
            assert_eq!(&buffer[..bytes], b"two");

            let first = first.unwrap();
            let second = second.unwrap();
            assert_eq!(first.as_ref(), LOOPBACK);
            assert!(std::sync::Arc::ptr_eq(&first, &second));
        })
        .await
        .unwrap();
    }
}

#[cfg(all(test, not(any(target_os = "macos", target_os = "linux"))))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unsupported_platform_does_not_consume_a_datagram() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer.send_to(b"kept", socket.local_addr().unwrap())
            .await
            .unwrap();
        assert_eq!(
            UdpInterfaceReceiver::new(&socket).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        let mut buffer = [0; 8];
        let (bytes, _) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            socket.recv_from(&mut buffer),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buffer[..bytes], b"kept");
    }
}
