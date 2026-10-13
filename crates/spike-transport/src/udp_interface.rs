//! Per-packet UDP ingress observations, separate from a socket's last send.

use crate::SocketInterface;
use std::io;
use std::net::SocketAddr;
use tokio::net::UdpSocket;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedUdpPacket {
    /// Bytes copied into the buffer, not the original length of a truncated payload.
    pub bytes: usize,
    pub source: SocketAddr,
    pub interface: Option<SocketInterface>,
    pub payload_truncated: bool,
    pub metadata_truncated: bool,
}

/// Borrows a physical socket without retaining or duplicating its descriptor.
/// Construction enables ingress metadata and leaves it enabled after drop.
/// Missing metadata or a retired interface produces `None`, not a route guess.
/// This receiver does not select routes or maintain traffic counters.
#[derive(Debug)]
pub struct UdpInterfaceReceiver<'a> {
    socket: &'a UdpSocket,
}

impl<'a> UdpInterfaceReceiver<'a> {
    /// Other Unix platforms explicitly return `Unsupported` without consuming I/O.
    pub fn new(socket: &'a UdpSocket) -> io::Result<Self> {
        #[cfg(target_os = "macos")]
        {
            macos::enable(socket)?;
            Ok(Self { socket })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = socket;
            Err(unsupported())
        }
    }

    pub async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<ReceivedUdpPacket> {
        #[cfg(target_os = "macos")]
        {
            self.socket
                .async_io(tokio::io::Interest::READABLE, || {
                    macos::receive(self.socket, buffer)
                })
                .await
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (self.socket, buffer);
            Err(unsupported())
        }
    }

    pub fn try_recv_from(&self, buffer: &mut [u8]) -> io::Result<ReceivedUdpPacket> {
        #[cfg(target_os = "macos")]
        {
            self.socket.try_io(tokio::io::Interest::READABLE, || {
                macos::receive(self.socket, buffer)
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (self.socket, buffer);
            Err(unsupported())
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "UDP ingress interface observation is not implemented on this platform",
    )
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use socket2::{SockAddr, SockAddrStorage};
    use std::mem::{offset_of, size_of, size_of_val};
    use std::os::fd::AsRawFd;

    pub(super) fn enable(socket: &UdpSocket) -> io::Result<()> {
        let (level, option) = if socket.local_addr()?.is_ipv6() {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
        } else {
            (libc::IPPROTO_IP, libc::IP_RECVIF)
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

    pub(super) fn receive_with_control(
        socket: &UdpSocket,
        buffer: &mut [u8],
        control: &mut [usize],
    ) -> io::Result<ReceivedUdpPacket> {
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
        message.msg_controllen = size_of_val(control) as libc::socklen_t;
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
        let interface = if metadata_truncated {
            None
        } else {
            // SAFETY: the kernel populated complete ancillary messages in the
            // aligned control buffer, which remains live throughout traversal.
            unsafe { interface_index(&message) }.and_then(|index| {
                crate::socket_interface::interface_from_index(index)
                    .ok()
                    .flatten()
            })
        };
        Ok(ReceivedUdpPacket {
            bytes: bytes as usize,
            source,
            interface,
            payload_truncated: message.msg_flags & libc::MSG_TRUNC != 0,
            metadata_truncated,
        })
    }

    unsafe fn interface_index(message: &libc::msghdr) -> Option<u32> {
        // SAFETY: caller supplies a live, kernel-populated control buffer.
        let mut control = unsafe { libc::CMSG_FIRSTHDR(message) };
        while !control.is_null() {
            // SAFETY: CMSG traversal returns a header within that buffer.
            let header = unsafe { &*control };
            let offset = match (header.cmsg_level, header.cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_RECVIF) => {
                    (offset_of!(libc::sockaddr_dl, sdl_index), size_of::<u16>())
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => (
                    offset_of!(libc::in6_pktinfo, ipi6_ifindex),
                    size_of::<u32>(),
                ),
                _ => {
                    // SAFETY: same live control buffer and current header.
                    control = unsafe { libc::CMSG_NXTHDR(message, control) };
                    continue;
                }
            };
            // SAFETY: CMSG_LEN only computes the native header/payload size.
            if header.cmsg_len >= unsafe { libc::CMSG_LEN((offset.0 + offset.1) as u32) } {
                // SAFETY: the checked payload includes the entire index field;
                // CMSG_DATA's payload alignment need not match a Rust struct.
                let data = unsafe { libc::CMSG_DATA(control).add(offset.0) };
                return Some(if offset.1 == size_of::<u16>() {
                    u32::from(unsafe { data.cast::<u16>().read_unaligned() })
                } else {
                    unsafe { data.cast::<u32>().read_unaligned() }
                });
            }
            // SAFETY: same live control buffer and current header.
            control = unsafe { libc::CMSG_NXTHDR(message, control) };
        }
        None
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::fd::AsFd;
    use std::time::Duration;

    fn assert_loopback(packet: &ReceivedUdpPacket) {
        assert_eq!(packet.interface.as_ref().unwrap().name, "lo0");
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
                macos::receive(&socket, &mut buffer)
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buffer[..packet.bytes], b"unknown");
        assert_eq!(packet.source, peer.local_addr().unwrap());
        assert_eq!(packet.interface, None);
        assert!(!packet.metadata_truncated);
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
                macos::receive_with_control(&socket, &mut buffer, &mut control)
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
}

#[cfg(all(test, not(target_os = "macos")))]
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
