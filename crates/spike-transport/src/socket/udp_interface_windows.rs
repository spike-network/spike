//! Winsock per-datagram ingress metadata without retaining the physical socket.

use crate::{SocketInterface, windows_packet_info};
use socket2::{SockAddr, SockAddrStorage};
use std::collections::HashMap;
use std::io;
use std::mem::{size_of, size_of_val};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::os::windows::io::{AsRawSocket, RawSocket};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use windows_sys::Win32::Networking::WinSock::*;

type ReceiveMessage = unsafe extern "system" fn(
    SOCKET,
    *mut WSAMSG,
    *mut u32,
    *mut windows_sys::Win32::System::IO::OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;

const RECV_FUNCTION_CACHE_TTL: Duration = Duration::from_secs(60);
const RECV_FUNCTION_CACHE_CAPACITY: usize = 1024;

#[derive(Debug)]
struct RecvFunctionCache {
    entries: HashMap<RawSocket, (Instant, ReceiveMessage)>,
    ttl: Duration,
    capacity: usize,
}

impl RecvFunctionCache {
    fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
            capacity,
        }
    }

    fn get(&self, socket: RawSocket, now: Instant) -> Option<ReceiveMessage> {
        self.entries
            .get(&socket)
            .filter(|(resolved_at, _)| now.saturating_duration_since(*resolved_at) < self.ttl)
            .map(|(_, function)| *function)
    }

    fn insert(&mut self, socket: RawSocket, function: ReceiveMessage, now: Instant) {
        if self.capacity == 0 {
            return;
        }
        if let Some((resolved_at, existing)) = self.entries.get_mut(&socket) {
            if now >= *resolved_at {
                *resolved_at = now;
                *existing = function;
            }
            return;
        }
        if self.entries.len() >= self.capacity {
            self.entries.retain(|_, (resolved_at, _)| {
                now.saturating_duration_since(*resolved_at) < self.ttl
            });
        }
        if self.entries.len() >= self.capacity
            && let Some((&oldest_socket, _)) = self
                .entries
                .iter()
                .min_by_key(|(_, (resolved_at, _))| *resolved_at)
        {
            self.entries.remove(&oldest_socket);
        }
        self.entries.insert(socket, (now, function));
    }
}

fn recv_function_cache() -> &'static RwLock<RecvFunctionCache> {
    static CACHE: OnceLock<RwLock<RecvFunctionCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        RwLock::new(RecvFunctionCache::new(
            RECV_FUNCTION_CACHE_TTL,
            RECV_FUNCTION_CACHE_CAPACITY,
        ))
    })
}

fn cache_recv_function(socket: RawSocket, function: ReceiveMessage) {
    recv_function_cache()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(socket, function, Instant::now());
}

fn cached_recv_function_with(
    cache: &RwLock<RecvFunctionCache>,
    socket: RawSocket,
    now: Instant,
    resolve: impl FnOnce() -> io::Result<ReceiveMessage>,
) -> io::Result<ReceiveMessage> {
    if let Some(function) = cache
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(socket, now)
    {
        return Ok(function);
    }
    let function = resolve()?;
    cache
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(socket, function, now);
    Ok(function)
}

fn cached_recv_function(socket: &UdpSocket) -> io::Result<ReceiveMessage> {
    cached_recv_function_with(
        recv_function_cache(),
        socket.as_raw_socket(),
        Instant::now(),
        || recv_function(socket),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedUdpPacket {
    pub bytes: usize,
    pub source: SocketAddr,
    pub interface: Option<SocketInterface>,
    pub destination: Option<IpAddr>,
    pub traffic_class: Option<u8>,
    /// Original datagram stride when Windows URO coalesces several packets.
    pub segment_size: Option<usize>,
    pub payload_truncated: bool,
    pub metadata_truncated: bool,
}

#[derive(Debug)]
pub struct UdpInterfaceReceiver<'a> {
    socket: &'a UdpSocket,
    receive: ReceiveMessage,
}

impl<'a> UdpInterfaceReceiver<'a> {
    /// Enable packet info on the borrowed socket. Unavailable providers leave
    /// normal socket I/O available to the caller as an unattributed fallback.
    pub fn new(socket: &'a UdpSocket) -> io::Result<Self> {
        let receive = recv_function(socket)?;
        let ipv6 = socket.local_addr()?.is_ipv6();
        let (level, option) = if ipv6 {
            (IPPROTO_IPV6, IPV6_PKTINFO)
        } else {
            (IPPROTO_IP, IP_PKTINFO)
        };
        let enabled = 1i32;
        // SAFETY: the socket is live, and this option expects one initialized int.
        if unsafe {
            setsockopt(
                socket.as_raw_socket() as SOCKET,
                level,
                option,
                (&enabled as *const i32).cast(),
                size_of_val(&enabled) as i32,
            )
        } != 0
        {
            return Err(socket_error());
        }
        if ipv6 {
            // Dual-stack providers need IPv4 packet info separately. Failure
            // leaves those packets unattributed without breaking IPv6 receives.
            // SAFETY: same borrowed socket and int option as above.
            let _ = unsafe {
                setsockopt(
                    socket.as_raw_socket() as SOCKET,
                    IPPROTO_IP,
                    IP_PKTINFO,
                    (&enabled as *const i32).cast(),
                    size_of_val(&enabled) as i32,
                )
            };
        }
        cache_recv_function(socket.as_raw_socket(), receive);
        Ok(Self { socket, receive })
    }

    pub async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<ReceivedUdpPacket> {
        self.socket
            .async_io(tokio::io::Interest::READABLE, || {
                receive(self.socket, buffer, self.receive)
            })
            .await
    }

    pub fn try_recv_from(&self, buffer: &mut [u8]) -> io::Result<ReceivedUdpPacket> {
        self.socket.try_io(tokio::io::Interest::READABLE, || {
            receive(self.socket, buffer, self.receive)
        })
    }

    pub(crate) fn try_recv_from_interface_name(
        &self,
        buffer: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<Arc<str>>)> {
        self.socket.try_io(tokio::io::Interest::READABLE, || {
            receive_interface_name(self.socket, buffer, self.receive)
        })
    }

    pub fn try_recv_from_prepared(
        socket: &UdpSocket,
        buffer: &mut [u8],
    ) -> io::Result<ReceivedUdpPacket> {
        let function = cached_recv_function(socket)?;
        socket.try_io(tokio::io::Interest::READABLE, || {
            receive(socket, buffer, function)
        })
    }
}

// WSARecvMsg can differ by service provider. Query against the actual socket,
// rather than retaining a process-global pointer from an unrelated provider.
fn recv_function(socket: &UdpSocket) -> io::Result<ReceiveMessage> {
    let mut function: LPFN_WSARECVMSG = None;
    let mut returned = 0u32;
    // SAFETY: GUID input and correctly sized function-pointer output remain
    // valid for this synchronous ioctl. No overlapped operation is requested.
    if unsafe {
        WSAIoctl(
            socket.as_raw_socket() as SOCKET,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&WSAID_WSARECVMSG as *const windows_sys::core::GUID).cast(),
            size_of::<windows_sys::core::GUID>() as u32,
            (&mut function as *mut LPFN_WSARECVMSG).cast(),
            size_of::<LPFN_WSARECVMSG>() as u32,
            &mut returned,
            std::ptr::null_mut(),
            None,
        )
    } != 0
    {
        return Err(socket_error());
    }
    if returned as usize != size_of::<LPFN_WSARECVMSG>() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "WSARecvMsg pointer has an invalid length",
        ));
    }
    function.ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "WSARecvMsg is unavailable"))
}

struct RawReceivedUdpPacket {
    bytes: usize,
    source: SocketAddr,
    interface_index: Option<u32>,
    destination: Option<IpAddr>,
    traffic_class: Option<u8>,
    segment_size: Option<usize>,
    payload_truncated: bool,
    metadata_truncated: bool,
}

fn receive_raw(
    socket: &UdpSocket,
    buffer: &mut [u8],
    function: ReceiveMessage,
) -> io::Result<RawReceivedUdpPacket> {
    let mut source = SockAddrStorage::zeroed();
    let mut control = [0usize; 32];
    let mut vector = WSABUF {
        len: u32::try_from(buffer.len()).unwrap_or(u32::MAX),
        buf: buffer.as_mut_ptr(),
    };
    let mut message = WSAMSG {
        name: (&mut source as *mut SockAddrStorage).cast(),
        namelen: source.size_of(),
        lpBuffers: &mut vector,
        dwBufferCount: 1,
        Control: WSABUF {
            len: size_of_val(&control) as u32,
            buf: control.as_mut_ptr().cast(),
        },
        dwFlags: 0,
    };
    let mut bytes = 0u32;
    // SAFETY: all exclusively borrowed buffers have the supplied capacities;
    // the synchronous call consumes at most one datagram on a nonblocking socket.
    let result = unsafe {
        function(
            socket.as_raw_socket() as SOCKET,
            &mut message,
            &mut bytes,
            std::ptr::null_mut(),
            None,
        )
    };
    // SAFETY: read Winsock's error immediately after the failing call.
    let error = (result != 0).then(|| unsafe { WSAGetLastError() });
    let payload_truncated =
        windows_packet_info::consumed(error).map_err(io::Error::from_raw_os_error)?;
    let length = u32::try_from(message.namelen)
        .ok()
        .filter(|&length| length <= source.size_of() as u32)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "UDP source length is invalid")
        })?;
    // SAFETY: WSARecvMsg initialized source with its returned, bounded length.
    let source = unsafe { SockAddr::new(source, length as _) }
        .as_socket()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "UDP source is not IP"))?;
    let metadata_truncated =
        message.dwFlags & MSG_CTRUNC != 0 || message.Control.len as usize > size_of_val(&control);
    let metadata = {
        // SAFETY: the initialized control bytes are bounded by the original buffer.
        let control = unsafe {
            std::slice::from_raw_parts(
                control.as_ptr().cast::<u8>(),
                (message.Control.len as usize).min(size_of_val(&control)),
            )
        };
        windows_packet_info::parse(control, metadata_truncated)
    };
    Ok(RawReceivedUdpPacket {
        bytes: (bytes as usize).min(buffer.len()),
        source,
        interface_index: metadata.index,
        destination: metadata.destination,
        traffic_class: metadata.traffic_class,
        segment_size: metadata.segment_size,
        payload_truncated: payload_truncated || message.dwFlags & MSG_TRUNC != 0,
        metadata_truncated,
    })
}

fn receive(
    socket: &UdpSocket,
    buffer: &mut [u8],
    function: ReceiveMessage,
) -> io::Result<ReceivedUdpPacket> {
    let raw = receive_raw(socket, buffer, function)?;
    let interface = raw.interface_index.and_then(|index| {
        let non_zero = NonZeroU32::new(index)?;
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
        segment_size: raw.segment_size,
        payload_truncated: raw.payload_truncated,
        metadata_truncated: raw.metadata_truncated,
    })
}

fn receive_interface_name(
    socket: &UdpSocket,
    buffer: &mut [u8],
    function: ReceiveMessage,
) -> io::Result<(usize, SocketAddr, Option<Arc<str>>)> {
    let raw = receive_raw(socket, buffer, function)?;
    let interface = raw.interface_index.and_then(|index| {
        crate::socket_interface::interface_name_from_index(index)
            .ok()
            .flatten()
    });
    Ok((raw.bytes, raw.source, interface))
}

fn socket_error() -> io::Error {
    // SAFETY: WSAGetLastError reads the calling thread's Winsock error code.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    unsafe extern "system" fn stub_first(
        _: SOCKET,
        _: *mut WSAMSG,
        _: *mut u32,
        _: *mut windows_sys::Win32::System::IO::OVERLAPPED,
        _: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
    ) -> i32 {
        1
    }

    unsafe extern "system" fn stub_second(
        _: SOCKET,
        _: *mut WSAMSG,
        _: *mut u32,
        _: *mut windows_sys::Win32::System::IO::OVERLAPPED,
        _: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
    ) -> i32 {
        2
    }

    #[tokio::test(start_paused = true)]
    async fn recv_function_cache_reuses_pointer_expires_and_updates_reused_handles() {
        let cache = RwLock::new(RecvFunctionCache::new(Duration::from_secs(60), 2));
        let start = tokio::time::Instant::now().into_std();
        let resolves = AtomicUsize::new(0);
        let first = cached_recv_function_with(&cache, 10, start, || {
            resolves.fetch_add(1, Ordering::Relaxed);
            Ok(stub_first)
        })
        .unwrap();
        let hit = cached_recv_function_with(&cache, 10, start + Duration::from_secs(59), || {
            resolves.fetch_add(1, Ordering::Relaxed);
            Ok(stub_second)
        })
        .unwrap();
        assert_eq!(resolves.load(Ordering::Relaxed), 1);
        assert!(std::ptr::fn_addr_eq(first, stub_first as ReceiveMessage));
        assert!(std::ptr::fn_addr_eq(hit, stub_first as ReceiveMessage));

        // Re-preparing a reused handle updates the cached provider immediately.
        cache
            .write()
            .unwrap()
            .insert(10, stub_second, start + Duration::from_secs(59));
        let refreshed =
            cached_recv_function_with(&cache, 10, start + Duration::from_secs(60), || {
                resolves.fetch_add(1, Ordering::Relaxed);
                Ok(stub_first)
            })
            .unwrap();
        assert_eq!(resolves.load(Ordering::Relaxed), 1);
        assert!(std::ptr::fn_addr_eq(
            refreshed,
            stub_second as ReceiveMessage
        ));

        // After TTL expiry, lookup re-queries the socket.
        let expired =
            cached_recv_function_with(&cache, 10, start + Duration::from_secs(120), || {
                resolves.fetch_add(1, Ordering::Relaxed);
                Ok(stub_first)
            })
            .unwrap();
        assert_eq!(resolves.load(Ordering::Relaxed), 2);
        assert!(std::ptr::fn_addr_eq(expired, stub_first as ReceiveMessage));
    }
}
