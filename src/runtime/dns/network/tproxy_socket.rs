//! Linux TPROXY TCP/UDP socket binding and UDP reply helpers.

#[cfg(target_os = "linux")]
use anyhow::Context;
#[cfg(target_os = "linux")]
use anyhow::ensure;
use anyhow::{Result, bail};
#[cfg(target_os = "linux")]
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};
#[cfg(target_os = "linux")]
use tokio::io::Interest;
#[cfg(target_os = "linux")]
use tokio::net::TcpListener;
use tokio::net::UdpSocket;

#[derive(Debug)]
pub(crate) struct TproxyUdpDatagram {
    pub(crate) source: SocketAddr,
    pub(crate) destination: SocketAddr,
    #[cfg(target_os = "linux")]
    pub(crate) local_destination: Option<SocketAddr>,
    /// Kernel index of the arrival interface from packet info; 0 if absent.
    #[cfg(target_os = "linux")]
    pub(crate) ingress_interface: u32,
    pub(crate) payload: Vec<u8>,
}

pub(crate) const TPROXY_UDP_RECV_BATCH_SIZE: usize = 32;

pub(crate) struct TproxyUdpRecvBatch {
    #[cfg(target_os = "linux")]
    payloads: Vec<Vec<u8>>,
    #[cfg(not(target_os = "linux"))]
    _private: (),
}

impl TproxyUdpRecvBatch {
    pub(crate) fn new() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self {
                payloads: vec![vec![0_u8; u16::MAX as usize]; TPROXY_UDP_RECV_BATCH_SIZE],
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self { _private: () }
        }
    }
}

pub(crate) async fn recv_tproxy_udp_batch(
    socket: &UdpSocket,
    batch: &mut TproxyUdpRecvBatch,
    listener_port: u16,
    out: &mut Vec<std::io::Result<TproxyUdpDatagram>>,
) -> Result<usize> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, batch, listener_port, out);
        bail!("TPROXY UDP is supported only on Linux");
    }
    #[cfg(target_os = "linux")]
    {
        let count = socket
            .async_io(Interest::READABLE, || {
                recv_tproxy_udp_batch_now(
                    socket.as_raw_fd(),
                    &mut batch.payloads,
                    listener_port,
                    out,
                )
            })
            .await
            .context("receive transparent UDP datagram batch")?;
        Ok(count)
    }
}

pub(crate) fn try_recv_tproxy_udp_batch(
    socket: &UdpSocket,
    batch: &mut TproxyUdpRecvBatch,
    listener_port: u16,
    out: &mut Vec<std::io::Result<TproxyUdpDatagram>>,
) -> std::io::Result<usize> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, batch, listener_port, out);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "TPROXY UDP is supported only on Linux",
        ))
    }
    #[cfg(target_os = "linux")]
    {
        socket.try_io(Interest::READABLE, || {
            recv_tproxy_udp_batch_now(socket.as_raw_fd(), &mut batch.payloads, listener_port, out)
        })
    }
}

#[cfg(target_os = "linux")]
pub(crate) async fn recv_tproxy_udp(
    socket: &UdpSocket,
    scratch: &mut [u8],
    listener_port: u16,
) -> Result<TproxyUdpDatagram> {
    let datagram = socket
        .async_io(Interest::READABLE, || {
            recv_tproxy_udp_now(socket.as_raw_fd(), scratch, listener_port)
        })
        .await
        .context("receive transparent UDP datagram")?;
    Ok(datagram)
}

pub(crate) struct TproxyUdpReplySocket {
    #[cfg(target_os = "linux")]
    socket: Arc<TproxyUdpSourceSocket>,
    #[cfg(target_os = "linux")]
    client: SocketAddr,
    #[cfg(target_os = "linux")]
    traffic: spike_transport::UdpTrafficContext,
    #[cfg(target_os = "linux")]
    ingress_interface: u32,
    #[cfg(not(target_os = "linux"))]
    _private: (),
}

#[cfg(target_os = "linux")]
struct TproxyUdpSourceSocket {
    source: SocketAddr,
    socket: UdpSocket,
}

impl TproxyUdpReplySocket {
    pub(crate) fn try_send(&self, payload: &[u8]) -> Result<bool> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (self, payload);
            bail!("TPROXY UDP is supported only on Linux");
        }
        #[cfg(target_os = "linux")]
        {
            let sent = self.socket.socket.try_send_to(payload, self.client);
            if let Ok(written) = sent {
                if self.ingress_interface != 0 {
                    self.traffic.sent_on_index(self.ingress_interface, written);
                } else {
                    self.traffic
                        .sent(&self.socket.socket, Some(self.client), written);
                }
            }
            match sent {
                Ok(written) if written == payload.len() => Ok(true),
                Ok(written) => bail!(
                    "short transparent UDP reply from {} to {}: wrote {written} of {} bytes",
                    self.socket.source,
                    self.client,
                    payload.len()
                ),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
                Err(error) => Err(error).with_context(|| {
                    format!(
                        "send transparent UDP reply from {} to {}",
                        self.socket.source, self.client
                    )
                }),
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl TproxyUdpSourceSocket {
    fn bind(source: SocketAddr) -> Result<Self> {
        let socket = transparent_socket(
            if source.is_ipv4() {
                Domain::IPV4
            } else {
                Domain::IPV6
            },
            Type::DGRAM,
            Protocol::UDP,
        )?;
        socket
            .set_reuse_port(true)
            .context("set SO_REUSEPORT on transparent UDP reply socket")?;
        // Best-effort enlarge the send buffer so pooled reply sockets absorb
        // bursty downlink UDP traffic without dropping datagrams under WouldBlock.
        configure_tproxy_reply_send_buffer(&socket);
        socket
            .bind(&SockAddr::from(source))
            .with_context(|| format!("bind transparent UDP reply source {source}"))?;
        let socket = UdpSocket::from_std(socket.into())
            .context("register transparent UDP reply socket with Tokio")?;
        Ok(Self { source, socket })
    }

    async fn send_to(&self, client: SocketAddr, payload: &[u8]) -> Result<()> {
        self.socket
            .send_to(payload, client)
            .await
            .with_context(|| {
                format!(
                    "send transparent UDP reply from {} to {}",
                    self.source, client
                )
            })?;
        Ok(())
    }
}

#[cfg(any(target_os = "linux", test))]
const TPROXY_UDP_REPLY_SEND_BUFFER_BYTES: usize = 2 * 1024 * 1024;
#[cfg(target_os = "linux")]
const TPROXY_UDP_LISTENER_RECV_BUFFER_BYTES: usize = 4 * 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_TPROXY_UDP_REPLY_SOURCES: usize = 1024;

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendBufferOption {
    Force,
    Standard,
    Unchanged,
}

#[cfg(any(target_os = "linux", test))]
impl SendBufferOption {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Force => "SO_SNDBUFFORCE",
            Self::Standard => "SO_SNDBUF",
            Self::Unchanged => "unchanged",
        }
    }
}

#[cfg(any(target_os = "linux", test))]
struct SendBufferConfiguration {
    option: SendBufferOption,
    requested_bytes: usize,
    actual_bytes: Option<usize>,
    force_error: Option<std::io::Error>,
    fallback_error: Option<std::io::Error>,
    readback_error: Option<std::io::Error>,
}

#[cfg(any(target_os = "linux", test))]
fn apply_reply_send_buffer(
    requested_bytes: usize,
    try_force: impl FnOnce(usize) -> std::io::Result<()>,
    try_standard: impl FnOnce(usize) -> std::io::Result<()>,
    read_actual: impl FnOnce() -> std::io::Result<usize>,
) -> SendBufferConfiguration {
    let mut force_error = None;
    let mut fallback_error = None;
    let option = match try_force(requested_bytes) {
        Ok(()) => SendBufferOption::Force,
        Err(error) => {
            force_error = Some(error);
            match try_standard(requested_bytes) {
                Ok(()) => SendBufferOption::Standard,
                Err(standard_error) => {
                    fallback_error = Some(standard_error);
                    SendBufferOption::Unchanged
                }
            }
        }
    };
    let (actual_bytes, readback_error) = match read_actual() {
        Ok(bytes) => (Some(bytes), None),
        Err(error) => (None, Some(error)),
    };
    SendBufferConfiguration {
        option,
        requested_bytes,
        actual_bytes,
        force_error,
        fallback_error,
        readback_error,
    }
}

#[cfg(target_os = "linux")]
fn set_send_buffer_size_force(socket: &Socket, requested_bytes: usize) -> std::io::Result<()> {
    let requested_bytes = libc::c_int::try_from(requested_bytes).unwrap_or(libc::c_int::MAX);
    // SAFETY: socket is an open descriptor, and requested_bytes points to an
    // initialized c_int for the duration of setsockopt.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUFFORCE,
            (&raw const requested_bytes).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn set_recv_buffer_size_force(socket: &Socket, requested_bytes: usize) -> std::io::Result<()> {
    let requested_bytes = libc::c_int::try_from(requested_bytes).unwrap_or(libc::c_int::MAX);
    // SAFETY: socket is an open descriptor, and requested_bytes points to an
    // initialized c_int for the duration of setsockopt.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            (&raw const requested_bytes).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn configure_tproxy_listener_recv_buffer(socket: &Socket) {
    if set_recv_buffer_size_force(socket, TPROXY_UDP_LISTENER_RECV_BUFFER_BYTES).is_err()
        && socket
            .set_recv_buffer_size(TPROXY_UDP_LISTENER_RECV_BUFFER_BYTES)
            .is_err()
    {
        let _ = socket.set_recv_buffer_size(TPROXY_UDP_REPLY_SEND_BUFFER_BYTES);
    }
}

#[cfg(target_os = "linux")]
fn configure_tproxy_reply_send_buffer(socket: &Socket) {
    let config = apply_reply_send_buffer(
        TPROXY_UDP_REPLY_SEND_BUFFER_BYTES,
        |bytes| set_send_buffer_size_force(socket, bytes),
        |bytes| socket.set_send_buffer_size(bytes),
        || socket.send_buffer_size(),
    );
    match (
        config.option,
        config.actual_bytes,
        config.force_error.as_ref(),
        config.fallback_error.as_ref(),
        config.readback_error.as_ref(),
    ) {
        (SendBufferOption::Force, Some(actual_bytes), _, _, _) => {
            tracing::debug!(
                option = config.option.as_str(),
                requested_bytes = config.requested_bytes,
                actual_bytes,
                "configured transparent UDP reply socket send buffer"
            );
        }
        (SendBufferOption::Standard, Some(actual_bytes), Some(force_error), _, _) => {
            tracing::debug!(
                option = config.option.as_str(),
                requested_bytes = config.requested_bytes,
                actual_bytes,
                %force_error,
                "configured transparent UDP reply socket send buffer via SO_SNDBUF fallback"
            );
        }
        (option, actual_bytes, force_error, fallback_error, readback_error) => {
            tracing::debug!(
                option = option.as_str(),
                requested_bytes = config.requested_bytes,
                ?actual_bytes,
                force_error = force_error.map(tracing::field::display),
                fallback_error = fallback_error.map(tracing::field::display),
                readback_error = readback_error.map(tracing::field::display),
                "configured transparent UDP reply socket send buffer with errors"
            );
        }
    }
}

#[derive(Default)]
pub(crate) struct TproxyUdpReplyPool {
    #[cfg(not(target_os = "linux"))]
    _private: (),
    #[cfg(target_os = "linux")]
    state: Mutex<TproxyUdpReplyPoolState>,
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct TproxyUdpReplyPoolState {
    sequence: u64,
    sockets: HashMap<SocketAddr, CachedTproxyUdpReplySocket>,
}

#[cfg(target_os = "linux")]
struct CachedTproxyUdpReplySocket {
    socket: Arc<TproxyUdpSourceSocket>,
    last_used: u64,
}

impl TproxyUdpReplyPool {
    #[cfg(target_os = "linux")]
    fn get_or_bind_socket(&self, source: SocketAddr) -> Result<Arc<TproxyUdpSourceSocket>> {
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.sequence = state.sequence.saturating_add(1);
            let sequence = state.sequence;
            if let Some(cached) = state.sockets.get_mut(&source) {
                cached.last_used = sequence;
                return Ok(Arc::clone(&cached.socket));
            }
        }
        // Perform socket creation and bind outside the pool mutex so concurrent
        // lookups never stall on kernel syscalls.
        let socket = Arc::new(TproxyUdpSourceSocket::bind(source)?);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.sequence = state.sequence.saturating_add(1);
        let sequence = state.sequence;
        if let Some(cached) = state.sockets.get_mut(&source) {
            cached.last_used = sequence;
            return Ok(Arc::clone(&cached.socket));
        }
        if state.sockets.len() >= MAX_TPROXY_UDP_REPLY_SOURCES
            && let Some(oldest) = state
                .sockets
                .iter()
                .min_by_key(|(_, cached)| cached.last_used)
                .map(|(source, _)| *source)
        {
            state.sockets.remove(&oldest);
        }
        state.sockets.insert(
            source,
            CachedTproxyUdpReplySocket {
                socket: Arc::clone(&socket),
                last_used: sequence,
            },
        );
        Ok(socket)
    }

    pub(crate) fn reply_socket(
        &self,
        source: SocketAddr,
        client: SocketAddr,
        traffic: spike_transport::UdpTrafficContext,
        ingress_interface: u32,
    ) -> Result<TproxyUdpReplySocket> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (source, client, traffic, ingress_interface);
            bail!("TPROXY UDP is supported only on Linux");
        }
        #[cfg(target_os = "linux")]
        {
            ensure!(
                source.is_ipv4() == client.is_ipv4(),
                "transparent UDP reply source and client address families differ"
            );
            let socket = self.get_or_bind_socket(source)?;
            Ok(TproxyUdpReplySocket {
                socket,
                client,
                traffic,
                ingress_interface,
            })
        }
    }

    pub(crate) async fn send(
        &self,
        source: SocketAddr,
        client: SocketAddr,
        payload: &[u8],
    ) -> Result<()> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (source, client, payload);
            bail!("TPROXY UDP is supported only on Linux");
        }
        #[cfg(target_os = "linux")]
        {
            ensure!(
                source.is_ipv4() == client.is_ipv4(),
                "transparent UDP reply source and client address families differ"
            );
            let socket = self.get_or_bind_socket(source)?;
            socket.send_to(client, payload).await
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) async fn send_udp_reply_from(
    socket: &UdpSocket,
    listener_port: u16,
    source: SocketAddr,
    client: SocketAddr,
    payload: &[u8],
) -> Result<()> {
    ensure!(
        source.is_ipv4() == client.is_ipv4(),
        "UDP reply source and client address families differ"
    );
    ensure!(
        source.port() == listener_port,
        "UDP reply source port differs from listener port"
    );
    socket
        .async_io(Interest::WRITABLE, || {
            send_udp_reply_from_now(socket.as_raw_fd(), source, client, payload)
        })
        .await
        .with_context(|| format!("send UDP reply from {source} to {client}"))?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn bind_transparent_tcp(address: SocketAddr) -> Result<TcpListener> {
    let socket = transparent_socket(
        if address.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        },
        Type::STREAM,
        Protocol::TCP,
    )?;
    socket
        .bind(&SockAddr::from(address))
        .with_context(|| format!("bind transparent TCP listener at {address}"))?;
    socket
        .listen(1024)
        .context("listen on transparent TCP socket")?;
    TcpListener::from_std(socket.into()).context("register transparent TCP listener with Tokio")
}

#[cfg(target_os = "linux")]
pub(crate) fn bind_transparent_udp(address: SocketAddr) -> Result<UdpSocket> {
    let domain = if address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = transparent_socket(domain, Type::DGRAM, Protocol::UDP)?;
    // Packet info names each datagram's ingress interface for metering.
    let (level, options) = if address.is_ipv4() {
        (
            libc::IPPROTO_IP,
            [
                (libc::IP_RECVORIGDSTADDR, "IP_RECVORIGDSTADDR"),
                (libc::IP_PKTINFO, "IP_PKTINFO"),
            ],
        )
    } else {
        (
            libc::IPPROTO_IPV6,
            [
                (libc::IPV6_RECVORIGDSTADDR, "IPV6_RECVORIGDSTADDR"),
                (libc::IPV6_RECVPKTINFO, "IPV6_RECVPKTINFO"),
            ],
        )
    };
    for (option, label) in options {
        set_bool_socket_option(socket.as_raw_fd(), level, option, true)
            .with_context(|| format!("enable {label} on transparent UDP listener"))?;
    }
    configure_tproxy_listener_recv_buffer(&socket);
    socket
        .bind(&SockAddr::from(address))
        .with_context(|| format!("bind transparent UDP listener at {address}"))?;
    UdpSocket::from_std(socket.into()).context("register transparent UDP listener with Tokio")
}

#[cfg(target_os = "linux")]
pub(crate) fn transparent_socket(
    domain: Domain,
    socket_type: Type,
    protocol: Protocol,
) -> Result<Socket> {
    let family = if domain == Domain::IPV4 {
        "IPv4"
    } else {
        "IPv6"
    };
    let socket = Socket::new(domain, socket_type, Some(protocol))
        .with_context(|| format!("create {family} transparent socket"))?;
    socket
        .set_reuse_address(true)
        .context("set SO_REUSEADDR on transparent socket")?;
    if domain == Domain::IPV4 {
        socket
            .set_ip_transparent_v4(true)
            .context("set IP_TRANSPARENT (requires CAP_NET_ADMIN or CAP_NET_RAW)")?;
    } else {
        socket
            .set_only_v6(true)
            .context("set IPV6_V6ONLY on transparent socket")?;
        socket
            .set_ip_transparent_v6(true)
            .context("set IPV6_TRANSPARENT (requires CAP_NET_ADMIN or CAP_NET_RAW)")?;
    }
    socket
        .set_nonblocking(true)
        .context("set transparent socket nonblocking")?;
    Ok(socket)
}

#[cfg(target_os = "linux")]
pub(crate) fn set_bool_socket_option(
    fd: std::os::fd::RawFd,
    level: libc::c_int,
    option: libc::c_int,
    enabled: bool,
) -> std::io::Result<()> {
    let value: libc::c_int = enabled.into();
    // SAFETY: fd is a live socket, and value points to an initialized c_int
    // for the duration of setsockopt.
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            (&raw const value).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn recv_tproxy_udp_batch_now(
    fd: std::os::fd::RawFd,
    payloads: &mut [Vec<u8>],
    local_port: u16,
    out: &mut Vec<std::io::Result<TproxyUdpDatagram>>,
) -> std::io::Result<usize> {
    let count = payloads.len().min(TPROXY_UDP_RECV_BATCH_SIZE);
    if count == 0 {
        out.clear();
        return Ok(0);
    }
    // SAFETY: zeroed sockaddr_storage and mmsghdr arrays are valid before setup.
    let mut sources: [libc::sockaddr_storage; TPROXY_UDP_RECV_BATCH_SIZE] =
        unsafe { std::mem::zeroed() };
    let mut controls = [[0_usize; 32]; TPROXY_UDP_RECV_BATCH_SIZE];
    let mut iovecs = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; TPROXY_UDP_RECV_BATCH_SIZE];
    let mut headers: [libc::mmsghdr; TPROXY_UDP_RECV_BATCH_SIZE] = unsafe { std::mem::zeroed() };
    for i in 0..count {
        iovecs[i] = libc::iovec {
            iov_base: payloads[i].as_mut_ptr().cast(),
            iov_len: payloads[i].len(),
        };
        let hdr = &mut headers[i].msg_hdr;
        hdr.msg_name = (&raw mut sources[i]).cast();
        hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        hdr.msg_iov = &raw mut iovecs[i];
        hdr.msg_iovlen = 1 as _;
        hdr.msg_control = controls[i].as_mut_ptr().cast();
        hdr.msg_controllen = std::mem::size_of_val(&controls[i]) as _;
    }
    // SAFETY: all arrays live for the duration of recvmmsg and hold at least
    // `count` initialized entries.
    let received = unsafe {
        libc::recvmmsg(
            fd,
            headers.as_mut_ptr(),
            count as libc::c_uint,
            libc::MSG_DONTWAIT as _,
            std::ptr::null_mut(),
        )
    };
    if received < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let received = received as usize;
    out.clear();
    for i in 0..received {
        out.push(parse_tproxy_msghdr(
            &headers[i].msg_hdr,
            headers[i].msg_len as usize,
            sources[i],
            &payloads[i],
            local_port,
        ));
    }
    Ok(received)
}

#[cfg(target_os = "linux")]
fn recv_tproxy_udp_now(
    fd: std::os::fd::RawFd,
    payload: &mut [u8],
    local_port: u16,
) -> std::io::Result<TproxyUdpDatagram> {
    let mut source = std::mem::MaybeUninit::<libc::sockaddr_storage>::zeroed();
    let mut control = [0_usize; 32];
    let mut iovec = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_name = source.as_mut_ptr().cast();
    message.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    message.msg_iov = &raw mut iovec;
    message.msg_iovlen = 1 as _;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = std::mem::size_of_val(&control) as _;

    // SAFETY: message points to initialized writable buffers that remain live
    // for the duration of recvmsg; fd belongs to the registered UDP socket.
    let read = unsafe { libc::recvmsg(fd, &raw mut message, 0) };
    if read < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let read = usize::try_from(read).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "transparent UDP recvmsg returned a negative length",
        )
    })?;
    // SAFETY: recvmsg initialized msg_name up to msg_namelen on success.
    let source = unsafe { source.assume_init() };
    parse_tproxy_msghdr(&message, read, source, payload, local_port)
}

#[cfg(target_os = "linux")]
fn parse_tproxy_msghdr(
    message: &libc::msghdr,
    read: usize,
    source: libc::sockaddr_storage,
    payload: &[u8],
    local_port: u16,
) -> std::io::Result<TproxyUdpDatagram> {
    if message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "transparent UDP datagram or original-destination metadata was truncated",
        ));
    }
    // SAFETY: recvmsg/recvmmsg initialized msg_name up to msg_namelen on success.
    let source = unsafe { sockaddr_storage(source, message.msg_namelen)? };
    let mut destination = None;
    let mut local_destination = None;
    let mut ingress_interface = 0;
    // SAFETY: kernel populated the control buffer and its recorded length;
    // CMSG_* walks only headers within that buffer.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(message);
        while !header.is_null() {
            match ((*header).cmsg_level, (*header).cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_ORIGDSTADDR)
                    if (*header).cmsg_len as u64
                        >= u64::from(libc::CMSG_LEN(
                            std::mem::size_of::<libc::sockaddr_in>() as u32
                        )) =>
                {
                    let address = libc::CMSG_DATA(header)
                        .cast::<libc::sockaddr_in>()
                        .read_unaligned();
                    destination = Some(SocketAddr::V4(sockaddr_in_v4(address)?));
                }
                (libc::IPPROTO_IPV6, libc::IPV6_ORIGDSTADDR)
                    if (*header).cmsg_len as u64
                        >= u64::from(libc::CMSG_LEN(
                            std::mem::size_of::<libc::sockaddr_in6>() as u32
                        )) =>
                {
                    let address = libc::CMSG_DATA(header)
                        .cast::<libc::sockaddr_in6>()
                        .read_unaligned();
                    destination = Some(SocketAddr::V6(sockaddr_in_v6(address)?));
                }
                (libc::IPPROTO_IP, libc::IP_PKTINFO)
                    if (*header).cmsg_len as u64
                        >= u64::from(libc::CMSG_LEN(
                            std::mem::size_of::<libc::in_pktinfo>() as u32
                        )) =>
                {
                    let packet = libc::CMSG_DATA(header)
                        .cast::<libc::in_pktinfo>()
                        .read_unaligned();
                    local_destination = Some(SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::from(u32::from_be(packet.ipi_addr.s_addr))),
                        local_port,
                    ));
                    ingress_interface = u32::try_from(packet.ipi_ifindex).unwrap_or(0);
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
                    if (*header).cmsg_len as u64
                        >= u64::from(libc::CMSG_LEN(
                            std::mem::size_of::<libc::in6_pktinfo>() as u32
                        )) =>
                {
                    let packet = libc::CMSG_DATA(header)
                        .cast::<libc::in6_pktinfo>()
                        .read_unaligned();
                    local_destination = Some(SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::from(packet.ipi6_addr.s6_addr),
                        local_port,
                        0,
                        packet.ipi6_ifindex,
                    )));
                    ingress_interface = packet.ipi6_ifindex;
                }
                _ => {}
            }
            header = libc::CMSG_NXTHDR(message, header);
        }
    }
    let destination = destination.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "transparent UDP datagram omitted original-destination metadata",
        )
    })?;
    if source.is_ipv4() != destination.is_ipv4() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "transparent UDP source and original destination address families differ",
        ));
    }
    Ok(TproxyUdpDatagram {
        source,
        destination,
        local_destination,
        ingress_interface,
        payload: payload[..read].to_vec(),
    })
}

#[cfg(target_os = "linux")]
fn send_udp_reply_from_now(
    fd: std::os::fd::RawFd,
    source: SocketAddr,
    client: SocketAddr,
    payload: &[u8],
) -> std::io::Result<()> {
    let client = SockAddr::from(client);
    let mut iovec = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    let mut control = [0_usize; 8];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_name = client.as_ptr().cast_mut().cast();
    message.msg_namelen = client.len();
    message.msg_iov = &raw mut iovec;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    // SAFETY: CMSG_SPACE only rounds these fixed ancillary payload sizes up
    // to the platform alignment and does not dereference memory.
    let control_length = unsafe {
        match source {
            SocketAddr::V4(_) => libc::CMSG_SPACE(std::mem::size_of::<libc::in_pktinfo>() as u32),
            SocketAddr::V6(_) => libc::CMSG_SPACE(std::mem::size_of::<libc::in6_pktinfo>() as u32),
        }
    };
    #[cfg(target_env = "musl")]
    {
        message.msg_controllen = control_length;
    }
    #[cfg(not(target_env = "musl"))]
    {
        message.msg_controllen = control_length as usize;
    }

    // SAFETY: message owns a sufficiently large aligned control buffer and
    // CMSG_FIRSTHDR returns a header within it while msg_controllen is set.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&raw const message);
        if header.is_null() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "UDP reply control buffer omitted its first header",
            ));
        }
        match source {
            SocketAddr::V4(source) => {
                (*header).cmsg_level = libc::IPPROTO_IP;
                (*header).cmsg_type = libc::IP_PKTINFO;
                (*header).cmsg_len =
                    libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as _;
                let packet = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from_ne_bytes(source.ip().octets()),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                libc::CMSG_DATA(header)
                    .cast::<libc::in_pktinfo>()
                    .write_unaligned(packet);
            }
            SocketAddr::V6(source) => {
                (*header).cmsg_level = libc::IPPROTO_IPV6;
                (*header).cmsg_type = libc::IPV6_PKTINFO;
                (*header).cmsg_len =
                    libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as u32) as _;
                let packet = libc::in6_pktinfo {
                    ipi6_addr: libc::in6_addr {
                        s6_addr: source.ip().octets(),
                    },
                    ipi6_ifindex: source.scope_id(),
                };
                libc::CMSG_DATA(header)
                    .cast::<libc::in6_pktinfo>()
                    .write_unaligned(packet);
            }
        }
    }

    // SAFETY: message references initialized destination, payload, and control
    // buffers that remain live for the duration of sendmsg.
    let sent = unsafe { libc::sendmsg(fd, &raw const message, 0) };
    if sent < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if usize::try_from(sent).ok() != Some(payload.len()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "UDP reply sendmsg wrote a partial datagram",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
unsafe fn sockaddr_storage(
    address: libc::sockaddr_storage,
    length: libc::socklen_t,
) -> std::io::Result<SocketAddr> {
    let length = usize::try_from(length).unwrap_or_default();
    match i32::from(address.ss_family) {
        libc::AF_INET if length >= std::mem::size_of::<libc::sockaddr_in>() => {
            // SAFETY: family and length prove that storage starts with sockaddr_in.
            let address = unsafe {
                (&raw const address)
                    .cast::<libc::sockaddr_in>()
                    .read_unaligned()
            };
            sockaddr_in_v4(address).map(SocketAddr::V4)
        }
        libc::AF_INET6 if length >= std::mem::size_of::<libc::sockaddr_in6>() => {
            // SAFETY: family and length prove that storage starts with sockaddr_in6.
            let address = unsafe {
                (&raw const address)
                    .cast::<libc::sockaddr_in6>()
                    .read_unaligned()
            };
            sockaddr_in_v6(address).map(SocketAddr::V6)
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "transparent UDP source has an unsupported address family",
        )),
    }
}

#[cfg(target_os = "linux")]
fn sockaddr_in_v4(address: libc::sockaddr_in) -> std::io::Result<SocketAddrV4> {
    if i32::from(address.sin_family) != libc::AF_INET {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "transparent UDP address is not IPv4",
        ));
    }
    Ok(SocketAddrV4::new(
        Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)),
        u16::from_be(address.sin_port),
    ))
}

#[cfg(target_os = "linux")]
pub(crate) fn sockaddr_in_v6(address: libc::sockaddr_in6) -> std::io::Result<SocketAddrV6> {
    if i32::from(address.sin6_family) != libc::AF_INET6 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "transparent UDP address is not IPv6",
        ));
    }
    Ok(SocketAddrV6::new(
        Ipv6Addr::from(address.sin6_addr.s6_addr),
        u16::from_be(address.sin6_port),
        address.sin6_flowinfo,
        address.sin6_scope_id,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tproxy_reply_send_buffer_constant_fits_socket_option() {
        assert_eq!(TPROXY_UDP_REPLY_SEND_BUFFER_BYTES, 2 * 1024 * 1024);
        assert_eq!(
            libc::c_int::try_from(TPROXY_UDP_REPLY_SEND_BUFFER_BYTES).ok(),
            Some(2 * 1024 * 1024)
        );
    }

    #[test]
    fn apply_reply_send_buffer_prefers_force_without_fallback() {
        let mut fallback_called = false;
        let configured = apply_reply_send_buffer(
            TPROXY_UDP_REPLY_SEND_BUFFER_BYTES,
            |bytes| {
                assert_eq!(bytes, TPROXY_UDP_REPLY_SEND_BUFFER_BYTES);
                Ok(())
            },
            |_| {
                fallback_called = true;
                Ok(())
            },
            || Ok(TPROXY_UDP_REPLY_SEND_BUFFER_BYTES * 2),
        );

        assert!(!fallback_called);
        assert_eq!(configured.option, SendBufferOption::Force);
        assert_eq!(configured.option.as_str(), "SO_SNDBUFFORCE");
        assert_eq!(
            configured.requested_bytes,
            TPROXY_UDP_REPLY_SEND_BUFFER_BYTES
        );
        assert_eq!(
            configured.actual_bytes,
            Some(TPROXY_UDP_REPLY_SEND_BUFFER_BYTES * 2)
        );
        assert!(configured.force_error.is_none());
        assert!(configured.fallback_error.is_none());
        assert!(configured.readback_error.is_none());
    }

    #[test]
    fn apply_reply_send_buffer_falls_back_to_so_sndbuf_on_force_error() {
        let configured = apply_reply_send_buffer(
            TPROXY_UDP_REPLY_SEND_BUFFER_BYTES,
            |_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "operation not permitted",
                ))
            },
            |bytes| {
                assert_eq!(bytes, TPROXY_UDP_REPLY_SEND_BUFFER_BYTES);
                Ok(())
            },
            || Ok(425_984),
        );

        assert_eq!(configured.option, SendBufferOption::Standard);
        assert_eq!(configured.option.as_str(), "SO_SNDBUF");
        assert_eq!(configured.actual_bytes, Some(425_984));
        assert_eq!(
            configured.force_error.as_ref().map(std::io::Error::kind),
            Some(std::io::ErrorKind::PermissionDenied)
        );
        assert!(configured.fallback_error.is_none());
        assert!(configured.readback_error.is_none());
    }

    #[test]
    fn apply_reply_send_buffer_records_errors_when_both_options_fail() {
        let configured = apply_reply_send_buffer(
            TPROXY_UDP_REPLY_SEND_BUFFER_BYTES,
            |_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "operation not permitted",
                ))
            },
            |_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::OutOfMemory,
                    "no buffer space available",
                ))
            },
            || {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "bad file descriptor",
                ))
            },
        );

        assert_eq!(configured.option, SendBufferOption::Unchanged);
        assert_eq!(configured.option.as_str(), "unchanged");
        assert_eq!(configured.actual_bytes, None);
        assert_eq!(
            configured.force_error.as_ref().map(std::io::Error::kind),
            Some(std::io::ErrorKind::PermissionDenied)
        );
        assert_eq!(
            configured.fallback_error.as_ref().map(std::io::Error::kind),
            Some(std::io::ErrorKind::OutOfMemory)
        );
        assert_eq!(
            configured.readback_error.as_ref().map(std::io::Error::kind),
            Some(std::io::ErrorKind::InvalidInput)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configure_tproxy_reply_send_buffer_sets_non_zero_socket_buffer() {
        let socket =
            Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).expect("create UDP socket");
        configure_tproxy_reply_send_buffer(&socket);
        let actual_bytes = socket
            .send_buffer_size()
            .expect("read back SO_SNDBUF on UDP socket");
        assert!(actual_bytes > 0);
    }
}
