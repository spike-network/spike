use super::*;

pub(super) struct TunIcmpRuntime {
    task: JoinHandle<Result<()>>,
}

pub(super) struct PendingIcmpEcho {
    pub(super) client: IpAddr,
    pub(super) identifier: [u8; 2],
    pub(super) sequence: [u8; 2],
    pub(super) created_at: Instant,
}

impl TunIcmpRuntime {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn start<S: CaptureSnapshot>(
        incoming: mpsc::Receiver<TunIcmpPacket>,
        outbound: mpsc::Sender<Vec<u8>>,
        state: Arc<ArcSwap<S>>,
        mtu: usize,
        ipv6_enabled: bool,
    ) -> Result<Option<Self>> {
        let ipv4 = try_open_icmp_socket(libc::AF_INET, libc::IPPROTO_ICMP, "ICMP")?;
        let ipv6 = ipv6_enabled
            .then(|| try_open_icmp_socket(libc::AF_INET6, libc::IPPROTO_ICMPV6, "ICMPv6"))
            .transpose()?
            .flatten();
        if ipv4.is_none() && ipv6.is_none() {
            return Ok(None);
        }
        Ok(Some(Self {
            task: tokio::spawn(run_icmp_forwarder(
                incoming, outbound, state, mtu, ipv4, ipv6,
            )),
        }))
    }

    #[cfg(windows)]
    pub(super) fn start<S: CaptureSnapshot>(
        incoming: mpsc::Receiver<TunIcmpPacket>,
        outbound: mpsc::Sender<Vec<u8>>,
        state: Arc<ArcSwap<S>>,
        mtu: usize,
        ipv6_enabled: bool,
    ) -> Result<Option<Self>> {
        Ok(Some(Self {
            task: tokio::spawn(super::icmp_windows::run(
                incoming,
                outbound,
                state,
                mtu,
                ipv6_enabled,
            )),
        }))
    }

    /// Android's VPN service has no ICMP forwarder yet: the TUN runs
    /// without one, and echo requests are dropped, rather than the
    /// device getting no VPN at all.
    #[cfg(target_os = "android")]
    pub(super) fn start<S: CaptureSnapshot>(
        _incoming: mpsc::Receiver<TunIcmpPacket>,
        _outbound: mpsc::Sender<Vec<u8>>,
        _state: Arc<ArcSwap<S>>,
        _mtu: usize,
        _ipv6_enabled: bool,
    ) -> Result<Option<Self>> {
        tracing::warn!("TUN ICMP forwarding is not available on Android; ICMP packets are dropped");
        Ok(None)
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "android",
        windows
    )))]
    pub(super) fn start<S: CaptureSnapshot>(
        _incoming: mpsc::Receiver<TunIcmpPacket>,
        _outbound: mpsc::Sender<Vec<u8>>,
        _state: Arc<ArcSwap<S>>,
        _mtu: usize,
        _ipv6_enabled: bool,
    ) -> Result<Option<Self>> {
        bail!("TUN ICMP forwarding is supported only on Linux, macOS and Windows")
    }

    pub(super) async fn shutdown(self) -> Result<()> {
        self.task.await.context("join TUN ICMP forwarder task")?
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn is_icmp_permission_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::PermissionDenied
        || matches!(error.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_icmp_permission_anyhow_error(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<io::Error>())
        .any(is_icmp_permission_error)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn is_icmp_interface_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::AddrNotAvailable | io::ErrorKind::NetworkDown
    ) || matches!(
        error.raw_os_error(),
        Some(libc::ENODEV | libc::ENXIO | libc::EADDRNOTAVAIL | libc::ENETDOWN)
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn is_icmp_destination_unreachable_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable
    ) || matches!(
        error.raw_os_error(),
        Some(libc::ENETUNREACH | libc::EHOSTUNREACH)
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn is_icmp_binding_invalidation_error(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<io::Error>())
        .any(is_icmp_interface_error)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_icmp_destination_unreachable_anyhow_error(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<io::Error>())
        .any(is_icmp_destination_unreachable_error)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn try_open_icmp_socket(
    domain: libc::c_int,
    protocol: libc::c_int,
    description: &str,
) -> Result<Option<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>> {
    match open_icmp_socket(domain, protocol, description) {
        Ok(socket) => Ok(Some(socket)),
        Err(error) if is_icmp_permission_anyhow_error(&error) => {
            tracing::warn!(
                protocol = description,
                error = %error,
                "TUN ICMP forwarding disabled for family: ping socket permission denied"
            );
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_fatal_icmp_socket_error(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<io::Error>())
        .any(|io_error| {
            matches!(
                io_error.raw_os_error(),
                Some(libc::EBADF) | Some(libc::ENOTSOCK)
            )
        })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn open_icmp_socket(
    domain: libc::c_int,
    protocol: libc::c_int,
    description: &str,
) -> Result<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>> {
    #[cfg(target_os = "macos")]
    use std::os::fd::AsRawFd;
    use std::os::fd::{FromRawFd, OwnedFd};
    use tokio::io::unix::AsyncFd;

    #[cfg(target_os = "linux")]
    let socket_type = libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    #[cfg(target_os = "macos")]
    let socket_type = libc::SOCK_DGRAM;
    let raw = unsafe { libc::socket(domain, socket_type, protocol) };
    if raw < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("open {description} ping socket"));
    }
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    #[cfg(target_os = "macos")]
    if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0
        || unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0
    {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("configure {description} ping socket"));
    }
    // SAFETY: the socket is owned by `socket`, which the `AsyncFd` keeps
    // open and unchanged until it drops.
    unsafe { AsyncFd::register(socket) }
        .with_context(|| format!("register {description} ping socket"))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(super) struct IcmpForwarderDrops {
    pub(super) disabled: usize,
    pub(super) unsupported: usize,
    pub(super) no_gateway: usize,
    pub(super) unauthorized: usize,
    pub(super) no_ipv4_socket: usize,
    pub(super) no_ipv6_socket: usize,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) async fn run_icmp_forwarder<S: CaptureSnapshot>(
    incoming: mpsc::Receiver<TunIcmpPacket>,
    outbound: mpsc::Sender<Vec<u8>>,
    state: Arc<ArcSwap<S>>,
    mtu: usize,
    ipv4_socket: Option<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>,
    ipv6_socket: Option<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>,
) -> Result<()> {
    run_icmp_forwarder_inner(incoming, outbound, state, mtu, ipv4_socket, ipv6_socket)
        .await
        .map(|_| ())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
const ICMP_IFINDEX_RECHECK_INTERVAL: Duration = Duration::from_secs(1);

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn resolve_interface_index(interface_name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(interface_name).ok()?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum SocketBindingState {
    Unbound,
    Bound {
        interface: String,
        ifindex: Option<u32>,
        checked_at: Instant,
    },
    Invalidated {
        previous_interface: String,
    },
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) struct BoundIcmpSocket<T = tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>> {
    socket: T,
    binding: SocketBindingState,
    warned_rebind_eperm: bool,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl<T> BoundIcmpSocket<T> {
    pub(super) fn new(socket: T) -> Self {
        Self {
            socket,
            binding: SocketBindingState::Unbound,
            warned_rebind_eperm: false,
        }
    }

    #[cfg(test)]
    pub(super) fn socket(&self) -> &T {
        &self.socket
    }

    #[cfg(test)]
    pub(super) fn bound_interface(&self) -> Option<&str> {
        match &self.binding {
            SocketBindingState::Bound { interface, .. } => Some(interface.as_str()),
            SocketBindingState::Unbound | SocketBindingState::Invalidated { .. } => None,
        }
    }

    /// Invalidates the cached interface binding after an interface error so the
    /// next echo re-applies the binding immediately while preserving awareness
    /// that the kernel socket was previously bound (for unprivileged `EPERM`
    /// reopen).
    pub(super) fn invalidate_binding(&mut self) {
        if matches!(self.binding, SocketBindingState::Bound { .. }) {
            let SocketBindingState::Bound { interface, .. } =
                std::mem::replace(&mut self.binding, SocketBindingState::Unbound)
            else {
                unreachable!()
            };
            self.binding = SocketBindingState::Invalidated {
                previous_interface: interface,
            };
        }
    }

    /// Updates cached interface binding state after an ICMP send error.
    /// Interface-level errors invalidate immediately, whereas destination
    /// unreachable errors (`ENETUNREACH` / `EHOSTUNREACH`) only invalidate when
    /// the bound interface's `ifindex` actually changed or disappeared.
    pub(super) fn handle_send_error(&mut self, error: &anyhow::Error) {
        self.handle_send_error_with(error, resolve_interface_index);
    }

    pub(super) fn handle_send_error_with<Resolve>(
        &mut self,
        error: &anyhow::Error,
        resolve_ifindex: Resolve,
    ) where
        Resolve: FnOnce(&str) -> Option<u32>,
    {
        if is_icmp_binding_invalidation_error(error) {
            self.invalidate_binding();
            return;
        }
        if !is_icmp_destination_unreachable_anyhow_error(error) {
            return;
        }
        let should_invalidate = match &self.binding {
            SocketBindingState::Bound {
                interface, ifindex, ..
            } => !matches!(
                resolve_ifindex(interface),
                Some(current) if current != 0 && Some(current) == *ifindex
            ),
            SocketBindingState::Unbound | SocketBindingState::Invalidated { .. } => false,
        };
        if should_invalidate {
            self.invalidate_binding();
        }
    }

    fn previous_interface(&self) -> Option<&str> {
        match &self.binding {
            SocketBindingState::Unbound => None,
            SocketBindingState::Bound { interface, .. }
            | SocketBindingState::Invalidated {
                previous_interface: interface,
            } => Some(interface.as_str()),
        }
    }

    /// Synchronizes the socket's physical interface binding only when the
    /// requested interface differs from the currently applied one, its
    /// `ifindex` changed on periodic recheck, or a send error invalidated the
    /// cached binding.
    pub(super) fn ensure_bound<Bind, Reopen>(
        &mut self,
        target: Option<&str>,
        apply_bind: Bind,
        reopen: Reopen,
    ) -> Result<()>
    where
        Bind: FnMut(&T, Option<&str>) -> Result<()>,
        Reopen: FnOnce() -> Result<T>,
    {
        self.ensure_bound_with(
            target,
            Instant::now(),
            resolve_interface_index,
            apply_bind,
            reopen,
        )
    }

    pub(super) fn ensure_bound_with<Resolve, Bind, Reopen>(
        &mut self,
        target: Option<&str>,
        now: Instant,
        mut resolve_ifindex: Resolve,
        mut apply_bind: Bind,
        reopen: Reopen,
    ) -> Result<()>
    where
        Resolve: FnMut(&str) -> Option<u32>,
        Bind: FnMut(&T, Option<&str>) -> Result<()>,
        Reopen: FnOnce() -> Result<T>,
    {
        let resolved_ifindex = match (&mut self.binding, target) {
            (SocketBindingState::Unbound, None) => return Ok(()),
            (
                SocketBindingState::Bound {
                    interface,
                    ifindex,
                    checked_at,
                },
                Some(target_name),
            ) if interface == target_name => {
                if now.saturating_duration_since(*checked_at) < ICMP_IFINDEX_RECHECK_INTERVAL {
                    return Ok(());
                }
                let current_ifindex = resolve_ifindex(target_name);
                if current_ifindex.is_some() && current_ifindex == *ifindex {
                    *checked_at = now;
                    return Ok(());
                }
                current_ifindex
            }
            (_, Some(target_name)) => resolve_ifindex(target_name),
            (_, None) => None,
        };

        let was_bound = !matches!(self.binding, SocketBindingState::Unbound);
        match apply_bind(&self.socket, target) {
            Ok(()) => {
                self.binding = match target {
                    Some(target_name) => SocketBindingState::Bound {
                        interface: target_name.to_owned(),
                        ifindex: resolved_ifindex,
                        checked_at: now,
                    },
                    None => SocketBindingState::Unbound,
                };
                Ok(())
            }
            Err(error) if was_bound && is_icmp_permission_anyhow_error(&error) => {
                let replacement = reopen().with_context(|| {
                    format!(
                        "recreate ICMP socket after interface binding permission error ({error:#})"
                    )
                })?;
                if let Some(target_name) = target {
                    apply_bind(&replacement, Some(target_name)).with_context(|| {
                        format!(
                            "bind recreated ICMP socket to physical interface `{target_name}` after permission error ({error:#})"
                        )
                    })?;
                }
                if !self.warned_rebind_eperm {
                    self.warned_rebind_eperm = true;
                    tracing::warn!(
                        previous_interface = ?self.previous_interface(),
                        target_interface = ?target,
                        error = %error,
                        "changing ICMP socket interface binding failed with EPERM; replaced with a fresh socket"
                    );
                }
                self.socket = replacement;
                self.binding = match target {
                    Some(target_name) => SocketBindingState::Bound {
                        interface: target_name.to_owned(),
                        ifindex: resolved_ifindex,
                        checked_at: now,
                    },
                    None => SocketBindingState::Unbound,
                };
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl BoundIcmpSocket<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>> {
    async fn send_echo(&self, destination: IpAddr, payload: &[u8]) -> Result<()> {
        send_icmp_echo(&self.socket, destination, payload).await
    }

    async fn receive_echo(&self, buffer: &mut [u8], ipv6: bool) -> Result<(IpAddr, Vec<u8>)> {
        receive_icmp_echo(&self.socket, buffer, ipv6).await
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) async fn run_icmp_forwarder_inner<S: CaptureSnapshot>(
    mut incoming: mpsc::Receiver<TunIcmpPacket>,
    outbound: mpsc::Sender<Vec<u8>>,
    state: Arc<ArcSwap<S>>,
    mtu: usize,
    ipv4_socket: Option<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>,
    ipv6_socket: Option<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>,
) -> Result<IcmpForwarderDrops> {
    let mut ipv4_socket = ipv4_socket.map(BoundIcmpSocket::new);
    let mut ipv6_socket = ipv6_socket.map(BoundIcmpSocket::new);
    let mut ipv4_buffer = vec![0u8; u16::MAX as usize];
    let mut ipv6_buffer = vec![0u8; u16::MAX as usize];
    let mut pending = HashMap::<(IpAddr, u16), PendingIcmpEcho>::new();
    let mut next_sequence = rand::random::<u16>();
    let mut drops = IcmpForwarderDrops::default();
    let families = match (ipv4_socket.is_some(), ipv6_socket.is_some()) {
        (true, true) => "IPv4+IPv6",
        (true, false) => "IPv4",
        (false, true) => "IPv6",
        (false, false) => "none",
    };
    tracing::info!(families, "TUN ICMP forwarding started");
    loop {
        tokio::select! {
            packet = incoming.recv() => {
                let Some(packet) = packet else { break };
                let snapshot = state.load();
                if !snapshot.general().icmp_forwarding {
                    drops.disabled += 1;
                    tracing::debug!(source = %packet.source(), destination = %packet.destination(), "dropping TUN ICMP packet because forwarding is disabled");
                    continue;
                }
                let supported = (matches!(packet, TunIcmpPacket::Ipv4 { .. })
                    && packet.message_type() == 8
                    && packet.message_code() == 0)
                    || (matches!(packet, TunIcmpPacket::Ipv6 { .. })
                        && packet.message_type() == 128
                        && packet.message_code() == 0);
                if !supported {
                    drops.unsupported += 1;
                    tracing::debug!(source = %packet.source(), destination = %packet.destination(), "dropping unsupported TUN ICMP message");
                    continue;
                }
                let Some(gateway) = snapshot.gateway() else {
                    drops.no_gateway += 1;
                    tracing::error!(
                        source = %packet.source(),
                        destination = %packet.destination(),
                        "TUN ICMP packet has no gateway policy"
                    );
                    continue;
                };
                if gateway
                    .authorize(
                        SocketAddr::new(packet.source(), 0),
                        SocketAddr::new(packet.destination(), 0),
                        "TUN",
                    )
                    .is_err()
                {
                    drops.unauthorized += 1;
                    continue;
                }
                let (bound_socket, domain, protocol, description) = match packet.destination() {
                    IpAddr::V4(_) => {
                        let Some(socket) = ipv4_socket.as_mut() else {
                            drops.no_ipv4_socket += 1;
                            tracing::debug!(destination = %packet.destination(), "dropping TUN ICMP packet because the IPv4 ping socket is unavailable");
                            continue;
                        };
                        (socket, libc::AF_INET, libc::IPPROTO_ICMP, "ICMP")
                    }
                    IpAddr::V6(_) => {
                        let Some(socket) = ipv6_socket.as_mut() else {
                            drops.no_ipv6_socket += 1;
                            tracing::debug!(destination = %packet.destination(), "dropping TUN ICMPv6 packet because the IPv6 ping socket is unavailable");
                            continue;
                        };
                        (socket, libc::AF_INET6, libc::IPPROTO_ICMPV6, "ICMPv6")
                    }
                };
                pending.retain(|_, echo| echo.created_at.elapsed() < IPV4_FRAGMENT_TIMEOUT);
                if pending.len() >= MAX_IPV4_FRAGMENT_DATAGRAMS
                    && let Some(key) = pending
                        .iter()
                        .min_by_key(|(_, echo)| echo.created_at)
                        .map(|(key, _)| *key)
                {
                    pending.remove(&key);
                }
                let (source, destination, mut payload) = packet.into_parts();
                let identifier = [payload[4], payload[5]];
                let sequence = [payload[6], payload[7]];
                let forwarded_sequence = next_sequence;
                next_sequence = next_sequence.wrapping_add(1);
                payload[6..8].copy_from_slice(&forwarded_sequence.to_be_bytes());
                payload[2..4].fill(0);
                if source.is_ipv4() {
                    let checksum = internet_checksum(&[&payload]);
                    payload[2..4].copy_from_slice(&checksum.to_be_bytes());
                }
                pending.insert(
                    (destination, forwarded_sequence),
                    PendingIcmpEcho {
                        client: source,
                        identifier,
                        sequence,
                        created_at: Instant::now(),
                    },
                );
                let interface = snapshot.engine().dial_options().interface;
                let target_interface = interface.as_ref().map(|binding| binding.name());
                if let Err(error) = bound_socket.ensure_bound(
                    target_interface,
                    |socket, name| bind_icmp_socket_name(socket, destination, name),
                    || open_icmp_socket(domain, protocol, description),
                ) {
                    pending.remove(&(destination, forwarded_sequence));
                    tracing::debug!(%destination, error = %error, "failed to bind TUN ICMP echo request to its physical path");
                    continue;
                }
                tracing::debug!(%source, %destination, sequence = forwarded_sequence, "forwarding TUN ICMP echo request");
                if let Err(error) = bound_socket.send_echo(destination, &payload).await {
                    bound_socket.handle_send_error(&error);
                    pending.remove(&(destination, forwarded_sequence));
                    tracing::debug!(%destination, error = %error, "failed to forward TUN ICMP echo request");
                }
            }
            reply = async {
                ipv4_socket
                    .as_ref()
                    .expect("enabled select branch has an IPv4 socket")
                    .receive_echo(&mut ipv4_buffer, false)
                    .await
            }, if ipv4_socket.is_some() => {
                match reply {
                    Ok((source, payload)) => {
                        if let Err(error) = emit_icmp_reply(source, payload, &mut pending, &outbound, mtu).await {
                            tracing::debug!(%source, error = %error, "dropping TUN ICMP echo response");
                        }
                    }
                    Err(error) if is_fatal_icmp_socket_error(&error) => {
                        return Err(error).context("receive ICMP echo response");
                    }
                    Err(error) => {
                        tracing::debug!(error = %error, "ignoring TUN ICMP receive error");
                        continue;
                    }
                }
            }
            reply = async {
                ipv6_socket
                    .as_ref()
                    .expect("enabled select branch has an IPv6 socket")
                    .receive_echo(&mut ipv6_buffer, true)
                    .await
            }, if ipv6_socket.is_some() => {
                match reply {
                    Ok((source, payload)) => {
                        if let Err(error) = emit_icmp_reply(source, payload, &mut pending, &outbound, mtu).await {
                            tracing::debug!(%source, error = %error, "dropping TUN ICMPv6 echo response");
                        }
                    }
                    Err(error) if is_fatal_icmp_socket_error(&error) => {
                        return Err(error).context("receive ICMPv6 echo response");
                    }
                    Err(error) => {
                        tracing::debug!(error = %error, "ignoring TUN ICMPv6 receive error");
                        continue;
                    }
                }
            }
        }
    }
    tracing::info!("TUN ICMP forwarding stopped");
    Ok(drops)
}

// Only the privileged macOS socket test binds without a destination route.
#[cfg(all(test, target_os = "macos"))]
pub(super) fn bind_icmp_socket(
    socket: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    destination: IpAddr,
    interface: Option<crate::runtime::outbound::InterfaceBinding>,
) -> Result<()> {
    bind_icmp_socket_name(
        socket,
        destination,
        interface.as_ref().map(|binding| binding.name()),
    )
}

#[cfg(target_os = "linux")]
pub(super) fn bind_icmp_socket_name(
    socket: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    _destination: IpAddr,
    interface: Option<&str>,
) -> Result<()> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;

    let Some(interface_name) = interface else {
        let result = unsafe {
            libc::setsockopt(
                socket.get_ref().as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                b"".as_ptr().cast(),
                0,
            )
        };
        return if result < 0 {
            Err(io::Error::last_os_error()).context("clear ICMP socket physical interface binding")
        } else {
            Ok(())
        };
    };
    let name = CString::new(interface_name).context("encode ICMP interface name")?;
    let bytes = name.as_bytes_with_nul();
    anyhow::ensure!(
        bytes.len() <= libc::IFNAMSIZ,
        "ICMP physical interface `{interface_name}` exceeds IFNAMSIZ",
    );
    let result = unsafe {
        libc::setsockopt(
            socket.get_ref().as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            bytes.as_ptr().cast(),
            bytes.len() as libc::socklen_t,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
            .with_context(|| format!("bind ICMP socket to physical interface `{interface_name}`"))
    } else {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
pub(super) fn bind_icmp_socket_name(
    socket: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    destination: IpAddr,
    interface: Option<&str>,
) -> Result<()> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;

    let index = match interface {
        Some(interface_name) => {
            let name = CString::new(interface_name).context("encode ICMP interface name")?;
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            anyhow::ensure!(
                index != 0,
                "ICMP physical interface `{interface_name}` does not exist",
            );
            index
        }
        None => 0,
    };
    let (level, option) = if destination.is_ipv4() {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    };
    let result = unsafe {
        libc::setsockopt(
            socket.get_ref().as_raw_fd(),
            level,
            option,
            (&raw const index).cast(),
            std::mem::size_of_val(&index) as libc::socklen_t,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error()).context("bind ICMP socket to physical interface")
    } else {
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) async fn send_icmp_echo(
    socket: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    destination: IpAddr,
    payload: &[u8],
) -> Result<()> {
    use std::os::fd::AsRawFd;

    loop {
        let sent = match destination {
            IpAddr::V4(destination) => {
                let mut address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                #[cfg(target_os = "macos")]
                {
                    address.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
                }
                address.sin_family = libc::AF_INET as libc::sa_family_t;
                address.sin_addr.s_addr = u32::from_ne_bytes(destination.octets());
                unsafe {
                    libc::sendto(
                        socket.get_ref().as_raw_fd(),
                        payload.as_ptr().cast(),
                        payload.len(),
                        0,
                        (&raw const address).cast(),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
            }
            IpAddr::V6(destination) => {
                let mut address: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                #[cfg(target_os = "macos")]
                {
                    address.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
                }
                address.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                address.sin6_addr.s6_addr = destination.octets();
                unsafe {
                    libc::sendto(
                        socket.get_ref().as_raw_fd(),
                        payload.as_ptr().cast(),
                        payload.len(),
                        0,
                        (&raw const address).cast(),
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                }
            }
        };
        if sent >= 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::WouldBlock {
            return Err(error).context("send ICMP echo request");
        }
        let mut ready = socket
            .writable()
            .await
            .context("wait for ICMP socket write")?;
        ready.clear_ready();
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) async fn receive_icmp_echo(
    socket: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    buffer: &mut [u8],
    ipv6: bool,
) -> Result<(IpAddr, Vec<u8>)> {
    use std::os::fd::AsRawFd;

    loop {
        let mut ready = socket
            .readable()
            .await
            .context("wait for ICMP socket read")?;
        let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut address_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let read = unsafe {
            libc::recvfrom(
                socket.get_ref().as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
                (&raw mut address).cast(),
                &raw mut address_len,
            )
        };
        if read >= 0 {
            let source = if ipv6 {
                if i32::from(address.ss_family) != libc::AF_INET6
                    || usize::try_from(address_len).unwrap_or_default()
                        < std::mem::size_of::<libc::sockaddr_in6>()
                {
                    bail!("ICMPv6 ping socket returned an invalid source address");
                }
                let address = unsafe {
                    (&raw const address)
                        .cast::<libc::sockaddr_in6>()
                        .read_unaligned()
                };
                IpAddr::V6(Ipv6Addr::from(address.sin6_addr.s6_addr))
            } else {
                if i32::from(address.ss_family) != libc::AF_INET
                    || usize::try_from(address_len).unwrap_or_default()
                        < std::mem::size_of::<libc::sockaddr_in>()
                {
                    bail!("ICMP ping socket returned an invalid source address");
                }
                let address = unsafe {
                    (&raw const address)
                        .cast::<libc::sockaddr_in>()
                        .read_unaligned()
                };
                IpAddr::V4(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()))
            };
            return Ok((
                source,
                normalize_icmp_socket_payload(&buffer[..read as usize], ipv6)?,
            ));
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            ready.clear_ready();
            continue;
        }
        return Err(error).context("receive ICMP echo response");
    }
}

pub(super) fn normalize_icmp_socket_payload(packet: &[u8], ipv6: bool) -> Result<Vec<u8>> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if !ipv6 => {
            ensure_packet_len(packet, 20, "ICMP socket IPv4 header")?;
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            ensure_packet_len(packet, header_len.max(20), "ICMP socket IPv4 header")?;
            #[cfg(target_os = "macos")]
            let total_len = header_len
                .checked_add(usize::from(u16::from_ne_bytes([packet[2], packet[3]])))
                .context("ICMP socket IPv4 packet length overflow")?;
            #[cfg(not(target_os = "macos"))]
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            anyhow::ensure!(
                total_len >= header_len && total_len <= packet.len() && packet[9] == 1,
                "ICMP socket returned an invalid IPv4 packet (header={header_len}, total={total_len}, received={}, protocol={})",
                packet.len(),
                packet[9]
            );
            Ok(packet[header_len..total_len].to_vec())
        }
        Some(6) if ipv6 => {
            ensure_packet_len(packet, 40, "ICMP socket IPv6 header")?;
            let total_len = 40usize
                .checked_add(usize::from(u16::from_be_bytes([packet[4], packet[5]])))
                .context("ICMP socket IPv6 packet length overflow")?;
            anyhow::ensure!(
                total_len <= packet.len(),
                "ICMP socket returned a truncated IPv6 packet"
            );
            let mut next_header = packet[6];
            let mut offset = 40usize;
            for _ in 0..8 {
                match next_header {
                    58 => return Ok(packet[offset..total_len].to_vec()),
                    0 | 43 | 60 => {
                        ensure_packet_len(
                            &packet[..total_len],
                            offset.saturating_add(2),
                            "ICMP socket IPv6 extension header",
                        )?;
                        let header_len = (usize::from(packet[offset + 1]) + 1) * 8;
                        ensure_packet_len(
                            &packet[..total_len],
                            offset.saturating_add(header_len),
                            "ICMP socket IPv6 extension header",
                        )?;
                        next_header = packet[offset];
                        offset += header_len;
                    }
                    44 => {
                        ensure_packet_len(
                            &packet[..total_len],
                            offset.saturating_add(8),
                            "ICMP socket IPv6 fragment header",
                        )?;
                        next_header = packet[offset];
                        offset += 8;
                    }
                    51 => {
                        ensure_packet_len(
                            &packet[..total_len],
                            offset.saturating_add(2),
                            "ICMP socket IPv6 authentication header",
                        )?;
                        let header_len = (usize::from(packet[offset + 1]) + 2) * 4;
                        ensure_packet_len(
                            &packet[..total_len],
                            offset.saturating_add(header_len),
                            "ICMP socket IPv6 authentication header",
                        )?;
                        next_header = packet[offset];
                        offset += header_len;
                    }
                    _ => bail!("ICMP socket IPv6 packet does not contain ICMPv6"),
                }
            }
            bail!("ICMP socket IPv6 extension chain is too deep")
        }
        _ => Ok(packet.to_vec()),
    }
}

pub(super) fn ensure_packet_len(packet: &[u8], minimum: usize, context: &str) -> Result<()> {
    anyhow::ensure!(packet.len() >= minimum, "{context} is truncated");
    Ok(())
}

pub(super) async fn emit_icmp_reply(
    source: IpAddr,
    mut payload: Vec<u8>,
    pending: &mut HashMap<(IpAddr, u16), PendingIcmpEcho>,
    outbound: &mpsc::Sender<Vec<u8>>,
    mtu: usize,
) -> Result<()> {
    if payload.len() < 8
        || payload[1] != 0
        || !matches!(
            (source, payload[0]),
            (IpAddr::V4(_), 0) | (IpAddr::V6(_), 129)
        )
    {
        return Ok(());
    }
    let forwarded_sequence = u16::from_be_bytes([payload[6], payload[7]]);
    let Some(echo) = pending.remove(&(source, forwarded_sequence)) else {
        tracing::debug!(%source, sequence = forwarded_sequence, "ignoring unmatched ICMP ping socket reply");
        return Ok(());
    };
    tracing::debug!(%source, client = %echo.client, sequence = forwarded_sequence, "returning TUN ICMP echo reply");
    payload[4..6].copy_from_slice(&echo.identifier);
    payload[6..8].copy_from_slice(&echo.sequence);
    send_icmp_echo_reply(source, echo.client, payload, outbound, mtu).await
}

/// Writes an echo reply whose identifier and sequence already match the
/// client's request.
pub(super) async fn send_icmp_echo_reply(
    source: IpAddr,
    client: IpAddr,
    mut payload: Vec<u8>,
    outbound: &mpsc::Sender<Vec<u8>>,
    mtu: usize,
) -> Result<()> {
    payload[2..4].fill(0);
    let packet = match (source, client) {
        (IpAddr::V4(source), IpAddr::V4(client)) => {
            let checksum = internet_checksum(&[&payload]);
            payload[2..4].copy_from_slice(&checksum.to_be_bytes());
            encode_ipv4_icmp_packet(source, client, &payload, mtu, rand::random())?
        }
        (IpAddr::V6(source), IpAddr::V6(client)) => {
            encode_ipv6_icmp_packet(source, client, &payload, mtu, rand::random())?
        }
        _ => return Ok(()),
    };
    for packet in packet {
        if outbound.send(packet).await.is_err() {
            break;
        }
    }
    Ok(())
}

pub(super) fn parse_ipv4_icmp_packet(
    packet: &[u8],
) -> std::result::Result<Option<TunIcmpPacket>, &'static str> {
    let Some(version_and_header_length) = packet.first().copied() else {
        return Err("empty IP packet");
    };
    if version_and_header_length >> 4 != 4 || packet.len() < 20 {
        return Ok(None);
    }
    if packet[9] != 1 {
        return Ok(None);
    }
    let header_len = usize::from(version_and_header_length & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if header_len < 20 || total_len < header_len + 8 || total_len > packet.len() {
        return Err("IPv4 ICMP packet length is invalid");
    }
    let payload = &packet[header_len..total_len];
    if internet_checksum(&[payload]) != 0 {
        return Err("IPv4 ICMP checksum is invalid");
    }
    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if source.is_unspecified()
        || source.is_multicast()
        || source == Ipv4Addr::BROADCAST
        || destination.is_unspecified()
        || destination.is_multicast()
        || destination == Ipv4Addr::BROADCAST
    {
        return Err("ICMP endpoints must be unicast IPv4 addresses");
    }
    Ok(Some(TunIcmpPacket::Ipv4 {
        source,
        destination,
        payload: payload.to_vec(),
    }))
}

pub(super) fn parse_ipv6_icmp_packet(
    packet: &[u8],
) -> std::result::Result<Option<TunIcmpPacket>, &'static str> {
    let Some(transport) = parse_ipv6_transport(packet)? else {
        return Ok(None);
    };
    if transport.next_header != 58 {
        return Ok(None);
    }
    if transport.total_len < transport.offset + 8 {
        return Err("IPv6 packet does not contain an ICMPv6 header");
    }
    if transport.source.is_unspecified()
        || transport.source.is_multicast()
        || transport.destination.is_unspecified()
        || transport.destination.is_multicast()
    {
        return Err("ICMPv6 endpoints must be unicast IPv6 addresses");
    }
    let payload = &packet[transport.offset..transport.total_len];
    let pseudo = ipv6_pseudo_header(transport.source, transport.destination, payload.len(), 58)
        .map_err(|_| "ICMPv6 message length exceeds the supported packet size")?;
    if internet_checksum(&[&pseudo, payload]) != 0 {
        return Err("ICMPv6 checksum is invalid");
    }
    Ok(Some(TunIcmpPacket::Ipv6 {
        source: transport.source,
        destination: transport.destination,
        payload: payload.to_vec(),
    }))
}

pub(super) fn encode_ipv4_icmp_packet(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    payload: &[u8],
    mtu: usize,
    ipv4_id: u16,
) -> Result<TunPackets> {
    if payload.len() < 8 || internet_checksum(&[payload]) != 0 {
        bail!("cannot encode a malformed ICMP message");
    }
    let total_len = 20usize
        .checked_add(payload.len())
        .context("ICMP reply length overflow")?;
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(
        &u16::try_from(total_len)
            .context("ICMP reply exceeds IPv4 length")?
            .to_be_bytes(),
    );
    packet[4..6].copy_from_slice(&ipv4_id.to_be_bytes());
    packet[6..8].copy_from_slice(&if total_len > mtu { 0 } else { 0x4000u16 }.to_be_bytes());
    packet[8] = 64;
    packet[9] = 1;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    packet[20..].copy_from_slice(payload);
    let checksum = internet_checksum(&[&packet[..20]]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    if total_len <= mtu {
        Ok(smallvec![packet])
    } else {
        fragment_ipv4_packet(&packet, mtu)
    }
}

pub(super) fn encode_ipv6_icmp_packet(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    payload: &[u8],
    mtu: usize,
    fragment_id: u32,
) -> Result<TunPackets> {
    if payload.len() < 8 {
        bail!("cannot encode a malformed ICMPv6 message");
    }
    let total_len = 40usize
        .checked_add(payload.len())
        .context("ICMPv6 reply length overflow")?;
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(
        &u16::try_from(payload.len())
            .context("ICMPv6 reply exceeds IPv6 payload length")?
            .to_be_bytes(),
    );
    packet[6] = 58;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());
    packet[40..].copy_from_slice(payload);
    packet[42..44].fill(0);
    let pseudo = ipv6_pseudo_header(source, destination, payload.len(), 58)?;
    let checksum = internet_checksum(&[&pseudo, &packet[40..]]);
    packet[42..44].copy_from_slice(&checksum.to_be_bytes());
    fragment_ipv6_packet_to_mtu(packet, mtu, fragment_id)
}
