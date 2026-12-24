//! Bounded, runtime-owned L3 paths from tunnel peers to host services.

use crate::runtime::network::tun_packet::TunPacketSink;
use crate::runtime::outbound::wireguard::PassthroughPorts;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(test)]
mod tests;

const MAX_FLOWS: usize = 1024;
const TCP_IDLE: Duration = Duration::from_secs(30 * 60);
/// Host-started UDP flows have no session timeout to inherit.
const ORIGINATED_UDP_IDLE: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct FlowKey {
    protocol: u8,
    source: SocketAddr,
    destination: SocketAddr,
}

#[derive(Clone, Copy, Debug)]
struct Header {
    key: FlowKey,
    offset: usize,
    len: usize,
}

/// A captured packet together with its already-parsed flow header.
#[derive(Clone, Copy)]
struct PacketRef<'a> {
    bytes: &'a [u8],
    header: Header,
}

fn header(packet: &[u8]) -> Option<Header> {
    parse_header(packet, true)
}

fn parse_header(packet: &[u8], verify: bool) -> Option<Header> {
    let (source, destination, protocol, offset, len) = match packet.first()? >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            if ip.more_frags() || ip.frag_offset() != 0 || (verify && !ip.verify_checksum()) {
                return None;
            }
            (
                IpAddr::from(ip.src_addr()),
                IpAddr::from(ip.dst_addr()),
                ip.next_header(),
                usize::from(ip.header_len()),
                usize::from(ip.total_len()),
            )
        }
        6 => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            let len = 40 + usize::from(ip.payload_len());
            let (protocol, offset, fragmented) =
                super::ip_rewrite::ipv6_transport(packet).ok()??;
            if fragmented {
                return None;
            }
            (
                IpAddr::from(ip.src_addr()),
                IpAddr::from(ip.dst_addr()),
                protocol,
                offset,
                len,
            )
        }
        _ => return None,
    };
    let payload = packet.get(offset..len)?;
    let (source_port, destination_port) = match protocol {
        IpProtocol::Tcp => {
            let tcp = TcpPacket::new_checked(payload).ok()?;
            if verify && !tcp.verify_checksum(&source.into(), &destination.into()) {
                return None;
            }
            (tcp.src_port(), tcp.dst_port())
        }
        IpProtocol::Udp => {
            let udp = UdpPacket::new_checked(payload).ok()?;
            if verify
                && !(source.is_ipv4() && udp.checksum() == 0)
                && !udp.verify_checksum(&source.into(), &destination.into())
            {
                return None;
            }
            (udp.src_port(), udp.dst_port())
        }
        _ => return None,
    };
    Some(Header {
        key: FlowKey {
            protocol: protocol.into(),
            source: SocketAddr::new(source, source_port),
            destination: SocketAddr::new(destination, destination_port),
        },
        offset,
        len,
    })
}

fn candidate(packet: &[u8], local: &[IpAddr], ports: &PassthroughPorts) -> Option<Header> {
    let header = header(packet)?;
    (usable_address(header.key.source.ip())
        && local.contains(&header.key.destination.ip())
        && ports.contains(header.key.protocol, header.key.destination.port()))
    .then_some(header)
}

fn usable_address(ip: IpAddr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
}

#[cfg(target_os = "macos")]
pub(crate) fn is_candidate(packet: &[u8], local: &[IpAddr], ports: &PassthroughPorts) -> bool {
    candidate(packet, local, ports).is_some()
}

fn rewrite(packet: &mut [u8], header: Header, source: IpAddr, destination: IpAddr) -> Option<()> {
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let mut ip = Ipv4Packet::new_unchecked(&mut *packet);
            ip.set_src_addr(source);
            ip.set_dst_addr(destination);
            ip.fill_checksum();
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let mut ip = Ipv6Packet::new_unchecked(&mut *packet);
            ip.set_src_addr(source);
            ip.set_dst_addr(destination);
        }
        _ => return None,
    }
    let source = IpAddress::from(source);
    let destination = IpAddress::from(destination);
    let payload = &mut packet[header.offset..header.len];
    match header.key.protocol {
        6 => TcpPacket::new_unchecked(payload).fill_checksum(&source, &destination),
        17 => UdpPacket::new_unchecked(payload).fill_checksum(&source, &destination),
        _ => return None,
    }
    Some(())
}

#[derive(Clone, Debug)]
struct ActiveTun {
    interface: String,
    sink: TunPacketSink,
    generation: u64,
}

#[derive(Clone, Debug)]
struct Flow {
    host: Option<SocketAddr>,
    replies: TunPacketSink,
    /// The session's passthrough ports, which bound the flows the host may start.
    ports: PassthroughPorts,
    seen: Instant,
    idle: Duration,
}

/// How the host reaches a peer that already has a passthrough flow to it.
#[derive(Clone, Debug)]
struct Origin {
    /// The tunnel address the peer uses for this node.
    local: IpAddr,
    replies: TunPacketSink,
    ports: PassthroughPorts,
    flows: usize,
}

#[derive(Debug, Default)]
struct State {
    generation: u64,
    active: Option<ActiveTun>,
    flows: HashMap<FlowKey, Flow>,
    reverse: HashMap<FlowKey, FlowKey>,
    /// Keyed by host and peer address; holds one count per flow between them.
    origins: HashMap<(IpAddr, IpAddr), Origin>,
    epoch: u64,
    #[cfg(target_os = "macos")]
    context: Option<Arc<macos::Snapshot>>,
    #[cfg(target_os = "macos")]
    physical: Option<crate::runtime::outbound::InterfaceBinding>,
    #[cfg(target_os = "macos")]
    refresh_requested: bool,
    #[cfg(target_os = "macos")]
    worker_running: bool,
}

impl State {
    fn remove(&mut self, key: &FlowKey) {
        if let Some(flow) = self.flows.remove(key)
            && let Some(host) = flow.host
        {
            self.reverse.remove(&FlowKey {
                protocol: key.protocol,
                source: host,
                destination: key.source,
            });
            let pair = (host.ip(), key.source.ip());
            if let Some(origin) = self.origins.get_mut(&pair) {
                origin.flows = origin.flows.saturating_sub(1);
                if origin.flows == 0 {
                    self.origins.remove(&pair);
                }
            }
        }
    }

    fn insert(&mut self, key: FlowKey, flow: Flow) {
        if let Some(host) = flow.host {
            self.reverse.insert(
                FlowKey {
                    protocol: key.protocol,
                    source: host,
                    destination: key.source,
                },
                key,
            );
            self.origins
                .entry((host.ip(), key.source.ip()))
                .or_insert_with(|| Origin {
                    local: key.destination.ip(),
                    replies: flow.replies.clone(),
                    ports: flow.ports.clone(),
                    flows: 0,
                })
                .flows += 1;
        }
        self.flows.insert(key, flow);
    }

    fn clear(&mut self) {
        self.flows.clear();
        self.reverse.clear();
        self.origins.clear();
    }
    fn expire(&mut self, now: Instant) {
        let old = self
            .flows
            .iter()
            .filter(|(_, flow)| now.saturating_duration_since(flow.seen) >= flow.idle)
            .map(|(key, _)| *key)
            .collect::<Vec<_>>();
        for key in old {
            self.remove(&key);
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct HostPassthrough {
    state: Mutex<State>,
    has_replies: AtomicBool,
    #[cfg(target_os = "macos")]
    refresh: Arc<tokio::sync::Notify>,
}

pub(crate) struct Registration {
    owner: Weak<HostPassthrough>,
    generation: u64,
}
impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade() {
            let mut state = owner
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if state
                .active
                .as_ref()
                .is_some_and(|active| active.generation == self.generation)
            {
                state.active = None;
                state.clear();
                owner.has_replies.store(false, Ordering::Release);
                #[cfg(target_os = "macos")]
                {
                    state.context = None;
                    owner.refresh.notify_one();
                }
            }
        }
    }
}

impl HostPassthrough {
    #[cfg(target_os = "macos")]
    pub(crate) fn for_metrics(metrics: &crate::runtime::stats::RuntimeMetrics) -> Arc<Self> {
        metrics.peer_host_or_init(|| Arc::new(Self::default()))
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn set_physical(
        &self,
        physical: Option<crate::runtime::outbound::InterfaceBinding>,
    ) {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .physical = physical;
        self.invalidate();
    }
    pub(crate) fn invalidate(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.epoch = state.epoch.saturating_add(1);
        #[cfg(target_os = "macos")]
        {
            state.context = None;
            state.refresh_requested = true;
            self.refresh.notify_one();
        }
    }

    #[cfg(target_os = "macos")]
    fn start_context_worker(self: &Arc<Self>) {
        self.start_context_worker_with(macos::Snapshot::capture);
    }

    #[cfg(target_os = "macos")]
    fn start_context_worker_with(
        self: &Arc<Self>,
        capture: impl Fn(Option<crate::runtime::outbound::InterfaceBinding>) -> Option<macos::Snapshot>
        + Send
        + Sync
        + 'static,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.worker_running {
            return;
        }
        state.worker_running = true;
        drop(state);
        let owner = Arc::downgrade(self);
        let refresh = Arc::clone(&self.refresh);
        let capture = Arc::new(capture);
        tokio::spawn(async move {
            loop {
                let Some(bridge) = owner.upgrade() else {
                    break;
                };
                let work = {
                    let mut state = bridge
                        .state
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    let Some(generation) = state.active.as_ref().map(|active| active.generation)
                    else {
                        state.worker_running = false;
                        break;
                    };
                    if !state.refresh_requested {
                        None
                    } else {
                        state.refresh_requested = false;
                        Some((generation, state.epoch, state.physical))
                    }
                };
                drop(bridge);
                let Some((generation, epoch, physical)) = work else {
                    refresh.notified().await;
                    continue;
                };
                // OS reads stay on the blocking pool, never on either packet driver.
                let capture = Arc::clone(&capture);
                let context = tokio::task::spawn_blocking(move || capture(physical))
                    .await
                    .ok()
                    .flatten();
                let Some(bridge) = owner.upgrade() else {
                    break;
                };
                {
                    let mut state = bridge
                        .state
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    if state.epoch == epoch
                        && state
                            .active
                            .as_ref()
                            .is_some_and(|active| active.generation == generation)
                    {
                        if let Some(context) = context.as_ref() {
                            Self::retain_valid_flows(&mut state, |peer, host, tun| {
                                context.retains(peer, host, tun)
                            });
                            bridge
                                .has_replies
                                .store(!state.reverse.is_empty(), Ordering::Release);
                        }
                        state.context = context.map(Arc::new);
                    }
                }
                drop(bridge);
            }
        });
    }

    fn retain_valid_flows(state: &mut State, valid: impl Fn(IpAddr, IpAddr, &str) -> bool) {
        let Some(active) = &state.active else {
            return;
        };
        let invalid = state
            .flows
            .iter()
            .filter_map(|(key, flow)| {
                flow.host
                    .filter(|host| !valid(key.source.ip(), host.ip(), &active.interface))
                    .map(|_| *key)
            })
            .collect::<Vec<_>>();
        for key in invalid {
            state.remove(&key);
        }
    }

    /// Forwards like [`Self::forward`] with a fixed host instead of the
    /// captured routing context.
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn forward_with_host_for_test(
        &self,
        packet: &[u8],
        local: &[IpAddr],
        replies: &TunPacketSink,
        host: Option<IpAddr>,
    ) -> bool {
        self.forward_with(
            packet,
            local,
            &PassthroughPorts::default(),
            replies,
            Duration::from_secs(60),
            |_, _| Some(host),
        )
    }
    pub(crate) fn register(
        self: &Arc<Self>,
        interface: String,
        sink: TunPacketSink,
    ) -> Registration {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.generation = state.generation.saturating_add(1);
        let generation = state.generation;
        state.clear();
        self.has_replies.store(false, Ordering::Release);
        #[cfg(target_os = "macos")]
        {
            state.context = None;
            state.refresh_requested = true;
            self.refresh.notify_one();
        }
        state.active = Some(ActiveTun {
            interface,
            sink,
            generation,
        });
        drop(state);
        #[cfg(target_os = "macos")]
        if !cfg!(test) {
            self.start_context_worker();
        }
        Registration {
            owner: Arc::downgrade(self),
            generation,
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn forward(
        &self,
        packet: &[u8],
        local: &[IpAddr],
        ports: &PassthroughPorts,
        replies: &TunPacketSink,
        udp_idle: Duration,
    ) -> bool {
        self.forward_with(packet, local, ports, replies, udp_idle, |header, active| {
            let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            state
                .context
                .as_ref()
                .map(|context| context.host_address(header.key.source.ip(), &active.interface))
        })
    }

    /// `lookup` yields `None` while no routing context is known, otherwise
    /// the host address, if any, that reaches the packet's peer.
    #[cfg(target_os = "macos")]
    fn forward_with(
        &self,
        packet: &[u8],
        local: &[IpAddr],
        ports: &PassthroughPorts,
        replies: &TunPacketSink,
        udp_idle: Duration,
        lookup: impl FnOnce(&Header, &ActiveTun) -> Option<Option<IpAddr>>,
    ) -> bool {
        let Some(header) = candidate(packet, local, ports) else {
            return false;
        };
        let now = Instant::now();
        let Some(active) = self.active() else {
            return false;
        };
        self.forward_decide(
            PacketRef {
                bytes: packet,
                header,
            },
            &active,
            ports,
            || lookup(&header, &active),
            replies,
            now,
            udp_idle,
        )
    }

    fn active(&self) -> Option<ActiveTun> {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .active
            .clone()
    }

    #[cfg(test)]
    fn forward_ready(
        &self,
        packet: PacketRef<'_>,
        active: &ActiveTun,
        host: Option<IpAddr>,
        replies: &TunPacketSink,
        now: Instant,
        udp_idle: Duration,
    ) -> bool {
        let ports = PassthroughPorts::default();
        self.forward_decide(
            packet,
            active,
            &ports,
            || Some(host),
            replies,
            now,
            udp_idle,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn forward_decide(
        &self,
        packet: PacketRef<'_>,
        active: &ActiveTun,
        ports: &PassthroughPorts,
        lookup: impl FnOnce() -> Option<Option<IpAddr>>,
        replies: &TunPacketSink,
        now: Instant,
        udp_idle: Duration,
    ) -> bool {
        let PacketRef {
            bytes: packet,
            header,
        } = packet;
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state
            .active
            .as_ref()
            .is_none_or(|current| current.generation != active.generation)
        {
            return false;
        }
        if let Some(flow) = state.flows.get_mut(&header.key)
            && now.saturating_duration_since(flow.seen) < flow.idle
        {
            if !flow.replies.same_channel(replies) {
                return false;
            }
            flow.seen = now;
            let Some(host) = flow.host else {
                return false;
            };
            let mut translated = packet[..header.len].to_vec();
            rewrite(&mut translated, header, header.key.source.ip(), host.ip());
            deliver(translated, packet, &active.sink, replies);
            return true;
        }
        if header.key.protocol == 6 {
            let tcp = TcpPacket::new_unchecked(&packet[header.offset..header.len]);
            if !tcp.syn() || tcp.ack() {
                return false;
            }
        }
        // Established traffic must not scan the whole table per packet.
        if state
            .flows
            .get(&header.key)
            .is_none_or(|flow| now.saturating_duration_since(flow.seen) >= flow.idle)
        {
            state.expire(now);
        }
        if let Some(flow) = state.flows.get(&header.key)
            && !flow.replies.same_channel(replies)
        {
            return false;
        }
        if state.flows.len() >= MAX_FLOWS && !state.flows.contains_key(&header.key) {
            return false;
        }
        let epoch = state.epoch;
        drop(state);
        let Some(host) = lookup() else {
            return false;
        };
        let host = host
            .filter(|host| host.is_ipv4() == header.key.source.is_ipv4() && usable_address(*host))
            .map(|host| SocketAddr::new(host, header.key.destination.port()));
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.epoch != epoch
            || state
                .active
                .as_ref()
                .is_none_or(|current| current.generation != active.generation)
        {
            return false;
        }
        // A concurrent session must not replace the first decision or exceed the bound.
        if state.flows.contains_key(&header.key) || state.flows.len() >= MAX_FLOWS {
            return false;
        }
        let reverse = host.map(|host| FlowKey {
            protocol: header.key.protocol,
            source: host,
            destination: header.key.source,
        });
        let host = if reverse.is_some_and(|reverse| state.reverse.contains_key(&reverse)) {
            None
        } else {
            host
        };
        state.remove(&header.key);
        state.insert(
            header.key,
            Flow {
                host,
                replies: replies.clone(),
                ports: ports.clone(),
                seen: now,
                idle: if header.key.protocol == 6 {
                    TCP_IDLE
                } else {
                    udp_idle
                },
            },
        );
        self.has_replies
            .store(!state.reverse.is_empty(), Ordering::Release);
        let Some(host) = host else {
            return false;
        };
        let mut translated = packet[..header.len].to_vec();
        if rewrite(&mut translated, header, header.key.source.ip(), host.ip()).is_none() {
            return true;
        }
        deliver(translated, packet, &active.sink, replies);
        true
    }

    pub(crate) fn reply(&self, packet: &[u8], now: Instant) -> bool {
        self.reply_with(packet, now, || parse_header(packet, false))
    }

    fn reply_with(
        &self,
        packet: &[u8],
        now: Instant,
        parse: impl FnOnce() -> Option<Header>,
    ) -> bool {
        if !self.has_replies.load(Ordering::Acquire) {
            return false;
        }
        let Some(header) = parse() else {
            return false;
        };
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let Some(key) = state.reverse.get(&header.key).copied() else {
            return self.originate(&mut state, packet, header, now);
        };
        let Some(flow) = state.flows.get_mut(&key) else {
            return false;
        };
        if now.saturating_duration_since(flow.seen) >= flow.idle {
            state.remove(&key);
            self.has_replies
                .store(!state.reverse.is_empty(), Ordering::Release);
            return false;
        }
        if self::header(packet).is_none() {
            return false;
        }
        flow.seen = now;
        let replies = flow.replies.clone();
        let Some(active) = state.active.clone() else {
            return false;
        };
        let mut translated = packet[..header.len].to_vec();
        if rewrite(
            &mut translated,
            header,
            key.destination.ip(),
            key.source.ip(),
        )
        .is_none()
        {
            return true;
        }
        deliver(translated, packet, &replies, &active.sink);
        true
    }

    /// Starts a flow for a packet the host sends from a passthrough port to a
    /// peer that already reaches it through a passthrough flow, so the peer
    /// sees it come from this node's tunnel address.
    fn originate(&self, state: &mut State, packet: &[u8], header: Header, now: Instant) -> bool {
        let key = header.key;
        let Some(origin) = state.origins.get(&(key.source.ip(), key.destination.ip())) else {
            return false;
        };
        if !origin.ports.contains(key.protocol, key.source.port()) || self::header(packet).is_none()
        {
            return false;
        }
        if key.protocol == 6 {
            let tcp = TcpPacket::new_unchecked(&packet[header.offset..header.len]);
            if !tcp.syn() || tcp.ack() {
                return false;
            }
        }
        let (local, replies, ports) = (origin.local, origin.replies.clone(), origin.ports.clone());
        let Some(active) = state.active.clone() else {
            return false;
        };
        let flow = FlowKey {
            protocol: key.protocol,
            source: key.destination,
            destination: SocketAddr::new(local, key.source.port()),
        };
        if state.flows.contains_key(&flow) {
            // A pinned decision not to pass this flow through stands.
            return false;
        }
        if state.flows.len() >= MAX_FLOWS {
            state.expire(now);
            if state.flows.len() >= MAX_FLOWS {
                return false;
            }
        }
        state.insert(
            flow,
            Flow {
                host: Some(key.source),
                replies: replies.clone(),
                ports,
                seen: now,
                idle: if key.protocol == 6 {
                    TCP_IDLE
                } else {
                    ORIGINATED_UDP_IDLE
                },
            },
        );
        self.has_replies
            .store(!state.reverse.is_empty(), Ordering::Release);
        let mut translated = packet[..header.len].to_vec();
        if rewrite(&mut translated, header, local, key.destination.ip()).is_none() {
            return true;
        }
        deliver(translated, packet, &replies, &active.sink);
        true
    }
}

/// A consumed packet is never relayed a second time on queue pressure.
fn deliver(packet: Vec<u8>, original: &[u8], target: &TunPacketSink, errors: &TunPacketSink) {
    if packet.len() <= target.mtu() {
        if !target.try_send_packet(packet) {
            tracing::debug!("host peer packet queue is full or stopped");
        }
    } else if packet[0] >> 4 == 4 && !Ipv4Packet::new_unchecked(&packet).dont_frag() {
        if let Ok(fragments) =
            crate::runtime::network::tun_packet::fragment_ipv4_packet(&packet, target.mtu())
        {
            for fragment in fragments {
                target.try_send_packet(fragment);
            }
        }
    } else if let Some(error) = super::ip_rewrite::mtu_error(original, target.mtu(), errors.mtu()) {
        errors.try_send_packet(error);
    }
}
