//! Bounded, runtime-owned L3 paths from tunnel peers to host services.

use super::tun_tcp::TunPacketSink;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(test)]
mod tests;

const MAX_FLOWS: usize = 1024;
const TCP_IDLE: Duration = Duration::from_secs(30 * 60);
const ROUTE_CHECK_INTERVAL: Duration = Duration::from_secs(1);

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

fn header(packet: &[u8]) -> Option<Header> {
    let (source, destination, protocol, offset, len) = match packet.first()? >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            if ip.more_frags() || ip.frag_offset() != 0 || !ip.verify_checksum() {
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
            if !tcp.verify_checksum(&source.into(), &destination.into()) {
                return None;
            }
            (tcp.src_port(), tcp.dst_port())
        }
        IpProtocol::Udp => {
            let udp = UdpPacket::new_checked(payload).ok()?;
            if !(source.is_ipv4() && udp.checksum() == 0)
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

fn candidate(packet: &[u8], local: &[IpAddr]) -> Option<Header> {
    let header = header(packet)?;
    let port = header.key.destination.port();
    (usable_address(header.key.source.ip())
        && local.contains(&header.key.destination.ip())
        && match header.key.protocol {
            6 => port == 5900,
            17 => (5900..=5909).contains(&port),
            _ => false,
        })
    .then_some(header)
}

fn usable_address(ip: IpAddr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
}

#[cfg(target_os = "macos")]
pub(crate) fn is_candidate(packet: &[u8], local: &[IpAddr]) -> bool {
    candidate(packet, local).is_some()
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
    host: SocketAddr,
    replies: TunPacketSink,
    seen: Instant,
    verified: Instant,
    idle: Duration,
}

#[derive(Debug, Default)]
struct State {
    generation: u64,
    active: Option<ActiveTun>,
    flows: HashMap<FlowKey, Flow>,
    reverse: HashMap<FlowKey, FlowKey>,
}

impl State {
    fn remove(&mut self, key: &FlowKey) {
        if let Some(flow) = self.flows.remove(key) {
            self.reverse.remove(&FlowKey {
                protocol: key.protocol,
                source: flow.host,
                destination: key.source,
            });
        }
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
                state.flows.clear();
                state.reverse.clear();
            }
        }
    }
}

impl HostPassthrough {
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn forward_with_host_for_test(
        &self,
        packet: &[u8],
        local: &[IpAddr],
        replies: &TunPacketSink,
        host: Option<IpAddr>,
    ) -> bool {
        match (candidate(packet, local), self.active()) {
            (Some(header), Some(active)) => self.forward_ready(
                packet,
                header,
                &active,
                host,
                replies,
                Instant::now(),
                Duration::from_secs(60),
            ),
            _ => false,
        }
    }
    pub(crate) fn register(
        self: &Arc<Self>,
        interface: String,
        sink: TunPacketSink,
    ) -> Registration {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.generation = state.generation.saturating_add(1);
        let generation = state.generation;
        state.flows.clear();
        state.reverse.clear();
        state.active = Some(ActiveTun {
            interface,
            sink,
            generation,
        });
        Registration {
            owner: Arc::downgrade(self),
            generation,
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) async fn forward(
        &self,
        packet: &[u8],
        local: &[IpAddr],
        replies: &TunPacketSink,
        udp_idle: Duration,
    ) -> bool {
        let Some(header) = candidate(packet, local) else {
            return false;
        };
        let now = Instant::now();
        let Some(active) = self.active() else {
            return false;
        };
        let host = match self.cached_host(header.key, replies, now) {
            Some(host) => Some(host),
            None => macos::host_address(header.key.source.ip(), &active.interface).await,
        };
        self.forward_ready(packet, header, &active, host, replies, now, udp_idle)
    }

    fn active(&self) -> Option<ActiveTun> {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .active
            .clone()
    }

    fn cached_host(&self, key: FlowKey, replies: &TunPacketSink, now: Instant) -> Option<IpAddr> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let flow = state.flows.get(&key)?;
        (flow.replies.same_channel(replies)
            && now.saturating_duration_since(flow.seen) < flow.idle
            && now.saturating_duration_since(flow.verified) < ROUTE_CHECK_INTERVAL)
            .then_some(flow.host.ip())
    }

    #[allow(clippy::too_many_arguments)]
    fn forward_ready(
        &self,
        packet: &[u8],
        header: Header,
        active: &ActiveTun,
        host: Option<IpAddr>,
        replies: &TunPacketSink,
        now: Instant,
        udp_idle: Duration,
    ) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state
            .active
            .as_ref()
            .is_none_or(|current| current.generation != active.generation)
        {
            return false;
        }
        let Some(host) = host
            .filter(|host| host.is_ipv4() == header.key.source.is_ipv4() && usable_address(*host))
        else {
            state.remove(&header.key);
            return false;
        };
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
        let host = SocketAddr::new(host, header.key.destination.port());
        let reverse = FlowKey {
            protocol: header.key.protocol,
            source: host,
            destination: header.key.source,
        };
        if state
            .reverse
            .get(&reverse)
            .is_some_and(|key| *key != header.key)
        {
            return false;
        }
        let verified = state
            .flows
            .get(&header.key)
            .filter(|flow| now.saturating_duration_since(flow.verified) < ROUTE_CHECK_INTERVAL)
            .map_or(now, |flow| flow.verified);
        state.remove(&header.key);
        state.reverse.insert(reverse, header.key);
        state.flows.insert(
            header.key,
            Flow {
                host,
                replies: replies.clone(),
                seen: now,
                verified,
                idle: if header.key.protocol == 6 {
                    TCP_IDLE
                } else {
                    udp_idle
                },
            },
        );
        let mut translated = packet[..header.len].to_vec();
        if rewrite(&mut translated, header, header.key.source.ip(), host.ip()).is_none() {
            return true;
        }
        deliver(translated, packet, &active.sink, replies);
        true
    }

    pub(crate) fn reply(&self, packet: &[u8], now: Instant) -> bool {
        let Some(header) = header(packet) else {
            return false;
        };
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let Some(key) = state.reverse.get(&header.key).copied() else {
            return false;
        };
        let Some(flow) = state.flows.get_mut(&key) else {
            return false;
        };
        if now.saturating_duration_since(flow.seen) >= flow.idle {
            state.remove(&key);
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
}

/// A consumed packet is never relayed a second time on queue pressure.
fn deliver(packet: Vec<u8>, original: &[u8], target: &TunPacketSink, errors: &TunPacketSink) {
    if packet.len() <= target.mtu() {
        if !target.try_send_packet(packet) {
            tracing::debug!("host peer packet queue is full or stopped");
        }
    } else if packet[0] >> 4 == 4 && !Ipv4Packet::new_unchecked(&packet).dont_frag() {
        if let Ok(fragments) = super::tun_tcp::fragment_ipv4_packet(&packet, target.mtu()) {
            for fragment in fragments {
                target.try_send_packet(fragment);
            }
        }
    } else if let Some(error) = super::ip_rewrite::mtu_error(original, target.mtu(), errors.mtu()) {
        errors.try_send_packet(error);
    }
}
