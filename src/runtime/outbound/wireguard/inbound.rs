//! Connections that WireGuard peers open through this node.
//!
//! The session netstack only carries the policy's own outgoing sockets. When
//! peer access is enabled, the driver hands every other decrypted packet to
//! this module: TCP goes to a second, any-address netstack whose accepted
//! streams keep the address the peer dialed, and UDP is parsed into datagrams.
//! A runtime handler attached to the policy engine routes both, and its UDP
//! replies come back here to be encrypted for the peer.

use super::{
    BudgetedWireGuardTcpStream, NETSTACK_INGRESS_BYTES, NETSTACK_MTU, NETWORK_PACKET_QUEUE,
    WireGuardConfig, WireGuardTcpBufferBudget,
};
use crate::runtime::network::tun_packet::{TunPacketSink, TunUdpDatagram, parse_udp_packet};
use anyhow::{Context, Result};
use bytes::Bytes;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
// Flow ages are read from the driver's runtime clock.
use tokio::time::Instant;
use ts_netstack_smoltcp::netcore::smoltcp::phy::Medium;
use ts_netstack_smoltcp::netcore::{Channel, HasChannel, NetstackControl};
use ts_netstack_smoltcp::netsock::TcpListener;
use ts_netstack_smoltcp::{
    CreateSocket, Netstack, WakingPipe, WakingPipeDev, WakingPipeReceiver, WakingPipeSender,
};

pub(super) const NETSTACK_INBOUND_TCP_LISTEN_BACKLOG: usize = 16;
const TCP_PROTOCOL: u8 = 6;
const UDP_PROTOCOL: u8 = 17;
const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;
const PEER_CONNECTION_QUEUE: usize = 64;
pub(super) const MAX_FORWARD_LISTENERS: usize = 64;
const MAX_TRACKED_FLOWS: usize = 1024;
const TRACKED_FLOW_IDLE: Duration = Duration::from_secs(30 * 60);

/// A TCP connection a peer opened through this node.
pub(crate) struct PeerTcpConnection {
    pub(crate) stream: BudgetedWireGuardTcpStream,
    pub(crate) source: SocketAddr,
    /// The address the peer dialed, which may be this node's tunnel address.
    pub(crate) destination: SocketAddr,
}

/// Inbound traffic of one WireGuard session.
pub(crate) struct PeerInboundIo {
    pub(crate) tcp: mpsc::Receiver<PeerTcpConnection>,
    pub(crate) udp: mpsc::Receiver<TunUdpDatagram>,
    /// Writes UDP replies, addressed with the original flow, to the peer.
    pub(crate) replies: TunPacketSink,
    /// The tunnel addresses of this node.
    pub(crate) local_addresses: Vec<IpAddr>,
}

/// Routes the traffic WireGuard peers send through this node.
pub(crate) trait PeerInboundHandler: Send + Sync {
    fn attach(&self, io: PeerInboundIo);
    #[cfg(target_os = "macos")]
    fn forward_host_packet(
        &self,
        _packet: &[u8],
        _local: &[IpAddr],
        _ports: &super::PassthroughPorts,
        _replies: &TunPacketSink,
    ) -> bool {
        false
    }
}

/// The handler a session attaches its inbound traffic to once it is set.
pub(crate) type PeerInboundSlot = watch::Receiver<Option<Arc<dyn PeerInboundHandler>>>;

/// Routes decrypted peer packets for the session driver.
pub(super) struct PeerInbound {
    local: Vec<IpAddr>,
    forward: mpsc::Sender<ForwardPacket>,
    udp: mpsc::Sender<TunUdpDatagram>,
    flows: TrackedFlows,
    /// The session's handler slot, reply sink and passthrough ports.
    #[cfg(target_os = "macos")]
    host: (PeerInboundSlot, TunPacketSink, super::PassthroughPorts),
}

/// Packets that peer access sends back to peers.
pub(super) struct PeerInboundEgress {
    /// Output of the forwarding netstack.
    packets: WakingPipeReceiver,
    /// UDP replies from the runtime handler.
    replies: mpsc::Receiver<Vec<u8>>,
    replies_open: bool,
}

impl PeerInboundEgress {
    /// The next packet to encrypt for a peer, or `None` once the forwarding
    /// netstack stopped.
    pub(super) async fn recv(&mut self) -> Option<Bytes> {
        loop {
            tokio::select! {
                packet = self.packets.recv_async() => return packet,
                reply = self.replies.recv(), if self.replies_open => match reply {
                    Some(reply) => return Some(Bytes::from(reply)),
                    None => self.replies_open = false,
                },
            }
        }
    }
}

/// Tasks that serve peer access for one session.
pub(super) struct PeerInboundTasks {
    stack: JoinHandle<()>,
    forwarder: JoinHandle<()>,
    attach: JoinHandle<()>,
}

impl PeerInboundTasks {
    pub(super) fn abort(&self) {
        self.attach.abort();
        self.forwarder.abort();
        self.stack.abort();
    }

    pub(super) fn is_finished(&self) -> bool {
        self.stack.is_finished() || self.forwarder.is_finished()
    }
}

struct ForwardPacket {
    packet: Bytes,
    /// The port a new connection is opened to, which needs a listener.
    listen: Option<u16>,
}

pub(super) fn inbound_netstack_config(
    tcp_buffer_size: usize,
) -> ts_netstack_smoltcp::netcore::Config {
    ts_netstack_smoltcp::netcore::Config {
        mtu: NETSTACK_MTU,
        tcp_buffer_size,
        tcp_listen_backlog: NETSTACK_INBOUND_TCP_LISTEN_BACKLOG,
        command_channel_capacity: Some(256),
        ..Default::default()
    }
}

pub(super) async fn start(
    config: &WireGuardConfig,
    slot: PeerInboundSlot,
    tcp_buffer_budget: WireGuardTcpBufferBudget,
) -> Result<(PeerInbound, PeerInboundEgress, PeerInboundTasks)> {
    let netstack_config = inbound_netstack_config(tcp_buffer_budget.inbound_tcp_buffer_size());
    let (stack_pipe, network_pipe) =
        WakingPipe::ingress_bounded(NETWORK_PACKET_QUEUE, NETSTACK_INGRESS_BYTES);
    let stack = Netstack::new(
        WakingPipeDev {
            pipe: stack_pipe,
            medium: Medium::Ip,
            mtu: NETSTACK_MTU,
        },
        netstack_config,
    );
    let command = stack.command_channel();
    let stack = stack.spawn_tokio();
    let local = config
        .self_ipv4
        .map(IpAddr::V4)
        .into_iter()
        .chain(config.self_ipv6.map(IpAddr::V6))
        .collect::<Vec<_>>();
    let configured = async {
        command.set_ips(local.iter().copied()).await?;
        // This netstack only terminates forwarded connections, so it may
        // accept any destination address.
        command.set_any_ip(true).await
    }
    .await;
    if let Err(error) = configured {
        stack.abort();
        return Err(anyhow::anyhow!(error)).context("configure WireGuard forwarding netstack");
    }

    let (forward, forward_rx) = mpsc::channel(NETWORK_PACKET_QUEUE);
    let (tcp_tx, tcp) = mpsc::channel(PEER_CONNECTION_QUEUE);
    let (udp, udp_rx) = mpsc::channel(NETWORK_PACKET_QUEUE);
    let (reply_tx, replies) = mpsc::channel(NETWORK_PACKET_QUEUE);
    let reply_sink = TunPacketSink::new(reply_tx, config.mtu);
    #[cfg(target_os = "macos")]
    let host = (slot.clone(), reply_sink.clone(), config.passthrough_ports());
    let forwarder = tokio::spawn(run_forwarder(
        command,
        network_pipe.tx,
        forward_rx,
        tcp_tx,
        tcp_buffer_budget,
    ));
    let attach = tokio::spawn(attach_when_ready(
        slot,
        PeerInboundIo {
            tcp,
            udp: udp_rx,
            replies: reply_sink,
            local_addresses: local.clone(),
        },
    ));
    Ok((
        PeerInbound {
            local,
            forward,
            udp,
            flows: TrackedFlows::default(),
            #[cfg(target_os = "macos")]
            host,
        },
        PeerInboundEgress {
            packets: network_pipe.rx,
            replies,
            replies_open: true,
        },
        PeerInboundTasks {
            stack,
            forwarder,
            attach,
        },
    ))
}

async fn attach_when_ready(mut slot: PeerInboundSlot, io: PeerInboundIo) {
    let handler = match slot.wait_for(Option::is_some).await {
        Ok(handler) => handler.clone(),
        Err(_) => return,
    };
    if let Some(handler) = handler {
        handler.attach(io);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Route {
    /// The session netstack, which owns this node's outgoing sockets.
    Local,
    Forward {
        listen: Option<u16>,
    },
    Udp,
    Drop,
}

impl PeerInbound {
    /// Route one decrypted packet from a peer. Returns the packet when it
    /// belongs to the session netstack.
    /// Note a packet the session netstack sends, so replies to its UDP
    /// sockets stay local while peers can reach services on other ports.
    pub(super) fn observe_outgoing(&mut self, packet: &[u8], now: Instant) {
        if let Some(header) = packet_header(packet)
            && header.protocol == UDP_PROTOCOL
            && !header.fragment
            && self.local.contains(&header.source)
        {
            self.flows.record_udp_port(udp_port(&header, 0), now);
        }
    }

    pub(super) fn accept(&mut self, packet: Bytes, now: Instant) -> Option<Bytes> {
        #[cfg(target_os = "macos")]
        {
            let handler = self.host.0.borrow().clone();
            if let Some(handler) = handler
                && handler.forward_host_packet(&packet, &self.local, &self.host.2, &self.host.1)
            {
                return None;
            }
        }
        match route(&self.local, &mut self.flows, &packet, now) {
            Route::Local => return Some(packet),
            Route::Forward { listen } => {
                if self
                    .forward
                    .try_send(ForwardPacket { packet, listen })
                    .is_err()
                {
                    tracing::debug!("dropping WireGuard peer TCP packet at forwarding queue limit");
                }
            }
            Route::Udp => match parse_udp_packet(&packet) {
                Ok(Some(datagram)) => {
                    if self.udp.try_send(datagram).is_err() {
                        tracing::debug!("dropping WireGuard peer UDP datagram at queue limit");
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::debug!(error, "dropping malformed WireGuard peer UDP packet");
                }
            },
            Route::Drop => {}
        }
        None
    }
}

struct PacketHeader<'a> {
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    transport: &'a [u8],
    fragment: bool,
}

fn packet_header(packet: &[u8]) -> Option<PacketHeader<'_>> {
    match packet.first()? >> 4 {
        4 => {
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes(packet.get(2..4)?.try_into().ok()?));
            if header_len < 20 || total_len < header_len || total_len > packet.len() {
                return None;
            }
            let fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0;
            Some(PacketHeader {
                source: IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?)),
                destination: IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
                protocol: packet[9],
                transport: &packet[header_len..total_len],
                fragment,
            })
        }
        6 => {
            let payload_len = usize::from(u16::from_be_bytes(packet.get(4..6)?.try_into().ok()?));
            let end = 40usize.checked_add(payload_len)?;
            if end > packet.len() {
                return None;
            }
            Some(PacketHeader {
                source: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)),
                destination: IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&packet[24..40]).ok()?,
                )),
                // Extension headers, including fragments, are left to the
                // session netstack.
                protocol: packet[6],
                transport: &packet[40..end],
                fragment: false,
            })
        }
        _ => None,
    }
}

fn route(local: &[IpAddr], flows: &mut TrackedFlows, packet: &[u8], now: Instant) -> Route {
    let Some(header) = packet_header(packet) else {
        return Route::Drop;
    };
    let to_self = local.contains(&header.destination);
    if header.fragment {
        return if to_self { Route::Local } else { Route::Drop };
    }
    match header.protocol {
        TCP_PROTOCOL if header.transport.len() >= 20 => {
            let ports = |offset: usize| {
                u16::from_be_bytes([header.transport[offset], header.transport[offset + 1]])
            };
            let source = SocketAddr::new(header.source, ports(0));
            let destination = SocketAddr::new(header.destination, ports(2));
            let flags = header.transport[13];
            let opening = flags & TCP_SYN != 0 && flags & TCP_ACK == 0;
            // Replies to the session's own connections arrive at its
            // ephemeral ports; anything else is a connection a peer opened.
            if to_self && super::is_ephemeral_port(destination.port()) {
                if opening {
                    flows.insert(source, destination, now);
                } else if !flows.touch(source, destination, now) {
                    return Route::Local;
                }
            }
            Route::Forward {
                listen: opening.then_some(destination.port()),
            }
        }
        UDP_PROTOCOL if to_self && flows.owns_udp_port(udp_port(&header, 2), now) => Route::Local,
        UDP_PROTOCOL => Route::Udp,
        _ if to_self => Route::Local,
        _ => Route::Drop,
    }
}

fn udp_port(header: &PacketHeader<'_>, offset: usize) -> u16 {
    header
        .transport
        .get(offset..offset + 2)
        .map_or(0, |port| u16::from_be_bytes([port[0], port[1]]))
}

/// Connections peers opened to this node's ephemeral ports, which would
/// otherwise look like replies to the session's own sockets, and the UDP
/// ports those sockets send from.
#[derive(Default)]
struct TrackedFlows {
    flows: HashMap<(SocketAddr, SocketAddr), Instant>,
    udp_ports: HashMap<u16, Instant>,
}

impl TrackedFlows {
    fn record_udp_port(&mut self, port: u16, now: Instant) {
        if super::is_ephemeral_port(port) {
            self.udp_ports.insert(port, now);
        }
    }

    fn owns_udp_port(&self, port: u16, now: Instant) -> bool {
        self.udp_ports
            .get(&port)
            .is_some_and(|seen| now.saturating_duration_since(*seen) < TRACKED_FLOW_IDLE)
    }

    fn insert(&mut self, source: SocketAddr, destination: SocketAddr, now: Instant) {
        if self.flows.len() >= MAX_TRACKED_FLOWS && !self.flows.contains_key(&(source, destination))
        {
            self.flows
                .retain(|_, seen| now.saturating_duration_since(*seen) < TRACKED_FLOW_IDLE);
            if self.flows.len() >= MAX_TRACKED_FLOWS
                && let Some(oldest) = self
                    .flows
                    .iter()
                    .min_by_key(|(_, seen)| **seen)
                    .map(|(flow, _)| *flow)
            {
                self.flows.remove(&oldest);
            }
        }
        self.flows.insert((source, destination), now);
    }

    fn touch(&mut self, source: SocketAddr, destination: SocketAddr, now: Instant) -> bool {
        match self.flows.get_mut(&(source, destination)) {
            Some(seen) if now.saturating_duration_since(*seen) < TRACKED_FLOW_IDLE => {
                *seen = now;
                true
            }
            Some(_) => {
                self.flows.remove(&(source, destination));
                false
            }
            None => false,
        }
    }
}

async fn run_forwarder(
    command: Channel,
    stack: WakingPipeSender,
    mut packets: mpsc::Receiver<ForwardPacket>,
    connections: mpsc::Sender<PeerTcpConnection>,
    tcp_buffer_budget: WireGuardTcpBufferBudget,
) {
    let mut listeners = ForwardListeners::default();
    let mut dropped: u64 = 0;
    while let Some(ForwardPacket { packet, listen }) = packets.recv().await {
        if let Some(port) = listen {
            listeners
                .ensure(&command, port, &connections, &tcp_buffer_budget)
                .await;
        }
        if !stack.try_send(&packet) {
            dropped += 1;
            if dropped == 1 || dropped.is_power_of_two() {
                tracing::debug!(
                    dropped,
                    "dropping WireGuard peer TCP packet at forwarding netstack ingress limit"
                );
            }
        }
    }
}

/// Listeners of the forwarding netstack, one per destination port and
/// shared by every destination address.
#[derive(Default)]
struct ForwardListeners {
    tasks: JoinSet<()>,
    ports: HashMap<u16, (AbortHandle, Instant)>,
}

impl ForwardListeners {
    async fn ensure(
        &mut self,
        command: &Channel,
        port: u16,
        connections: &mpsc::Sender<PeerTcpConnection>,
        tcp_buffer_budget: &WireGuardTcpBufferBudget,
    ) {
        let now = Instant::now();
        if let Some((task, used)) = self.ports.get_mut(&port)
            && !task.is_finished()
        {
            *used = now;
            return;
        }
        while self.tasks.try_join_next().is_some() {}
        self.ports.retain(|_, (task, _)| !task.is_finished());
        if self.ports.len() >= MAX_FORWARD_LISTENERS
            && let Some(oldest) = self
                .ports
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(port, _)| *port)
            && let Some((task, _)) = self.ports.remove(&oldest)
        {
            task.abort();
        }
        let listener = match command
            .tcp_listen(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))
            .await
        {
            Ok(listener) => listener,
            Err(error) => {
                tracing::debug!(port, %error, "WireGuard forwarding listener failed");
                return;
            }
        };
        let task = self.tasks.spawn(accept_connections(
            listener,
            connections.clone(),
            tcp_buffer_budget.clone(),
        ));
        self.ports.insert(port, (task, now));
    }
}

async fn accept_connections(
    listener: TcpListener,
    connections: mpsc::Sender<PeerTcpConnection>,
    tcp_buffer_budget: WireGuardTcpBufferBudget,
) {
    loop {
        let stream = match listener.accept().await {
            Ok(stream) => stream,
            Err(error) => {
                tracing::debug!(%error, "WireGuard forwarding listener stopped");
                return;
            }
        };
        let source = stream.remote_addr();
        let destination = stream.local_addr();
        let budget_permit = match tcp_buffer_budget.try_acquire_inbound() {
            Ok(permit) => permit,
            Err(error) => {
                tracing::debug!(
                    %source,
                    %destination,
                    %error,
                    "dropping WireGuard peer TCP connection at active TCP stream buffer budget"
                );
                drop(stream);
                continue;
            }
        };
        let connection = PeerTcpConnection {
            source,
            destination,
            stream: BudgetedWireGuardTcpStream::new(stream, budget_permit),
        };
        if connections.send(connection).await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    const SELF: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const REMOTE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

    fn ipv4_packet(
        protocol: u8,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        transport: &[u8],
    ) -> Vec<u8> {
        let total = 20 + transport.len();
        let mut packet = vec![0; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&destination.octets());
        packet[20..].copy_from_slice(transport);
        packet
    }

    fn tcp(source_port: u16, destination_port: u16, flags: u8) -> Vec<u8> {
        let mut segment = vec![0; 20];
        segment[0..2].copy_from_slice(&source_port.to_be_bytes());
        segment[2..4].copy_from_slice(&destination_port.to_be_bytes());
        segment[12] = 5 << 4;
        segment[13] = flags;
        segment
    }

    fn udp(destination_port: u16) -> Vec<u8> {
        let mut datagram = vec![0; 12];
        datagram[0..2].copy_from_slice(&40_000u16.to_be_bytes());
        datagram[2..4].copy_from_slice(&destination_port.to_be_bytes());
        datagram[4..6].copy_from_slice(&12u16.to_be_bytes());
        datagram
    }

    fn route_of(flows: &mut TrackedFlows, packet: &[u8], now: Instant) -> Route {
        route(&[IpAddr::V4(SELF)], flows, packet, now)
    }

    #[tokio::test(start_paused = true)]
    async fn peer_connections_are_forwarded_and_replies_stay_local() {
        let now = Instant::now();
        let mut flows = TrackedFlows::default();
        let opening = ipv4_packet(TCP_PROTOCOL, PEER, REMOTE, &tcp(40_000, 443, TCP_SYN));
        assert_eq!(
            route_of(&mut flows, &opening, now),
            Route::Forward { listen: Some(443) }
        );
        let to_self = ipv4_packet(TCP_PROTOCOL, PEER, SELF, &tcp(40_000, 22, TCP_SYN));
        assert_eq!(
            route_of(&mut flows, &to_self, now),
            Route::Forward { listen: Some(22) }
        );
        let established = ipv4_packet(TCP_PROTOCOL, PEER, SELF, &tcp(40_000, 22, TCP_ACK));
        assert_eq!(
            route_of(&mut flows, &established, now),
            Route::Forward { listen: None }
        );
        let reply = ipv4_packet(
            TCP_PROTOCOL,
            PEER,
            SELF,
            &tcp(443, 50_000, TCP_SYN | TCP_ACK),
        );
        assert_eq!(route_of(&mut flows, &reply, now), Route::Local);
    }

    #[tokio::test(start_paused = true)]
    async fn connections_to_ephemeral_ports_are_tracked() {
        let now = Instant::now();
        let mut flows = TrackedFlows::default();
        let opening = ipv4_packet(TCP_PROTOCOL, PEER, SELF, &tcp(40_000, 50_001, TCP_SYN));
        assert_eq!(
            route_of(&mut flows, &opening, now),
            Route::Forward {
                listen: Some(50_001)
            }
        );
        let established = ipv4_packet(TCP_PROTOCOL, PEER, SELF, &tcp(40_000, 50_001, TCP_ACK));
        assert_eq!(
            route_of(&mut flows, &established, now),
            Route::Forward { listen: None }
        );
        let other = ipv4_packet(TCP_PROTOCOL, PEER, SELF, &tcp(40_001, 50_001, TCP_ACK));
        assert_eq!(route_of(&mut flows, &other, now), Route::Local);
    }

    #[tokio::test(start_paused = true)]
    async fn udp_and_other_protocols_are_routed_by_destination() {
        let now = Instant::now();
        let mut flows = TrackedFlows::default();
        let dns = ipv4_packet(UDP_PROTOCOL, PEER, SELF, &udp(53));
        assert_eq!(route_of(&mut flows, &dns, now), Route::Udp);
        let forwarded = ipv4_packet(UDP_PROTOCOL, PEER, REMOTE, &udp(51_000));
        assert_eq!(route_of(&mut flows, &forwarded, now), Route::Udp);
        let service = ipv4_packet(UDP_PROTOCOL, PEER, SELF, &udp(51_000));
        assert_eq!(route_of(&mut flows, &service, now), Route::Udp);
        let echo = ipv4_packet(1, PEER, SELF, &[8, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(route_of(&mut flows, &echo, now), Route::Local);
        let elsewhere = ipv4_packet(1, PEER, REMOTE, &[8, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(route_of(&mut flows, &elsewhere, now), Route::Drop);
        assert_eq!(route_of(&mut flows, &[0x45, 0], now), Route::Drop);
    }

    #[tokio::test(start_paused = true)]
    async fn udp_replies_to_session_sockets_stay_local() {
        let mut inbound = PeerInbound {
            local: vec![IpAddr::V4(SELF)],
            forward: mpsc::channel(1).0,
            udp: mpsc::channel(1).0,
            flows: TrackedFlows::default(),
            #[cfg(target_os = "macos")]
            host: (
                watch::channel(None).1,
                TunPacketSink::for_test(1420).0,
                super::super::PassthroughPorts::default(),
            ),
        };
        let now = Instant::now();
        let mut sent = udp(40_000);
        sent[0..2].copy_from_slice(&51_000u16.to_be_bytes());
        inbound.observe_outgoing(&ipv4_packet(UDP_PROTOCOL, SELF, PEER, &sent), now);
        let mut route_at = |destination_port, at| {
            let packet = ipv4_packet(UDP_PROTOCOL, PEER, SELF, &udp(destination_port));
            route(&inbound.local, &mut inbound.flows, &packet, at)
        };
        assert_eq!(route_at(51_000, now), Route::Local);
        assert_eq!(route_at(51_001, now), Route::Udp);
        assert_eq!(route_at(51_000, now + TRACKED_FLOW_IDLE), Route::Udp);
    }

    #[tokio::test(start_paused = true)]
    async fn tracked_flows_are_bounded() {
        let mut flows = TrackedFlows::default();
        let now = Instant::now();
        let destination = SocketAddr::new(IpAddr::V4(SELF), 50_000);
        for port in 0..=MAX_TRACKED_FLOWS as u16 {
            flows.insert(
                SocketAddr::new(IpAddr::V4(PEER), port),
                destination,
                now + Duration::from_millis(u64::from(port)),
            );
        }
        assert_eq!(flows.flows.len(), MAX_TRACKED_FLOWS);
        assert!(!flows.touch(SocketAddr::new(IpAddr::V4(PEER), 0), destination, now));
        assert!(!flows.touch(
            SocketAddr::new(IpAddr::V4(PEER), 1),
            destination,
            now + TRACKED_FLOW_IDLE + Duration::from_secs(1),
        ));
    }
}
