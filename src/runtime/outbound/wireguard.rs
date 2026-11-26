//! Application-scoped WireGuard policy.
//!
//! BoringTun owns the WireGuard cryptographic state while the Tailscale Rust
//! smoltcp netstack exposes TCP and UDP sockets over the decrypted IP packets.
//! No host interface or route is installed.

use crate::profile::{Entry, Profile};
mod config;
mod dns_flight;
mod driver;
pub(crate) mod editor;
mod inbound;
mod listen;
#[cfg(test)]
mod tests;

pub(crate) use inbound::{PeerInboundHandler, PeerInboundIo, PeerInboundSlot, PeerTcpConnection};

use crate::runtime::dns::{
    AddressAnswer, DnsResolver, SessionHostItem, parse_address_response, query_address_families,
};
use crate::runtime::outbound::{DialOptions, EcnMode, bind_udp_socket};
use crate::runtime::stats::{MeteredUdpSocket, RuntimeMetrics};
use crate::runtime::transport::datagram::{PolicyDatagram, UdpSessionPacket};
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519;
use bytes::Bytes;
use dns_flight::DnsFlights;
use spike_transport::AnyStream;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::hash::Hash;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, RwLock, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use ts_netstack_smoltcp::netcore::smoltcp::phy::Medium;
use ts_netstack_smoltcp::netcore::{Channel, HasChannel, NetstackControl};
use ts_netstack_smoltcp::{CreateSocket, Netstack, WakingPipe, WakingPipeDev};

const DEFAULT_MTU: usize = 1280;
const MIN_MTU: usize = 576;
const MAX_MTU: usize = 1420;
const NETSTACK_MTU: usize = 65_535;
const NETSTACK_OUTBOUND_TCP_BUFFER_SIZE: usize = 128 * 1024;
const MIN_WIREGUARD_TCP_BUFFER_BUDGET_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_WIREGUARD_TCP_BUFFER_BUDGET_BYTES: usize = 64 * 1024 * 1024;
const MAX_WIREGUARD_TCP_BUFFER_BUDGET_BYTES: usize = 256 * 1024 * 1024;
const WIREGUARD_TCP_BUFFER_BUDGET_RAM_DIVISOR: u64 = 16;
const TCP_BUFFER_BUDGET_UNIT_BYTES: usize = 1024;
const TCP_BUFFER_BUDGET_WARN_INTERVAL: Duration = Duration::from_secs(60);
const NETWORK_PACKET_QUEUE: usize = 256;
const NETSTACK_INGRESS_BYTES: usize = NETWORK_PACKET_QUEUE * 4096;
const PEER_CONTROL_QUEUE: usize = 32;
const MAX_POOLED_SESSIONS: usize = 128;
const MAX_ENDPOINT_ADDRESSES: usize = 32;
const MAX_DNS_CACHE_ENTRIES: usize = 1024;
const MAX_UDP_NAME_ENTRIES: usize = 1024;
const UDP_NAME_IDLE_TTL: Duration = Duration::from_secs(300);
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const TIMER_INTERVAL: Duration = Duration::from_millis(100);
const ENDPOINT_REFRESH_INTERVAL: Duration = Duration::from_secs(300);
const EPHEMERAL_PORT_START: u16 = 49_152;
const EPHEMERAL_PORT_COUNT: u16 = 16_384;
const MAX_SOCKET_BIND_ATTEMPTS: usize = 32;
const INITIALIZATION_ALLOWANCE: Duration = Duration::from_secs(10);
const DRIVER_COMMAND_QUEUE: usize = 16;
const MAX_STATUS_ERROR_CHARS: usize = 512;
const HANDSHAKE_TRAFFIC_CLASS: u32 = 0x88;
/// Keepalive interval for peers without one when peers may connect in, so
/// their NAT mappings stay open while this node waits for connections.
const PEER_ACCESS_KEEPALIVE: u16 = 25;

pub(crate) use config::WireGuardPeerConfig;
use config::*;
pub use config::{WireGuardConfig, config_from_profile};
use driver::*;
pub(crate) use driver::{
    PeerTransport, WireGuardPeerStatus, WireGuardRuntimeStatus, prepare_direct_transports,
};

#[derive(Debug)]
struct WireGuardSessionRuntime {
    peers: Vec<WireGuardPeerRuntime>,
    error: Option<String>,
}

#[derive(Debug)]
struct WireGuardPeerRuntime {
    transport: String,
    transport_endpoint: Option<String>,
    handshake_started: Option<Instant>,
    last_handshake: Option<Instant>,
    error: Option<String>,
}

fn bounded_status_error(error: &str) -> String {
    error.chars().take(MAX_STATUS_ERROR_CHARS).collect()
}

fn configured_peer_endpoint(peer: &WireGuardPeerConfig) -> String {
    if !peer.has_endpoint() {
        "dynamic".into()
    } else if peer.endpoint_host.contains(':')
        && peer.endpoint_host.parse::<Ipv6Addr>().is_ok()
        && !peer.endpoint_host.starts_with('[')
    {
        format!("[{}]:{}", peer.endpoint_host, peer.endpoint_port)
    } else {
        format!("{}:{}", peer.endpoint_host, peer.endpoint_port)
    }
}

enum PeerEvent {
    /// `source` is set when the transport can follow the peer to a new
    /// address.
    Packet {
        peer: usize,
        packet: Vec<u8>,
        source: Option<SocketAddr>,
    },
    Error {
        peer: usize,
        reason: String,
    },
}

struct PeerPacketEvent {
    peer: usize,
    packet: Vec<u8>,
    source: Option<SocketAddr>,
}

struct PeerErrorEvent {
    peer: usize,
    reason: String,
}

#[derive(Clone)]
struct PeerEventSender {
    packets: mpsc::Sender<PeerPacketEvent>,
    errors: mpsc::Sender<PeerErrorEvent>,
    dropped_packets: Arc<AtomicU64>,
}

impl PeerEventSender {
    fn try_send_packet(&self, event: PeerPacketEvent) -> bool {
        match self.packets.try_send(event) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(event)) => {
                let dropped = self.dropped_packets.fetch_add(1, Ordering::Relaxed) + 1;
                if dropped == 1 || dropped.is_power_of_two() {
                    tracing::debug!(
                        peer = event.peer,
                        dropped,
                        "dropping incoming WireGuard datagram at driver queue limit"
                    );
                }
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    async fn send_error(&self, peer: usize, reason: String) {
        let _ = self.errors.send(PeerErrorEvent { peer, reason }).await;
    }
}

struct PeerEventReceiver {
    packets: mpsc::Receiver<PeerPacketEvent>,
    errors: mpsc::Receiver<PeerErrorEvent>,
    errors_open: bool,
}

impl PeerEventReceiver {
    async fn recv(&mut self) -> Option<PeerEvent> {
        loop {
            tokio::select! {
                biased;
                error = self.errors.recv(), if self.errors_open => match error {
                    Some(PeerErrorEvent { peer, reason }) => {
                        return Some(PeerEvent::Error { peer, reason });
                    }
                    None => self.errors_open = false,
                },
                packet = self.packets.recv() => {
                    return packet.map(|PeerPacketEvent { peer, packet, source }| PeerEvent::Packet {
                        peer,
                        packet,
                        source,
                    });
                }
            }
        }
    }
}

fn peer_event_channel(packet_capacity: usize) -> (PeerEventSender, PeerEventReceiver) {
    let (packets_tx, packets_rx) = mpsc::channel(packet_capacity);
    let (errors_tx, errors_rx) = mpsc::channel(PEER_CONTROL_QUEUE);
    (
        PeerEventSender {
            packets: packets_tx,
            errors: errors_tx,
            dropped_packets: Arc::new(AtomicU64::new(0)),
        },
        PeerEventReceiver {
            packets: packets_rx,
            errors: errors_rx,
            errors_open: true,
        },
    )
}

enum PeerControl {
    /// The peer's tunnel authenticated a packet from this address.
    Learn(SocketAddr),
    /// Carry later datagrams over a reopened underlying-policy transport.
    Transport(Box<PolicyDatagram>),
}

enum PeerOutgoing {
    Packet(Vec<u8>),
    /// The peer's tunnel authenticated a packet from this address.
    Learn(SocketAddr),
    /// Carry later datagrams over a reopened underlying-policy transport.
    Transport(Box<PolicyDatagram>),
}

#[derive(Clone)]
struct PeerSender {
    packets: mpsc::Sender<Vec<u8>>,
    control: mpsc::Sender<PeerControl>,
    dropped_packets: Arc<AtomicU64>,
}

impl PeerSender {
    fn try_send_packet(&self, peer: usize, packet: Vec<u8>) -> Result<()> {
        match self.packets.try_send(packet) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                let dropped = self.dropped_packets.fetch_add(1, Ordering::Relaxed) + 1;
                if dropped == 1 || dropped.is_power_of_two() {
                    tracing::debug!(
                        peer,
                        dropped,
                        "dropping outgoing WireGuard datagram at peer queue limit"
                    );
                }
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                bail!("WireGuard peer transport {peer} stopped")
            }
        }
    }

    async fn send_learn(&self, peer: usize, source: SocketAddr) -> Result<()> {
        self.control
            .send(PeerControl::Learn(source))
            .await
            .map_err(|_| anyhow::anyhow!("WireGuard peer transport {peer} stopped"))
    }
}

struct PeerReceiver {
    packets: mpsc::Receiver<Vec<u8>>,
    control: mpsc::Receiver<PeerControl>,
    control_open: bool,
}

impl PeerReceiver {
    async fn recv(&mut self) -> Option<PeerOutgoing> {
        loop {
            tokio::select! {
                biased;
                control = self.control.recv(), if self.control_open => match control {
                    Some(PeerControl::Learn(source)) => return Some(PeerOutgoing::Learn(source)),
                    Some(PeerControl::Transport(datagram)) => {
                        return Some(PeerOutgoing::Transport(datagram));
                    }
                    None => self.control_open = false,
                },
                packet = self.packets.recv() => return packet.map(PeerOutgoing::Packet),
            }
        }
    }
}

fn peer_channel(packet_capacity: usize) -> (PeerSender, PeerReceiver) {
    let (packets_tx, packets_rx) = mpsc::channel(packet_capacity);
    let (control_tx, control_rx) = mpsc::channel(PEER_CONTROL_QUEUE);
    (
        PeerSender {
            packets: packets_tx,
            control: control_tx,
            dropped_packets: Arc::new(AtomicU64::new(0)),
        },
        PeerReceiver {
            packets: packets_rx,
            control: control_rx,
            control_open: true,
        },
    )
}

fn record_peer_error(runtime: &Arc<Mutex<WireGuardSessionRuntime>>, peer: usize, error: &str) {
    let mut runtime = runtime
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(peer) = runtime.peers.get_mut(peer) {
        peer.error = Some(bounded_status_error(error));
    }
}

pub(crate) struct WireGuardSession {
    config: Arc<WireGuardConfig>,
    command: Channel,
    driver_commands: mpsc::Sender<DriverCommand>,
    healthy: Arc<AtomicBool>,
    runtime: Arc<Mutex<WireGuardSessionRuntime>>,
    tcp_buffer_budget: WireGuardTcpBufferBudget,
    active_tcp: Arc<AtomicUsize>,
    active_udp: Arc<AtomicUsize>,
    next_port: AtomicU16,
    dns_cache: RwLock<HashMap<String, DnsCacheEntry>>,
    dns_flights: DnsFlights,
    stack_task: JoinHandle<()>,
    driver_task: JoinHandle<()>,
    peer_tasks: Vec<JoinHandle<()>>,
    inbound_tasks: Option<inbound::PeerInboundTasks>,
    /// Resolver for refreshing direct peer endpoints.
    endpoint_resolver: EndpointResolver,
    /// Peers carried by an underlying policy, with their task's control queue.
    underlying_peers: Vec<(usize, mpsc::Sender<PeerControl>)>,
}

type EndpointResolver = Arc<arc_swap::ArcSwapOption<DnsResolver>>;

impl fmt::Debug for WireGuardSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireGuardSession")
            .field("config", &self.config)
            .field("healthy", &self.healthy.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl Drop for WireGuardSession {
    fn drop(&mut self) {
        self.driver_task.abort();
        self.stack_task.abort();
        for task in &self.peer_tasks {
            task.abort();
        }
        if let Some(tasks) = &self.inbound_tasks {
            tasks.abort();
        }
    }
}

impl WireGuardSession {
    async fn start(
        config: Arc<WireGuardConfig>,
        transports: Vec<PeerTransport>,
        ecn: EcnMode,
        inbound_slot: Option<PeerInboundSlot>,
    ) -> Result<Arc<Self>> {
        Self::start_with_tcp_budget(
            config,
            transports,
            ecn,
            inbound_slot,
            WireGuardTcpBufferBudget::global().clone(),
        )
        .await
    }

    async fn start_with_tcp_budget(
        config: Arc<WireGuardConfig>,
        transports: Vec<PeerTransport>,
        ecn: EcnMode,
        inbound_slot: Option<PeerInboundSlot>,
        tcp_buffer_budget: WireGuardTcpBufferBudget,
    ) -> Result<Arc<Self>> {
        if transports.len() != config.peers.len() {
            bail!(
                "WireGuard transport count {} does not match peer count {}",
                transports.len(),
                config.peers.len()
            );
        }

        let runtime = Arc::new(Mutex::new(WireGuardSessionRuntime {
            peers: transports
                .iter()
                .map(|transport| match transport {
                    PeerTransport::Direct { socket, .. } => WireGuardPeerRuntime {
                        transport: "direct".into(),
                        transport_endpoint: socket
                            .peer_addr()
                            .ok()
                            .map(|endpoint| endpoint.to_string()),
                        handshake_started: None,
                        last_handshake: None,
                        error: None,
                    },
                    PeerTransport::Policy(_) => WireGuardPeerRuntime {
                        transport: "underlying_policy".into(),
                        transport_endpoint: None,
                        handshake_started: None,
                        last_handshake: None,
                        error: None,
                    },
                    PeerTransport::Listen { address, .. } => WireGuardPeerRuntime {
                        transport: "listen".into(),
                        transport_endpoint: address.map(|address| address.to_string()),
                        handshake_started: None,
                        last_handshake: None,
                        error: None,
                    },
                })
                .collect(),
            error: None,
        }));

        let netstack_config = ts_netstack_smoltcp::netcore::Config {
            mtu: NETSTACK_MTU,
            udp_buffer_size: 65_535,
            udp_message_count: 64,
            tcp_buffer_size: NETSTACK_OUTBOUND_TCP_BUFFER_SIZE,
            command_channel_capacity: Some(256),
            ..Default::default()
        };
        let (stack_pipe, network_pipe) =
            WakingPipe::ingress_bounded(NETWORK_PACKET_QUEUE, NETSTACK_INGRESS_BYTES);
        let device = WakingPipeDev {
            pipe: stack_pipe,
            medium: Medium::Ip,
            mtu: NETSTACK_MTU,
        };
        let stack = Netstack::new(device, netstack_config);
        let command = stack.command_channel();
        let stack_task = stack.spawn_tokio();
        let addresses = config
            .self_ipv4
            .map(IpAddr::V4)
            .into_iter()
            .chain(config.self_ipv6.map(IpAddr::V6));
        if let Err(error) = command.set_ips(addresses).await {
            stack_task.abort();
            return Err(anyhow::anyhow!(error)).context("configure WireGuard userspace netstack");
        }
        let (inbound, inbound_tasks) = match inbound_slot.filter(|_| config.peer_access()) {
            Some(slot) => match inbound::start(&config, slot, tcp_buffer_budget.clone()).await {
                Ok((inbound, egress, tasks)) => (Some((inbound, egress)), Some(tasks)),
                Err(error) => {
                    stack_task.abort();
                    return Err(error);
                }
            },
            None => (None, None),
        };

        let (peer_event_tx, peer_events) = peer_event_channel(NETWORK_PACKET_QUEUE);
        let mut peer_senders = Vec::with_capacity(transports.len());
        let mut peer_tasks = Vec::with_capacity(transports.len() + 1);
        let mut listen_endpoint = None;
        let endpoint_resolver = EndpointResolver::default();
        let mut underlying_peers = Vec::new();
        for (index, transport) in transports.into_iter().enumerate() {
            let (sender, receiver) = peer_channel(NETWORK_PACKET_QUEUE);
            let control_sender = sender.control.clone();
            peer_senders.push(sender);
            let events = peer_event_tx.clone();
            let endpoint_host = config.peers[index].endpoint_host.clone();
            let endpoint_port = config.peers[index].endpoint_port;
            peer_tasks.push(match transport {
                PeerTransport::Direct {
                    socket,
                    resolver,
                    metrics,
                    dial_options,
                } => {
                    if resolver.is_some() {
                        endpoint_resolver.store(resolver);
                    }
                    crate::runtime::dns::spawn_connector_task(
                        crate::runtime::dns::inherit_connector_dns(run_direct_peer(
                            PeerWorker {
                                peer: index,
                                outgoing: receiver,
                                incoming: events,
                                runtime: Arc::clone(&runtime),
                            },
                            config.peers[index].clone(),
                            socket,
                            Arc::clone(&endpoint_resolver),
                            metrics,
                            dial_options,
                        )),
                    )
                }
                PeerTransport::Policy(datagram) => {
                    underlying_peers.push((index, control_sender));
                    crate::runtime::dns::spawn_connector_task(
                        crate::runtime::dns::inherit_connector_dns(run_policy_peer(
                            PeerWorker {
                                peer: index,
                                outgoing: receiver,
                                incoming: events,
                                runtime: Arc::clone(&runtime),
                            },
                            endpoint_host,
                            endpoint_port,
                            datagram,
                        )),
                    )
                }
                PeerTransport::Listen {
                    endpoint,
                    address,
                    metrics,
                } => {
                    let traffic = metrics.udp_traffic_context();
                    listen_endpoint.get_or_insert_with(|| (Arc::clone(&endpoint), traffic.clone()));
                    tokio::spawn(listen::run_listen_peer(
                        index,
                        endpoint,
                        address,
                        receiver,
                        Arc::clone(&runtime),
                        traffic,
                    ))
                }
            });
        }
        if let Some((endpoint, traffic)) = listen_endpoint {
            peer_tasks.push(tokio::spawn(listen::run_listen_demux(
                endpoint,
                config.private_key,
                config.peers.iter().map(|peer| peer.public_key).collect(),
                peer_event_tx.clone(),
                traffic,
            )));
        }
        drop(peer_event_tx);

        let private = x25519::StaticSecret::from(config.private_key);
        let peers = config
            .peers
            .iter()
            .enumerate()
            .map(|(index, peer)| TunnelPeer {
                config: peer.clone(),
                tunnel: Tunn::new(
                    private.clone(),
                    x25519::PublicKey::from(peer.public_key),
                    peer.preshared_key,
                    peer.keepalive,
                    u32::try_from(index + 1).expect("bounded WireGuard peer count"),
                    None,
                ),
            })
            .collect();
        let healthy = Arc::new(AtomicBool::new(true));
        let (driver_commands, driver_command_rx) = mpsc::channel(DRIVER_COMMAND_QUEUE);
        let driver_task = crate::runtime::dns::spawn_connector_task(
            crate::runtime::dns::inherit_connector_dns(run_wireguard_driver(
                Arc::clone(&config),
                peers,
                DriverIo {
                    pipe: network_pipe,
                    peer_transports: peer_senders,
                    peer_events,
                    commands: driver_command_rx,
                    inbound,
                },
                Arc::clone(&healthy),
                Arc::clone(&runtime),
                ecn,
            )),
        );
        Ok(Arc::new(Self {
            config,
            command,
            driver_commands,
            healthy,
            runtime,
            tcp_buffer_budget,
            active_tcp: Arc::new(AtomicUsize::new(0)),
            active_udp: Arc::new(AtomicUsize::new(0)),
            next_port: AtomicU16::new(rand::random()),
            dns_cache: RwLock::new(HashMap::new()),
            dns_flights: DnsFlights::default(),
            stack_task,
            driver_task,
            peer_tasks,
            inbound_tasks,
            endpoint_resolver,
            underlying_peers,
        }))
    }

    /// Resolve later endpoint refreshes with `resolver`.
    pub(crate) fn rebind_endpoint_resolver(&self, resolver: Option<Arc<DnsResolver>>) {
        if resolver.is_some() {
            self.endpoint_resolver.store(resolver);
        }
    }

    /// Indices of the peers carried by an underlying policy.
    pub(crate) fn underlying_peers(&self) -> impl Iterator<Item = usize> + '_ {
        self.underlying_peers.iter().map(|(peer, _)| *peer)
    }

    /// Carry `peer` over `datagram` from now on. The tunnel keeps its keys,
    /// so the peer sees only an endpoint change.
    pub(crate) async fn replace_underlying_transport(
        &self,
        peer: usize,
        datagram: PolicyDatagram,
    ) -> bool {
        let Some((_, sender)) = self
            .underlying_peers
            .iter()
            .find(|(candidate, _)| *candidate == peer)
        else {
            return false;
        };
        sender
            .send(PeerControl::Transport(Box::new(datagram)))
            .await
            .is_ok()
    }

    fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
            && !self.stack_task.is_finished()
            && !self.driver_task.is_finished()
            && self.peer_tasks.iter().all(|task| !task.is_finished())
            && self
                .inbound_tasks
                .as_ref()
                .is_none_or(|tasks| !tasks.is_finished())
    }

    fn allocate_port(&self) -> u16 {
        EPHEMERAL_PORT_START + self.next_port.fetch_add(1, Ordering::Relaxed) % EPHEMERAL_PORT_COUNT
    }

    fn route_for(&self, address: IpAddr) -> Result<()> {
        if self.config.local_ip_for(address).is_none() {
            bail!(
                "WireGuard has no local {} tunnel address",
                if address.is_ipv4() { "IPv4" } else { "IPv6" }
            );
        }
        if self.config.peer_for(address).is_none() {
            bail!("no WireGuard peer allowed-ips route for {address}");
        }
        Ok(())
    }

    async fn connect_ip(
        self: &Arc<Self>,
        remote: SocketAddr,
        timeout: Duration,
    ) -> Result<OwnedWireGuardStream> {
        self.connect_ip_until(remote, tokio::time::Instant::now() + timeout, timeout)
            .await
    }

    async fn connect_ip_until(
        self: &Arc<Self>,
        remote: SocketAddr,
        deadline: tokio::time::Instant,
        timeout: Duration,
    ) -> Result<OwnedWireGuardStream> {
        self.route_for(remote.ip())?;
        let budget_permit = self
            .tcp_buffer_budget
            .acquire_outbound(NETSTACK_OUTBOUND_TCP_BUFFER_SIZE, deadline)
            .await?;
        let local_ip = self
            .config
            .local_ip_for(remote.ip())
            .expect("route_for checked local family");
        let mut last_error = None;
        for _ in 0..MAX_SOCKET_BIND_ATTEMPTS {
            if tokio::time::Instant::now() >= deadline {
                bail!("WireGuard TCP connect to {remote} timed out after {timeout:?}");
            }
            let local = SocketAddr::new(local_ip, self.allocate_port());
            match tokio::time::timeout_at(deadline, self.command.tcp_connect(local, remote)).await {
                Ok(Ok(stream)) => {
                    self.active_tcp.fetch_add(1, Ordering::AcqRel);
                    return Ok(OwnedWireGuardStream {
                        inner: BudgetedWireGuardTcpStream::new(stream, budget_permit),
                        session: Arc::clone(self),
                    });
                }
                // The netstack reports a SYN answered by a reset as a reset
                // connect, or as a missing socket once it has reaped it. The
                // port refused the connection; another local port won't help.
                Ok(Err(
                    error @ (ts_netstack_smoltcp::netcore::Error::ConnectionReset
                    | ts_netstack_smoltcp::netcore::Error::Internal(
                        ts_netstack_smoltcp::netcore::InternalErrorKind::BadSocketHandle,
                    )),
                )) => {
                    tracing::debug!(%remote, %error, "WireGuard TCP connect refused");
                    return Err(anyhow::Error::new(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "Connection refused",
                    )))
                    .with_context(|| format!("WireGuard TCP connect to {remote}"));
                }
                Ok(Err(error)) => last_error = Some(anyhow::anyhow!(error)),
                Err(_) => bail!("WireGuard TCP connect to {remote} timed out after {timeout:?}"),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no WireGuard local TCP port available")))
            .with_context(|| format!("WireGuard TCP connect to {remote}"))
    }

    pub(crate) async fn connect(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<AnyStream> {
        let deadline = tokio::time::Instant::now() + timeout;
        let operation = async {
            let addresses = self.resolve_target(host).await?;
            let mut last_error = None;
            let candidate_count = addresses.len();
            for (index, address) in addresses.into_iter().enumerate() {
                // Preserve resolver order while reserving time for the remaining
                // addresses. This deadline also bounds budget waits and local bind retries.
                let now = tokio::time::Instant::now();
                let remaining = deadline.saturating_duration_since(now);
                let candidates = u32::try_from(candidate_count - index).unwrap_or(u32::MAX);
                let budget = remaining / candidates;
                if budget.is_zero() {
                    bail!("WireGuard TCP address attempts exhausted the connect budget");
                }
                let address_deadline = if index + 1 == candidate_count {
                    deadline
                } else {
                    now + budget
                };
                let remote = SocketAddr::new(address, port);
                match self
                    .connect_ip_until(remote, address_deadline, budget)
                    .await
                {
                    Ok(stream) => return Ok(AnyStream::new(stream)),
                    Err(error) => last_error = Some(error),
                }
            }
            Err(last_error.unwrap_or_else(|| {
                anyhow::anyhow!("WireGuard resolved `{host}` to no usable addresses")
            }))
        };
        tokio::time::timeout_at(deadline, operation)
            .await
            .with_context(|| {
                format!("WireGuard connect to {host}:{port} timed out after {timeout:?}")
            })?
    }

    async fn bind_udp(
        self: &Arc<Self>,
        local_ip: IpAddr,
    ) -> Result<Arc<ts_netstack_smoltcp::netsock::UdpSocket>> {
        let mut last_error = None;
        for _ in 0..MAX_SOCKET_BIND_ATTEMPTS {
            let endpoint = SocketAddr::new(local_ip, self.allocate_port());
            match self.command.udp_bind(endpoint).await {
                Ok(socket) => return Ok(Arc::new(socket)),
                Err(error) => last_error = Some(anyhow::anyhow!(error)),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no WireGuard local UDP port available")))
            .context("bind WireGuard UDP socket")
    }

    pub(crate) async fn open_udp(self: &Arc<Self>) -> Result<WireGuardUdp> {
        let udp = WireGuardUdp::new(Arc::clone(self)).await?;
        self.active_udp.fetch_add(1, Ordering::AcqRel);
        Ok(udp)
    }

    async fn native_probe(&self, timeout: Duration) -> Result<u64> {
        let (response, result) = oneshot::channel();
        self.driver_commands
            .send(DriverCommand::Probe {
                started: Instant::now(),
                response,
            })
            .await
            .context("WireGuard session driver stopped before native probe")?;
        tokio::time::timeout(timeout, result)
            .await
            .context("WireGuard native peer handshake timed out")?
            .context("WireGuard session driver stopped during native probe")?
            .map_err(anyhow::Error::msg)
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_meminfo_total_bytes(contents: &str) -> Option<u64> {
    for line in contents.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let value = parts.next()?.parse::<u64>().ok()?;
        let multiplier = match parts.next() {
            Some("kB") | None => 1024,
            Some("mB") => 1024 * 1024,
            Some("gB") => 1024 * 1024 * 1024,
            Some("B") => 1,
            Some(_) => return None,
        };
        return value.checked_mul(multiplier).filter(|&bytes| bytes > 0);
    }
    None
}

#[cfg(target_os = "linux")]
fn detect_total_memory_bytes() -> Option<u64> {
    let contents = std::fs::read_to_string("/proc/meminfo").ok()?;
    parse_proc_meminfo_total_bytes(&contents)
}

#[cfg(target_os = "macos")]
fn detect_total_memory_bytes() -> Option<u64> {
    let mut mib = [libc::CTL_HW, libc::HW_MEMSIZE];
    let mut total_bytes: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    // `mib` has length 2 and `total_bytes` is sized to receive `HW_MEMSIZE` (`u64`).
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            (&mut total_bytes as *mut u64).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && len == std::mem::size_of::<u64>() && total_bytes > 0).then_some(total_bytes)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn detect_total_memory_bytes() -> Option<u64> {
    None
}

fn derive_budget_bytes(total_memory_bytes: Option<u64>) -> usize {
    let Some(total_memory_bytes) = total_memory_bytes else {
        return DEFAULT_WIREGUARD_TCP_BUFFER_BUDGET_BYTES;
    };
    let target = total_memory_bytes / WIREGUARD_TCP_BUFFER_BUDGET_RAM_DIVISOR;
    target.clamp(
        MIN_WIREGUARD_TCP_BUFFER_BUDGET_BYTES as u64,
        MAX_WIREGUARD_TCP_BUFFER_BUDGET_BYTES as u64,
    ) as usize
}

fn tcp_socket_budget_permits(tcp_buffer_size: usize) -> Result<u32> {
    let total_bytes = tcp_buffer_size
        .checked_mul(2)
        .context("WireGuard TCP socket buffer size overflow")?;
    let permits = total_bytes.div_ceil(TCP_BUFFER_BUDGET_UNIT_BYTES).max(1);
    u32::try_from(permits)
        .context("WireGuard active TCP stream buffer budget permit count overflow")
}

#[derive(Debug, Default)]
struct BudgetWarnLimiter {
    last_warned: Option<Instant>,
    suppressed: usize,
}

impl BudgetWarnLimiter {
    fn record(&mut self, now: Instant) -> Option<usize> {
        match self.last_warned {
            Some(last) if now.saturating_duration_since(last) < TCP_BUFFER_BUDGET_WARN_INTERVAL => {
                self.suppressed = self.suppressed.saturating_add(1);
                None
            }
            _ => {
                let suppressed = std::mem::replace(&mut self.suppressed, 0);
                self.last_warned = Some(now);
                Some(suppressed)
            }
        }
    }
}

/// Process-wide buffer budget for active open WireGuard TCP streams across all
/// outbound and inbound netstacks.
///
/// Each permit represents 1 KiB of `rx + tx` TCP socket buffer capacity held
/// while a [`BudgetedWireGuardTcpStream`] is open. `geiserx_ts_netstack_smoltcp`
/// does not expose a socket-reap callback or live socket count, so permits are
/// released when the stream handle is dropped; closed sockets lingering in
/// smoltcp teardown states (such as `FIN_WAIT` or `TIME_WAIT`) release their
/// underlying netstack buffers asynchronously once smoltcp transitions them to
/// `Closed`.
#[derive(Clone, Debug)]
pub(super) struct WireGuardTcpBufferBudget {
    permits: Arc<Semaphore>,
    budget_bytes: usize,
    warn_limiter: Arc<Mutex<BudgetWarnLimiter>>,
}

static WIREGUARD_TCP_BUFFER_BUDGET: OnceLock<WireGuardTcpBufferBudget> = OnceLock::new();

impl WireGuardTcpBufferBudget {
    pub(super) fn global() -> &'static Self {
        WIREGUARD_TCP_BUFFER_BUDGET
            .get_or_init(|| Self::new(derive_budget_bytes(detect_total_memory_bytes())))
    }

    pub(super) fn new(budget_bytes: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(budget_bytes / TCP_BUFFER_BUDGET_UNIT_BYTES)),
            budget_bytes,
            warn_limiter: Arc::new(Mutex::new(BudgetWarnLimiter::default())),
        }
    }

    fn warn_pressure(&self, direction: &'static str, tcp_buffer_size: usize) {
        let suppressed = self
            .warn_limiter
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .record(Instant::now());
        if let Some(suppressed) = suppressed {
            tracing::warn!(
                direction,
                budget_bytes = self.budget_bytes,
                requested_bytes = tcp_buffer_size.saturating_mul(2),
                available_bytes = self
                    .permits
                    .available_permits()
                    .saturating_mul(TCP_BUFFER_BUDGET_UNIT_BYTES),
                suppressed,
                "WireGuard active TCP stream buffer budget contended or exhausted; closed sockets in smoltcp TIME_WAIT release netstack buffers asynchronously once Closed"
            );
        }
    }

    /// Non-blocking permit acquisition for inbound accepts so the listener loop
    /// never stalls accepting other ready work.
    pub(super) fn try_acquire(&self, tcp_buffer_size: usize) -> Result<OwnedSemaphorePermit> {
        let permits = tcp_socket_budget_permits(tcp_buffer_size)?;
        Arc::clone(&self.permits)
            .try_acquire_many_owned(permits)
            .map_err(|_| {
                self.warn_pressure("inbound", tcp_buffer_size);
                anyhow::anyhow!("WireGuard active TCP stream buffer budget exhausted")
            })
    }

    /// Outbound permit acquisition that waits up to `deadline` for an active
    /// stream to close before failing.
    pub(super) async fn acquire_outbound(
        &self,
        tcp_buffer_size: usize,
        deadline: tokio::time::Instant,
    ) -> Result<OwnedSemaphorePermit> {
        let permits = tcp_socket_budget_permits(tcp_buffer_size)?;
        match Arc::clone(&self.permits).try_acquire_many_owned(permits) {
            Ok(permit) => return Ok(permit),
            Err(tokio::sync::TryAcquireError::Closed) => {
                bail!("WireGuard active TCP stream buffer budget closed");
            }
            Err(tokio::sync::TryAcquireError::NoPermits) => {
                self.warn_pressure("outbound", tcp_buffer_size);
            }
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            bail!("WireGuard active TCP stream buffer budget exhausted");
        }
        match tokio::time::timeout_at(
            deadline,
            Arc::clone(&self.permits).acquire_many_owned(permits),
        )
        .await
        {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => bail!("WireGuard active TCP stream buffer budget closed"),
            Err(_) => bail!(
                "WireGuard active TCP stream buffer budget exhausted after waiting {remaining:?}"
            ),
        }
    }

    #[cfg(test)]
    pub(super) fn available_permits(&self) -> usize {
        self.permits.available_permits()
    }
}

/// An active WireGuard netstack TCP stream holding its active-stream TCP buffer
/// budget permits until dropped.
///
/// Dropping the stream releases its budget permits immediately while smoltcp
/// reaps the underlying socket buffers asynchronously once it reaches `Closed`.
pub(crate) struct BudgetedWireGuardTcpStream<S = ts_netstack_smoltcp::netsock::TcpStream> {
    inner: S,
    _budget_permit: OwnedSemaphorePermit,
}

impl<S> BudgetedWireGuardTcpStream<S> {
    pub(super) fn new(inner: S, budget_permit: OwnedSemaphorePermit) -> Self {
        Self {
            inner,
            _budget_permit: budget_permit,
        }
    }
}

impl<S: fmt::Debug> fmt::Debug for BudgetedWireGuardTcpStream<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BudgetedWireGuardTcpStream")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for BudgetedWireGuardTcpStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BudgetedWireGuardTcpStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(context, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

struct OwnedWireGuardStream {
    inner: BudgetedWireGuardTcpStream,
    session: Arc<WireGuardSession>,
}

impl Drop for OwnedWireGuardStream {
    fn drop(&mut self) {
        self.session.active_tcp.fetch_sub(1, Ordering::AcqRel);
    }
}

impl AsyncRead for OwnedWireGuardStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl AsyncWrite for OwnedWireGuardStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(context, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct PoolKey {
    scope: String,
    identity_digest: [u8; 32],
    physical_dial: super::PhysicalDialIdentity,
    ecn: EcnMode,
}

static SESSION_POOL: OnceLock<Mutex<HashMap<PoolKey, Arc<WireGuardSession>>>> = OnceLock::new();
static SESSION_LOCKS: OnceLock<Mutex<HashMap<PoolKey, Weak<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();

fn session_pool() -> &'static Mutex<HashMap<PoolKey, Arc<WireGuardSession>>> {
    SESSION_POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn connect_lock(key: &PoolKey) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = SESSION_LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap();
    locks.retain(|_, lock| lock.strong_count() > 0);
    if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key.clone(), Arc::downgrade(&lock));
    lock
}

fn cached_session(key: &PoolKey) -> Option<Arc<WireGuardSession>> {
    let mut pool = session_pool().lock().unwrap();
    if pool.get(key).is_some_and(|session| !session.is_healthy()) {
        pool.remove(key);
        super::pool_metrics::telemetry("wireguard").record_rebuild();
    }
    let session = pool.get(key).cloned();
    sync_pool_metrics(&pool);
    if session.is_some() {
        super::pool_metrics::telemetry("wireguard").record_reuse();
    }
    session
}

fn sync_pool_metrics(pool: &HashMap<PoolKey, Arc<WireGuardSession>>) {
    super::pool_metrics::telemetry("wireguard").sync_from_pool_iter(
        pool.values().map(|_| 1),
        pool.values().map(|session| {
            usize::from(
                session.active_tcp.load(Ordering::Acquire) > 0
                    || session.active_udp.load(Ordering::Acquire) > 0,
            )
        }),
    );
}

fn configured_runtime_status(
    config: &WireGuardConfig,
    chained_transport: bool,
) -> WireGuardRuntimeStatus {
    let transport = if config.listen_port.is_some() {
        "listen"
    } else if chained_transport {
        "underlying_policy"
    } else {
        "direct"
    };
    WireGuardRuntimeStatus {
        state: "idle".into(),
        transport: transport.into(),
        local_addresses: config
            .self_ipv4
            .map(IpAddr::V4)
            .into_iter()
            .chain(config.self_ipv6.map(IpAddr::V6))
            .map(|address| address.to_string())
            .collect(),
        dns_servers: config.dns_servers.iter().map(ToString::to_string).collect(),
        active_tcp: 0,
        active_udp: 0,
        peers: config
            .peers
            .iter()
            .map(|peer| WireGuardPeerStatus {
                endpoint: configured_peer_endpoint(peer),
                transport: transport.into(),
                transport_endpoint: None,
                allowed_ip_routes: peer.allowed_ips.len(),
                handshake_state: "idle".into(),
                last_handshake_age_ms: None,
                error: None,
            })
            .collect(),
        error: None,
    }
}

pub(crate) fn runtime_status(
    scope: &str,
    config: &WireGuardConfig,
    ecn: EcnMode,
    chained_transport: bool,
) -> WireGuardRuntimeStatus {
    let mut report = configured_runtime_status(config, chained_transport);
    let session = session_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .find(|(key, _)| {
            key.scope == scope && key.identity_digest == config.identity_digest && key.ecn == ecn
        })
        .map(|(_, session)| Arc::clone(session));
    let Some(session) = session else {
        return report;
    };
    session.populate_runtime_status(&mut report, config);
    report
}

impl WireGuardSession {
    fn populate_runtime_status(
        &self,
        report: &mut WireGuardRuntimeStatus,
        config: &WireGuardConfig,
    ) {
        report.active_tcp = self.active_tcp.load(Ordering::Acquire);
        report.active_udp = self.active_udp.load(Ordering::Acquire);
        let healthy = self.is_healthy();
        let runtime = self
            .runtime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        report.error = runtime.error.clone();
        report.peers = config
            .peers
            .iter()
            .zip(&runtime.peers)
            .map(|(peer, status)| {
                let last_handshake_age_ms = status.last_handshake.map(|handshake| {
                    handshake.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
                });
                let handshake_state = if status.last_handshake.is_some() {
                    "ready"
                } else if status.handshake_started.is_some() {
                    "initiating"
                } else if healthy {
                    "waiting"
                } else {
                    "failed"
                };
                WireGuardPeerStatus {
                    endpoint: configured_peer_endpoint(peer),
                    transport: status.transport.clone(),
                    transport_endpoint: status.transport_endpoint.clone(),
                    allowed_ip_routes: peer.allowed_ips.len(),
                    handshake_state: handshake_state.into(),
                    last_handshake_age_ms,
                    error: status.error.clone(),
                }
            })
            .collect();
        let ready = runtime
            .peers
            .iter()
            .any(|peer| peer.last_handshake.is_some());
        drop(runtime);
        report.state = if healthy {
            if ready { "ready" } else { "starting" }
        } else {
            if report.error.is_none() {
                report.error = Some("WireGuard session tasks stopped".into());
            }
            "failed"
        }
        .into();
    }
}

fn store_session(key: PoolKey, session: Arc<WireGuardSession>) {
    let telemetry = super::pool_metrics::telemetry("wireguard");
    let mut pool = session_pool().lock().unwrap();
    pool.retain(|_, session| session.is_healthy());
    let evicts = !pool.contains_key(&key) && pool.len() >= MAX_POOLED_SESSIONS;
    insert_bounded_session(&mut pool, key, session, MAX_POOLED_SESSIONS);
    if evicts {
        telemetry.record_eviction();
    }
    sync_pool_metrics(&pool);
}

fn insert_bounded_session<K, V>(
    pool: &mut HashMap<K, Arc<V>>,
    key: K,
    session: Arc<V>,
    capacity: usize,
) where
    K: Clone + Eq + Hash,
{
    assert!(capacity > 0, "session pool capacity must be non-zero");
    while !pool.contains_key(&key) && pool.len() >= capacity {
        let evicted = pool
            .iter()
            .find(|(_, session)| Arc::strong_count(session) == 1)
            .map(|(key, _)| key.clone())
            .or_else(|| pool.keys().next().cloned());
        let evicted = evicted.expect("a full session pool must contain an entry");
        pool.remove(&evicted);
    }
    pool.insert(key, session);
}

pub(crate) async fn session_reused<F, Fut>(
    scope: String,
    config: Arc<WireGuardConfig>,
    physical_dial: super::PhysicalDialIdentity,
    ecn: EcnMode,
    inbound: Option<PeerInboundSlot>,
    make_transports: F,
) -> Result<Arc<WireGuardSession>>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<Vec<PeerTransport>>> + Send,
{
    let key = PoolKey {
        scope,
        identity_digest: config.identity_digest,
        physical_dial,
        ecn,
    };
    if let Some(session) = cached_session(&key) {
        return Ok(session);
    }
    let lock = connect_lock(&key);
    let _guard = lock.lock().await;
    if let Some(session) = cached_session(&key) {
        return Ok(session);
    }
    let telemetry = super::pool_metrics::telemetry("wireguard");
    telemetry.record_miss();
    let transports = make_transports().await?;
    let session = WireGuardSession::start(config, transports, ecn, inbound)
        .await
        .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Connect))?;
    tracing::debug!(scope = %key.scope, "created WireGuard session");
    store_session(key, Arc::clone(&session));
    telemetry.record_created();
    Ok(session)
}

pub(crate) async fn native_probe_reused<F, Fut>(
    scope: String,
    config: Arc<WireGuardConfig>,
    physical_dial: super::PhysicalDialIdentity,
    ecn: EcnMode,
    inbound: Option<PeerInboundSlot>,
    make_transports: F,
    probe_timeout: Duration,
) -> Result<u64>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<Vec<PeerTransport>>> + Send,
{
    let budget = probe_timeout.saturating_add(INITIALIZATION_ALLOWANCE);
    tokio::time::timeout(budget, async {
        let session =
            session_reused(scope, config, physical_dial, ecn, inbound, make_transports).await?;
        session.native_probe(probe_timeout).await
    })
    .await
    .context("WireGuard native probe exceeded initialization and probe budget")?
}

/// A session shared with a replacement engine.
pub(crate) struct SessionAdoption {
    session: Arc<WireGuardSession>,
    key: PoolKey,
}

impl SessionAdoption {
    pub(crate) fn session(&self) -> &Arc<WireGuardSession> {
        &self.session
    }

    /// Pool the session under `scope` too, unless a healthy session holds it.
    pub(crate) fn alias(&self, scope: String) {
        let key = PoolKey {
            scope,
            ..self.key.clone()
        };
        let mut pool = session_pool().lock().unwrap();
        if pool.get(&key).is_some_and(|current| current.is_healthy()) {
            return;
        }
        pool.insert(key, Arc::clone(&self.session));
        sync_pool_metrics(&pool);
    }
}

/// Share the healthy session pooled under `previous_scope` under `scope`
/// as well, when its section, physical dial and ECN mode are unchanged.
pub(crate) fn adopt_session(
    previous_scope: String,
    scope: String,
    config: &WireGuardConfig,
    physical_dial: super::PhysicalDialIdentity,
    ecn: EcnMode,
) -> Option<SessionAdoption> {
    let key = |scope| PoolKey {
        scope,
        identity_digest: config.identity_digest,
        physical_dial,
        ecn,
    };
    let mut pool = session_pool().lock().unwrap();
    let session = pool
        .get(&key(previous_scope))
        .filter(|session| session.is_healthy())
        .cloned()?;
    let scope = key(scope);
    if pool.get(&scope).is_some_and(|current| current.is_healthy()) {
        return None;
    }
    pool.insert(scope.clone(), Arc::clone(&session));
    sync_pool_metrics(&pool);
    Some(SessionAdoption {
        session,
        key: scope,
    })
}

pub(crate) fn clear_session_scopes(prefix: &str) {
    let mut pool = session_pool().lock().unwrap();
    pool.retain(|key, _| !key.scope.starts_with(prefix));
    sync_pool_metrics(&pool);
    drop(pool);
    if let Some(locks) = SESSION_LOCKS.get() {
        locks
            .lock()
            .unwrap()
            .retain(|key, _| !key.scope.starts_with(prefix));
    }
}

enum UdpReceive {
    Packet(SocketAddr, Bytes),
    Error(String),
}

#[derive(Default)]
struct UdpNameCache {
    entries: HashMap<SocketAddr, (String, Instant)>,
}

impl UdpNameCache {
    fn record(&mut self, remote: SocketAddr, host: &str, now: Instant) {
        // Numeric destinations already round-trip through the IP fallback.
        // Remove any old domain mapping when the caller switches to an IP.
        if host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok()
        {
            self.entries.remove(&remote);
            return;
        }
        if let Some((name, touched)) = self.entries.get_mut(&remote) {
            host.clone_into(name);
            *touched = now;
            return;
        }
        // Hits do not scan the table. Expired entries are necessarily older
        // than live entries, so capacity eviction reclaims them first.
        if self.entries.len() >= MAX_UDP_NAME_ENTRIES {
            let oldest = self
                .entries
                .iter()
                .map(|(remote, (_, touched))| (*touched, *remote))
                .min()
                .map(|(_, remote)| remote);
            if let Some(oldest) = oldest {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(remote, (host.to_string(), now));
    }

    fn lookup(&mut self, remote: SocketAddr, now: Instant) -> Option<String> {
        if self.entries.get(&remote).is_some_and(|(_, touched)| {
            now.saturating_duration_since(*touched) >= UDP_NAME_IDLE_TTL
        }) {
            self.entries.remove(&remote);
            return None;
        }
        self.entries.get_mut(&remote).map(|(name, touched)| {
            *touched = now;
            name.clone()
        })
    }
}

pub(crate) struct WireGuardUdp {
    session: Arc<WireGuardSession>,
    ipv4: Option<Arc<ts_netstack_smoltcp::netsock::UdpSocket>>,
    ipv6: Option<Arc<ts_netstack_smoltcp::netsock::UdpSocket>>,
    incoming: mpsc::Receiver<UdpReceive>,
    tasks: Vec<JoinHandle<()>>,
    names: UdpNameCache,
}

impl WireGuardUdp {
    async fn new(session: Arc<WireGuardSession>) -> Result<Self> {
        let ipv4 = match session.config.self_ipv4 {
            Some(address) => Some(session.bind_udp(IpAddr::V4(address)).await?),
            None => None,
        };
        let ipv6 = match session.config.self_ipv6 {
            Some(address) => Some(session.bind_udp(IpAddr::V6(address)).await?),
            None => None,
        };
        let (sender, incoming) = mpsc::channel(NETWORK_PACKET_QUEUE);
        let mut tasks = Vec::new();
        for socket in ipv4.iter().chain(ipv6.iter()) {
            let socket = Arc::clone(socket);
            let sender = sender.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    match socket.recv_from_bytes().await {
                        Ok((remote, packet)) => {
                            if sender
                                .send(UdpReceive::Packet(remote, packet))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        Err(error) => {
                            let _ = sender
                                .send(UdpReceive::Error(format!(
                                    "WireGuard UDP receive failed: {error}"
                                )))
                                .await;
                            return;
                        }
                    }
                }
            }));
        }
        drop(sender);
        Ok(Self {
            session,
            ipv4,
            ipv6,
            incoming,
            tasks,
            names: UdpNameCache::default(),
        })
    }

    pub(crate) async fn send(&mut self, host: &str, port: u16, payload: &[u8]) -> Result<()> {
        let addresses = self.session.resolve_target(host).await?;
        let mut last_error = None;
        for address in addresses {
            if let Err(error) = self.session.route_for(address) {
                last_error = Some(error);
                continue;
            }
            let socket = match address {
                IpAddr::V4(_) => self.ipv4.as_ref(),
                IpAddr::V6(_) => self.ipv6.as_ref(),
            };
            let Some(socket) = socket else {
                continue;
            };
            let remote = SocketAddr::new(address, port);
            match socket.send_to(remote, payload).await {
                Ok(()) => {
                    self.names.record(remote, host, Instant::now());
                    return Ok(());
                }
                Err(error) => last_error = Some(anyhow::anyhow!(error)),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            anyhow::anyhow!("WireGuard resolved `{host}` to no usable UDP destination")
        }))
    }

    pub(crate) async fn recv(&mut self) -> Result<UdpSessionPacket> {
        match self.incoming.recv().await {
            Some(UdpReceive::Packet(remote, packet)) => Ok((
                self.names
                    .lookup(remote, Instant::now())
                    .unwrap_or_else(|| remote.ip().to_string()),
                remote.port(),
                packet.to_vec(),
            )),
            Some(UdpReceive::Error(error)) => bail!(error),
            None => bail!("WireGuard UDP receive tasks stopped"),
        }
    }
}

impl Drop for WireGuardUdp {
    fn drop(&mut self) {
        self.session.active_udp.fetch_sub(1, Ordering::AcqRel);
        for task in &self.tasks {
            task.abort();
        }
    }
}

// One deadline includes bind/send/UDP receive and every TCP fallback read.
// UDP callers cannot rely on the outer TCP connect deadline for protection.
async fn complete_dns_exchange<T>(exchange: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(DNS_QUERY_TIMEOUT, exchange)
        .await
        .context("tunneled DNS exchange timed out")?
}

#[derive(Clone)]
struct DnsCacheEntry {
    addresses: Vec<IpAddr>,
    expires: Instant,
}

impl WireGuardSession {
    async fn resolve_target(self: &Arc<Self>, host: &str) -> Result<Vec<IpAddr>> {
        let host = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.');
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(vec![address]);
        }
        if host.is_empty() {
            bail!("WireGuard destination host is empty");
        }
        let mut cache_key = host.to_ascii_lowercase();
        // `[Host]` comes before the session's own DNS. An alias is one hop:
        // the target is resolved by the session without another match.
        let resolver = self.endpoint_resolver.load_full();
        if let Some(resolver) = resolver {
            match resolver.resolve_host_item(&cache_key).await {
                SessionHostItem::Unmapped => {}
                SessionHostItem::Invalid => {
                    bail!("[Host] item for `{host}` is invalid");
                }
                SessionHostItem::Addresses(addresses) => {
                    let addresses = self.order_routable(addresses);
                    if addresses.is_empty() {
                        bail!("[Host] addresses for `{host}` are not routable through WireGuard");
                    }
                    return Ok(addresses);
                }
                SessionHostItem::Alias(target) => {
                    let target = target.trim_end_matches('.').to_ascii_lowercase();
                    if let Ok(address) = target.parse::<IpAddr>() {
                        return Ok(vec![address]);
                    }
                    cache_key = target;
                }
            }
        }
        if let Some(entry) = self.dns_cache.read().await.get(&cache_key)
            && entry.expires > Instant::now()
        {
            return Ok(entry.addresses.clone());
        }

        let flight = self.dns_flights.join(&cache_key)?;
        flight
            .run(|| self.resolve_target_uncached(&cache_key))
            .await
    }

    /// Keeps addresses this session can route, preferred family first.
    fn order_routable(&self, mut addresses: Vec<IpAddr>) -> Vec<IpAddr> {
        addresses.retain(|address| {
            self.config.local_ip_for(*address).is_some() && self.config.peer_for(*address).is_some()
        });
        addresses.sort_by_key(|address| {
            if address.is_ipv6() == self.config.prefer_ipv6 {
                0
            } else {
                1
            }
        });
        addresses.dedup();
        addresses
    }

    async fn resolve_target_uncached(self: &Arc<Self>, host: &str) -> Result<Vec<IpAddr>> {
        // Close the race between the initial cache check and joining a flight.
        if let Some(entry) = self.dns_cache.read().await.get(host)
            && entry.expires > Instant::now()
        {
            return Ok(entry.addresses.clone());
        }
        let servers = self.effective_dns_servers()?;
        if servers.is_empty() {
            bail!(
                "WireGuard policy has no dns-server; hostname destination `{host}` is unavailable"
            );
        }
        let started = Instant::now();
        let answer = query_address_families(
            async {
                let answer = if self.config.self_ipv4.is_some() {
                    self.query_dns_family(host, 1, &servers).await
                } else {
                    Ok(AddressAnswer::default())
                }?;
                Ok(retain_routable_addresses(&self.config, answer))
            },
            async {
                let answer = if self.config.self_ipv6.is_some() {
                    self.query_dns_family(host, 28, &servers).await
                } else {
                    Ok(AddressAnswer::default())
                }?;
                Ok(retain_routable_addresses(&self.config, answer))
            },
        )
        .await
        .with_context(|| format!("WireGuard DNS resolution of `{host}`"))?;
        // Age conservatively from before the queries, so waiting for the other
        // address family never extends a short TTL. TTL zero is never cached.
        let expires = answer.ttl.and_then(|ttl| started.checked_add(ttl));
        let addresses = self.order_routable(answer.ips);
        if addresses.is_empty() {
            bail!("WireGuard DNS resolution of `{host}` returned no routable A/AAAA answers");
        }

        let Some(expires) = expires.filter(|expires| *expires > Instant::now()) else {
            return Ok(addresses);
        };
        let mut cache = self.dns_cache.write().await;
        cache.retain(|_, entry| entry.expires > Instant::now());
        if cache.len() >= MAX_DNS_CACHE_ENTRIES
            && let Some(evicted) = cache.keys().next().cloned()
        {
            cache.remove(&evicted);
        }
        cache.insert(
            host.to_string(),
            DnsCacheEntry {
                addresses: addresses.clone(),
                expires,
            },
        );
        Ok(addresses)
    }

    async fn query_dns_family(
        self: &Arc<Self>,
        host: &str,
        query_type: u16,
        servers: &[SocketAddr],
    ) -> Result<AddressAnswer> {
        let mut last_error = None;
        for server in servers {
            match self.query_dns(*server, host, query_type).await {
                Ok(answer) => return Ok(answer),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no tunneled DNS servers available")))
    }

    fn effective_dns_servers(&self) -> Result<Vec<SocketAddr>> {
        let mut servers = Vec::new();
        let include_system = self.config.dns_servers.contains(&DnsServer::System);
        servers.extend(
            self.config
                .dns_servers
                .iter()
                .filter_map(|server| match server {
                    DnsServer::Address(address) => Some(*address),
                    DnsServer::System => None,
                }),
        );
        if include_system {
            servers.extend(system_dns_servers()?);
        }
        servers.retain(|server| {
            self.config.local_ip_for(server.ip()).is_some()
                && self.config.peer_for(server.ip()).is_some()
        });
        let mut seen = std::collections::HashSet::new();
        servers.retain(|server| seen.insert(*server));
        Ok(servers)
    }

    async fn query_dns(
        self: &Arc<Self>,
        server: SocketAddr,
        host: &str,
        query_type: u16,
    ) -> Result<AddressAnswer> {
        complete_dns_exchange(self.query_dns_inner(server, host, query_type))
            .await
            .with_context(|| format!("tunneled DNS exchange with {server}"))
    }

    async fn query_dns_inner(
        self: &Arc<Self>,
        server: SocketAddr,
        host: &str,
        query_type: u16,
    ) -> Result<AddressAnswer> {
        self.route_for(server.ip())?;
        let id = rand::random::<u16>();
        let query = build_dns_query(id, host, query_type)?;
        let local_ip = self
            .config
            .local_ip_for(server.ip())
            .expect("route_for checked DNS family");
        let socket = self.bind_udp(local_ip).await?;
        socket
            .send_to(server, &query)
            .await
            .map_err(anyhow::Error::msg)
            .with_context(|| format!("send tunneled DNS query to {server}"))?;
        let received = tokio::time::timeout(DNS_QUERY_TIMEOUT, socket.recv_from_bytes())
            .await
            .with_context(|| format!("tunneled DNS query to {server} timed out"))?
            .map_err(anyhow::Error::msg)
            .with_context(|| format!("receive tunneled DNS response from {server}"))?;
        if received.0 != server {
            bail!(
                "tunneled DNS response came from {}, expected {server}",
                received.0
            );
        }
        if let Some(answer) = parse_address_response(&query, &received.1, true)? {
            return Ok(answer);
        }

        let mut stream = self.connect_ip(server, DNS_QUERY_TIMEOUT).await?;
        let length = u16::try_from(query.len()).context("WireGuard DNS query is too large")?;
        stream.write_all(&length.to_be_bytes()).await?;
        stream.write_all(&query).await?;
        let response_length = stream.read_u16().await?;
        let mut response = vec![0; usize::from(response_length)];
        stream.read_exact(&mut response).await?;
        parse_address_response(&query, &response, false)?
            .context("truncated DNS response after TCP fallback")
    }
}

fn retain_routable_addresses(config: &WireGuardConfig, mut answer: AddressAnswer) -> AddressAnswer {
    answer.ips.retain(|address| {
        config.local_ip_for(*address).is_some() && config.peer_for(*address).is_some()
    });
    answer
}

fn system_dns_servers() -> Result<Vec<SocketAddr>> {
    let contents = std::fs::read_to_string("/etc/resolv.conf")
        .context("read /etc/resolv.conf for WireGuard dns-server=system")?;
    let servers = contents
        .lines()
        .filter_map(|line| {
            let line = line.split('#').next()?.trim();
            let address = line.strip_prefix("nameserver")?.trim();
            address
                .split_whitespace()
                .next()?
                .parse::<IpAddr>()
                .ok()
                .map(|address| SocketAddr::new(address, 53))
        })
        .collect::<Vec<_>>();
    if servers.is_empty() {
        bail!("/etc/resolv.conf contains no usable nameserver for WireGuard");
    }
    Ok(servers)
}

fn build_dns_query(id: u16, host: &str, query_type: u16) -> Result<Vec<u8>> {
    let mut query = Vec::with_capacity(host.len() + 32);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&0x0100u16.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    query.extend_from_slice(&[0; 6]);
    let mut encoded_name_length = 1usize;
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid DNS label in WireGuard destination `{host}`");
        }
        encoded_name_length += label.len() + 1;
        if encoded_name_length > 255 {
            bail!("WireGuard destination name `{host}` is longer than 255 DNS octets");
        }
        query.push(u8::try_from(label.len()).expect("DNS label checked at 63 bytes"));
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&query_type.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    Ok(query)
}
