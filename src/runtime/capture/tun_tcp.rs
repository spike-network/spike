//! Dual-stack TCP/UDP flow adaptation around one Linux TUN queue.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::profile::IpRewriteRules;
use crate::runtime::capture::CaptureSnapshot;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
))]
use crate::runtime::capture::tun::TunPacketFraming;
pub(crate) use crate::runtime::network::tun_packet::TunUdpDatagram;
use crate::runtime::network::tun_packet::TunUdpFlow;
#[cfg(test)]
pub(crate) use crate::runtime::network::tun_packet::parse_ipv4_udp_packet;
#[cfg(all(test, unix))]
use crate::runtime::network::tun_packet::parse_ipv6_udp_packet;
use crate::runtime::network::tun_packet::{
    Ipv4FragmentKey, TunPacketSink, TunPackets, fragment_ipv4_packet, fragment_ipv6_packet_to_mtu,
    internet_checksum, ipv4_fragment_metadata, ipv6_pseudo_header, parse_ipv6_transport,
    valid_unicast_ip_endpoint,
};
#[cfg(all(test, unix))]
use crate::runtime::network::tun_packet::{
    encode_ipv4_udp_admin_prohibited, encode_ipv6_udp_admin_prohibited,
};
#[cfg(any(all(test, unix), feature = "bench-internals"))]
use crate::runtime::network::tun_packet::{encode_ipv4_udp_reply, encode_ipv6_udp_reply};
use crate::runtime::observability::readiness::RuntimeComponentGuard;
use crate::runtime::stats::RuntimeMetrics;
use crate::runtime::{TunDevice, TunDeviceConfig};
use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use smallvec::smallvec;
use smoltcp::iface::{Config as InterfaceConfig, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;

const TCP_BUFFER_SIZE: usize = 64 * 1024;
/// Receive and send buffer size for flows within the wide-buffer budget.
/// A client's upload or download is capped at one window per round trip:
/// 512 KiB at 50 ms is about 84 Mbit/s, and the 64 KiB fallback avoids the
/// severe high-RTT cliff once many idle flows are open.
const TCP_WIDE_RECEIVE_BUFFER_SIZE: usize = 512 * 1024;
/// Bytes all wide buffers may hold together. Flows opened past it use
/// `TCP_BUFFER_SIZE` until earlier flows close.
const TCP_WIDE_RECEIVE_BUDGET: usize = 256 * 1024 * 1024;
const TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a flow closed for writing may wait for the peer to finish after
/// its owner is gone.
const TCP_LINGER_TIMEOUT: Duration = Duration::from_secs(30);
/// Ownerless half-closed flows hold no connection permit; past this count a
/// dropped stream resets at once instead of lingering.
const MAX_LINGERING_FLOWS: usize = 1024;
const MAX_DEVICE_PACKET_QUEUE: usize = 512;
const MAX_STACK_POLLS_PER_TURN: usize = 512;
const MAX_DRIVER_SLEEP: Duration = Duration::from_secs(1);
/// Frames read per readiness before the driver runs the stack again.
/// Large enough to ingest a full 64 KiB Linux TCP GSO super-frame in one batch.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
))]
const TUN_READ_BATCH: usize = 64;
/// Packets written per readiness before the driver runs the stack again.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
))]
const TUN_WRITE_BATCH: usize = 64;
/// Shorter frames are copied out of the read buffer, which costs less than
/// preparing a replacement for it.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
))]
const MIN_SWAPPED_FRAME_LEN: usize = 512;
const UDP_PACKET_CHANNEL_SIZE: usize = 1024;
/// Maximum consecutive UDP packets while TCP egress is also ready.
const UDP_PRIORITY_BURST: usize = 16;

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench;
#[cfg(all(test, unix))]
mod flow_tests;
mod fragment;
#[cfg_attr(not(test), allow(dead_code))]
mod icmp;
#[cfg(all(
    test,
    any(target_os = "linux", target_os = "android", target_os = "macos")
))]
mod icmp_binding_tests;
#[cfg(windows)]
mod icmp_windows;
mod stack;
#[cfg(all(test, unix))]
mod tests;

use fragment::*;
use icmp::*;
pub(crate) use stack::TunAcceptedConnection;
use stack::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TunEgressClass {
    Tcp,
    Udp,
}

/// Existing fragment ranges are kept non-overlapping, so only the closest
/// predecessor and successor can intersect a new range.

#[derive(Debug, Default)]
struct TunEgressScheduler {
    consecutive_udp: usize,
}

impl TunEgressScheduler {
    fn select(
        &self,
        udp_ready: bool,
        tcp_ready: bool,
        udp_priority: bool,
    ) -> Option<TunEgressClass> {
        match (udp_ready, tcp_ready) {
            (false, false) => None,
            (true, false) => Some(TunEgressClass::Udp),
            (false, true) => Some(TunEgressClass::Tcp),
            (true, true) if udp_priority && self.consecutive_udp < UDP_PRIORITY_BURST => {
                Some(TunEgressClass::Udp)
            }
            (true, true) => Some(TunEgressClass::Tcp),
        }
    }

    fn record_sent(&mut self, class: TunEgressClass) {
        match class {
            TunEgressClass::Udp => {
                self.consecutive_udp = self.consecutive_udp.saturating_add(1);
            }
            TunEgressClass::Tcp => self.consecutive_udp = 0,
        }
    }
}

pub(crate) struct TunUdpIo {
    pub incoming: mpsc::Receiver<TunUdpDatagram>,
    pub packet_sink: TunPacketSink,
}
enum DriverCommand {
    StopAccepting(oneshot::Sender<()>),
    Shutdown,
}

#[derive(Debug)]
enum TunIcmpPacket {
    Ipv4 {
        source: Ipv4Addr,
        destination: Ipv4Addr,
        payload: Vec<u8>,
    },
    Ipv6 {
        source: Ipv6Addr,
        destination: Ipv6Addr,
        payload: Vec<u8>,
    },
}

impl TunIcmpPacket {
    fn source(&self) -> IpAddr {
        match self {
            Self::Ipv4 { source, .. } => IpAddr::V4(*source),
            Self::Ipv6 { source, .. } => IpAddr::V6(*source),
        }
    }

    fn destination(&self) -> IpAddr {
        match self {
            Self::Ipv4 { destination, .. } => IpAddr::V4(*destination),
            Self::Ipv6 { destination, .. } => IpAddr::V6(*destination),
        }
    }

    fn message_type(&self) -> u8 {
        match self {
            Self::Ipv4 { payload, .. } | Self::Ipv6 { payload, .. } => payload[0],
        }
    }

    fn message_code(&self) -> u8 {
        match self {
            Self::Ipv4 { payload, .. } | Self::Ipv6 { payload, .. } => payload[1],
        }
    }

    fn into_parts(self) -> (IpAddr, IpAddr, Vec<u8>) {
        match self {
            Self::Ipv4 {
                source,
                destination,
                payload,
            } => (IpAddr::V4(source), IpAddr::V4(destination), payload),
            Self::Ipv6 {
                source,
                destination,
                payload,
            } => (IpAddr::V6(source), IpAddr::V6(destination), payload),
        }
    }
}

struct DriverChannels {
    accepted: mpsc::UnboundedSender<TunAcceptedConnection>,
    udp_incoming: mpsc::Sender<TunUdpDatagram>,
    udp_outbound: mpsc::Receiver<Vec<u8>>,
    icmp_incoming: mpsc::Sender<TunIcmpPacket>,
    commands: mpsc::UnboundedReceiver<DriverCommand>,
}

struct TunIngressPolicy {
    udp_priority: bool,
    ip_rewrite: Arc<IpRewriteRules>,
}

struct TunDriverConfig {
    mtu: usize,
    ipv6_enabled: bool,
    metrics: Arc<RuntimeMetrics>,
}

/// Owns one or more sharded TUN queue tasks. New handshakes can be stopped
/// independently from the drivers so established streams continue to drain
/// during runtime shutdown.
pub(crate) struct TunTcpRuntime {
    accepted: mpsc::UnboundedReceiver<TunAcceptedConnection>,
    udp_io: Option<TunUdpIo>,
    icmp_runtime: Option<TunIcmpRuntime>,
    commands: Vec<mpsc::UnboundedSender<DriverCommand>>,
    tasks: Vec<JoinHandle<Result<()>>>,
    accepting: bool,
}

impl TunTcpRuntime {
    pub(crate) fn start<S: CaptureSnapshot>(
        device: TunDevice,
        semaphore: Arc<Semaphore>,
        state: Arc<ArcSwap<S>>,
        readiness_guard: RuntimeComponentGuard,
        metrics: Arc<RuntimeMetrics>,
        #[cfg(target_os = "macos")] physical: Option<crate::runtime::outbound::InterfaceBinding>,
    ) -> Result<Self> {
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            windows
        ))]
        {
            let config = device.config().clone();
            let queues = device.into_queues();
            let queue_count = queues.len().max(1);
            #[cfg(unix)]
            for queue in &queues {
                queue
                    .enable_nonblocking_io()
                    .context("put TUN queue in nonblocking mode")?;
            }
            #[cfg(target_os = "macos")]
            crate::runtime::capture::peer_host::HostPassthrough::for_metrics(&metrics)
                .set_physical(physical);
            let (accepted_tx, accepted) = mpsc::unbounded_channel();
            let (udp_tx, udp_incoming) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
            let (packet_tx, packet_rx) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
            let (icmp_tx, icmp_rx) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
            let ipv6_enabled = config.ipv6_address.is_some();
            let icmp_runtime = TunIcmpRuntime::start(
                icmp_rx,
                packet_tx.clone(),
                Arc::clone(&state),
                config.mtu as usize,
                ipv6_enabled,
            )?;
            #[cfg(target_os = "macos")]
            let host_tun =
                crate::runtime::capture::peer_host::HostPassthrough::for_metrics(&metrics)
                    .register(
                        config.name.clone(),
                        TunPacketSink::new(packet_tx.clone(), config.mtu as usize),
                    );
            let per_queue_wide_budget =
                (TCP_WIDE_RECEIVE_BUDGET / queue_count).max(TCP_WIDE_FLOW_BUFFER_BYTES);
            let stacks: Arc<[Arc<SharedStack>]> = queues
                .iter()
                .map(|queue| {
                    SharedStack::with_checksum_offload_and_budget(
                        &config,
                        queue.vnet_csum_offload(),
                        per_queue_wide_budget,
                    )
                    .map(Arc::new)
                })
                .collect::<Result<Vec<_>>>()?
                .into();
            let shared_fragments =
                (queue_count > 1).then(|| Arc::new(SharedFragmentReassemblers::default()));
            let readiness_guard = Arc::new(readiness_guard);
            let mut packet_rx = Some(packet_rx);
            #[cfg(target_os = "macos")]
            let mut host_tun = Some(host_tun);
            let mut commands = Vec::with_capacity(queue_count);
            let mut tasks = Vec::with_capacity(queue_count);
            for (queue_index, queue) in queues.into_iter().enumerate() {
                let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
                let udp_outbound = match packet_rx.take() {
                    Some(rx) => rx,
                    None => {
                        let (_, closed_rx) = mpsc::channel(1);
                        closed_rx
                    }
                };
                let queue_stacks = Arc::clone(&stacks);
                let queue_fragments = match &shared_fragments {
                    Some(shared) => DriverFragments::Shared(Arc::clone(shared)),
                    None => DriverFragments::Local(FragmentReassemblers::default()),
                };
                let queue_state = Arc::clone(&state);
                let queue_semaphore = Arc::clone(&semaphore);
                let queue_accepted = accepted_tx.clone();
                let queue_udp = udp_tx.clone();
                let queue_icmp = icmp_tx.clone();
                let queue_metrics = Arc::clone(&metrics);
                let queue_guard = Arc::clone(&readiness_guard);
                #[cfg(target_os = "macos")]
                let queue_host_tun = host_tun.take();
                let mtu = config.mtu as usize;
                let task = tokio::spawn(async move {
                    let _readiness_guard = queue_guard;
                    #[cfg(target_os = "macos")]
                    let _host_tun = queue_host_tun;
                    run_tun_driver(
                        queue,
                        queue_stacks,
                        queue_index,
                        queue_fragments,
                        queue_semaphore,
                        move || {
                            let snapshot = queue_state.load();
                            TunIngressPolicy {
                                udp_priority: snapshot.general().udp_priority,
                                ip_rewrite: Arc::clone(snapshot.ip_rewrite()),
                            }
                        },
                        DriverChannels {
                            accepted: queue_accepted,
                            udp_incoming: queue_udp,
                            udp_outbound,
                            icmp_incoming: queue_icmp,
                            commands: cmd_rx,
                        },
                        TunDriverConfig {
                            mtu,
                            ipv6_enabled,
                            metrics: queue_metrics,
                        },
                    )
                    .await
                });
                commands.push(cmd_tx);
                tasks.push(task);
            }
            Ok(Self {
                accepted,
                udp_io: Some(TunUdpIo {
                    incoming: udp_incoming,
                    packet_sink: TunPacketSink::new(packet_tx, config.mtu as usize),
                }),
                icmp_runtime,
                commands,
                tasks,
                accepting: true,
            })
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            windows
        )))]
        {
            let _ = (device, semaphore, state, readiness_guard, metrics);
            bail!("TUN forwarding is supported only on Linux, macOS and Windows")
        }
    }

    pub(crate) async fn recv(&mut self) -> Option<TunAcceptedConnection> {
        self.accepted.recv().await
    }

    pub(crate) fn try_recv(
        &mut self,
    ) -> std::result::Result<TunAcceptedConnection, mpsc::error::TryRecvError> {
        self.accepted.try_recv()
    }

    pub(crate) fn take_udp_io(&mut self) -> Result<TunUdpIo> {
        self.udp_io
            .take()
            .context("TUN UDP I/O was already attached")
    }

    pub(crate) async fn stop_accepting(&mut self) -> Result<()> {
        if !self.accepting {
            return Ok(());
        }
        let mut acknowledgements = Vec::with_capacity(self.commands.len());
        for command_tx in &self.commands {
            let (acknowledge, acknowledged) = oneshot::channel();
            command_tx
                .send(DriverCommand::StopAccepting(acknowledge))
                .map_err(|_| anyhow::anyhow!("Linux TUN driver stopped unexpectedly"))?;
            acknowledgements.push(acknowledged);
        }
        for acknowledged in acknowledgements {
            acknowledged
                .await
                .context("Linux TUN driver stopped before quiescing new flows")?;
        }
        self.accepting = false;
        Ok(())
    }

    pub(crate) async fn shutdown(self) -> Result<()> {
        for command_tx in &self.commands {
            let _ = command_tx.send(DriverCommand::Shutdown);
        }
        let mut first_error = None;
        for task in self.tasks {
            match task.await.context("join Linux TUN driver task") {
                Ok(Ok(())) => {}
                Ok(Err(error)) | Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        if let Some(runtime) = self.icmp_runtime {
            runtime.shutdown().await?;
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(())
    }
}

#[derive(Default)]
struct FragmentReassemblers {
    ipv4: Ipv4FragmentReassembler,
    ipv6: Ipv6FragmentReassembler,
}

#[derive(Default)]
struct SharedFragmentReassemblers {
    active: std::sync::atomic::AtomicBool,
    inner: Mutex<FragmentReassemblers>,
}

enum DriverFragments {
    Local(FragmentReassemblers),
    Shared(Arc<SharedFragmentReassemblers>),
}

impl DriverFragments {
    fn prune_expired(&mut self, now: Instant) {
        match self {
            Self::Local(frags) => {
                frags.ipv4.prune_expired(now);
                frags.ipv6.prune_expired(now);
            }
            Self::Shared(shared) => {
                if !shared.active.load(std::sync::atomic::Ordering::Relaxed) {
                    return;
                }
                if let Ok(mut guard) = shared.inner.lock() {
                    guard.ipv4.prune_expired(now);
                    guard.ipv6.prune_expired(now);
                }
            }
        }
    }
}

trait FragmentStore {
    fn push_ipv4(
        &mut self,
        packet: Vec<u8>,
        now: Instant,
    ) -> std::result::Result<Option<Vec<u8>>, &'static str>;
    fn push_ipv6(
        &mut self,
        packet: Vec<u8>,
        now: Instant,
    ) -> std::result::Result<Option<Vec<u8>>, &'static str>;
}

impl FragmentStore for DriverFragments {
    fn push_ipv4(
        &mut self,
        packet: Vec<u8>,
        now: Instant,
    ) -> std::result::Result<Option<Vec<u8>>, &'static str> {
        match self {
            Self::Local(frags) => frags.ipv4.push(packet, now),
            Self::Shared(shared) => {
                shared
                    .active
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                let mut guard = shared
                    .inner
                    .lock()
                    .map_err(|_| "TUN fragment reassembler lock poisoned")?;
                guard.ipv4.push(packet, now)
            }
        }
    }

    fn push_ipv6(
        &mut self,
        packet: Vec<u8>,
        now: Instant,
    ) -> std::result::Result<Option<Vec<u8>>, &'static str> {
        match self {
            Self::Local(frags) => frags.ipv6.push(packet, now),
            Self::Shared(shared) => {
                shared
                    .active
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                let mut guard = shared
                    .inner
                    .lock()
                    .map_err(|_| "TUN fragment reassembler lock poisoned")?;
                guard.ipv6.push(packet, now)
            }
        }
    }
}

#[cfg(any(test, feature = "bench-internals"))]
impl FragmentStore for (&mut Ipv4FragmentReassembler, &mut Ipv6FragmentReassembler) {
    fn push_ipv4(
        &mut self,
        packet: Vec<u8>,
        now: Instant,
    ) -> std::result::Result<Option<Vec<u8>>, &'static str> {
        self.0.push(packet, now)
    }

    fn push_ipv6(
        &mut self,
        packet: Vec<u8>,
        now: Instant,
    ) -> std::result::Result<Option<Vec<u8>>, &'static str> {
        self.1.push(packet, now)
    }
}

/// Maps a TCP flow deterministically to its owning `SharedStack` so both
/// unfragmented handshakes and reassembled IP fragments always reach the same
/// socket regardless of which Linux TUN queue received them.
fn flow_stack_index(flow: &FlowKey, stack_count: usize) -> usize {
    if stack_count <= 1 {
        return 0;
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    flow.hash(&mut hasher);
    (hasher.finish() as usize) % stack_count
}

struct IngressDispatchContext<'a, F: FragmentStore> {
    ip_rewrite: &'a IpRewriteRules,
    metrics: &'a RuntimeMetrics,
    mtu: usize,
    ipv6_enabled: bool,
    udp_tx: &'a mpsc::Sender<TunUdpDatagram>,
    icmp_tx: &'a mpsc::Sender<TunIcmpPacket>,
    fragments: &'a mut F,
    accepting: bool,
}

enum PacketRoute {
    RewriteTx(Vec<u8>),
    Tcp {
        parsed: ClassifiedTcp,
        packet: Vec<u8>,
    },
    Handled(Option<Vec<u8>>),
}

fn route_ingress_packet<F: FragmentStore>(
    ctx: &mut IngressDispatchContext<'_, F>,
    mut packet: Vec<u8>,
    now: Instant,
) -> PacketRoute {
    match super::ip_rewrite::apply(&mut packet, ctx.ip_rewrite, ctx.mtu) {
        Ok(Some(action)) => {
            ctx.metrics.record_ip_rewrite(action);
            if packet.is_empty() {
                return PacketRoute::Handled(Some(packet));
            }
            return PacketRoute::RewriteTx(packet);
        }
        Ok(None) => {}
        Err(reason) => {
            tracing::debug!(reason, "dropping malformed TUN IP rewrite packet");
            return PacketRoute::Handled(Some(packet));
        }
    }

    let classified = match classify_packet(&packet) {
        Ok(ClassifiedPacket::Fragment(IpVersion::V4)) => {
            match ctx.fragments.push_ipv4(packet, now) {
                Ok(Some(reassembled)) => {
                    packet = reassembled;
                    match classify_packet(&packet) {
                        Ok(classified) => classified,
                        Err(reason) => {
                            tracing::debug!(reason, "dropping malformed reassembled IPv4 packet");
                            return PacketRoute::Handled(Some(packet));
                        }
                    }
                }
                Ok(None) => return PacketRoute::Handled(None),
                Err(reason) => {
                    tracing::debug!(reason, "dropping malformed TUN IPv4 fragment");
                    return PacketRoute::Handled(None);
                }
            }
        }
        Ok(ClassifiedPacket::Fragment(IpVersion::V6)) => {
            match ctx.fragments.push_ipv6(packet, now) {
                Ok(Some(reassembled)) => {
                    packet = reassembled;
                    match classify_packet(&packet) {
                        Ok(classified) => classified,
                        Err(reason) => {
                            tracing::debug!(reason, "dropping malformed reassembled IPv6 packet");
                            return PacketRoute::Handled(Some(packet));
                        }
                    }
                }
                Ok(None) => return PacketRoute::Handled(None),
                Err(reason) => {
                    tracing::debug!(reason, "dropping malformed TUN IPv6 fragment");
                    return PacketRoute::Handled(None);
                }
            }
        }
        Ok(classified) => classified,
        Err(reason) => {
            tracing::debug!(reason, "dropping malformed TUN packet");
            return PacketRoute::Handled(Some(packet));
        }
    };

    #[cfg(target_os = "macos")]
    if matches!(
        classified,
        ClassifiedPacket::Tcp(_) | ClassifiedPacket::Udp(_)
    ) && crate::runtime::capture::peer_host::HostPassthrough::for_metrics(ctx.metrics)
        .reply(&packet, now)
    {
        return PacketRoute::Handled(Some(packet));
    }

    match classified {
        ClassifiedPacket::Icmp(icmp) => {
            if icmp.version == IpVersion::V6 && !ctx.ipv6_enabled {
                return PacketRoute::Handled(Some(packet));
            }
            if ctx.accepting {
                let payload = packet[icmp.payload_start..icmp.payload_end].to_vec();
                let message = match (icmp.source, icmp.destination) {
                    (IpAddr::V4(source), IpAddr::V4(destination)) => TunIcmpPacket::Ipv4 {
                        source,
                        destination,
                        payload,
                    },
                    (IpAddr::V6(source), IpAddr::V6(destination)) => TunIcmpPacket::Ipv6 {
                        source,
                        destination,
                        payload,
                    },
                    _ => return PacketRoute::Handled(Some(packet)),
                };
                match ctx.icmp_tx.try_send(message) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(dropped)) => {
                        tracing::debug!(
                            source = %dropped.source(),
                            destination = %dropped.destination(),
                            "dropping TUN ICMP packet because the bounded ingress queue is full"
                        );
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        tracing::debug!("dropping TUN ICMP packet because the forwarder stopped");
                    }
                }
            }
            PacketRoute::Handled(Some(packet))
        }
        ClassifiedPacket::Udp(udp) => {
            if ctx.accepting {
                let datagram = TunUdpDatagram {
                    flow: udp.flow,
                    payload: packet[udp.payload_start..udp.payload_end].to_vec(),
                };
                match ctx.udp_tx.try_send(datagram) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(datagram)) => {
                        tracing::debug!(
                            source = %datagram.flow.source,
                            destination = %datagram.flow.destination,
                            "dropping TUN UDP datagram because the bounded ingress queue is full"
                        );
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        tracing::debug!("dropping TUN UDP datagram because the relay stopped");
                    }
                }
            }
            PacketRoute::Handled(Some(packet))
        }
        ClassifiedPacket::Tcp(parsed) => {
            if parsed.version == IpVersion::V6 && !ctx.ipv6_enabled {
                return PacketRoute::Handled(Some(packet));
            }
            PacketRoute::Tcp { parsed, packet }
        }
        ClassifiedPacket::Fragment(_) | ClassifiedPacket::Unsupported => {
            PacketRoute::Handled(Some(packet))
        }
    }
}

#[cfg(any(test, feature = "bench-internals"))]
struct TunPacketIngress<'a> {
    ip_rewrite: &'a IpRewriteRules,
    metrics: &'a RuntimeMetrics,
    mtu: usize,
    ipv6_enabled: bool,
    shared: &'a Arc<SharedStack>,
    semaphore: &'a Arc<Semaphore>,
    udp_tx: &'a mpsc::Sender<TunUdpDatagram>,
    icmp_tx: &'a mpsc::Sender<TunIcmpPacket>,
    ipv4_fragments: &'a mut Ipv4FragmentReassembler,
    ipv6_fragments: &'a mut Ipv6FragmentReassembler,
    accepting: bool,
}

#[cfg(any(test, feature = "bench-internals"))]
impl TunPacketIngress<'_> {
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        windows
    ))]
    fn enqueue_frame(
        self,
        framing: crate::runtime::capture::tun::TunPacketFraming,
        frame: &[u8],
        mut buffer: Vec<u8>,
    ) -> Result<()> {
        let packet = match framing.decode(frame) {
            Ok(packet) => packet,
            Err(error) => {
                tracing::debug!(%error, "dropping malformed TUN packet frame");
                self.shared.lock()?.recycle_packet(buffer);
                return Ok(());
            }
        };
        buffer.clear();
        buffer.extend_from_slice(packet);
        self.enqueue(buffer)
    }

    fn enqueue(self, packet: Vec<u8>) -> Result<()> {
        let now = Instant::now();
        let Self {
            shared,
            semaphore,
            udp_tx,
            icmp_tx,
            ipv4_fragments,
            ipv6_fragments,
            accepting,
            ip_rewrite,
            metrics,
            mtu,
            ipv6_enabled,
        } = self;
        let mut fragments = (ipv4_fragments, ipv6_fragments);
        let mut ctx = IngressDispatchContext {
            ip_rewrite,
            metrics,
            mtu,
            ipv6_enabled,
            udp_tx,
            icmp_tx,
            fragments: &mut fragments,
            accepting,
        };
        match route_ingress_packet(&mut ctx, packet, now) {
            PacketRoute::RewriteTx(response) => {
                shared.lock()?.handle_ip_rewrite_packet(response, metrics);
            }
            PacketRoute::Tcp { parsed, packet } => {
                let mut state = shared.lock()?;
                let smol_now = state.smol_now(now);
                state.admit_and_enqueue_tcp(parsed, packet, semaphore, accepting, smol_now);
            }
            PacketRoute::Handled(Some(buffer)) if buffer.capacity() != 0 => {
                shared.lock()?.recycle_packet(buffer);
            }
            PacketRoute::Handled(_) => {}
        }
        Ok(())
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
))]
const TUN_IO_MAX_RETRIES: u32 = 16;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
))]
const TUN_IO_RETRY_MAX_DELAY: Duration = Duration::from_millis(250);

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
))]
#[derive(Default)]
struct TunIoRetry {
    consecutive_failures: u32,
    retry_at: Option<tokio::time::Instant>,
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
))]
impl TunIoRetry {
    fn ready(&mut self, now: tokio::time::Instant) -> bool {
        if self.retry_at.is_some_and(|retry_at| retry_at <= now) {
            self.retry_at = None;
        }
        self.retry_at.is_none()
    }

    fn retry_at(&self) -> Option<tokio::time::Instant> {
        self.retry_at
    }

    fn defer(&mut self, error: &io::Error) -> Option<(u32, Duration)> {
        if !is_transient_tun_io_error(error) || self.consecutive_failures >= TUN_IO_MAX_RETRIES {
            return None;
        }
        let shift = self.consecutive_failures.min(7);
        let delay = Duration::from_millis(2_u64 << shift).min(TUN_IO_RETRY_MAX_DELAY);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.retry_at = Some(tokio::time::Instant::now() + delay);
        Some((self.consecutive_failures, delay))
    }

    fn reset(&mut self) {
        self.consecutive_failures = 0;
        self.retry_at = None;
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn is_transient_tun_io_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::Interrupted
        || matches!(
            error.raw_os_error(),
            Some(libc::EINTR) | Some(libc::ENOBUFS) | Some(libc::ENOMEM) | Some(libc::EIO)
        )
}

#[cfg(windows)]
fn is_transient_tun_io_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::Interrupted
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn packet_bridge_backpressure(framing: TunPacketFraming, error: &io::Error) -> bool {
    cfg!(target_os = "macos")
        && framing == TunPacketFraming::RawIp
        && error.raw_os_error() == Some(libc::ENOBUFS)
}

/// A full pipe reports `WouldBlock` and waits for writability instead.
#[cfg(windows)]
fn packet_bridge_backpressure(_framing: TunPacketFraming, _error: &io::Error) -> bool {
    false
}

/// The Windows packet pipe exposes the readiness-guard shape of `AsyncFd`, so
/// one driver loop serves every platform.
#[cfg(windows)]
mod pipe_queue {
    use crate::runtime::TunDevice;
    use std::io;

    pub(super) struct PipeQueue(pub(super) TunDevice);

    pub(super) struct PipeReady<'a>(&'a TunDevice);

    pub(super) struct PipeInner<'a>(&'a TunDevice);

    impl PipeInner<'_> {
        pub(super) fn get_ref(&self) -> &TunDevice {
            self.0
        }
    }

    impl PipeQueue {
        pub(super) async fn readable(&self) -> io::Result<PipeReady<'_>> {
            self.0.packet_pipe().readable().await?;
            Ok(PipeReady(&self.0))
        }

        pub(super) async fn writable(&self) -> io::Result<PipeReady<'_>> {
            self.0.packet_pipe().writable().await?;
            Ok(PipeReady(&self.0))
        }
    }

    impl PipeReady<'_> {
        /// `Err` means the pipe would block; Tokio already cleared readiness.
        pub(super) fn try_io<R>(
            &mut self,
            operation: impl FnOnce(&PipeInner<'_>) -> io::Result<R>,
        ) -> Result<io::Result<R>, ()> {
            match operation(&PipeInner(self.0)) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(()),
                result => Ok(result),
            }
        }
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
))]
fn deliver_accepted(
    accepted_tx: &mpsc::UnboundedSender<TunAcceptedConnection>,
    accepting: bool,
    accepted: Vec<TunAcceptedConnection>,
) -> bool {
    for connection in accepted {
        if accepting {
            if accepted_tx.send(connection).is_err() {
                return false;
            }
        } else {
            drop(connection);
        }
    }
    true
}

/// Moves the packet of the `read`-byte frame in `read_buffer` into `packet`,
/// replacing its contents. A long frame without a link header is not copied:
/// the two buffers trade places, so `packet`'s storage takes the next read.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
))]
fn take_frame(
    framing: TunPacketFraming,
    read_buffer: &mut Vec<u8>,
    read: usize,
    packet: &mut Vec<u8>,
) -> io::Result<()> {
    let decoded = framing.decode(&read_buffer[..read])?;
    if decoded.len() == read && read >= MIN_SWAPPED_FRAME_LEN {
        packet.resize(read_buffer.len(), 0);
        std::mem::swap(packet, read_buffer);
        packet.truncate(read);
    } else {
        packet.clear();
        packet.extend_from_slice(decoded);
    }
    Ok(())
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
))]
#[allow(clippy::too_many_arguments)]
async fn run_tun_driver(
    device: TunDevice,
    stacks: Arc<[Arc<SharedStack>]>,
    queue_index: usize,
    mut fragments: DriverFragments,
    semaphore: Arc<Semaphore>,
    load_policy: impl Fn() -> TunIngressPolicy,
    channels: DriverChannels,
    config: TunDriverConfig,
) -> Result<()> {
    let shared = Arc::clone(&stacks[queue_index]);
    let TunDriverConfig {
        mtu,
        ipv6_enabled,
        metrics,
    } = config;

    let interface_name = device.name().to_string();
    let platform = device.platform_name();
    let framing = device.packet_framing();
    // SAFETY: the device owns its file, which is never replaced, so its
    // descriptor stays open and unchanged while the `AsyncFd` holds it.
    #[cfg(unix)]
    let device = unsafe { tokio::io::unix::AsyncFd::register(device) }
        .with_context(|| format!("register {platform} TUN queue with Tokio"))?;
    #[cfg(windows)]
    let device = pipe_queue::PipeQueue(device);
    let DriverChannels {
        accepted: accepted_tx,
        udp_incoming: udp_tx,
        mut udp_outbound,
        icmp_incoming: icmp_tx,
        mut commands,
    } = channels;
    let mut read_buffer = vec![0; framing.read_buffer_len(mtu)];
    let mut batch = DriverBatchBuffers::new(TUN_READ_BATCH, TUN_WRITE_BATCH);
    let mut cross_queue_tcp: Vec<Vec<(ClassifiedTcp, Vec<u8>)>> =
        (0..stacks.len()).map(|_| Vec::new()).collect();
    let mut accepting = true;
    let mut udp_outbound_open = true;
    let mut pending_udp_outbound = None;
    let mut egress_scheduler = TunEgressScheduler::default();
    let mut read_retry = TunIoRetry::default();
    let mut write_retry = TunIoRetry::default();
    let mut bridge_dropped = 0_u64;
    let mut last_drop_log = Instant::now();
    let mut next_poll_at = last_drop_log;
    let mut ingress_room = MAX_DEVICE_PACKET_QUEUE;
    let mut can_enqueue_udp_reply = true;
    let mut stack_synced = false;
    let driver_sleep = tokio::time::sleep(MAX_DRIVER_SLEEP);
    tokio::pin!(driver_sleep);
    tracing::info!(interface = %interface_name, platform, "TUN forwarding started");
    loop {
        // Queue readiness never draws on Tokio's coop budget, so without this
        // a queue that stays ready would keep the driver running and starve
        // the relay tasks it wakes.
        tokio::task::consume_budget().await;
        let udp_priority = load_policy().udp_priority;
        if udp_priority && pending_udp_outbound.is_none() && udp_outbound_open {
            match udp_outbound.try_recv() {
                Ok(packet) => pending_udp_outbound = Some(packet),
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => udp_outbound_open = false,
            }
        }
        if !udp_priority && pending_udp_outbound.is_some() {
            stack_synced = false;
        }
        if !stack_synced || shared.is_dirty() {
            let now = Instant::now();
            fragments.prune_expired(now);
            let outcome = shared.lock()?.sync_driver_turn(
                &shared,
                now,
                udp_priority,
                &mut pending_udp_outbound,
                &mut batch,
            );
            if !deliver_accepted(&accepted_tx, accepting, outcome.accepted) {
                return Ok(());
            }
            next_poll_at = now + outcome.delay;
            ingress_room = outcome.ingress_room;
            can_enqueue_udp_reply = outcome.can_enqueue_udp_reply;
            stack_synced = true;
        }
        let egress_class = egress_scheduler.select(
            pending_udp_outbound.is_some(),
            batch.has_tx_ready(),
            udp_priority,
        );
        let can_read = ingress_room > 0;
        let (read_ready, write_ready) =
            if read_retry.retry_at().is_some() || write_retry.retry_at().is_some() {
                let now = tokio::time::Instant::now();
                (read_retry.ready(now), write_retry.ready(now))
            } else {
                (true, true)
            };
        let mut wake_at = tokio::time::Instant::from_std(next_poll_at);
        if let Some(retry_at) = read_retry.retry_at() {
            wake_at = wake_at.min(retry_at);
        }
        if let Some(retry_at) = write_retry.retry_at() {
            wake_at = wake_at.min(retry_at);
        }
        driver_sleep.as_mut().reset(wake_at);

        tokio::select! {
            biased;
            command = commands.recv() => {
                match command {
                    Some(DriverCommand::StopAccepting(acknowledge)) => {
                        accepting = false;
                        shared.stop_accepting();
                        shared.lock()?.abort_unaccepted();
                        shared.notify_one();
                        let _ = acknowledge.send(());
                        stack_synced = false;
                    }
                    Some(DriverCommand::Shutdown) | None => break,
                }
            }
            readiness = device.writable(), if egress_class.is_some() && write_ready => {
                let mut readiness = readiness.with_context(|| format!("wait to write {platform} TUN packet"))?;
                let mut class = egress_class.expect("writable branch requires a packet class");
                let mut wrote_any = false;
                // Write the already-drained TX batch without touching the stack
                // lock; one sync turn at the end of the batch recycles buffers
                // and drains the next batch.
                for index in 0..TUN_WRITE_BATCH {
                    if index > 0 {
                        tokio::task::consume_budget().await;
                        if udp_priority && pending_udp_outbound.is_none() && udp_outbound_open {
                            match udp_outbound.try_recv() {
                                Ok(packet) => pending_udp_outbound = Some(packet),
                                Err(mpsc::error::TryRecvError::Empty) => {}
                                Err(mpsc::error::TryRecvError::Disconnected) => {
                                    udp_outbound_open = false;
                                }
                            }
                        }
                        match egress_scheduler.select(
                            pending_udp_outbound.is_some(),
                            batch.has_tx_ready(),
                            udp_priority,
                        ) {
                            Some(next) => class = next,
                            None => break,
                        }
                    }
                    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
                    if class == TunEgressClass::Tcp && batch.tx_queue().len() >= 2 {
                        match readiness.try_io(|inner| inner.get_ref().write_tcp_gso_batch(batch.tx_queue())) {
                            Ok(Ok(Some(coalesced))) => {
                                for _ in 0..coalesced {
                                    if let Some(buffer) = batch.pop_tx() {
                                        batch.recycle_local(buffer, mtu);
                                    }
                                    egress_scheduler.record_sent(TunEgressClass::Tcp);
                                }
                                write_retry.reset();
                                wrote_any = true;
                                continue;
                            }
                            Ok(Ok(None)) => {}
                            Ok(Err(error)) if packet_bridge_backpressure(framing, &error) => {
                                // GSO only activates on Linux vnet; fall back safely if ever triggered.
                                break;
                            }
                            Ok(Err(error)) => {
                                let Some((attempt, retry_delay)) = write_retry.defer(&error) else {
                                    return Err(error).with_context(|| format!("write {platform} TUN GSO packet"));
                                };
                                tracing::warn!(
                                    interface = %interface_name,
                                    platform,
                                    %error,
                                    attempt,
                                    retry_delay_ms = retry_delay.as_millis(),
                                    "transient TUN GSO write error; retrying"
                                );
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    let packet = match class {
                        TunEgressClass::Tcp => batch.front_tx(),
                        TunEgressClass::Udp => pending_udp_outbound.as_ref(),
                    }
                    .expect("selected egress class has a packet");
                    match readiness.try_io(|inner| inner.get_ref().write_packet(framing, packet)) {
                        Ok(Ok(())) => {
                            if let Some(buffer) = match class {
                                TunEgressClass::Tcp => batch.pop_tx(),
                                TunEgressClass::Udp => pending_udp_outbound.take(),
                            } {
                                batch.recycle_local(buffer, mtu);
                            }
                            egress_scheduler.record_sent(class);
                            write_retry.reset();
                            wrote_any = true;
                        }
                        Ok(Err(error)) if packet_bridge_backpressure(framing, &error) => {
                            if let Some(buffer) = match class {
                                TunEgressClass::Tcp => batch.pop_tx(),
                                TunEgressClass::Udp => pending_udp_outbound.take(),
                            } {
                                batch.recycle_local(buffer, mtu);
                            }
                            egress_scheduler.record_sent(class);
                            write_retry.reset();
                            wrote_any = true;
                            bridge_dropped = bridge_dropped.saturating_add(1);
                            if bridge_dropped == 1 || last_drop_log.elapsed() >= Duration::from_secs(1) {
                                tracing::warn!(dropped = bridge_dropped, "packet bridge egress dropped under backpressure");
                                last_drop_log = Instant::now();
                            }
                        }
                        Ok(Err(error)) => {
                            let Some((attempt, retry_delay)) = write_retry.defer(&error) else {
                                return Err(error).with_context(|| format!("write {platform} TUN packet"));
                            };
                            tracing::warn!(
                                interface = %interface_name,
                                platform,
                                %error,
                                attempt,
                                retry_delay_ms = retry_delay.as_millis(),
                                "transient TUN write error; retrying"
                            );
                            break;
                        }
                        Err(_) => break,
                    }
                }
                if wrote_any {
                    stack_synced = false;
                }
            }
            packet = udp_outbound.recv(), if udp_outbound_open && pending_udp_outbound.is_none() && (udp_priority || can_enqueue_udp_reply) => {
                match packet {
                    Some(packet) if udp_priority => pending_udp_outbound = Some(packet),
                    Some(packet) => {
                        shared.lock()?.push_outbound_packet(packet);
                        stack_synced = false;
                    }
                    None => udp_outbound_open = false,
                }
            }
            readiness = device.readable(), if can_read && read_ready => {
                let mut readiness = readiness.with_context(|| format!("wait for {platform} TUN packet"))?;
                let batch_now = Instant::now();
                let policy = load_policy();
                fragments.prune_expired(batch_now);
                let mut dispatch = IngressDispatchContext {
                    ip_rewrite: &policy.ip_rewrite,
                    metrics: &metrics,
                    mtu,
                    ipv6_enabled,
                    udp_tx: &udp_tx,
                    icmp_tx: &icmp_tx,
                    fragments: &mut fragments,
                    accepting,
                };
                // Read, classify, and stage up to one batch without locking
                // `StackState`, then commit all TCP/rewrite packets and poll
                // smoltcp once at the end of the batch.
                for frame in 0..TUN_READ_BATCH {
                    if batch.staged_tcp_len() >= ingress_room {
                        break;
                    }
                    if frame > 0 {
                        tokio::task::consume_budget().await;
                    }
                    match readiness.try_io(|inner| inner.get_ref().read_frame(&mut read_buffer)) {
                        Ok(Ok(0)) => bail!("{platform} TUN queue returned an empty read"),
                        Ok(Ok(read)) => {
                            let mut buffer = batch.take_rx_buffer();
                            match take_frame(framing, &mut read_buffer, read, &mut buffer) {
                                Ok(()) => {
                                    match route_ingress_packet(&mut dispatch, buffer, batch_now) {
                                        PacketRoute::RewriteTx(response) => {
                                            batch.stage_rewrite(response);
                                        }
                                        PacketRoute::Tcp { parsed, packet } => {
                                            let owner = flow_stack_index(&parsed.flow, stacks.len());
                                            if owner == queue_index {
                                                batch.stage_tcp(parsed, packet);
                                            } else {
                                                cross_queue_tcp[owner].push((parsed, packet));
                                            }
                                        }
                                        PacketRoute::Handled(Some(unused)) => {
                                            batch.recycle_local(unused, mtu);
                                        }
                                        PacketRoute::Handled(None) => {}
                                    }
                                }
                                Err(error) => {
                                    tracing::debug!(%error, "dropping malformed TUN packet frame");
                                    batch.recycle_local(buffer, mtu);
                                }
                            }
                            read_retry.reset();
                        }
                        Ok(Err(error)) => {
                            let Some((attempt, retry_delay)) = read_retry.defer(&error) else {
                                return Err(error).with_context(|| format!("read {platform} TUN packet"));
                            };
                            tracing::warn!(
                                interface = %interface_name,
                                platform,
                                %error,
                                attempt,
                                retry_delay_ms = retry_delay.as_millis(),
                                "transient TUN read error; retrying"
                            );
                            break;
                        }
                        Err(_) => break,
                    }
                }
                for (owner, staged) in cross_queue_tcp.iter_mut().enumerate() {
                    if staged.is_empty() {
                        continue;
                    }
                    let target_stack = &stacks[owner];
                    {
                        let mut state = target_stack.lock()?;
                        let target_accepting = target_stack.is_accepting();
                        let smol_now = state.smol_now(batch_now);
                        for (parsed, packet) in staged.drain(..) {
                            state.admit_and_enqueue_tcp(
                                parsed,
                                packet,
                                &semaphore,
                                target_accepting,
                                smol_now,
                            );
                        }
                    }
                    target_stack.notify_one();
                }
                if batch.has_staged_ingress() {
                    let outcome = shared.lock()?.commit_ingress_batch(
                        &shared,
                        &semaphore,
                        accepting,
                        &metrics,
                        batch_now,
                        &mut batch,
                    );
                    if !deliver_accepted(&accepted_tx, accepting, outcome.accepted) {
                        return Ok(());
                    }
                    next_poll_at = batch_now + outcome.delay;
                    ingress_room = outcome.ingress_room;
                    can_enqueue_udp_reply = outcome.can_enqueue_udp_reply;
                    stack_synced = true;
                } else if batch_now >= next_poll_at || shared.is_dirty() {
                    stack_synced = false;
                }
            }
            _ = shared.notified() => {
                stack_synced = false;
            }
            _ = &mut driver_sleep => {
                stack_synced = false;
            }
        }
    }
    tracing::info!(interface = %interface_name, platform, "TUN forwarding stopped");
    Ok(())
}
