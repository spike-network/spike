//! Dual-stack TCP/UDP flow adaptation around one Linux TUN queue.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::profile::IpRewriteRules;
use crate::runtime::capture::CaptureSnapshot;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use crate::runtime::capture::tun::TunPacketFraming;
pub(crate) use crate::runtime::network::tun_packet::TunUdpDatagram;
#[cfg(all(test, unix))]
use crate::runtime::network::tun_packet::TunUdpFlow;
#[cfg(test)]
pub(crate) use crate::runtime::network::tun_packet::parse_ipv4_udp_packet;
#[cfg(all(test, unix))]
use crate::runtime::network::tun_packet::parse_ipv6_udp_packet;
use crate::runtime::network::tun_packet::parse_udp_packet;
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

const TCP_BUFFER_SIZE: usize = 16 * 1024;
/// Receive buffer, and so the largest window offered to the client, for flows
/// within the wide receive budget. A client's upload is capped at one window
/// per round trip: 16 KiB at 50 ms is about 2.6 Mbit/s, 256 KiB about
/// 42 Mbit/s. This matters for devices that use this host as their gateway
/// over Wi-Fi or a tunnel.
const TCP_WIDE_RECEIVE_BUFFER_SIZE: usize = 256 * 1024;
/// Bytes all wide receive buffers may hold together. Flows opened past it use
/// `TCP_BUFFER_SIZE` until earlier flows close.
const TCP_WIDE_RECEIVE_BUDGET: usize = 64 * 1024 * 1024;
const TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a flow closed for writing may wait for the peer to finish after
/// its owner is gone.
const TCP_LINGER_TIMEOUT: Duration = Duration::from_secs(30);
/// Ownerless half-closed flows hold no connection permit; past this count a
/// dropped stream resets at once instead of lingering.
const MAX_LINGERING_FLOWS: usize = 1024;
const MAX_DEVICE_PACKET_QUEUE: usize = 256;
const MAX_STACK_POLLS_PER_TURN: usize = 256;
const MAX_DRIVER_SLEEP: Duration = Duration::from_secs(1);
/// Frames read per readiness before the driver runs the stack again.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
const TUN_READ_BATCH: usize = 32;
/// Packets written per readiness before the driver runs the stack again.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
const TUN_WRITE_BATCH: usize = 32;
const UDP_PACKET_CHANNEL_SIZE: usize = 256;
/// Maximum consecutive UDP packets while TCP egress is also ready.
const UDP_PRIORITY_BURST: usize = 8;

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench;
#[cfg(all(test, unix))]
mod flow_tests;
mod fragment;
mod icmp;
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

/// Owns the TUN queue task. New handshakes can be stopped independently from
/// the driver so established streams continue to drain during runtime shutdown.
pub(crate) struct TunTcpRuntime {
    accepted: mpsc::UnboundedReceiver<TunAcceptedConnection>,
    udp_io: Option<TunUdpIo>,
    icmp_runtime: Option<TunIcmpRuntime>,
    commands: mpsc::UnboundedSender<DriverCommand>,
    task: JoinHandle<Result<()>>,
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
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            #[cfg(unix)]
            device
                .enable_nonblocking_io()
                .context("put TUN queue in nonblocking mode")?;
            let config = device.config().clone();
            #[cfg(target_os = "macos")]
            crate::runtime::capture::peer_host::HostPassthrough::for_metrics(&metrics)
                .set_physical(physical);
            let shared = Arc::new(SharedStack::new(&config)?);
            let (accepted_tx, accepted) = mpsc::unbounded_channel();
            let (udp_tx, udp_incoming) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
            let (packet_tx, packet_rx) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
            let (icmp_tx, icmp_rx) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
            let (commands, command_rx) = mpsc::unbounded_channel();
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
            let task = tokio::spawn(async move {
                let _readiness_guard = readiness_guard;
                #[cfg(target_os = "macos")]
                let _host_tun = host_tun;
                run_tun_driver(
                    device,
                    shared,
                    semaphore,
                    move || {
                        let snapshot = state.load();
                        TunIngressPolicy {
                            udp_priority: snapshot.general().udp_priority,
                            ip_rewrite: Arc::clone(snapshot.ip_rewrite()),
                        }
                    },
                    DriverChannels {
                        accepted: accepted_tx,
                        udp_incoming: udp_tx,
                        udp_outbound: packet_rx,
                        icmp_incoming: icmp_tx,
                        commands: command_rx,
                    },
                    TunDriverConfig {
                        mtu: config.mtu as usize,
                        ipv6_enabled,
                        metrics,
                    },
                )
                .await
            });
            Ok(Self {
                accepted,
                udp_io: Some(TunUdpIo {
                    incoming: udp_incoming,
                    packet_sink: TunPacketSink::new(packet_tx, config.mtu as usize),
                }),
                icmp_runtime,
                commands,
                task,
                accepting: true,
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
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
        let (acknowledge, acknowledged) = oneshot::channel();
        self.commands
            .send(DriverCommand::StopAccepting(acknowledge))
            .map_err(|_| anyhow::anyhow!("Linux TUN driver stopped unexpectedly"))?;
        acknowledged
            .await
            .context("Linux TUN driver stopped before quiescing new flows")?;
        self.accepting = false;
        Ok(())
    }

    pub(crate) async fn shutdown(self) -> Result<()> {
        let _ = self.commands.send(DriverCommand::Shutdown);
        self.task.await.context("join Linux TUN driver task")??;
        if let Some(runtime) = self.icmp_runtime {
            runtime.shutdown().await?;
        }
        Ok(())
    }
}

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

impl TunPacketIngress<'_> {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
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

    fn enqueue(self, mut packet: Vec<u8>) -> Result<()> {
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
        match super::ip_rewrite::apply(&mut packet, ip_rewrite, mtu) {
            Ok(Some(action)) => {
                metrics.record_ip_rewrite(action);
                shared.lock()?.handle_ip_rewrite_packet(packet, metrics);
                return Ok(());
            }
            Ok(None) => {}
            Err(reason) => {
                tracing::debug!(reason, "dropping malformed TUN IP rewrite packet");
                shared.lock()?.recycle_packet(packet);
                return Ok(());
            }
        }
        let packet = if packet.first().is_some_and(|byte| byte >> 4 == 4) {
            match ipv4_fragments.push(packet, Instant::now()) {
                Ok(Some(packet)) => packet,
                Ok(None) => return Ok(()),
                Err(reason) => {
                    tracing::debug!(reason, "dropping malformed TUN IPv4 fragment");
                    return Ok(());
                }
            }
        } else if packet.first().is_some_and(|byte| byte >> 4 == 6) {
            match ipv6_fragments.push(packet, Instant::now()) {
                Ok(Some(packet)) => packet,
                Ok(None) => return Ok(()),
                Err(reason) => {
                    tracing::debug!(reason, "dropping malformed TUN IPv6 fragment");
                    return Ok(());
                }
            }
        } else {
            packet
        };
        #[cfg(target_os = "macos")]
        if crate::runtime::capture::peer_host::HostPassthrough::for_metrics(metrics)
            .reply(&packet, Instant::now())
        {
            shared.lock()?.recycle_packet(packet);
            return Ok(());
        }
        let is_ipv6 = packet.first().is_some_and(|byte| byte >> 4 == 6);
        let parsed_icmp = if is_ipv6 {
            if ipv6_enabled {
                parse_ipv6_icmp_packet(&packet)
            } else {
                Ok(None)
            }
        } else {
            parse_ipv4_icmp_packet(&packet)
        };
        match parsed_icmp {
            Ok(Some(icmp)) => {
                if accepting {
                    match icmp_tx.try_send(icmp) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(packet)) => {
                            tracing::debug!(source = %packet.source(), destination = %packet.destination(), "dropping TUN ICMP packet because the bounded ingress queue is full");
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            tracing::debug!(
                                "dropping TUN ICMP packet because the forwarder stopped"
                            );
                        }
                    }
                }
                return Ok(());
            }
            Ok(None) => {}
            Err(reason) => {
                tracing::debug!(reason, "dropping malformed TUN ICMP packet");
                return Ok(());
            }
        }
        match parse_udp_packet(&packet) {
            Ok(Some(datagram)) => {
                if accepting {
                    match udp_tx.try_send(datagram) {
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
                return Ok(());
            }
            Ok(None) => {}
            Err(reason) => {
                tracing::debug!(reason, "dropping malformed TUN UDP packet");
                return Ok(());
            }
        }
        let parsed_tcp = if is_ipv6 {
            if !ipv6_enabled {
                return Ok(());
            }
            parse_ipv6_tcp_packet(&packet)
        } else {
            parse_ipv4_tcp_packet(&packet)
        };
        let parsed = match parsed_tcp {
            Ok(Some(parsed)) => parsed,
            Ok(None) => return Ok(()),
            Err(reason) => {
                tracing::debug!(reason, "dropping malformed TUN packet");
                return Ok(());
            }
        };
        let mut state = shared.lock()?;
        if parsed.initial_syn && !state.has_flow(&parsed.flow) {
            if !accepting || !state.has_ingress_room() {
                return Ok(());
            }
            let permit = match Arc::clone(semaphore).try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    tracing::warn!(
                        source = %parsed.flow.source,
                        destination = %parsed.flow.destination,
                        "connection limit reached, dropping TUN TCP SYN"
                    );
                    return Ok(());
                }
            };
            if let Err(error) = state.add_listener(parsed.flow, permit) {
                tracing::debug!(
                    source = %parsed.flow.source,
                    destination = %parsed.flow.destination,
                    error = %error,
                    "dropping unaddressable TUN TCP SYN"
                );
                return Ok(());
            }
        }
        state.enqueue_ingress(parsed.flow, packet);
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
const TUN_IO_MAX_RETRIES: u32 = 16;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
const TUN_IO_RETRY_MAX_DELAY: Duration = Duration::from_millis(250);

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(Default)]
struct TunIoRetry {
    consecutive_failures: u32,
    retry_at: Option<tokio::time::Instant>,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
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

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
async fn run_tun_driver(
    device: TunDevice,
    shared: Arc<SharedStack>,
    semaphore: Arc<Semaphore>,
    load_policy: impl Fn() -> TunIngressPolicy,
    channels: DriverChannels,
    config: TunDriverConfig,
) -> Result<()> {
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
    // Ingress copies into, and egress returns, buffers from the device pool.
    let mut ingress_buffer = Vec::new();
    let mut written_buffer = None;
    let mut accepting = true;
    let mut udp_outbound_open = true;
    let mut pending_udp_outbound = None;
    let mut pending_fifo_outbound = None;
    let mut egress_scheduler = TunEgressScheduler::default();
    let mut ipv4_fragments = Ipv4FragmentReassembler::default();
    let mut ipv6_fragments = Ipv6FragmentReassembler::default();
    let mut read_retry = TunIoRetry::default();
    let mut write_retry = TunIoRetry::default();
    let mut bridge_dropped = 0_u64;
    let mut last_drop_log = Instant::now();
    let driver_sleep = tokio::time::sleep(MAX_DRIVER_SLEEP);
    tokio::pin!(driver_sleep);
    tracing::info!(interface = %interface_name, platform, "TUN forwarding started");
    loop {
        // Queue readiness never draws on Tokio's coop budget, so without this
        // a queue that stays ready would keep the driver running and starve
        // the relay tasks it wakes.
        tokio::task::consume_budget().await;
        let now = Instant::now();
        ipv4_fragments.prune_expired(now);
        ipv6_fragments.prune_expired(now);
        let (accepted, delay) = poll_stack(&shared)?;
        for connection in accepted {
            if accepting {
                if accepted_tx.send(connection).is_err() {
                    return Ok(());
                }
            } else {
                drop(connection);
            }
        }
        let udp_priority = load_policy().udp_priority;
        if udp_priority && pending_udp_outbound.is_none() && udp_outbound_open {
            match udp_outbound.try_recv() {
                Ok(packet) => pending_udp_outbound = Some(packet),
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => udp_outbound_open = false,
            }
        }
        let (can_read, can_enqueue_udp_reply) = shared.lock()?.prepare_driver_turn(
            &mut written_buffer,
            &mut ingress_buffer,
            udp_priority,
            &mut pending_udp_outbound,
            &mut pending_fifo_outbound,
        );
        let egress_class = egress_scheduler.select(
            pending_udp_outbound.is_some(),
            pending_fifo_outbound.is_some(),
            udp_priority,
        );
        let outbound = match egress_class {
            Some(TunEgressClass::Udp) => pending_udp_outbound.as_ref(),
            Some(TunEgressClass::Tcp) => pending_fifo_outbound.as_ref(),
            None => None,
        };
        let now = tokio::time::Instant::now();
        let read_ready = read_retry.ready(now);
        let write_ready = write_retry.ready(now);
        let mut wake_at = now + delay;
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
                        shared.lock()?.abort_unaccepted();
                        shared.notify_one();
                        let _ = acknowledge.send(());
                    }
                    Some(DriverCommand::Shutdown) | None => break,
                }
            }
            readiness = device.writable(), if outbound.is_some() && write_ready => {
                let mut readiness = readiness.with_context(|| format!("wait to write {platform} TUN packet"))?;
                let mut class = egress_class.expect("writable branch requires a packet class");
                // Like reads, queued packets are written as a batch; the stack
                // runs again once the batch ends.
                for index in 0..TUN_WRITE_BATCH {
                    if index > 0 {
                        tokio::task::consume_budget().await;
                        shared
                            .lock()?
                            .advance_write_batch(&mut written_buffer, &mut pending_fifo_outbound);
                        if udp_priority && pending_udp_outbound.is_none() && udp_outbound_open {
                            pending_udp_outbound = udp_outbound.try_recv().ok();
                        }
                        match egress_scheduler.select(
                            pending_udp_outbound.is_some(),
                            pending_fifo_outbound.is_some(),
                            udp_priority,
                        ) {
                            Some(next) => class = next,
                            None => break,
                        }
                    }
                    let packet = match class {
                        TunEgressClass::Tcp => pending_fifo_outbound.as_ref(),
                        TunEgressClass::Udp => pending_udp_outbound.as_ref(),
                    }
                    .expect("selected egress class has a packet");
                    match readiness.try_io(|inner| inner.get_ref().write_packet(framing, packet)) {
                        Ok(Ok(())) => {
                            written_buffer = match class {
                                TunEgressClass::Tcp => pending_fifo_outbound.take(),
                                TunEgressClass::Udp => pending_udp_outbound.take(),
                            };
                            egress_scheduler.record_sent(class);
                            write_retry.reset();
                        }
                        Ok(Err(error)) if packet_bridge_backpressure(framing, &error) => {
                            written_buffer = match class {
                                TunEgressClass::Tcp => pending_fifo_outbound.take(),
                                TunEgressClass::Udp => pending_udp_outbound.take(),
                            };
                            egress_scheduler.record_sent(class);
                            write_retry.reset();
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
            }
            packet = udp_outbound.recv(), if udp_outbound_open && pending_udp_outbound.is_none() && (udp_priority || can_enqueue_udp_reply) => {
                match packet {
                    Some(packet) if udp_priority => pending_udp_outbound = Some(packet),
                    Some(packet) => shared.lock()?.push_outbound_packet(packet),
                    None => udp_outbound_open = false,
                }
            }
            readiness = device.readable(), if can_read && read_ready => {
                let mut readiness = readiness.with_context(|| format!("wait for {platform} TUN packet"))?;
                let policy = load_policy();
                // One stack turn per batch instead of per packet. Each extra
                // frame still draws on the coop budget.
                for frame in 0..TUN_READ_BATCH {
                    if frame > 0 {
                        tokio::task::consume_budget().await;
                        let Some(buffer) = shared.lock()?.next_ingress_buffer_if_ready() else {
                            break;
                        };
                        ingress_buffer = buffer;
                    }
                    match readiness.try_io(|inner| inner.get_ref().read_frame(&mut read_buffer)) {
                        Ok(Ok(0)) => bail!("{platform} TUN queue returned an empty read"),
                        Ok(Ok(read)) => {
                            TunPacketIngress {
                                ip_rewrite: &policy.ip_rewrite,
                                metrics: &metrics,
                                mtu,
                                ipv6_enabled,
                                shared: &shared,
                                semaphore: &semaphore,
                                udp_tx: &udp_tx,
                                icmp_tx: &icmp_tx,
                                ipv4_fragments: &mut ipv4_fragments,
                                ipv6_fragments: &mut ipv6_fragments,
                                accepting,
                            }
                            .enqueue_frame(framing, &read_buffer[..read], std::mem::take(&mut ingress_buffer))?;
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
            }
            _ = shared.notified() => {}
            _ = &mut driver_sleep => {}
        }
    }
    tracing::info!(interface = %interface_name, platform, "TUN forwarding stopped");
    Ok(())
}
