use super::*;

const DIRECT_RECEIVE_ERROR_DELAY: Duration = Duration::from_millis(50);
const REBIND_FAILURE_BUDGET: Duration = Duration::from_secs(30);
const DIRECT_REBIND_BASE_BACKOFF: Duration = Duration::from_millis(50);
const DIRECT_REBIND_MAX_BACKOFF: Duration = Duration::from_secs(2);
const TCP_PROTOCOL: u8 = 6;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_OPTION_EOL: u8 = 0;
const TCP_OPTION_NOP: u8 = 1;
const TCP_OPTION_MSS: u8 = 2;
const TCP_OPTION_MSS_LEN: usize = 4;
const MIN_TCP_MSS: usize = 536;

pub(crate) enum PeerTransport {
    Direct {
        socket: Arc<UdpSocket>,
        resolver: Option<Arc<DnsResolver>>,
        metrics: Arc<RuntimeMetrics>,
        dial_options: DialOptions,
    },
    Policy(PolicyDatagram),
    /// The section's shared listen socket, with the peer's configured
    /// address when it has one.
    Listen {
        endpoint: Arc<listen::ListenEndpoint>,
        address: Option<SocketAddr>,
        metrics: Arc<RuntimeMetrics>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WireGuardRuntimeStatus {
    pub state: String,
    pub transport: String,
    pub local_addresses: Vec<String>,
    pub dns_servers: Vec<String>,
    pub active_tcp: usize,
    pub active_udp: usize,
    pub peers: Vec<WireGuardPeerStatus>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WireGuardPeerStatus {
    pub endpoint: String,
    pub transport: String,
    pub transport_endpoint: Option<String>,
    pub allowed_ip_routes: usize,
    pub handshake_state: String,
    pub last_handshake_age_ms: Option<u64>,
    pub error: Option<String>,
}

pub(crate) async fn prepare_direct_transports(
    config: &WireGuardConfig,
    resolver: Option<Arc<DnsResolver>>,
    metrics: Arc<RuntimeMetrics>,
    dial_options: DialOptions,
) -> Result<Vec<PeerTransport>> {
    if let Some(port) = config.listen_port {
        return prepare_listen_transports(config, port, resolver, metrics, dial_options).await;
    }
    let mut transports = Vec::with_capacity(config.peers.len());
    for peer in &config.peers {
        let addresses =
            resolve_endpoint_addresses(peer, resolver.as_deref(), false, dial_options).await?;
        let socket = connect_direct_endpoint(peer, &addresses, dial_options).await?;
        transports.push(PeerTransport::Direct {
            socket,
            resolver: resolver.clone(),
            metrics: Arc::clone(&metrics),
            dial_options,
        });
    }
    Ok(transports)
}

pub(super) async fn prepare_listen_transports(
    config: &WireGuardConfig,
    port: u16,
    resolver: Option<Arc<DnsResolver>>,
    metrics: Arc<RuntimeMetrics>,
    dial_options: DialOptions,
) -> Result<Vec<PeerTransport>> {
    let endpoint = listen::ListenEndpoint::bind(port, metrics.udp_traffic_context()).await?;
    let local = endpoint.local_addr()?;
    let mut transports = Vec::with_capacity(config.peers.len());
    for (index, peer) in config.peers.iter().enumerate() {
        let address = if peer.has_endpoint() {
            // The peer can still connect in, so an unresolved endpoint only
            // delays this node's first handshake.
            match resolve_endpoint_addresses(peer, resolver.as_deref(), false, dial_options).await {
                Ok(addresses) => listen::reachable_address(local, &addresses),
                Err(error) => {
                    tracing::warn!(peer = index, error = %format_args!("{error:#}"), "failed to resolve WireGuard peer endpoint");
                    None
                }
            }
        } else {
            None
        };
        transports.push(PeerTransport::Listen {
            endpoint: Arc::clone(&endpoint),
            address,
            metrics: Arc::clone(&metrics),
        });
    }
    Ok(transports)
}

pub(super) async fn connect_direct_endpoint(
    peer: &WireGuardPeerConfig,
    addresses: &[SocketAddr],
    dial_options: DialOptions,
) -> Result<Arc<UdpSocket>> {
    let mut last_error = None;
    for address in addresses {
        match bind_udp_socket(address.is_ipv6(), dial_options.for_peer(address.ip())) {
            Ok(socket) => match socket.connect(address).await {
                Ok(()) => return Ok(Arc::new(socket)),
                Err(error) => last_error = Some(anyhow::Error::new(error)),
            },
            Err(error) => last_error = Some(error),
        }
    }
    bail!(
        "connect WireGuard endpoint {}:{}{}",
        peer.endpoint_host,
        peer.endpoint_port,
        last_error
            .as_ref()
            .map(|error| format!(": {error:#}"))
            .unwrap_or_default()
    )
}

pub(super) async fn resolve_endpoint_addresses(
    peer: &WireGuardPeerConfig,
    resolver: Option<&DnsResolver>,
    fresh: bool,
    dial_options: DialOptions,
) -> Result<Vec<SocketAddr>> {
    if let Ok(address) = peer.endpoint_host.parse::<IpAddr>() {
        if !dial_options.ip_version.allows(address, dial_options.ipv6) {
            bail!(
                "WireGuard endpoint {}:{} blocked by ip-version={:?} (ipv6={})",
                peer.endpoint_host,
                peer.endpoint_port,
                dial_options.ip_version,
                dial_options.ipv6,
            );
        }
        return Ok(vec![SocketAddr::new(address, peer.endpoint_port)]);
    }
    let addresses = if let Some(resolver) = resolver {
        let resolved = if fresh {
            resolver.resolve_fresh(&peer.endpoint_host).await
        } else {
            resolver.resolve_proxy_server(&peer.endpoint_host).await
        };
        resolved
            .into_iter()
            .map(|address| SocketAddr::new(address, peer.endpoint_port))
            .collect::<Vec<_>>()
    } else {
        tokio::net::lookup_host((peer.endpoint_host.as_str(), peer.endpoint_port))
            .await
            .with_context(|| {
                format!(
                    "resolve WireGuard endpoint {}:{}",
                    peer.endpoint_host, peer.endpoint_port
                )
            })?
            .collect::<Vec<_>>()
    };
    let mut addresses = spike_transport::order_dial_candidates(
        addresses.into_iter().filter(|address| {
            dial_options
                .ip_version
                .allows(address.ip(), dial_options.ipv6)
        }),
        dial_options.ip_version,
    );
    addresses.truncate(MAX_ENDPOINT_ADDRESSES);
    if addresses.is_empty() {
        bail!(
            "WireGuard endpoint {}:{} resolved to no usable addresses",
            peer.endpoint_host,
            peer.endpoint_port
        );
    }
    Ok(addresses)
}

pub(super) fn endpoint_refresh_interval() -> Duration {
    #[cfg(feature = "interop-wireguard")]
    if let Some(milliseconds) = std::env::var_os("SPIKE_INTEROP_WIREGUARD_REFRESH_MS")
        .and_then(|value| value.to_str().and_then(|value| value.parse::<u64>().ok()))
        .filter(|milliseconds| *milliseconds > 0)
    {
        return Duration::from_millis(milliseconds);
    }
    ENDPOINT_REFRESH_INTERVAL
}

pub(super) enum DriverCommand {
    Probe {
        started: tokio::time::Instant,
        response: oneshot::Sender<std::result::Result<u64, String>>,
    },
}

pub(super) struct PendingProbe {
    pub(super) started: tokio::time::Instant,
    pub(super) response: oneshot::Sender<std::result::Result<u64, String>>,
}

/// The channels and status slot a per-peer transport worker owns.
pub(super) struct PeerWorker {
    pub(super) peer: usize,
    pub(super) outgoing: PeerReceiver,
    pub(super) incoming: PeerEventSender,
    pub(super) runtime: Arc<Mutex<WireGuardSessionRuntime>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UdpErrorAction {
    /// Temporary ICMP, firewall/conntrack, or socket buffer condition; keep using the same socket.
    Transient,
    /// Local address, interface, or route state changed; rebind a fresh socket.
    Rebind,
    /// Unrecoverable socket error; stop the peer transport.
    Fatal,
}

pub(super) fn classify_udp_error(error: &io::Error) -> UdpErrorAction {
    let rebind_kind = matches!(
        error.kind(),
        io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::NetworkDown
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::ConnectionAborted
    );
    #[cfg(unix)]
    let rebind_os = matches!(error.raw_os_error(), Some(libc::EHOSTDOWN));
    #[cfg(windows)]
    let rebind_os = matches!(error.raw_os_error(), Some(10064));
    #[cfg(not(any(unix, windows)))]
    let rebind_os = false;
    if rebind_kind || rebind_os {
        return UdpErrorAction::Rebind;
    }

    let transient_kind = matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::TimedOut
            | io::ErrorKind::OutOfMemory
            // On Linux, transient nf_conntrack exhaustion and firewall rejects surface as EPERM.
            | io::ErrorKind::PermissionDenied
    );
    #[cfg(unix)]
    let transient_os = matches!(
        error.raw_os_error(),
        Some(libc::ENOBUFS | libc::ENOMEM | libc::EMSGSIZE)
    );
    #[cfg(windows)]
    let transient_os = matches!(error.raw_os_error(), Some(10040 | 10055));
    #[cfg(not(any(unix, windows)))]
    let transient_os = false;
    if transient_kind || transient_os {
        return UdpErrorAction::Transient;
    }

    UdpErrorAction::Fatal
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RebindPolicy {
    pub(super) failure_budget: Duration,
    pub(super) base_backoff: Duration,
    pub(super) max_backoff: Duration,
}

impl Default for RebindPolicy {
    fn default() -> Self {
        Self {
            failure_budget: REBIND_FAILURE_BUDGET,
            base_backoff: DIRECT_REBIND_BASE_BACKOFF,
            max_backoff: DIRECT_REBIND_MAX_BACKOFF,
        }
    }
}

impl RebindPolicy {
    pub(super) fn backoff_delay(&self, attempt: usize) -> Option<Duration> {
        if attempt <= 1 {
            return None;
        }
        let shift = u32::try_from(attempt - 2).unwrap_or(u32::MAX).min(20);
        let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        Some(
            self.base_backoff
                .saturating_mul(factor)
                .min(self.max_backoff),
        )
    }

    fn budget_exhausted(&self, elapsed: Duration) -> bool {
        elapsed >= self.failure_budget
    }

    fn next_backoff_within_budget(
        &self,
        attempt: usize,
        elapsed: Duration,
    ) -> std::result::Result<Option<Duration>, ()> {
        let Some(delay) = self.backoff_delay(attempt) else {
            return Ok(None);
        };
        let remaining = self.failure_budget.saturating_sub(elapsed);
        if remaining.is_zero() {
            return Err(());
        }
        Ok(Some(delay.min(remaining)))
    }
}

#[derive(Default)]
struct RebindWindow {
    started: Option<tokio::time::Instant>,
    attempts: usize,
    last_rebound: Option<tokio::time::Instant>,
}

impl RebindWindow {
    fn is_active(&self) -> bool {
        self.started.is_some() || self.attempts > 0 || self.last_rebound.is_some()
    }

    fn reset(&mut self) {
        self.started = None;
        self.attempts = 0;
        self.last_rebound = None;
    }

    fn prepare_recovery(&mut self, now: tokio::time::Instant, policy: &RebindPolicy) {
        if let Some(rebound_at) = self.last_rebound
            && policy.budget_exhausted(now.saturating_duration_since(rebound_at))
        {
            self.reset();
        }
        self.started.get_or_insert(now);
    }

    fn begin_attempt(
        &mut self,
        now: tokio::time::Instant,
        policy: &RebindPolicy,
        context: &str,
        error: &io::Error,
    ) -> std::result::Result<Option<Duration>, String> {
        let started = *self.started.get_or_insert(now);
        let elapsed = now.saturating_duration_since(started);
        if self.attempts > 0 && policy.budget_exhausted(elapsed) {
            return Err(format!(
                "{context} after {} rebind attempts over {:.1}s: {error}",
                self.attempts,
                elapsed.as_secs_f64(),
            ));
        }

        let next_attempt = self.attempts + 1;
        let delay = match policy.next_backoff_within_budget(next_attempt, elapsed) {
            Ok(delay) => delay,
            Err(()) => {
                return Err(format!(
                    "{context} after {} rebind attempts over {:.1}s: {error}",
                    self.attempts,
                    elapsed.as_secs_f64(),
                ));
            }
        };
        self.attempts = next_attempt;
        Ok(delay)
    }

    fn record_rebound(
        &mut self,
        now: tokio::time::Instant,
        peer: usize,
        error: &io::Error,
        updated: Option<SocketAddr>,
    ) {
        self.started.get_or_insert(now);
        self.last_rebound = Some(now);
        tracing::info!(
            peer,
            attempt = self.attempts,
            %error,
            ?updated,
            "rebound WireGuard endpoint transport after network/address error"
        );
    }

    fn record_rebind_failure(
        &mut self,
        now: tokio::time::Instant,
        policy: &RebindPolicy,
        peer: usize,
        context: &str,
        error: &io::Error,
        rebind_error: &anyhow::Error,
    ) -> std::result::Result<(), String> {
        let started = *self.started.get_or_insert(now);
        let elapsed = now.saturating_duration_since(started);
        tracing::warn!(
            peer,
            attempt = self.attempts,
            elapsed_ms = elapsed.as_millis() as u64,
            error = %format_args!("{rebind_error:#}"),
            "failed to rebind WireGuard endpoint transport"
        );
        if policy.budget_exhausted(elapsed) {
            return Err(format!(
                "{context} (rebind failed after {} attempts over {:.1}s: {rebind_error:#}): {error}",
                self.attempts,
                elapsed.as_secs_f64(),
            ));
        }
        Ok(())
    }

    fn record_persistent_send_error(
        &mut self,
        now: tokio::time::Instant,
        policy: &RebindPolicy,
        peer: usize,
        error: &io::Error,
    ) -> std::result::Result<(), String> {
        let started = *self.started.get_or_insert(now);
        let elapsed = now.saturating_duration_since(started);
        if policy.budget_exhausted(elapsed) {
            return Err(format!(
                "send WireGuard endpoint datagram after {} network/address errors over {:.1}s: {error}",
                self.attempts,
                elapsed.as_secs_f64(),
            ));
        }
        tracing::debug!(
            peer,
            attempt = self.attempts,
            elapsed_ms = elapsed.as_millis() as u64,
            %error,
            "WireGuard endpoint send error persisted after rebind"
        );
        Ok(())
    }
}

fn clear_peer_error(runtime: &Arc<Mutex<WireGuardSessionRuntime>>, peer: usize) {
    let mut status = runtime
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(status) = status.peers.get_mut(peer) {
        status.error = None;
    }
}

pub(super) trait DirectSocketSession: Sync {
    fn send_packet(&self, packet: &[u8]) -> impl Future<Output = io::Result<usize>> + Send;
    fn recv_packet(&self, buffer: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
    fn peer_addr(&self) -> Option<SocketAddr>;

    fn send_packets(
        &self,
        packets: &[Vec<u8>],
    ) -> impl Future<Output = (usize, Option<io::Error>)> + Send {
        async move {
            let mut sent = 0usize;
            for packet in packets {
                match self.send_packet(packet).await {
                    Ok(_) => sent += 1,
                    Err(error) => return (sent, Some(error)),
                }
            }
            (sent, None)
        }
    }

    fn recv_packets(
        &self,
        buffers: &mut [Vec<u8>],
        lengths: &mut Vec<usize>,
    ) -> impl Future<Output = io::Result<usize>> + Send {
        async move {
            lengths.clear();
            let length = self.recv_packet(&mut buffers[0]).await?;
            lengths.push(length);
            Ok(1)
        }
    }
}

pub(super) trait DirectSocketOwner: Send {
    type Session<'a>: DirectSocketSession + Send + Sync
    where
        Self: 'a;

    fn session(&self) -> Self::Session<'_>;
}

struct DirectUdpSession<'a> {
    socket: &'a UdpSocket,
    metered: MeteredUdpSocket<'a>,
}

impl DirectSocketSession for DirectUdpSession<'_> {
    async fn send_packet(&self, packet: &[u8]) -> io::Result<usize> {
        send_direct_peer_packet(&self.metered, packet).await
    }

    async fn recv_packet(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.metered.recv(buffer).await
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.socket.peer_addr().ok()
    }

    async fn send_packets(&self, packets: &[Vec<u8>]) -> (usize, Option<io::Error>) {
        let mut idx = 0usize;
        while idx < packets.len() {
            if is_handshake_packet(&packets[idx]) {
                match send_direct_peer_packet(&self.metered, &packets[idx]).await {
                    Ok(_) => idx += 1,
                    Err(error) => return (idx, Some(error)),
                }
                continue;
            }
            let mut end = idx + 1;
            while end < packets.len() && !is_handshake_packet(&packets[end]) {
                end += 1;
            }
            match self.metered.send_batch(&packets[idx..end]).await {
                Ok(0) => {
                    return (
                        idx,
                        Some(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "WireGuard UDP batch send returned zero packets",
                        )),
                    );
                }
                Ok(sent) => idx += sent,
                Err(error) => return (idx, Some(error)),
            }
        }
        (idx, None)
    }

    async fn recv_packets(
        &self,
        buffers: &mut [Vec<u8>],
        lengths: &mut Vec<usize>,
    ) -> io::Result<usize> {
        let mut batch = Vec::with_capacity(buffers.len());
        self.metered.recv_from_batch(buffers, &mut batch).await?;
        lengths.clear();
        for (len, _) in batch {
            lengths.push(len);
        }
        Ok(lengths.len())
    }
}

struct DirectUdpOwner {
    socket: Arc<UdpSocket>,
    metrics: Arc<RuntimeMetrics>,
}

impl DirectSocketOwner for DirectUdpOwner {
    type Session<'a> = DirectUdpSession<'a>;

    fn session(&self) -> Self::Session<'_> {
        DirectUdpSession {
            socket: &self.socket,
            metered: self.metrics.meter_udp_socket(&self.socket),
        }
    }
}

async fn rebind_direct_socket(
    config: &WireGuardPeerConfig,
    resolver: &EndpointResolver,
    dial_options: DialOptions,
) -> Result<Arc<UdpSocket>> {
    let resolver = resolver.load_full();
    let addresses =
        resolve_endpoint_addresses(config, resolver.as_deref(), true, dial_options).await?;
    connect_direct_endpoint(config, &addresses, dial_options).await
}

pub(super) async fn run_direct_peer(
    worker: PeerWorker,
    config: WireGuardPeerConfig,
    socket: Arc<UdpSocket>,
    resolver: EndpointResolver,
    metrics: Arc<RuntimeMetrics>,
    dial_options: DialOptions,
) {
    let refresh_enabled = config.endpoint_host.parse::<IpAddr>().is_err();
    let rebind_config = config.clone();
    let rebind_resolver = Arc::clone(&resolver);
    let rebind_metrics = Arc::clone(&metrics);
    let refresh_config = config;
    let refresh_resolver = resolver;
    let refresh_metrics = Arc::clone(&metrics);
    run_direct_peer_loop(
        worker,
        DirectUdpOwner { socket, metrics },
        refresh_enabled,
        RebindPolicy::default(),
        move || {
            let config = rebind_config.clone();
            let resolver = Arc::clone(&rebind_resolver);
            let metrics = Arc::clone(&rebind_metrics);
            async move {
                let refreshed = rebind_direct_socket(&config, &resolver, dial_options).await?;
                Ok(DirectUdpOwner {
                    socket: refreshed,
                    metrics,
                })
            }
        },
        move |current| {
            let config = refresh_config.clone();
            let resolver = Arc::clone(&refresh_resolver);
            let metrics = Arc::clone(&refresh_metrics);
            async move {
                let resolver = resolver.load_full();
                let addresses =
                    resolve_endpoint_addresses(&config, resolver.as_deref(), true, dial_options)
                        .await?;
                if current.is_none_or(|current| !addresses.contains(&current)) {
                    let refreshed =
                        connect_direct_endpoint(&config, &addresses, dial_options).await?;
                    Ok(Some(DirectUdpOwner {
                        socket: refreshed,
                        metrics,
                    }))
                } else {
                    Ok(None)
                }
            }
        },
    )
    .await;
}

pub(super) async fn run_direct_peer_loop<S, Rebind, RebindFut, Refresh, RefreshFut>(
    worker: PeerWorker,
    mut socket: S,
    refresh_enabled: bool,
    rebind_policy: RebindPolicy,
    mut rebind: Rebind,
    mut refresh_socket: Refresh,
) where
    S: DirectSocketOwner,
    Rebind: FnMut() -> RebindFut + Send,
    RebindFut: Future<Output = Result<S>> + Send,
    Refresh: FnMut(Option<SocketAddr>) -> RefreshFut + Send,
    RefreshFut: Future<Output = Result<Option<S>>> + Send,
{
    enum LoopAction {
        Rebind {
            context: &'static str,
            error: io::Error,
            retry_packets: Vec<Vec<u8>>,
        },
        Refresh,
        Stop,
    }

    const WG_RECV_BATCH: usize = 16;
    const WG_SEND_BATCH: usize = 32;
    let PeerWorker {
        peer,
        mut outgoing,
        incoming,
        runtime,
    } = worker;
    let mut recv_buffers = vec![vec![0; 65_535]; WG_RECV_BATCH];
    let mut recv_lengths = Vec::with_capacity(WG_RECV_BATCH);
    let mut send_batch = Vec::with_capacity(WG_SEND_BATCH);
    let refresh_interval = endpoint_refresh_interval();
    let mut refresh = tokio::time::interval_at(
        tokio::time::Instant::now() + refresh_interval,
        refresh_interval,
    );
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut rebind_window = RebindWindow::default();
    let mut pending_retry: Vec<Vec<u8>> = Vec::new();

    loop {
        let action = {
            let session = socket.session();
            let mut replay_action: Option<LoopAction> = None;
            if !pending_retry.is_empty() {
                let retry_batch = std::mem::take(&mut pending_retry);
                let mut offset = 0usize;
                while offset < retry_batch.len() {
                    let (sent, error) = session.send_packets(&retry_batch[offset..]).await;
                    if sent > 0 {
                        rebind_window.reset();
                        clear_peer_error(&runtime, peer);
                    }
                    offset += sent;
                    let Some(error) = error else {
                        break;
                    };
                    record_peer_error(&runtime, peer, &error.to_string());
                    match classify_udp_error(&error) {
                        UdpErrorAction::Transient => {
                            tracing::debug!(
                                peer,
                                %error,
                                "transient WireGuard endpoint send error after rebind"
                            );
                            offset += 1;
                        }
                        UdpErrorAction::Rebind => {
                            if let Err(reason) = rebind_window.record_persistent_send_error(
                                tokio::time::Instant::now(),
                                &rebind_policy,
                                peer,
                                &error,
                            ) {
                                incoming.send_error(peer, reason).await;
                                return;
                            }
                            replay_action = Some(LoopAction::Rebind {
                                context: "send WireGuard endpoint datagram",
                                error,
                                retry_packets: retry_batch[offset..].to_vec(),
                            });
                            break;
                        }
                        UdpErrorAction::Fatal => {
                            incoming
                                .send_error(
                                    peer,
                                    format!("send WireGuard endpoint datagram: {error}"),
                                )
                                .await;
                            return;
                        }
                    }
                }
            }

            if let Some(action) = replay_action {
                action
            } else {
                loop {
                    tokio::select! {
                        packet = outgoing.recv() => {
                            let Some(packet) = packet else {
                                break LoopAction::Stop;
                            };
                            send_batch.clear();
                            if let PeerOutgoing::Packet(packet) = packet {
                                send_batch.push(packet);
                            }
                            while send_batch.len() < WG_SEND_BATCH {
                                match outgoing.try_recv_packet() {
                                    Some(next) => send_batch.push(next),
                                    None => break,
                                }
                            }
                            if send_batch.is_empty() {
                                continue;
                            }
                            let mut offset = 0usize;
                            let mut loop_break: Option<LoopAction> = None;
                            while offset < send_batch.len() {
                                let (sent, error) = session.send_packets(&send_batch[offset..]).await;
                                if sent > 0 && rebind_window.is_active() {
                                    rebind_window.reset();
                                    clear_peer_error(&runtime, peer);
                                }
                                offset += sent;
                                let Some(error) = error else {
                                    break;
                                };
                                record_peer_error(&runtime, peer, &error.to_string());
                                match classify_udp_error(&error) {
                                    UdpErrorAction::Transient => {
                                        tracing::debug!(peer, %error, "transient WireGuard endpoint send error");
                                        // Drop only the failed datagram and continue flushing the rest of the batch.
                                        offset += 1;
                                    }
                                    UdpErrorAction::Rebind => {
                                        let retry_packets = send_batch[offset..].to_vec();
                                        loop_break = Some(LoopAction::Rebind {
                                            context: "send WireGuard endpoint datagram",
                                            error,
                                            retry_packets,
                                        });
                                        break;
                                    }
                                    UdpErrorAction::Fatal => {
                                        incoming
                                            .send_error(peer, format!("send WireGuard endpoint datagram: {error}"))
                                            .await;
                                        loop_break = Some(LoopAction::Stop);
                                        break;
                                    }
                                }
                            }
                            if let Some(action) = loop_break {
                                break action;
                            }
                        }
                        received = session.recv_packets(&mut recv_buffers, &mut recv_lengths) => {
                            match received {
                                Ok(count) => {
                                    if count > 0 && rebind_window.is_active() {
                                        rebind_window.reset();
                                        clear_peer_error(&runtime, peer);
                                    }
                                    let mut stopped = false;
                                    for (buf, &length) in recv_buffers.iter().zip(recv_lengths.iter()).take(count) {
                                        if !incoming.try_send_packet(PeerPacketEvent {
                                            peer,
                                            packet: buf[..length].to_vec(),
                                            source: None,
                                        }) {
                                            stopped = true;
                                            break;
                                        }
                                    }
                                    if stopped {
                                        break LoopAction::Stop;
                                    }
                                }
                                Err(error) => {
                                    record_peer_error(&runtime, peer, &error.to_string());
                                    match classify_udp_error(&error) {
                                        UdpErrorAction::Transient => {
                                            // Unreachable notices for earlier sends surface here on
                                            // connected UDP sockets; the socket itself keeps working.
                                            tracing::debug!(peer, %error, "transient WireGuard endpoint receive error");
                                            tokio::time::sleep(DIRECT_RECEIVE_ERROR_DELAY).await;
                                            continue;
                                        }
                                        UdpErrorAction::Rebind => {
                                            break LoopAction::Rebind {
                                                context: "receive WireGuard endpoint datagram",
                                                error,
                                                retry_packets: Vec::new(),
                                            };
                                        }
                                        UdpErrorAction::Fatal => {
                                            incoming
                                                .send_error(
                                                    peer,
                                                    format!("receive WireGuard endpoint datagram: {error}"),
                                                )
                                                .await;
                                            break LoopAction::Stop;
                                        }
                                    }
                                }
                            }
                        }
                        _ = refresh.tick(), if refresh_enabled => {
                            break LoopAction::Refresh;
                        }
                    }
                }
            }
        };

        match action {
            LoopAction::Stop => return,
            LoopAction::Rebind {
                context,
                error,
                mut retry_packets,
            } => {
                rebind_window.prepare_recovery(tokio::time::Instant::now(), &rebind_policy);

                loop {
                    let delay = match rebind_window.begin_attempt(
                        tokio::time::Instant::now(),
                        &rebind_policy,
                        context,
                        &error,
                    ) {
                        Ok(delay) => delay,
                        Err(reason) => {
                            incoming.send_error(peer, reason).await;
                            return;
                        }
                    };
                    if let Some(delay) = delay {
                        let sleep = tokio::time::sleep(delay);
                        tokio::pin!(sleep);
                        loop {
                            tokio::select! {
                                _ = &mut sleep => break,
                                packet = outgoing.recv() => match packet {
                                    None => return,
                                    Some(PeerOutgoing::Packet(latest)) => {
                                        if retry_packets.len() >= WG_SEND_BATCH {
                                            if let Some(pos) = retry_packets
                                                .iter()
                                                .position(|existing| !is_handshake_packet(existing))
                                            {
                                                retry_packets.remove(pos);
                                                retry_packets.push(latest);
                                            } else if is_handshake_packet(&latest) {
                                                retry_packets.remove(0);
                                                retry_packets.push(latest);
                                            }
                                        } else {
                                            retry_packets.push(latest);
                                        }
                                    }
                                    Some(PeerOutgoing::Learn(_) | PeerOutgoing::Transport(_)) => {}
                                }
                            }
                        }
                    }

                    match rebind().await {
                        Ok(refreshed) => {
                            let updated = refreshed.session().peer_addr();
                            rebind_window.record_rebound(
                                tokio::time::Instant::now(),
                                peer,
                                &error,
                                updated,
                            );
                            socket = refreshed;
                            let mut status = runtime
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            if let Some(status) = status.peers.get_mut(peer) {
                                status.transport_endpoint = updated.map(|value| value.to_string());
                            }
                            pending_retry = retry_packets;
                            break;
                        }
                        Err(rebind_error) => {
                            record_peer_error(&runtime, peer, &format!("{rebind_error:#}"));
                            if let Err(reason) = rebind_window.record_rebind_failure(
                                tokio::time::Instant::now(),
                                &rebind_policy,
                                peer,
                                context,
                                &error,
                                &rebind_error,
                            ) {
                                incoming.send_error(peer, reason).await;
                                return;
                            }
                        }
                    }
                }
            }
            LoopAction::Refresh => {
                let current = socket.session().peer_addr();
                match refresh_socket(current).await {
                    Ok(Some(refreshed)) => {
                        let updated = refreshed.session().peer_addr();
                        tracing::info!(
                            peer,
                            ?current,
                            ?updated,
                            "updated WireGuard endpoint transport"
                        );
                        socket = refreshed;
                        rebind_window.reset();
                        let mut status = runtime
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        if let Some(status) = status.peers.get_mut(peer) {
                            status.transport_endpoint = updated.map(|value| value.to_string());
                            status.error = None;
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        record_peer_error(&runtime, peer, &format!("{error:#}"));
                        tracing::warn!(
                            peer,
                            error = %format_args!("{error:#}"),
                            "failed to refresh WireGuard endpoint"
                        );
                    }
                }
            }
        }
    }
}

pub(super) fn is_handshake_packet(packet: &[u8]) -> bool {
    matches!(packet.first(), Some(1..=3))
}

pub(super) fn packet_diagnostics(packet: &[u8]) -> (Option<u32>, Option<u32>, Option<u64>) {
    let message_type = packet
        .get(..4)
        .and_then(|value| <[u8; 4]>::try_from(value).ok())
        .map(u32::from_le_bytes);
    let receiver_index = packet
        .get(4..8)
        .and_then(|value| <[u8; 4]>::try_from(value).ok())
        .map(u32::from_le_bytes);
    let counter = packet
        .get(8..16)
        .and_then(|value| <[u8; 8]>::try_from(value).ok())
        .map(u64::from_le_bytes);
    (message_type, receiver_index, counter)
}

#[cfg(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "openbsd",
))]
pub(super) async fn send_direct_peer_packet(
    socket: &MeteredUdpSocket<'_>,
    packet: &[u8],
) -> io::Result<usize> {
    if !is_handshake_packet(packet) {
        return socket.send(packet).await;
    }
    let physical = socket.physical_socket();
    let ipv6 = physical.peer_addr()?.is_ipv6();
    let previous = if ipv6 {
        physical.tclass_v6()?
    } else {
        physical.tos_v4()?
    };
    if ipv6 {
        physical.set_tclass_v6(HANDSHAKE_TRAFFIC_CLASS)?;
    } else {
        physical.set_tos_v4(HANDSHAKE_TRAFFIC_CLASS)?;
    }
    let sent = socket.send(packet).await;
    let restored = if ipv6 {
        physical.set_tclass_v6(previous)
    } else {
        physical.set_tos_v4(previous)
    };
    match (sent, restored) {
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(io::Error::new(
            error.kind(),
            format!("restore WireGuard endpoint traffic class: {error}"),
        )),
        (Ok(sent), Ok(())) => Ok(sent),
    }
}

#[cfg(not(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "openbsd",
)))]
pub(super) async fn send_direct_peer_packet(
    socket: &MeteredUdpSocket<'_>,
    packet: &[u8],
) -> io::Result<usize> {
    socket.send(packet).await
}

pub(super) async fn run_policy_peer(
    worker: PeerWorker,
    endpoint_host: String,
    endpoint_port: u16,
    mut datagram: PolicyDatagram,
) {
    let PeerWorker {
        peer,
        mut outgoing,
        incoming,
        runtime,
    } = worker;
    loop {
        tokio::select! {
            packet = outgoing.recv() => {
                let Some(packet) = packet else {
                    return;
                };
                let packet = match packet {
                    PeerOutgoing::Packet(packet) => packet,
                    PeerOutgoing::Transport(replacement) => {
                        datagram = *replacement;
                        tracing::debug!(peer, "replaced WireGuard underlying transport");
                        continue;
                    }
                    PeerOutgoing::Learn(_) => continue,
                };
                if let Err(error) = datagram
                    .send(endpoint_host.clone(), endpoint_port, packet)
                    .await
                {
                    record_peer_error(&runtime, peer, &format!("{error:#}"));
                    incoming
                        .send_error(
                            peer,
                            format!("send WireGuard underlying datagram: {error:#}"),
                        )
                        .await;
                    return;
                }
            }
            received = datagram.recv() => {
                match received {
                    Ok((reply_host, reply_port, packet)) => {
                        if reply_port != endpoint_port {
                            tracing::debug!(
                                peer,
                                %reply_host,
                                reply_port,
                                endpoint_port,
                                "dropping WireGuard datagram for a different peer endpoint"
                            );
                            continue;
                        }
                        if !incoming.try_send_packet(PeerPacketEvent {
                            peer,
                            packet,
                            source: None,
                        }) {
                            return;
                        }
                    }
                    Err(error) => {
                        record_peer_error(&runtime, peer, &format!("{error:#}"));
                        incoming
                            .send_error(
                                peer,
                                format!("receive WireGuard underlying datagram: {error:#}"),
                            )
                            .await;
                        return;
                    }
                }
            }
        }
    }
}

pub(super) struct TunnelPeer {
    pub(super) config: WireGuardPeerConfig,
    pub(super) tunnel: Tunn,
}

enum DecapAction {
    Done,
    Network(Vec<u8>),
    Tunnel {
        start: usize,
        end: usize,
        source: IpAddr,
    },
    Error(String),
}

impl DecapAction {
    /// Whether the first result of decapsulating a datagram shows that it came
    /// from the configured peer. Cookie replies are sent without authenticating
    /// the initiation, so they prove nothing.
    fn proves_peer(&self, is_data: bool) -> bool {
        match self {
            Self::Network(packet) => packet.first() != Some(&3),
            Self::Tunnel { .. } => true,
            Self::Done => is_data,
            Self::Error(_) => false,
        }
    }
}

#[inline]
fn ensure_scratch_len(scratch: &mut Vec<u8>, required: usize) {
    if scratch.len() < required {
        scratch.resize(required, 0);
    }
}

fn clear_layer3_ecn_in_place(packet: &mut [u8], mode: EcnMode) {
    if mode.enables_layer3() || packet.is_empty() {
        return;
    }
    match packet[0] >> 4 {
        4 if packet.len() >= 20 => {
            let old_tos = packet[1];
            let new_tos = old_tos & !0b11;
            if old_tos != new_tos {
                packet[1] = new_tos;
                // Changing the TOS byte changes the IPv4 header checksum by
                // exactly the same one's-complement delta.
                let old_word = u16::from_be_bytes([packet[0], old_tos]);
                let new_word = u16::from_be_bytes([packet[0], new_tos]);
                let checksum = u16::from_be_bytes([packet[10], packet[11]]);
                let sum = u32::from(!checksum) + u32::from(!old_word) + u32::from(new_word);
                let folded = (sum & 0xffff) + (sum >> 16);
                let folded = (folded & 0xffff) + (folded >> 16);
                packet[10..12].copy_from_slice(&(!(folded as u16)).to_be_bytes());
            }
        }
        6 if packet.len() >= 40 => {
            // IPv6 traffic class spans the low nibble of byte 0 and the high
            // nibble of byte 1. Its two ECN bits are bits 5 and 4 of byte 1.
            packet[1] &= 0b1100_1111;
        }
        _ => {}
    }
}

/// Apply the userspace tunnel's ECN policy to an emitted IP packet.
///
/// The embedded smoltcp stack currently does not negotiate TCP ECN, so its
/// locally generated packets are normally Not-ECT. This still matters for raw
/// UDP packets and for future stack support: `auto`/`off` clear only the two
/// ECN bits while preserving DSCP, and explicit `on` preserves the markings.
pub(super) fn normalize_layer3_ecn(packet: bytes::Bytes, mode: EcnMode) -> bytes::Bytes {
    if mode.enables_layer3() || packet.is_empty() {
        return packet;
    }

    let has_ecn = match packet[0] >> 4 {
        4 => packet.len() >= 20 && packet[1] & 0b11 != 0,
        6 => packet.len() >= 40 && packet[1] & 0b0011_0000 != 0,
        _ => false,
    };
    if !has_ecn {
        return packet;
    }

    let mut owned = packet.to_vec();
    clear_layer3_ecn_in_place(&mut owned, mode);
    bytes::Bytes::from(owned)
}

fn next_ipv4_identification(counter: &AtomicU16) -> u16 {
    loop {
        let id = counter.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

fn next_ipv6_identification(counter: &AtomicU32) -> u32 {
    loop {
        let id = counter.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

pub(super) enum PacketFragments<'a> {
    Single(&'a [u8]),
    Multiple(Vec<Vec<u8>>),
}

pub(super) fn split_inner_packet<'a>(
    packet: &'a [u8],
    mtu: usize,
    ipv4_identification: &AtomicU16,
    ipv6_identification: &AtomicU32,
) -> Result<PacketFragments<'a>> {
    if packet.len() <= mtu {
        return Ok(PacketFragments::Single(packet));
    }
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => Ok(PacketFragments::Multiple(fragment_ipv4_packet(
            packet,
            mtu,
            ipv4_identification,
        )?)),
        Some(6) => Ok(PacketFragments::Multiple(fragment_ipv6_packet(
            packet,
            mtu,
            next_ipv6_identification(ipv6_identification),
        )?)),
        _ => bail!("WireGuard netstack emitted a non-IP packet"),
    }
}

#[cfg(test)]
pub(super) fn fragment_inner_packet(
    packet: &[u8],
    mtu: usize,
    ipv4_identification: &AtomicU16,
    ipv6_identification: &AtomicU32,
) -> Result<Vec<Vec<u8>>> {
    match split_inner_packet(packet, mtu, ipv4_identification, ipv6_identification)? {
        PacketFragments::Single(packet) => Ok(vec![packet.to_vec()]),
        PacketFragments::Multiple(fragments) => Ok(fragments),
    }
}

pub(super) fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in header.chunks(2) {
        let word = match chunk {
            [high, low] => u16::from_be_bytes([*high, *low]),
            [high] => u16::from_be_bytes([*high, 0]),
            _ => 0,
        };
        sum += u32::from(word);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub(super) fn fragment_ipv4_packet(
    packet: &[u8],
    mtu: usize,
    ipv4_identification: &AtomicU16,
) -> Result<Vec<Vec<u8>>> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        bail!("cannot fragment a non-IPv4 packet");
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || header_len > packet.len() {
        bail!("cannot fragment an IPv4 packet with an invalid header");
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len != packet.len() {
        bail!("cannot fragment an IPv4 packet with an invalid total length");
    }
    let flags_and_offset = u16::from_be_bytes([packet[6], packet[7]]);
    if flags_and_offset & 0x3fff != 0 {
        bail!("cannot re-fragment an already fragmented IPv4 packet");
    }
    let fragment_payload_len = (mtu.saturating_sub(header_len) / 8) * 8;
    if fragment_payload_len == 0 {
        bail!("WireGuard MTU {mtu} is too small for IPv4 fragmentation");
    }
    let identification = next_ipv4_identification(ipv4_identification).to_be_bytes();
    let payload = &packet[header_len..total_len];
    let mut fragments = Vec::with_capacity(payload.len().div_ceil(fragment_payload_len));
    for (index, chunk) in payload.chunks(fragment_payload_len).enumerate() {
        let offset = index * fragment_payload_len;
        let more_fragments = offset + chunk.len() < payload.len();
        let fragment_len = header_len + chunk.len();
        let mut fragment = Vec::with_capacity(fragment_len);
        fragment.extend_from_slice(&packet[..header_len]);
        fragment.extend_from_slice(chunk);
        fragment[2..4].copy_from_slice(
            &u16::try_from(fragment_len)
                .context("IPv4 fragment length overflow")?
                .to_be_bytes(),
        );
        fragment[4..6].copy_from_slice(&identification);
        let offset_units = u16::try_from(offset / 8).context("IPv4 fragment offset overflow")?;
        let flags_and_offset = (if more_fragments { 0x2000 } else { 0 }) | offset_units;
        fragment[6..8].copy_from_slice(&flags_and_offset.to_be_bytes());
        fragment[10..12].fill(0);
        let checksum = ipv4_header_checksum(&fragment[..header_len]);
        fragment[10..12].copy_from_slice(&checksum.to_be_bytes());
        fragments.push(fragment);
    }
    Ok(fragments)
}

pub(super) fn fragment_ipv6_packet(
    packet: &[u8],
    mtu: usize,
    identification: u32,
) -> Result<Vec<Vec<u8>>> {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        bail!("cannot fragment a non-IPv6 packet");
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if packet.len() != 40 + payload_len {
        bail!("cannot fragment an IPv6 packet with an invalid payload length");
    }
    let next_header = packet[6];
    if next_header == 44 {
        bail!("cannot re-fragment an already fragmented IPv6 packet");
    }
    // smoltcp emits a bare IPv6 header plus transport; treat everything after
    // the fixed header as fragmentable payload.
    let fragment_payload_len = (mtu.saturating_sub(48) / 8) * 8;
    if fragment_payload_len == 0 {
        bail!("WireGuard MTU {mtu} is too small for IPv6 fragmentation");
    }
    let fragmentable = &packet[40..];
    let mut fragments = Vec::with_capacity(fragmentable.len().div_ceil(fragment_payload_len));
    for (index, chunk) in fragmentable.chunks(fragment_payload_len).enumerate() {
        let offset = index * fragment_payload_len;
        let more_fragments = offset + chunk.len() < fragmentable.len();
        let mut fragment = Vec::with_capacity(48 + chunk.len());
        fragment.extend_from_slice(&packet[..40]);
        fragment[6] = 44;
        fragment.extend_from_slice(&[
            next_header,
            0,
            0,
            0,
            identification.to_be_bytes()[0],
            identification.to_be_bytes()[1],
            identification.to_be_bytes()[2],
            identification.to_be_bytes()[3],
        ]);
        let flags_and_offset =
            u16::try_from(offset / 8).context("IPv6 fragment offset overflow")? << 3
                | u16::from(more_fragments);
        fragment[42..44].copy_from_slice(&flags_and_offset.to_be_bytes());
        fragment.extend_from_slice(chunk);
        let payload_len =
            u16::try_from(fragment.len() - 40).context("IPv6 fragment length overflow")?;
        fragment[4..6].copy_from_slice(&payload_len.to_be_bytes());
        fragments.push(fragment);
    }
    Ok(fragments)
}

pub(super) fn send_peer_packet(
    peer: usize,
    mut packet: Vec<u8>,
    peers: &[TunnelPeer],
    transports: &[PeerSender],
    runtime: &Arc<Mutex<WireGuardSessionRuntime>>,
) -> Result<()> {
    if packet.first() == Some(&1) {
        let mut runtime = runtime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(peer) = runtime.peers.get_mut(peer) {
            peer.handshake_started = Some(tokio::time::Instant::now());
        }
    }
    if let Some(client_id) = peers[peer].config.client_id {
        if packet.len() < 4 {
            bail!("WireGuard produced a packet shorter than its message header");
        }
        packet[1..4].copy_from_slice(&client_id);
    }
    transports[peer].try_send_packet(peer, packet)
}

fn tcp_syn_header_bounds(packet: &[u8]) -> Option<(usize, usize, usize)> {
    let (ip_header_len, total_len) = match packet.first()? >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if header_len < 20 || total_len < header_len || total_len > packet.len() {
                return None;
            }
            // Skip fragmented IPv4 datagrams.
            if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
                return None;
            }
            if packet[9] != TCP_PROTOCOL {
                return None;
            }
            (header_len, total_len)
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let total_len = 40usize.checked_add(payload_len)?;
            if total_len > packet.len() {
                return None;
            }
            let mut next_header = packet[6];
            let mut offset = 40usize;
            while next_header != TCP_PROTOCOL {
                match next_header {
                    // Hop-by-Hop (0), Routing (43), Destination Options (60).
                    0 | 43 | 60 => {
                        if offset + 2 > total_len {
                            return None;
                        }
                        let next = packet[offset];
                        let ext_len = (usize::from(packet[offset + 1]) + 1) * 8;
                        offset = offset.checked_add(ext_len)?;
                        if offset > total_len {
                            return None;
                        }
                        next_header = next;
                    }
                    _ => return None,
                }
            }
            (offset, total_len)
        }
        _ => return None,
    };

    let tcp = &packet[ip_header_len..total_len];
    if tcp.len() < 20 || tcp[13] & TCP_FLAG_SYN == 0 {
        return None;
    }
    let tcp_header_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_header_len <= 20 || tcp_header_len > tcp.len() {
        return None;
    }
    Some((ip_header_len, total_len, tcp_header_len))
}

fn max_tcp_mss(mtu: usize, ip_header_len: usize) -> u16 {
    mtu.saturating_sub(ip_header_len.saturating_add(20))
        .max(MIN_TCP_MSS)
        .min(usize::from(u16::MAX)) as u16
}

fn needs_tcp_mss_clamp(packet: &[u8], mtu: usize) -> bool {
    let Some((ip_header_len, total_len, tcp_header_len)) = tcp_syn_header_bounds(packet) else {
        return false;
    };
    let max_mss = max_tcp_mss(mtu, ip_header_len);
    let tcp = &packet[ip_header_len..total_len];
    let mut opt = 20;
    while opt < tcp_header_len {
        match tcp[opt] {
            TCP_OPTION_EOL => break,
            TCP_OPTION_NOP => opt += 1,
            kind => {
                if opt + 1 >= tcp_header_len {
                    break;
                }
                let len = usize::from(tcp[opt + 1]);
                if len < 2 || opt + len > tcp_header_len {
                    break;
                }
                if kind == TCP_OPTION_MSS
                    && len == TCP_OPTION_MSS_LEN
                    && u16::from_be_bytes([tcp[opt + 2], tcp[opt + 3]]) > max_mss
                {
                    return true;
                }
                opt += len;
            }
        }
    }
    false
}

fn update_tcp_checksum_u16(
    checksum_bytes: &mut [u8],
    old_val: u16,
    new_val: u16,
    odd_offset: bool,
) {
    // RFC 1624 incremental one's-complement checksum update; byte-swap when the
    // 16-bit MSS field starts at an odd byte offset in the TCP header (e.g. after a NOP).
    let old_word = if odd_offset {
        old_val.swap_bytes()
    } else {
        old_val
    };
    let new_word = if odd_offset {
        new_val.swap_bytes()
    } else {
        new_val
    };
    let checksum = u16::from_be_bytes([checksum_bytes[0], checksum_bytes[1]]);
    let mut sum = u32::from(!checksum) + u32::from(!old_word) + u32::from(new_word);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    checksum_bytes.copy_from_slice(&(!(sum as u16)).to_be_bytes());
}

/// Clamp the TCP MSS option on IPv4/IPv6 SYN and SYN-ACK packets so neither
/// side emits TCP segments larger than the WireGuard tunnel `mtu`.
pub(super) fn clamp_tcp_mss(packet: &mut [u8], mtu: usize) -> bool {
    let Some((ip_header_len, total_len, tcp_header_len)) = tcp_syn_header_bounds(packet) else {
        return false;
    };
    let max_mss = max_tcp_mss(mtu, ip_header_len);
    let tcp = &mut packet[ip_header_len..total_len];
    let mut opt = 20;
    let mut clamped = false;
    while opt < tcp_header_len {
        match tcp[opt] {
            TCP_OPTION_EOL => break,
            TCP_OPTION_NOP => opt += 1,
            kind => {
                if opt + 1 >= tcp_header_len {
                    break;
                }
                let len = usize::from(tcp[opt + 1]);
                if len < 2 || opt + len > tcp_header_len {
                    break;
                }
                if kind == TCP_OPTION_MSS && len == TCP_OPTION_MSS_LEN {
                    let old_mss = u16::from_be_bytes([tcp[opt + 2], tcp[opt + 3]]);
                    if old_mss > max_mss {
                        tcp[opt + 2..opt + 4].copy_from_slice(&max_mss.to_be_bytes());
                        update_tcp_checksum_u16(
                            &mut tcp[16..18],
                            old_mss,
                            max_mss,
                            (opt + 2) % 2 != 0,
                        );
                        clamped = true;
                    }
                }
                opt += len;
            }
        }
    }
    clamped
}

fn clamp_tcp_mss_bytes(packet: Bytes, mtu: usize) -> Bytes {
    if !needs_tcp_mss_clamp(&packet, mtu) {
        return packet;
    }
    let mut owned = packet.to_vec();
    clamp_tcp_mss(&mut owned, mtu);
    Bytes::from(owned)
}

fn encapsulate_fragment(
    peer: usize,
    fragment: &[u8],
    peers: &mut [TunnelPeer],
    transports: &[PeerSender],
    runtime: &Arc<Mutex<WireGuardSessionRuntime>>,
    encap_scratch: &mut Vec<u8>,
) -> Result<()> {
    ensure_scratch_len(encap_scratch, fragment.len().saturating_add(256).max(2048));
    match peers[peer].tunnel.encapsulate(fragment, encap_scratch) {
        TunnResult::WriteToNetwork(packet) => {
            send_peer_packet(peer, packet.to_vec(), peers, transports, runtime)?;
        }
        TunnResult::Done => {}
        TunnResult::Err(error) => {
            bail!("WireGuard encapsulation failed for peer {peer}: {error:?}");
        }
        TunnResult::WriteToTunnelV4(_, _) | TunnResult::WriteToTunnelV6(_, _) => {
            bail!("WireGuard encapsulation returned an inbound tunnel packet");
        }
    }
    Ok(())
}

/// Encrypt one inner packet for the peer whose allowed-ips cover its
/// destination.
#[allow(clippy::too_many_arguments)]
pub(super) fn send_inner_packet(
    packet: Bytes,
    config: &WireGuardConfig,
    peers: &mut [TunnelPeer],
    transports: &[PeerSender],
    runtime: &Arc<Mutex<WireGuardSessionRuntime>>,
    ecn: EcnMode,
    ipv4_identification: &AtomicU16,
    ipv6_identification: &AtomicU32,
    encap_scratch: &mut Vec<u8>,
) -> Result<()> {
    let packet = normalize_layer3_ecn(packet, ecn);
    let packet = clamp_tcp_mss_bytes(packet, config.mtu);
    let destination =
        Tunn::dst_address(&packet).context("WireGuard netstack emitted a malformed IP packet")?;
    let peer = config
        .peer_for(destination)
        .with_context(|| format!("no WireGuard peer allowed-ips route for {destination}"))?;
    match split_inner_packet(
        &packet,
        config.mtu,
        ipv4_identification,
        ipv6_identification,
    )? {
        PacketFragments::Single(fragment) => {
            encapsulate_fragment(peer, fragment, peers, transports, runtime, encap_scratch)
        }
        PacketFragments::Multiple(fragments) => {
            for fragment in &fragments {
                encapsulate_fragment(peer, fragment, peers, transports, runtime, encap_scratch)?;
            }
            Ok(())
        }
    }
}

/// The packet and command channels the tunnel driver multiplexes.
pub(super) struct DriverIo {
    pub(super) pipe: WakingPipe,
    pub(super) peer_transports: Vec<PeerSender>,
    pub(super) peer_events: PeerEventReceiver,
    pub(super) commands: mpsc::Receiver<DriverCommand>,
    pub(super) inbound: Option<(inbound::PeerInbound, inbound::PeerInboundEgress)>,
}

pub(super) async fn run_wireguard_driver(
    config: Arc<WireGuardConfig>,
    mut peers: Vec<TunnelPeer>,
    io: DriverIo,
    healthy: Arc<AtomicBool>,
    runtime: Arc<Mutex<WireGuardSessionRuntime>>,
    ecn: EcnMode,
) {
    let DriverIo {
        mut pipe,
        peer_transports,
        mut peer_events,
        mut commands,
        inbound,
    } = io;
    let (mut inbound, mut inbound_egress) = inbound.unzip();
    let mut timer = tokio::time::interval(TIMER_INTERVAL);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut pending_probes: Vec<PendingProbe> = Vec::new();
    let mut learned: Vec<Option<SocketAddr>> = vec![None; peers.len()];
    let mut handshake_confirmed: Vec<bool> = vec![false; peers.len()];
    let ipv4_identification = AtomicU16::new(rand::random::<u16>().max(1));
    let ipv6_identification = AtomicU32::new(rand::random::<u32>().max(1));
    let initial_scratch = config.mtu.saturating_add(256).max(2048);
    let mut encap_scratch = vec![0_u8; initial_scratch];
    let mut decap_scratch = vec![0_u8; initial_scratch];
    let mut dropped_ingress: u64 = 0;
    let result = async {
        loop {
            tokio::select! {
                command = commands.recv() => {
                    let Some(command) = command else {
                        return Ok(());
                    };
                    match command {
                        DriverCommand::Probe { started, response } => {
                            let mut sent = 0usize;
                            let mut failures = Vec::new();
                            let required = config.mtu.saturating_add(256).max(2048);
                            ensure_scratch_len(&mut encap_scratch, required);
                            for peer in 0..peers.len() {
                                match peers[peer]
                                    .tunnel
                                    .format_handshake_initiation(&mut encap_scratch, true)
                                {
                                    TunnResult::WriteToNetwork(packet) => {
                                        match send_peer_packet(
                                            peer,
                                            packet.to_vec(),
                                            &peers,
                                            &peer_transports,
                                            &runtime,
                                        )
                                        {
                                            Ok(()) => sent += 1,
                                            Err(error) => failures.push(format!(
                                                "peer {peer}: {error:#}"
                                            )),
                                        }
                                    }
                                    TunnResult::Done => failures.push(format!(
                                        "peer {peer}: handshake initiation produced no packet"
                                    )),
                                    TunnResult::Err(error) => failures.push(format!(
                                        "peer {peer}: {error:?}"
                                    )),
                                    TunnResult::WriteToTunnelV4(_, _)
                                    | TunnResult::WriteToTunnelV6(_, _) => failures.push(format!(
                                        "peer {peer}: handshake initiation returned tunnel data"
                                    )),
                                }
                            }
                            if sent == 0 {
                                let _ = response.send(Err(format!(
                                    "WireGuard could not start a peer handshake: {}",
                                    failures.join("; ")
                                )));
                            } else {
                                pending_probes.retain(|probe| !probe.response.is_closed());
                                pending_probes.push(PendingProbe { started, response });
                            }
                        }
                    }
                }
                packet = pipe.rx.recv_async() => {
                    let Some(packet) = packet else {
                        return Ok(());
                    };
                    if let Some(inbound) = inbound.as_mut() {
                        inbound.observe_outgoing(&packet, tokio::time::Instant::now());
                    }
                    if let Err(error) = send_inner_packet(
                        packet,
                        &config,
                        &mut peers,
                        &peer_transports,
                        &runtime,
                        ecn,
                        &ipv4_identification,
                        &ipv6_identification,
                        &mut encap_scratch,
                    ) {
                        tracing::debug!(
                            error = %format_args!("{error:#}"),
                            "dropping WireGuard egress packet"
                        );
                    }
                }
                packet = async {
                    match inbound_egress.as_mut() {
                        Some(egress) => egress.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    let Some(packet) = packet else {
                        tracing::warn!("WireGuard peer access stopped");
                        inbound = None;
                        inbound_egress = None;
                        continue;
                    };
                    // A peer that went away must not stop the session.
                    if let Err(error) = send_inner_packet(
                        packet,
                        &config,
                        &mut peers,
                        &peer_transports,
                        &runtime,
                        ecn,
                        &ipv4_identification,
                        &ipv6_identification,
                        &mut encap_scratch,
                    ) {
                        tracing::debug!(error = %format_args!("{error:#}"), "dropping WireGuard peer access reply");
                    }
                }
                event = peer_events.recv() => {
                    let Some(event) = event else {
                        bail!("all WireGuard peer transports stopped");
                    };
                    match event {
                        PeerEvent::Error { peer, reason } => {
                            bail!("WireGuard peer {peer} transport failed: {reason}");
                        }
                        PeerEvent::Packet { peer, mut packet, source } => {
                            let is_handshake_response = packet.first() == Some(&2);
                            let is_data = packet.first() == Some(&4);
                            let (message_type, receiver_index, counter) =
                                packet_diagnostics(&packet);
                            if peers[peer].config.client_id.is_some() && packet.len() >= 4 {
                                packet[1..4].fill(0);
                            }
                            let required_decap =
                                config.mtu.saturating_add(256).max(packet.len()).max(2048);
                            ensure_scratch_len(&mut decap_scratch, required_decap);
                            let mut input = packet.as_slice();
                            let mut accepted_handshake = false;
                            let mut decrypted_data = false;
                            loop {
                                let first = !input.is_empty();
                                let scratch_base = decap_scratch.as_ptr() as usize;
                                let action = match peers[peer].tunnel.decapsulate(
                                    None,
                                    input,
                                    &mut decap_scratch,
                                ) {
                                    TunnResult::Done => DecapAction::Done,
                                    TunnResult::WriteToNetwork(reply) => {
                                        DecapAction::Network(reply.to_vec())
                                    }
                                    TunnResult::WriteToTunnelV4(decrypted, source) => {
                                        let start = decrypted.as_ptr() as usize - scratch_base;
                                        DecapAction::Tunnel {
                                            start,
                                            end: start + decrypted.len(),
                                            source: IpAddr::V4(source),
                                        }
                                    }
                                    TunnResult::WriteToTunnelV6(decrypted, source) => {
                                        let start = decrypted.as_ptr() as usize - scratch_base;
                                        DecapAction::Tunnel {
                                            start,
                                            end: start + decrypted.len(),
                                            source: IpAddr::V6(source),
                                        }
                                    }
                                    TunnResult::Err(error) => {
                                        DecapAction::Error(format!("{error:?}"))
                                    }
                                };
                                input = &[];
                                // Learn before replying so a handshake response
                                // reaches a peer that connected from a new address.
                                if first
                                    && let Some(source) = source
                                    && learned[peer] != Some(source)
                                    && action.proves_peer(is_data)
                                {
                                    learned[peer] = Some(source);
                                    peer_transports[peer].send_learn(peer, source).await?;
                                }
                                match action {
                                    DecapAction::Done => {
                                        if first && is_data {
                                            decrypted_data = true;
                                        }
                                        break;
                                    }
                                    DecapAction::Network(packet) => {
                                        let generated_response = packet.first() == Some(&2);
                                        send_peer_packet(
                                            peer,
                                            packet,
                                            &peers,
                                            &peer_transports,
                                            &runtime,
                                        )?;
                                        accepted_handshake |=
                                            is_handshake_response || generated_response;
                                    }
                                    DecapAction::Tunnel { start, end, source } => {
                                        if is_data {
                                            decrypted_data = true;
                                        }
                                        if config.peer_for(source) == Some(peer) {
                                            let decrypted = &mut decap_scratch[start..end];
                                            clamp_tcp_mss(decrypted, config.mtu);
                                            clear_layer3_ecn_in_place(decrypted, ecn);
                                            let delivered = match inbound.as_mut() {
                                                Some(inbound) => inbound
                                                    .accept(
                                                        bytes::Bytes::copy_from_slice(decrypted),
                                                        tokio::time::Instant::now(),
                                                    )
                                                    .map(|packet| pipe.tx.try_send(&packet)),
                                                None => Some(pipe.tx.try_send(decrypted)),
                                            };
                                            if delivered == Some(false) {
                                                dropped_ingress += 1;
                                                if dropped_ingress == 1
                                                    || dropped_ingress.is_power_of_two()
                                                {
                                                    tracing::debug!(
                                                        peer,
                                                        dropped = dropped_ingress,
                                                        "dropping WireGuard tunnel packet at netstack ingress limit"
                                                    );
                                                }
                                            }
                                        } else {
                                            tracing::warn!(peer, %source, "dropping WireGuard packet outside peer allowed-ips");
                                        }
                                        // BoringTun only chains additional responses after
                                        // `WriteToNetwork`, never after delivering a decrypted packet.
                                        break;
                                    }
                                    DecapAction::Error(error) => {
                                        tracing::debug!(
                                            peer,
                                            ?message_type,
                                            ?receiver_index,
                                            ?counter,
                                            %error,
                                            "dropping invalid WireGuard datagram"
                                        );
                                        break;
                                    }
                                }
                            }
                            let confirmed_passive = decrypted_data
                                && !handshake_confirmed[peer]
                                && peers[peer].tunnel.time_since_last_handshake().is_some();
                            if accepted_handshake || confirmed_passive {
                                handshake_confirmed[peer] = true;
                                let mut status = runtime
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                if let Some(status) = status.peers.get_mut(peer) {
                                    status.last_handshake = Some(tokio::time::Instant::now());
                                    status.handshake_started = None;
                                    status.error = None;
                                }
                                drop(status);
                                for probe in pending_probes.drain(..) {
                                    let latency_ms = probe
                                        .started
                                        .elapsed()
                                        .as_millis()
                                        .max(1)
                                        .min(u128::from(u64::MAX))
                                        as u64;
                                    let _ = probe.response.send(Ok(latency_ms));
                                }
                            }
                        }
                    }
                }
                _ = timer.tick() => {
                    pending_probes.retain(|probe| !probe.response.is_closed());
                    let required = config.mtu.saturating_add(256).max(2048);
                    ensure_scratch_len(&mut encap_scratch, required);
                    for peer in 0..peers.len() {
                        match peers[peer].tunnel.update_timers(&mut encap_scratch) {
                            TunnResult::WriteToNetwork(packet) => {
                                send_peer_packet(
                                    peer,
                                    packet.to_vec(),
                                    &peers,
                                    &peer_transports,
                                    &runtime,
                                )?;
                            }
                            TunnResult::Done => {}
                            TunnResult::Err(error) => {
                                tracing::trace!(peer, error = ?error, "WireGuard timer event");
                            }
                            TunnResult::WriteToTunnelV4(_, _)
                            | TunnResult::WriteToTunnelV6(_, _) => {
                                bail!("WireGuard timer returned an inbound tunnel packet");
                            }
                        }
                    }
                }
            }
        }
    }
    .await;
    if let Err(error) = result {
        healthy.store(false, Ordering::Release);
        runtime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .error = Some(bounded_status_error(&format!("{error:#}")));
        tracing::warn!(error = %format_args!("{error:#}"), "WireGuard session stopped");
    }
}
