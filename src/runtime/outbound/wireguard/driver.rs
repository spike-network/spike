use super::*;

pub(crate) enum PeerTransport {
    Direct {
        socket: Arc<UdpSocket>,
        resolver: Option<Arc<DnsResolver>>,
        metrics: Arc<RuntimeMetrics>,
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
) -> Result<Vec<PeerTransport>> {
    if let Some(port) = config.listen_port {
        return prepare_listen_transports(config, port, resolver, metrics).await;
    }
    let mut transports = Vec::with_capacity(config.peers.len());
    for peer in &config.peers {
        let addresses = resolve_endpoint_addresses(peer, resolver.as_deref(), false).await?;
        let socket = connect_direct_endpoint(peer, &addresses).await?;
        transports.push(PeerTransport::Direct {
            socket,
            resolver: resolver.clone(),
            metrics: Arc::clone(&metrics),
        });
    }
    Ok(transports)
}

pub(super) async fn prepare_listen_transports(
    config: &WireGuardConfig,
    port: u16,
    resolver: Option<Arc<DnsResolver>>,
    metrics: Arc<RuntimeMetrics>,
) -> Result<Vec<PeerTransport>> {
    let endpoint = listen::ListenEndpoint::bind(port, metrics.udp_traffic_context()).await?;
    let local = endpoint.local_addr()?;
    let mut transports = Vec::with_capacity(config.peers.len());
    for (index, peer) in config.peers.iter().enumerate() {
        let address = if peer.has_endpoint() {
            // The peer can still connect in, so an unresolved endpoint only
            // delays this node's first handshake.
            match resolve_endpoint_addresses(peer, resolver.as_deref(), false).await {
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
) -> Result<Arc<UdpSocket>> {
    let mut last_error = None;
    for address in addresses {
        let bind = if address.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        };
        match UdpSocket::bind(bind).await {
            Ok(socket) => match socket.connect(address).await {
                Ok(()) => return Ok(Arc::new(socket)),
                Err(error) => last_error = Some(error),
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
            .map(|error| format!(": {error}"))
            .unwrap_or_default()
    )
}

pub(super) async fn resolve_endpoint_addresses(
    peer: &WireGuardPeerConfig,
    resolver: Option<&DnsResolver>,
    fresh: bool,
) -> Result<Vec<SocketAddr>> {
    if let Ok(address) = peer.endpoint_host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, peer.endpoint_port)]);
    }
    let mut addresses = if let Some(resolver) = resolver {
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
    addresses.sort();
    addresses.dedup();
    addresses.truncate(MAX_ENDPOINT_ADDRESSES);
    if addresses.is_empty() {
        bail!(
            "WireGuard endpoint {}:{} resolved to no addresses",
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
        started: Instant,
        response: oneshot::Sender<std::result::Result<u64, String>>,
    },
}

pub(super) struct PendingProbe {
    pub(super) started: Instant,
    pub(super) response: oneshot::Sender<std::result::Result<u64, String>>,
}

/// The channels and status slot a per-peer transport worker owns.
pub(super) struct PeerWorker {
    pub(super) peer: usize,
    pub(super) outgoing: mpsc::Receiver<PeerOutgoing>,
    pub(super) incoming: mpsc::Sender<PeerEvent>,
    pub(super) runtime: Arc<Mutex<WireGuardSessionRuntime>>,
}

pub(super) async fn run_direct_peer(
    worker: PeerWorker,
    config: WireGuardPeerConfig,
    mut socket: Arc<UdpSocket>,
    resolver: EndpointResolver,
    metrics: Arc<RuntimeMetrics>,
) {
    let PeerWorker {
        peer,
        mut outgoing,
        incoming,
        runtime,
    } = worker;
    let mut metered = metrics.meter_udp_socket(&socket);
    let mut buffer = vec![0; 65_535];
    let refresh_enabled = config.endpoint_host.parse::<IpAddr>().is_err();
    let refresh_interval = endpoint_refresh_interval();
    let mut refresh = tokio::time::interval_at(
        tokio::time::Instant::now() + refresh_interval,
        refresh_interval,
    );
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            packet = outgoing.recv() => {
                let Some(packet) = packet else {
                    return;
                };
                let PeerOutgoing::Packet(packet) = packet else {
                    continue;
                };
                if let Err(error) = send_direct_peer_packet(&metered, &packet).await {
                    record_peer_error(&runtime, peer, &error.to_string());
                    let _ = incoming.send(PeerEvent::Error {
                        peer,
                        reason: format!("send WireGuard endpoint datagram: {error}"),
                    }).await;
                    return;
                }
            }
            received = metered.recv(&mut buffer) => {
                match received {
                    Ok(length) => {
                        if incoming.send(PeerEvent::Packet {
                            peer,
                            packet: buffer[..length].to_vec(),
                            source: None,
                        }).await.is_err() {
                            return;
                        }
                    }
                    Err(error) => {
                        record_peer_error(&runtime, peer, &error.to_string());
                        let _ = incoming.send(PeerEvent::Error {
                            peer,
                            reason: format!("receive WireGuard endpoint datagram: {error}"),
                        }).await;
                        return;
                    }
                }
            }
            _ = refresh.tick(), if refresh_enabled => {
                let resolver = resolver.load_full();
                match resolve_endpoint_addresses(&config, resolver.as_deref(), true).await {
                    Ok(addresses) => {
                        let current = socket.peer_addr().ok();
                        if current.is_none_or(|current| !addresses.contains(&current)) {
                            match connect_direct_endpoint(&config, &addresses).await {
                                Ok(refreshed) => {
                                    let updated = refreshed.peer_addr().ok();
                                    tracing::info!(peer, ?current, ?updated, "updated WireGuard endpoint transport");
                                    socket = refreshed;
                                    metered = metrics.meter_udp_socket(&socket);
                                    let mut status = runtime
                                        .lock()
                                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                                    if let Some(status) = status.peers.get_mut(peer) {
                                        status.transport_endpoint = updated.map(|value| value.to_string());
                                        status.error = None;
                                    }
                                }
                                Err(error) => {
                                    record_peer_error(&runtime, peer, &format!("{error:#}"));
                                    tracing::warn!(peer, error = %format_args!("{error:#}"), "failed to rebuild refreshed WireGuard endpoint transport");
                                }
                            }
                        }
                    }
                    Err(error) => {
                        record_peer_error(&runtime, peer, &format!("{error:#}"));
                        tracing::warn!(peer, error = %format_args!("{error:#}"), "failed to refresh WireGuard endpoint");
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
                    let _ = incoming.send(PeerEvent::Error {
                        peer,
                        reason: format!("send WireGuard underlying datagram: {error:#}"),
                    }).await;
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
                        if incoming.send(PeerEvent::Packet { peer, packet, source: None }).await.is_err() {
                            return;
                        }
                    }
                    Err(error) => {
                        record_peer_error(&runtime, peer, &format!("{error:#}"));
                        let _ = incoming.send(PeerEvent::Error {
                            peer,
                            reason: format!("receive WireGuard underlying datagram: {error:#}"),
                        }).await;
                        return;
                    }
                }
            }
        }
    }
}

/// Whether the first result of decapsulating a datagram shows that it came
/// from the configured peer. Cookie replies are sent without authenticating
/// the initiation, so they prove nothing.
pub(super) fn proves_peer(result: &OwnedTunnResult, is_data: bool) -> bool {
    match result {
        OwnedTunnResult::Network(packet) => packet.first() != Some(&3),
        OwnedTunnResult::Tunnel(_, _) => true,
        OwnedTunnResult::Done => is_data,
        OwnedTunnResult::Error(_) => false,
    }
}

pub(super) struct TunnelPeer {
    pub(super) config: WireGuardPeerConfig,
    pub(super) tunnel: Tunn,
}

pub(super) enum OwnedTunnResult {
    Done,
    Network(Vec<u8>),
    Tunnel(Vec<u8>, IpAddr),
    Error(String),
}

pub(super) fn own_tunn_result(result: TunnResult<'_>) -> OwnedTunnResult {
    match result {
        TunnResult::Done => OwnedTunnResult::Done,
        TunnResult::Err(error) => OwnedTunnResult::Error(format!("{error:?}")),
        TunnResult::WriteToNetwork(packet) => OwnedTunnResult::Network(packet.to_vec()),
        TunnResult::WriteToTunnelV4(packet, source) => {
            OwnedTunnResult::Tunnel(packet.to_vec(), IpAddr::V4(source))
        }
        TunnResult::WriteToTunnelV6(packet, source) => {
            OwnedTunnResult::Tunnel(packet.to_vec(), IpAddr::V6(source))
        }
    }
}

/// Apply the userspace tunnel's ECN policy to an emitted IP packet.
///
/// The embedded smoltcp stack currently does not negotiate TCP ECN, so its
/// locally generated packets are normally Not-ECT. This still matters for raw
/// UDP packets and for future stack support: `auto`/`off` clear only the two
/// ECN bits while preserving DSCP, and explicit `on` preserves the markings.
pub(super) fn normalize_layer3_ecn(mut packet: bytes::Bytes, mode: EcnMode) -> bytes::Bytes {
    if mode.enables_layer3() || packet.is_empty() {
        return packet;
    }

    let has_ecn = match packet[0] >> 4 {
        4 => packet.get(1).is_some_and(|tos| tos & 0b11 != 0),
        6 => packet.get(1).is_some_and(|class| class & 0b0011_0000 != 0),
        _ => false,
    };
    if !has_ecn {
        return packet;
    }

    let mut owned = packet.to_vec();
    match owned[0] >> 4 {
        4 if owned.len() >= 20 => {
            let old_tos = owned[1];
            let new_tos = old_tos & !0b11;
            if old_tos != new_tos {
                owned[1] = new_tos;
                // Changing the TOS byte changes the IPv4 header checksum by
                // exactly the same one's-complement delta.
                let old_word = u16::from_be_bytes([owned[0], old_tos]);
                let new_word = u16::from_be_bytes([owned[0], new_tos]);
                let checksum = u16::from_be_bytes([owned[10], owned[11]]);
                let sum = u32::from(!checksum) + u32::from(!old_word) + u32::from(new_word);
                let folded = (sum & 0xffff) + (sum >> 16);
                let folded = (folded & 0xffff) + (folded >> 16);
                owned[10..12].copy_from_slice(&(!(folded as u16)).to_be_bytes());
            }
        }
        6 if owned.len() >= 40 => {
            // IPv6 traffic class spans the low nibble of byte 0 and the high
            // nibble of byte 1. Its two ECN bits are bits 5 and 4 of byte 1.
            owned[1] &= 0b1100_1111;
        }
        _ => return packet,
    }
    packet = bytes::Bytes::from(owned);
    packet
}

pub(super) fn fragment_inner_packet(
    packet: &[u8],
    mtu: usize,
    ipv6_identification: &AtomicU32,
) -> Result<Vec<Vec<u8>>> {
    if packet.len() <= mtu {
        return Ok(vec![packet.to_vec()]);
    }
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => fragment_ipv4_packet(packet, mtu),
        Some(6) => fragment_ipv6_packet(
            packet,
            mtu,
            ipv6_identification.fetch_add(1, Ordering::Relaxed),
        ),
        _ => bail!("WireGuard netstack emitted a non-IP packet"),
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

pub(super) fn fragment_ipv4_packet(packet: &[u8], mtu: usize) -> Result<Vec<Vec<u8>>> {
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

pub(super) async fn send_peer_packet(
    peer: usize,
    mut packet: Vec<u8>,
    peers: &[TunnelPeer],
    transports: &[mpsc::Sender<PeerOutgoing>],
    runtime: &Arc<Mutex<WireGuardSessionRuntime>>,
) -> Result<()> {
    if packet.first() == Some(&1) {
        let mut runtime = runtime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(peer) = runtime.peers.get_mut(peer) {
            peer.handshake_started = Some(Instant::now());
        }
    }
    if let Some(client_id) = peers[peer].config.client_id {
        if packet.len() < 4 {
            bail!("WireGuard produced a packet shorter than its message header");
        }
        packet[1..4].copy_from_slice(&client_id);
    }
    transports[peer]
        .send(PeerOutgoing::Packet(packet))
        .await
        .map_err(|_| anyhow::anyhow!("WireGuard peer transport {peer} stopped"))
}

/// Encrypt one inner packet for the peer whose allowed-ips cover its
/// destination.
pub(super) async fn send_inner_packet(
    packet: Bytes,
    config: &WireGuardConfig,
    peers: &mut [TunnelPeer],
    transports: &[mpsc::Sender<PeerOutgoing>],
    runtime: &Arc<Mutex<WireGuardSessionRuntime>>,
    ecn: EcnMode,
    ipv6_identification: &AtomicU32,
) -> Result<()> {
    let packet = normalize_layer3_ecn(packet, ecn);
    let destination =
        Tunn::dst_address(&packet).context("WireGuard netstack emitted a malformed IP packet")?;
    let peer = config
        .peer_for(destination)
        .with_context(|| format!("no WireGuard peer allowed-ips route for {destination}"))?;
    for fragment in fragment_inner_packet(&packet, config.mtu, ipv6_identification)? {
        let mut output = vec![0; fragment.len().saturating_add(256).max(2048)];
        match own_tunn_result(peers[peer].tunnel.encapsulate(&fragment, &mut output)) {
            OwnedTunnResult::Network(packet) => {
                send_peer_packet(peer, packet, peers, transports, runtime).await?;
            }
            OwnedTunnResult::Done => {}
            OwnedTunnResult::Error(error) => {
                bail!("WireGuard encapsulation failed for peer {peer}: {error}");
            }
            OwnedTunnResult::Tunnel(_, _) => {
                bail!("WireGuard encapsulation returned an inbound tunnel packet");
            }
        }
    }
    Ok(())
}

/// The packet and command channels the tunnel driver multiplexes.
pub(super) struct DriverIo {
    pub(super) pipe: WakingPipe,
    pub(super) peer_transports: Vec<mpsc::Sender<PeerOutgoing>>,
    pub(super) peer_events: mpsc::Receiver<PeerEvent>,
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
    let ipv6_identification = AtomicU32::new(1);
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
                            for peer in 0..peers.len() {
                                let mut output = vec![0; config.mtu.saturating_add(256).max(2048)];
                                match own_tunn_result(
                                    peers[peer]
                                        .tunnel
                                        .format_handshake_initiation(&mut output, true),
                                ) {
                                    OwnedTunnResult::Network(packet) => {
                                        match send_peer_packet(
                                            peer,
                                            packet,
                                            &peers,
                                            &peer_transports,
                                            &runtime,
                                        )
                                        .await
                                        {
                                            Ok(()) => sent += 1,
                                            Err(error) => failures.push(format!(
                                                "peer {peer}: {error:#}"
                                            )),
                                        }
                                    }
                                    OwnedTunnResult::Done => failures.push(format!(
                                        "peer {peer}: handshake initiation produced no packet"
                                    )),
                                    OwnedTunnResult::Error(error) => failures.push(format!(
                                        "peer {peer}: {error}"
                                    )),
                                    OwnedTunnResult::Tunnel(_, _) => failures.push(format!(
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
                        inbound.observe_outgoing(&packet, Instant::now());
                    }
                    send_inner_packet(
                        packet,
                        &config,
                        &mut peers,
                        &peer_transports,
                        &runtime,
                        ecn,
                        &ipv6_identification,
                    )
                    .await?;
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
                        &ipv6_identification,
                    )
                    .await
                    {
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
                            let mut input = packet.as_slice();
                            let mut accepted_handshake = false;
                            loop {
                                let mut output = vec![0; config.mtu.saturating_add(256).max(2048)];
                                let first = !input.is_empty();
                                let result = own_tunn_result(
                                    peers[peer].tunnel.decapsulate(None, input, &mut output),
                                );
                                input = &[];
                                // Learn before replying so a handshake response
                                // reaches a peer that connected from a new address.
                                if first
                                    && let Some(source) = source
                                    && learned[peer] != Some(source)
                                    && proves_peer(&result, is_data)
                                {
                                    learned[peer] = Some(source);
                                    peer_transports[peer]
                                        .send(PeerOutgoing::Learn(source))
                                        .await
                                        .map_err(|_| anyhow::anyhow!("WireGuard peer transport {peer} stopped"))?;
                                }
                                match result {
                                    OwnedTunnResult::Done => break,
                                    OwnedTunnResult::Network(packet) => {
                                        send_peer_packet(
                                            peer,
                                            packet,
                                            &peers,
                                            &peer_transports,
                                            &runtime,
                                        )
                                        .await?;
                                        accepted_handshake |= is_handshake_response;
                                    }
                                    OwnedTunnResult::Tunnel(packet, source) => {
                                        if peers[peer].config.allows(source) {
                                            let packet = normalize_layer3_ecn(
                                                bytes::Bytes::from(packet),
                                                ecn,
                                            );
                                            let packet = match inbound.as_mut() {
                                                Some(inbound) => inbound.accept(packet, Instant::now()),
                                                None => Some(packet),
                                            };
                                            if let Some(packet) = packet {
                                                pipe.tx.send_async(&packet).await;
                                            }
                                        } else {
                                            tracing::warn!(peer, %source, "dropping WireGuard packet outside peer allowed-ips");
                                        }
                                    }
                                    OwnedTunnResult::Error(error) => {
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
                            if accepted_handshake {
                                let mut status = runtime
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                if let Some(status) = status.peers.get_mut(peer) {
                                    status.last_handshake = Some(Instant::now());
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
                    for peer in 0..peers.len() {
                        let mut output = vec![0; config.mtu.saturating_add(256).max(2048)];
                        let result = peers[peer].tunnel.update_timers(&mut output);
                        match own_tunn_result(result) {
                            OwnedTunnResult::Network(packet) => {
                                send_peer_packet(
                                    peer,
                                    packet,
                                    &peers,
                                    &peer_transports,
                                    &runtime,
                                )
                                .await?;
                            }
                            OwnedTunnResult::Done => {}
                            OwnedTunnResult::Error(error) => {
                                tracing::trace!(peer, %error, "WireGuard timer event");
                            }
                            OwnedTunnResult::Tunnel(_, _) => {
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
