use super::*;

/// Where an AnyTLS UDP session connects and how its sessions are reused.
pub(super) struct AnyTlsUdpDial<'a> {
    pub(super) endpoint: crate::runtime::outbound::anytls::AnyTlsEndpoint<'a>,
    pub(super) reuse: bool,
    pub(super) reuse_scope: String,
    pub(super) shadow_tls: Option<ShadowTlsConfig>,
    pub(super) transport: Option<StreamUnderlying>,
    pub(super) opts: DialOptions,
}

impl AnyTlsUdpDial<'_> {
    pub(super) async fn open(self) -> Result<AnyStream> {
        use crate::runtime::outbound::anytls;
        let Self {
            endpoint,
            reuse,
            reuse_scope,
            shadow_tls,
            transport,
            opts,
        } = self;
        let (server, port) = (endpoint.server, endpoint.port);
        let custom_transport = transport.is_some() || shadow_tls.is_some();
        if custom_transport && reuse {
            let reuse_scope = transport
                .as_ref()
                .map(|transport| transport.reuse_scope.clone())
                .unwrap_or(reuse_scope);
            anytls::dial_anytls_udp_over_reused(
                reuse_scope,
                &endpoint,
                opts.timeout,
                || async move {
                    let stream = dial_shadowable_stream(
                        transport.as_ref(),
                        server,
                        port,
                        shadow_tls.as_ref(),
                        opts,
                    )
                    .await?;
                    anytls::wrap_carrier(stream, &endpoint, opts.timeout)
                        .await
                        .context("AnyTLS UDP TLS over underlying-proxy")
                },
            )
            .await
        } else if custom_transport {
            let stream =
                dial_shadowable_stream(transport.as_ref(), server, port, shadow_tls.as_ref(), opts)
                    .await?;
            let stream = anytls::wrap_carrier(stream, &endpoint, opts.timeout)
                .await
                .context("AnyTLS UDP TLS over underlying-proxy")?;
            anytls::dial_anytls_udp_over(stream, endpoint.password, opts.timeout).await
        } else {
            anytls::dial_anytls_udp(&endpoint, &reuse_scope, reuse, opts).await
        }
    }
}

pub(super) async fn session_anytls(
    reply_sink: UdpReplySink,
    dial: AnyTlsUdpDial<'_>,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let stream = dial.open().await?;

    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = tokio::io::BufReader::with_capacity(16 * 1024, reader);
    let (packet_tx, mut packet_rx) = mpsc::channel::<Result<UdpSessionPacket>>(64);
    let reader_task = crate::runtime::dns::spawn_connector_task(async move {
        loop {
            let packet = crate::runtime::outbound::anytls::read_uot_datagram(&mut reader).await;
            let failed = packet.is_err();
            if packet_tx.send(packet).await.is_err() || failed {
                break;
            }
        }
    });

    let mut idle = IdleTimer::new(idle_timeout);
    let result = loop {
        tokio::select! {
            message = rx.recv() => {
                let Some((host, port, payload)) = message else { break Ok(()); };
                let frame = match crate::runtime::outbound::anytls::encode_uot_datagram(
                    &host,
                    port,
                    &payload,
                ) {
                    Ok(frame) => frame,
                    Err(error) => break Err(error),
                };
                if let Err(error) = writer
                    .write_all(&frame)
                    .await
                    .context("write AnyTLS UoT datagram")
                {
                    break Err(error);
                }
            }
            packet = packet_rx.recv() => {
                let Some(packet) = packet else {
                    break Err(anyhow::anyhow!("AnyTLS UoT reader stopped"));
                };
                let (host, port, payload) = match packet {
                    Ok(packet) => packet,
                    Err(error) => break Err(error),
                };
                if let Err(error) = reply_sink.send_owned(host, port, payload).await {
                    break Err(error);
                }
            }
            _ = idle.restart() => {
                if rx.is_empty() {
                    break Ok(());
                }
            }
        }
    };
    reader_task.abort();
    let _ = reader_task.await;
    let _ = writer.shutdown().await;
    result
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::runtime::udp_relay) enum VmessUdpFailureStage {
    WriteDatagram,
    Flush,
}

pub(in crate::runtime::udp_relay) fn vmess_udp_failure_drops_tunnel(
    stage: VmessUdpFailureStage,
    error: &std::io::Error,
) -> bool {
    stage == VmessUdpFailureStage::Flush || error.kind() != std::io::ErrorKind::InvalidInput
}

#[derive(Clone)]
pub(super) struct VmessUdpDial {
    pub(super) server: String,
    pub(super) sport: u16,
    pub(super) uuid: String,
    pub(super) security: crate::runtime::outbound::vmess::VmessSecurity,
    pub(super) use_tls: bool,
    pub(super) sni: Option<String>,
    pub(super) skip_cert_verify: bool,
    pub(super) server_cert_fingerprint_sha256: Option<[u8; 32]>,
    pub(super) alpn: Vec<String>,
    pub(super) verify_name: Option<String>,
    pub(super) client_identity: Option<crate::runtime::transport::tls::TlsClientIdentity>,
    pub(super) client_fingerprint: crate::runtime::transport::tls::ClientFingerprint,
    pub(super) legacy: bool,
    pub(super) ws: bool,
    pub(super) ws_path: Option<String>,
    pub(super) ws_headers: Option<String>,
    pub(super) ws_http_upgrade: bool,
    pub(super) shadow_tls: Option<ShadowTlsConfig>,
    pub(super) transport: Option<StreamUnderlying>,
    pub(super) opts: DialOptions,
}

impl VmessUdpDial {
    pub(super) fn endpoint(&self) -> crate::runtime::outbound::vmess::VmessEndpoint<'_> {
        crate::runtime::outbound::vmess::VmessEndpoint {
            server: &self.server,
            port: self.sport,
            uuid: &self.uuid,
            security: self.security,
            legacy: self.legacy,
            use_tls: self.use_tls,
            tls: crate::runtime::transport::tls::TlsSettings {
                sni: self.sni.as_deref(),
                skip_cert_verify: self.skip_cert_verify,
                fingerprint: self.server_cert_fingerprint_sha256,
                alpn: &self.alpn,
                verify_name: self.verify_name.as_deref(),
                client_identity: self.client_identity.as_ref(),
                client_fingerprint: self.client_fingerprint,
                client_random: None,
            },
            ws: crate::runtime::outbound::ws::WsSettings::when(
                self.ws,
                self.ws_path.as_deref(),
                self.ws_headers.as_deref(),
                self.ws_http_upgrade,
            ),
        }
    }
}

/// Per-destination VMess UDP (CMD=0x02) tunnels multiplexed on one policy session.
pub(super) async fn session_vmess(
    reply_sink: UdpReplySink,
    dial: VmessUdpDial,
    rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    run_destination_flows(
        "VMess UDP",
        MAX_VMESS_UDP_FLOWS_PER_SESSION,
        8,
        reply_sink,
        rx,
        idle_timeout,
        move |destination, flow_rx, replies| {
            vmess_udp_flow(dial.clone(), destination, flow_rx, replies)
        },
    )
    .await
}

/// Per-destination VLESS UDP (CMD=0x02) tunnels multiplexed on one policy session.
pub(in crate::runtime::udp_relay) async fn session_vless(
    reply_sink: UdpReplySink,
    config: Arc<crate::runtime::outbound::vless::VlessConfig>,
    shadow_tls: Option<ShadowTlsConfig>,
    transport: Option<StreamUnderlying>,
    opts: DialOptions,
    rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    run_destination_flows(
        "VLESS UDP",
        MAX_VMESS_UDP_FLOWS_PER_SESSION,
        8,
        reply_sink,
        rx,
        idle_timeout,
        move |destination, flow_rx, replies| {
            vless_udp_flow(
                Arc::clone(&config),
                shadow_tls.clone(),
                transport.clone(),
                opts,
                destination,
                flow_rx,
                replies,
            )
        },
    )
    .await
}

pub(super) const UDP_WRITE_SCRATCH_INIT: usize = 2048;
const UDP_WRITE_SCRATCH_MAX_RETAIN: usize = 4096;
const UDP_WRITE_SCRATCH_SHRINK_AFTER_SMALL: u8 = 16;

pub(super) fn maintain_udp_write_scratch(buf: &mut Vec<u8>, small_streak: &mut u8) {
    let last_len = buf.len();
    if buf.capacity() <= UDP_WRITE_SCRATCH_MAX_RETAIN || last_len > UDP_WRITE_SCRATCH_MAX_RETAIN {
        *small_streak = 0;
        buf.clear();
        return;
    }
    *small_streak = small_streak.saturating_add(1);
    if *small_streak >= UDP_WRITE_SCRATCH_SHRINK_AFTER_SMALL {
        *buf = Vec::with_capacity(UDP_WRITE_SCRATCH_INIT);
        *small_streak = 0;
    } else {
        buf.clear();
    }
}

pub(super) async fn vless_udp_flow(
    config: Arc<crate::runtime::outbound::vless::VlessConfig>,
    shadow_tls: Option<ShadowTlsConfig>,
    transport: Option<StreamUnderlying>,
    opts: DialOptions,
    destination: (String, u16),
    mut rx: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<UdpSessionPacket>,
) -> Result<()> {
    use crate::runtime::outbound::vless;

    let tunnel = async {
        let carrier = if transport.is_some() || shadow_tls.is_some() {
            Some(
                dial_shadowable_stream(
                    transport.as_ref(),
                    &config.server,
                    config.port,
                    shadow_tls.as_ref(),
                    opts,
                )
                .await?,
            )
        } else {
            None
        };
        let stream = vless::connect(&config, carrier, opts).await?;
        vless::open_udp_over(stream, &config.id, &destination.0, destination.1).await
    }
    .await
    .map_err(flow_open_failed)?;
    let (reader, mut writer) = tokio::io::split(tunnel);
    let mut reader = vless::VlessUdpReader::new(reader);
    let mut write_buf = Vec::with_capacity(UDP_WRITE_SCRATCH_INIT);
    let mut write_small_streak = 0u8;
    // Reading and writing run concurrently while VlessUdpReader buffers coalesced frames.
    let read = async {
        while let Some(payload) = reader
            .read_frame()
            .await
            .context("read VLESS UDP datagram")?
        {
            try_send_flow_reply(
                &replies,
                (destination.0.clone(), destination.1, payload),
                "VLESS UDP",
            )?;
        }
        Err::<(), _>(anyhow::anyhow!("VLESS UDP tunnel closed"))
    };
    let write = async {
        while let Some(payload) = rx.recv().await {
            vless::write_vless_udp_packet_into(&mut writer, &mut write_buf, &payload)
                .await
                .context("write VLESS UDP datagram")?;
            maintain_udp_write_scratch(&mut write_buf, &mut write_small_streak);
        }
        Ok::<(), anyhow::Error>(())
    };
    tokio::select! {
        result = read => result,
        result = write => result,
    }
}

pub(super) async fn vmess_udp_flow(
    dial: VmessUdpDial,
    destination: (String, u16),
    rx: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<UdpSessionPacket>,
) -> Result<()> {
    let tunnel = async {
        Ok::<AnyStream, anyhow::Error>(if dial.transport.is_some() || dial.shadow_tls.is_some() {
            let stream = dial_shadowable_stream(
                dial.transport.as_ref(),
                &dial.server,
                dial.sport,
                dial.shadow_tls.as_ref(),
                dial.opts,
            )
            .await?;
            crate::runtime::outbound::vmess::dial_vmess_udp_over(
                stream,
                &dial.endpoint(),
                &destination.0,
                destination.1,
            )
            .await?
        } else {
            crate::runtime::outbound::vmess::dial_vmess_udp(
                &dial.endpoint(),
                &destination.0,
                destination.1,
                dial.opts,
            )
            .await?
        })
    }
    .await
    .map_err(flow_open_failed)?;
    drive_vmess_udp_tunnel(tunnel, destination, rx, replies).await
}

pub(in crate::runtime::udp_relay) async fn drive_vmess_udp_tunnel(
    mut tunnel: AnyStream,
    destination: (String, u16),
    mut rx: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<UdpSessionPacket>,
) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut buf = vec![0u8; UDP_INITIAL_RECEIVE_BUFFER_SIZE];
    loop {
        tokio::select! {
            payload = rx.recv() => {
                let Some(payload) = payload else { return Ok(()); };
                if let Err(error) = tunnel.write_all(&payload).await {
                    if vmess_udp_failure_drops_tunnel(VmessUdpFailureStage::WriteDatagram, &error) {
                        return Err(error).context("write VMess UDP datagram");
                    }
                    debug!(%error, "VMess UDP datagram rejected locally");
                    continue;
                }
                if let Err(error) = tunnel.flush().await {
                    debug!(%error, "VMess UDP flush failed");
                    return Err(error).context("flush VMess UDP datagram");
                }
            }
            read = tunnel.read(&mut buf) => {
                let count = match read {
                    Err(error)
                        if error.kind() == std::io::ErrorKind::InvalidInput
                            && grow_udp_receive_buffer(&mut buf) =>
                    {
                        continue;
                    }
                    result => result.context("read VMess UDP datagram")?,
                };
                if count == 0 {
                    return Err(anyhow::anyhow!("VMess UDP tunnel closed"));
                }
                try_send_flow_reply(
                    &replies,
                    (destination.0.clone(), destination.1, buf[..count].to_vec()),
                    "VMess UDP",
                )?;
            }
        }
    }
}

pub(super) async fn session_h2_connect_udp(
    reply_sink: UdpReplySink,
    config: crate::runtime::outbound::h2_connect::H2ConnectConfig,
    transport: Option<StreamUnderlying>,
    reuse_scope: String,
    opts: DialOptions,
    rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    run_destination_flows(
        "h2 CONNECT-UDP",
        MAX_H2_CONNECT_UDP_FLOWS_PER_SESSION,
        64,
        reply_sink,
        rx,
        idle_timeout,
        move |destination, flow_rx, replies| {
            let flow_config = config.clone();
            let dial = H2ConnectUdpFlowDial {
                transport: transport.clone(),
                reuse_scope: reuse_scope.clone(),
                opts,
            };
            async move {
                h2_connect_udp_flow(
                    &flow_config,
                    destination.0.as_str(),
                    destination.1,
                    dial,
                    flow_rx,
                    replies,
                )
                .await
            }
        },
    )
    .await
}

pub(super) struct H2ConnectUdpFlowDial {
    pub(super) transport: Option<StreamUnderlying>,
    pub(super) reuse_scope: String,
    pub(super) opts: DialOptions,
}

pub(super) async fn h2_connect_udp_flow(
    config: &crate::runtime::outbound::h2_connect::H2ConnectConfig,
    host: &str,
    port: u16,
    dial: H2ConnectUdpFlowDial,
    mut rx: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<UdpSessionPacket>,
) -> Result<()> {
    let tunnel = match dial.transport {
        Some(transport) => {
            let stream = transport.dial().await?;
            crate::runtime::outbound::h2_connect::dial_h2_connect_udp_over(
                config, stream, host, port,
            )
            .await?
        }
        None => {
            crate::runtime::outbound::h2_connect::dial_h2_connect_udp_scoped(
                config,
                host,
                port,
                &dial.reuse_scope,
                dial.opts,
            )
            .await?
        }
    };
    let (mut writer, mut reader) = tunnel.split();
    loop {
        tokio::select! {
            payload = rx.recv() => {
                let Some(payload) = payload else { return Ok(()); };
                writer.send_datagram(&payload).await?;
            }
            payload = reader.recv_datagram() => {
                try_send_flow_reply(
                    &replies,
                    (host.to_string(), port, payload?),
                    "h2 CONNECT-UDP",
                )?;
            }
        }
    }
}

pub(in crate::runtime::udp_relay) async fn session_masque_connect_udp(
    reply_sink: UdpReplySink,
    config: crate::runtime::outbound::h3_connect::H3ConnectConfig,
    reuse_scope: String,
    underlying: Option<crate::runtime::outbound::h3_connect::PolicyDatagramDial>,
    opts: DialOptions,
    rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    run_destination_flows(
        "MASQUE CONNECT-UDP",
        MAX_MASQUE_CONNECT_UDP_FLOWS_PER_SESSION,
        64,
        reply_sink,
        rx,
        idle_timeout,
        move |destination, flow_rx, replies| {
            let flow_config = config.clone();
            let dial = MasqueConnectUdpFlowDial {
                reuse_scope: reuse_scope.clone(),
                underlying: underlying.clone(),
                opts,
            };
            async move {
                masque_connect_udp_flow(
                    &flow_config,
                    destination.0.as_str(),
                    destination.1,
                    dial,
                    flow_rx,
                    replies,
                )
                .await
            }
        },
    )
    .await
}

pub(super) struct MasqueConnectUdpFlowDial {
    pub(super) reuse_scope: String,
    pub(super) underlying: Option<crate::runtime::outbound::h3_connect::PolicyDatagramDial>,
    pub(super) opts: DialOptions,
}

pub(super) async fn masque_connect_udp_flow(
    config: &crate::runtime::outbound::h3_connect::H3ConnectConfig,
    host: &str,
    port: u16,
    dial: MasqueConnectUdpFlowDial,
    mut rx: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<UdpSessionPacket>,
) -> Result<()> {
    let tunnel = if let Some(underlying) = dial.underlying {
        crate::runtime::outbound::h3_connect::open_connect_udp_over_policy_dial(
            config,
            &dial.reuse_scope,
            host,
            port,
            dial.opts,
            underlying,
        )
        .await?
    } else {
        crate::runtime::outbound::h3_connect::open_connect_udp(
            config,
            &dial.reuse_scope,
            host,
            port,
            dial.opts,
        )
        .await?
    };
    let (writer, mut reader) = tunnel.split();
    loop {
        tokio::select! {
            payload = rx.recv() => {
                let Some(payload) = payload else { return Ok(()); };
                writer.send_datagram(&payload)?;
            }
            payload = reader.recv_datagram() => {
                try_send_flow_reply(
                    &replies,
                    (host.to_string(), port, payload?),
                    "MASQUE CONNECT-UDP",
                )?;
            }
        }
    }
}

pub(in crate::runtime::udp_relay) fn degrade_unavailable_ipv6_bind<T>(
    result: Result<T>,
) -> Result<Option<T>> {
    match result {
        Ok(socket) => Ok(Some(socket)),
        Err(error) if is_ipv6_bind_unavailable(&error) => {
            debug!(%error, "IPv6 UDP socket unavailable; continuing with IPv4 only");
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn is_ipv6_bind_unavailable(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(is_ipv6_unavailable_io_error)
}

fn is_ipv6_unavailable_io_error(error: &std::io::Error) -> bool {
    if matches!(
        error.kind(),
        std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
    ) {
        return true;
    }
    #[cfg(unix)]
    if matches!(
        error.raw_os_error(),
        Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::EADDRNOTAVAIL | libc::EPFNOSUPPORT)
    ) {
        return true;
    }
    #[cfg(windows)]
    if matches!(
        error.raw_os_error(),
        Some(
            windows_sys::Win32::Networking::WinSock::WSAEAFNOSUPPORT
                | windows_sys::Win32::Networking::WinSock::WSAEPROTONOSUPPORT
                | windows_sys::Win32::Networking::WinSock::WSAEADDRNOTAVAIL
                | windows_sys::Win32::Networking::WinSock::WSAEPFNOSUPPORT
        )
    ) {
        return true;
    }
    false
}

pub(in crate::runtime::udp_relay) async fn session_direct(
    reply_sink: UdpReplySink,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
    opts: DialOptions,
    resolver: Option<Arc<DnsResolver>>,
    metrics: Arc<crate::runtime::stats::RuntimeMetrics>,
    preferred_source_port: Option<u16>,
) -> Result<()> {
    let port = preferred_source_port.unwrap_or(0);
    let ipv4_socket = spike_transport::bind_udp_socket_with_preferred_address(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
        opts,
    )?;
    let ipv6_socket = if opts.ipv6_enabled() {
        degrade_unavailable_ipv6_bind(spike_transport::bind_udp_socket_with_preferred_address(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
            opts,
        ))?
    } else {
        None
    };
    let ipv4 = metrics.meter_udp_socket(&ipv4_socket);
    let ipv6 = ipv6_socket
        .as_ref()
        .map(|socket| metrics.meter_udp_socket(socket));
    let mut receive_buf = vec![0u8; UDP_MAX_DATAGRAM_SIZE];
    let mut destinations = DirectAddressCache::default();
    let mut idle = IdleTimer::new(idle_timeout);
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break; };
                let resolved = match destinations
                    .resolve(resolver.as_deref(), &host, port, opts)
                    .await
                {
                    Ok(resolved) => resolved,
                    Err(error) => {
                        debug!(%host, port, %error, "direct UDP destination resolution failed");
                        continue;
                    }
                };
                if resolved.is_empty() {
                    debug!(%host, port, "direct UDP destination resolution returned no addresses");
                    continue;
                }
                for destination in resolved.iter() {
                    let socket = if destination.is_ipv4() {
                        &ipv4
                    } else {
                        let Some(socket) = ipv6.as_ref() else {
                            debug!(
                                %destination,
                                "skipping IPv6 direct UDP candidate because IPv6 socket is unavailable"
                            );
                            continue;
                        };
                        socket
                    };
                    match socket.send_to(&payload, destination).await {
                        Ok(_) => break,
                        Err(error) => {
                            debug!(%destination, %error, "direct UDP candidate send failed");
                        }
                    }
                }
            }
            r = recv_direct_udp(&ipv4, ipv6.as_ref(), &mut receive_buf) => {
                let (n, src) = r?;
                reply_sink.send_from(src, &receive_buf[..n]).await?;
            }
            _ = idle.restart() => {
                if rx.is_empty() {
                    break;
                }
            }
        }
    }
    Ok(())
}

pub(super) async fn recv_direct_udp(
    ipv4: &crate::runtime::stats::MeteredUdpSocket<'_>,
    ipv6: Option<&crate::runtime::stats::MeteredUdpSocket<'_>>,
    buffer: &mut [u8],
) -> Result<(usize, SocketAddr)> {
    loop {
        let socket = match ipv6 {
            Some(ipv6) => tokio::select! {
                ready = ipv4.readable() => {
                    ready?;
                    ipv4
                }
                ready = ipv6.readable() => {
                    ready?;
                    ipv6
                }
            },
            None => {
                ipv4.readable().await?;
                ipv4
            }
        };
        match socket.try_recv_from(buffer) {
            Ok(received) => return Ok(received),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn vless_udp_flow_handles_coalesced_replies_and_full_reply_channel_without_stalling() {
        tokio::time::timeout(Duration::from_secs(5), async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (verified_tx, verified_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut fixed = [0u8; 22];
                stream.read_exact(&mut fixed).await.unwrap();
                assert_eq!((fixed[0], fixed[17], fixed[18], fixed[21]), (0, 0, 2, 2));
                let mut host = vec![0u8; usize::from(stream.read_u8().await.unwrap())];
                stream.read_exact(&mut host).await.unwrap();
                assert_eq!(host, b"example.test");

                // Write VLESS response header + 3 coalesced UDP reply frames in one write.
                let mut coalesced = vec![0u8, 0u8];
                for reply in [b"drop-1".as_slice(), b"drop-2", b"drop-3"] {
                    coalesced.extend_from_slice(&(reply.len() as u16).to_be_bytes());
                    coalesced.extend_from_slice(reply);
                }
                stream.write_all(&coalesced).await.unwrap();
                stream.flush().await.unwrap();

                // Even though the client's reply channel is full, outbound writes must still arrive.
                for expected in [b"query-1".as_slice(), b"query-2", b"query-3"] {
                    let len = usize::from(stream.read_u16().await.unwrap());
                    let mut body = vec![0u8; len];
                    stream.read_exact(&mut body).await.unwrap();
                    assert_eq!(body, expected);
                }
                let _ = verified_tx.send(());
                // The flow may close with reply frames still unread, which resets the socket.
                let mut rest = Vec::new();
                match stream.read_to_end(&mut rest).await {
                    Ok(_) => {}
                    Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset),
                }
            });

            let config = Arc::new(crate::runtime::outbound::vless::VlessConfig {
                reality: None,
                server: "127.0.0.1".into(),
                port,
                id: [1u8; 16],
                tls: false,
                sni: None,
                skip_cert_verify: false,
                server_cert_fingerprint_sha256: None,
                alpn: Vec::new(),
                client_identity: None,
                server_cert_verify_name: None,
                client_fingerprint: Default::default(),
                ws: false,
                ws_path: None,
                ws_headers: None,
                ws_http_upgrade: false,
            });
            let (tx, rx) = mpsc::channel(4);
            let (reply_tx, mut reply_rx) = mpsc::channel(1);
            reply_tx
                .try_send(("occupied.example.test".into(), 53, b"occupied".to_vec()))
                .unwrap();

            let flow = tokio::spawn(vless_udp_flow(
                config,
                None,
                None,
                DialOptions::default(),
                ("example.test".into(), 53),
                rx,
                reply_tx,
            ));

            for payload in [b"query-1".as_slice(), b"query-2", b"query-3"] {
                tx.send(payload.to_vec()).await.unwrap();
            }
            verified_rx.await.unwrap();
            drop(tx);
            flow.await.unwrap().unwrap();
            server.await.unwrap();
            assert_eq!(
                reply_rx.recv().await.unwrap(),
                ("occupied.example.test".into(), 53, b"occupied".to_vec())
            );
        })
        .await
        .unwrap();
    }

    #[test]
    fn maintain_udp_write_scratch_reuses_normal_and_sustained_jumbo_buffers() {
        let mut buf = Vec::with_capacity(UDP_WRITE_SCRATCH_INIT);
        let mut streak = 0u8;
        buf.extend_from_slice(&[0xAA; 1500]);
        let ptr_before = buf.as_ptr();
        let cap_before = buf.capacity();
        maintain_udp_write_scratch(&mut buf, &mut streak);
        assert!(buf.is_empty());
        assert_eq!(buf.as_ptr(), ptr_before);
        assert_eq!(buf.capacity(), cap_before);
        assert_eq!(streak, 0);

        let mut at_limit = Vec::with_capacity(UDP_WRITE_SCRATCH_MAX_RETAIN);
        let mut limit_streak = 0u8;
        at_limit.extend_from_slice(&[0xBB; UDP_WRITE_SCRATCH_MAX_RETAIN]);
        let limit_ptr = at_limit.as_ptr();
        let limit_cap = at_limit.capacity();
        maintain_udp_write_scratch(&mut at_limit, &mut limit_streak);
        assert!(at_limit.is_empty());
        assert_eq!(at_limit.as_ptr(), limit_ptr);
        assert_eq!(at_limit.capacity(), limit_cap);
        assert_eq!(limit_streak, 0);

        // Sustained jumbo (> 4 KiB) traffic keeps its allocation without reallocating per packet.
        buf.extend_from_slice(&[0xCC; 16 * 1024]);
        assert!(buf.capacity() > UDP_WRITE_SCRATCH_MAX_RETAIN);
        let jumbo_ptr = buf.as_ptr();
        let jumbo_cap = buf.capacity();
        maintain_udp_write_scratch(&mut buf, &mut streak);
        assert!(buf.is_empty());
        assert_eq!(buf.as_ptr(), jumbo_ptr);
        assert_eq!(buf.capacity(), jumbo_cap);
        assert_eq!(streak, 0);

        for idx in 0..(UDP_WRITE_SCRATCH_SHRINK_AFTER_SMALL * 2) {
            let len = if idx % 2 == 0 {
                16 * 1024
            } else {
                UDP_WRITE_SCRATCH_MAX_RETAIN + 1
            };
            buf.resize(len, 0xDD);
            maintain_udp_write_scratch(&mut buf, &mut streak);
            assert!(buf.is_empty());
            assert_eq!(buf.as_ptr(), jumbo_ptr);
            assert_eq!(buf.capacity(), jumbo_cap);
            assert_eq!(streak, 0);
        }

        // Sporadic small packets below the hysteresis threshold do not trigger a shrink,
        // and the next jumbo packet resets the streak.
        for expected in 1..UDP_WRITE_SCRATCH_SHRINK_AFTER_SMALL {
            buf.extend_from_slice(&[0xEE; 1200]);
            maintain_udp_write_scratch(&mut buf, &mut streak);
            assert!(buf.is_empty());
            assert_eq!(buf.as_ptr(), jumbo_ptr);
            assert_eq!(buf.capacity(), jumbo_cap);
            assert_eq!(streak, expected);
        }
        buf.resize(UDP_WRITE_SCRATCH_MAX_RETAIN + 1, 0xEF);
        maintain_udp_write_scratch(&mut buf, &mut streak);
        assert!(buf.is_empty());
        assert_eq!(buf.as_ptr(), jumbo_ptr);
        assert_eq!(buf.capacity(), jumbo_cap);
        assert_eq!(streak, 0);
    }

    #[test]
    fn maintain_udp_write_scratch_shrinks_on_sixteenth_consecutive_small_packet() {
        let mut buf = Vec::with_capacity(UDP_WRITE_SCRATCH_INIT);
        let mut streak = 0u8;
        buf.extend_from_slice(&[0xCC; 16 * 1024]);
        let jumbo_ptr = buf.as_ptr();
        let jumbo_cap = buf.capacity();
        maintain_udp_write_scratch(&mut buf, &mut streak);
        assert!(buf.is_empty());
        assert_eq!(buf.as_ptr(), jumbo_ptr);
        assert_eq!(buf.capacity(), jumbo_cap);
        assert_eq!(streak, 0);

        for expected in 1..UDP_WRITE_SCRATCH_SHRINK_AFTER_SMALL {
            let len = if expected == 1 {
                UDP_WRITE_SCRATCH_MAX_RETAIN
            } else {
                1200
            };
            buf.resize(len, 0xAA);
            maintain_udp_write_scratch(&mut buf, &mut streak);
            assert!(buf.is_empty());
            assert_eq!(buf.as_ptr(), jumbo_ptr);
            assert_eq!(buf.capacity(), jumbo_cap);
            assert_eq!(streak, expected);
        }

        buf.resize(1200, 0xBB);
        maintain_udp_write_scratch(&mut buf, &mut streak);
        assert!(buf.is_empty());
        assert_eq!(buf.capacity(), UDP_WRITE_SCRATCH_INIT);
        assert_eq!(streak, 0);
    }
}
