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

    let (mut reader, mut writer) = tokio::io::split(stream);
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
        "VMess",
        MAX_VMESS_UDP_FLOWS_PER_SESSION,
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
        "VLESS",
        MAX_VMESS_UDP_FLOWS_PER_SESSION,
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
    let (mut reader, mut writer) = tokio::io::split(tunnel);
    // Reading runs on its own so a half-received frame is never cancelled.
    let read = async {
        while let Some(payload) = vless::read_udp_frame(&mut reader)
            .await
            .context("read VLESS UDP datagram")?
        {
            replies
                .send((destination.0.clone(), destination.1, payload))
                .await
                .map_err(|_| anyhow::anyhow!("VLESS UDP reply receiver closed"))?;
        }
        Err::<(), _>(anyhow::anyhow!("VLESS UDP tunnel closed"))
    };
    let write = async {
        while let Some(payload) = rx.recv().await {
            vless::write_udp_frame(&mut writer, &payload)
                .await
                .context("write VLESS UDP datagram")?;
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
                replies
                    .send((destination.0.clone(), destination.1, buf[..count].to_vec()))
                    .await
                    .map_err(|_| anyhow::anyhow!("VMess UDP reply receiver closed"))?;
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
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let mut destinations = HashMap::<(String, u16), mpsc::Sender<Vec<u8>>>::new();
    let mut flows = JoinSet::<((String, u16), Result<()>)>::new();
    let (flow_reply_tx, mut flow_reply_rx) = mpsc::channel::<UdpSessionPacket>(256);

    let mut idle = IdleTimer::new(idle_timeout);
    let result = loop {
        tokio::select! {
            message = rx.recv() => {
                let Some((host, port, payload)) = message else { break Ok(()); };
                let key = (host.clone(), port);
                let existing = destinations.get(&key).cloned();
                let sender = match existing {
                    Some(sender) if !sender.is_closed() => sender,
                    _ => {
                        destinations.remove(&key);
                        if destinations.len() >= MAX_H2_CONNECT_UDP_FLOWS_PER_SESSION {
                            break Err(anyhow::anyhow!(
                                "h2 CONNECT-UDP destination limit ({MAX_H2_CONNECT_UDP_FLOWS_PER_SESSION}) reached"
                            ));
                        }
                        let (sender, flow_rx) = mpsc::channel(64);
                        let flow_key = key.clone();
                        let flow_config = config.clone();
                        let dial = H2ConnectUdpFlowDial {
                            transport: transport.clone(),
                            reuse_scope: reuse_scope.clone(),
                            opts,
                        };
                        let replies = flow_reply_tx.clone();
                        crate::runtime::dns::spawn_connector_task_in(&mut flows, async move {
                            let result = h2_connect_udp_flow(
                                &flow_config,
                                flow_key.0.as_str(),
                                flow_key.1,
                                dial,
                                flow_rx,
                                replies,
                            )
                            .await;
                            (flow_key, result)
                        });
                        destinations.insert(key.clone(), sender.clone());
                        sender
                    }
                };
                if sender.send(payload).await.is_err() {
                    destinations.remove(&key);
                }
            }
            reply = flow_reply_rx.recv() => {
                let Some((host, port, payload)) = reply else {
                    break Err(anyhow::anyhow!("h2 CONNECT-UDP reply channel closed"));
                };
                if let Err(error) = reply_sink.send_owned(host, port, payload).await {
                    break Err(error);
                }
            }
            completed = flows.join_next(), if !flows.is_empty() => {
                match completed {
                    Some(Ok((key, Ok(())))) => {
                        destinations.remove(&key);
                    }
                    Some(Ok((key, Err(error)))) => {
                        destinations.remove(&key);
                        debug!(host = %key.0, port = key.1, %error, "h2 CONNECT-UDP flow closed");
                    }
                    Some(Err(error)) => break Err(anyhow::anyhow!(
                        "h2 CONNECT-UDP flow task failed: {error}"
                    )),
                    None => break Err(anyhow::anyhow!("h2 CONNECT-UDP flow set stopped")),
                }
            }
            _ = idle.restart() => {
                if rx.is_empty() { break Ok(()); }
            }
        }
    };
    flows.abort_all();
    while flows.join_next().await.is_some() {}
    result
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
                replies
                    .send((host.to_string(), port, payload?))
                    .await
                    .map_err(|_| anyhow::anyhow!("h2 CONNECT-UDP reply receiver closed"))?;
            }
        }
    }
}

pub(super) async fn session_masque_connect_udp(
    reply_sink: UdpReplySink,
    config: crate::runtime::outbound::h3_connect::H3ConnectConfig,
    reuse_scope: String,
    underlying: Option<crate::runtime::outbound::h3_connect::PolicyDatagramDial>,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let mut destinations = HashMap::<(String, u16), mpsc::Sender<Vec<u8>>>::new();
    let mut flows = JoinSet::<((String, u16), Result<()>)>::new();
    let (flow_reply_tx, mut flow_reply_rx) = mpsc::channel::<UdpSessionPacket>(256);

    let mut idle = IdleTimer::new(idle_timeout);
    let result = loop {
        tokio::select! {
            message = rx.recv() => {
                let Some((host, port, payload)) = message else { break Ok(()); };
                let key = (host.clone(), port);
                let existing = destinations.get(&key).cloned();
                let sender = match existing {
                    Some(sender) if !sender.is_closed() => sender,
                    _ => {
                        destinations.remove(&key);
                        if destinations.len() >= MAX_MASQUE_CONNECT_UDP_FLOWS_PER_SESSION {
                            break Err(anyhow::anyhow!(
                                "MASQUE CONNECT-UDP destination limit ({MAX_MASQUE_CONNECT_UDP_FLOWS_PER_SESSION}) reached"
                            ));
                        }
                        let tunnel = if let Some(dial) = underlying.as_ref() {
                            crate::runtime::outbound::h3_connect::open_connect_udp_over_policy_dial(
                                &config,
                                &reuse_scope,
                                &host,
                                port,
                                opts,
                                Arc::clone(dial),
                            )
                            .await
                        } else {
                            crate::runtime::outbound::h3_connect::open_connect_udp(
                                &config,
                                &reuse_scope,
                                &host,
                                port,
                                opts,
                            )
                            .await
                        };
                        let tunnel = match tunnel {
                            Ok(tunnel) => tunnel,
                            Err(error) => break Err(error),
                        };
                        let (sender, flow_rx) = mpsc::channel(64);
                        let flow_key = key.clone();
                        let replies = flow_reply_tx.clone();
                        crate::runtime::dns::spawn_connector_task_in(&mut flows, async move {
                            let result = masque_connect_udp_flow(
                                tunnel,
                                flow_key.0.as_str(),
                                flow_key.1,
                                flow_rx,
                                replies,
                            )
                            .await;
                            (flow_key, result)
                        });
                        destinations.insert(key.clone(), sender.clone());
                        sender
                    }
                };
                if sender.send(payload).await.is_err() {
                    destinations.remove(&key);
                }
            }
            reply = flow_reply_rx.recv() => {
                let Some((host, port, payload)) = reply else {
                    break Err(anyhow::anyhow!("MASQUE CONNECT-UDP reply channel closed"));
                };
                if let Err(error) = reply_sink.send_owned(host, port, payload).await {
                    break Err(error);
                }
            }
            completed = flows.join_next(), if !flows.is_empty() => {
                match completed {
                    Some(Ok((key, Ok(())))) => {
                        destinations.remove(&key);
                    }
                    Some(Ok((key, Err(error)))) => {
                        destinations.remove(&key);
                        debug!(host = %key.0, port = key.1, %error, "MASQUE CONNECT-UDP flow closed");
                    }
                    Some(Err(error)) => break Err(anyhow::anyhow!(
                        "MASQUE CONNECT-UDP flow task failed: {error}"
                    )),
                    None => break Err(anyhow::anyhow!("MASQUE CONNECT-UDP flow set stopped")),
                }
            }
            _ = idle.restart() => {
                if rx.is_empty() { break Ok(()); }
            }
        }
    };
    flows.abort_all();
    while flows.join_next().await.is_some() {}
    result
}

pub(super) async fn masque_connect_udp_flow(
    tunnel: crate::runtime::outbound::h3_connect::H3ConnectUdp,
    host: &str,
    port: u16,
    mut rx: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<UdpSessionPacket>,
) -> Result<()> {
    let (writer, mut reader) = tunnel.split();
    loop {
        tokio::select! {
            payload = rx.recv() => {
                let Some(payload) = payload else { return Ok(()); };
                writer.send_datagram(&payload)?;
            }
            payload = reader.recv_datagram() => {
                replies
                    .send((host.to_string(), port, payload?))
                    .await
                    .map_err(|_| anyhow::anyhow!("MASQUE CONNECT-UDP reply receiver closed"))?;
            }
        }
    }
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
        Some(spike_transport::bind_udp_socket_with_preferred_address(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
            opts,
        )?)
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
                let resolved = destinations
                    .resolve(resolver.as_deref(), &host, port, opts)
                    .await?;
                if resolved.is_empty() {
                    debug!(%host, port, "direct UDP destination resolution returned no addresses");
                    continue;
                }
                for destination in resolved.iter() {
                    let socket = if destination.is_ipv4() {
                        &ipv4
                    } else {
                        ipv6.as_ref().context("IPv6 UDP socket is unavailable")?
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
