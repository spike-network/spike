use super::*;

/// Per-destination Shadowsocks UDP crypto, keyed once per session.
pub(in crate::runtime::udp_relay) enum SsUdpCrypto {
    Ss2022(Box<Ss2022UdpSession>),
    Aead2017(SsAead2017Udp),
    Stream(SsStreamUdp),
    /// `none` method: plaintext `addr || payload` datagrams.
    Plaintext,
}

impl SsUdpCrypto {
    pub(in crate::runtime::udp_relay) fn new(method: SsMethod, password: &str) -> Result<Self> {
        if method == SsMethod::None {
            return Ok(Self::Plaintext);
        }
        if method.is_2022() {
            Ok(Self::Ss2022(Box::new(Ss2022UdpSession::new(
                method, password,
            )?)))
        } else if method.is_stream() {
            Ok(Self::Stream(SsStreamUdp::new(method, password)?))
        } else {
            Ok(Self::Aead2017(SsAead2017Udp::new(method, password)))
        }
    }

    pub(in crate::runtime::udp_relay) fn seal(
        &mut self,
        host: &str,
        port: u16,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        match self {
            Self::Ss2022(session) => session.seal(host, port, payload),
            Self::Aead2017(crypto) => crypto.seal(host, port, payload),
            Self::Stream(crypto) => crypto.seal(host, port, payload),
            Self::Plaintext => {
                let mut packet = encode_addr(host, port)?;
                packet.extend_from_slice(payload);
                Ok(packet)
            }
        }
    }

    pub(in crate::runtime::udp_relay) fn open(
        &mut self,
        packet: &[u8],
    ) -> Result<(String, u16, Vec<u8>)> {
        match self {
            Self::Ss2022(session) => session.open(packet),
            Self::Aead2017(crypto) => crypto.open(packet),
            Self::Stream(crypto) => crypto.open(packet),
            Self::Plaintext => {
                let (host, port, used) = parse_addr(packet)?;
                Ok((host, port, packet[used..].to_vec()))
            }
        }
    }
}

/// The Shadowsocks server and cipher a UDP session sends through.
#[derive(Clone, Copy)]
pub(super) struct SsUdpServer<'a> {
    pub(super) server: &'a str,
    pub(super) port: u16,
    pub(super) method: SsMethod,
    pub(super) password: &'a str,
}

pub(super) async fn session_ss(
    reply_sink: UdpReplySink,
    endpoint: SsUdpServer<'_>,
    underlying: Option<PolicyDatagram>,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
    metrics: Arc<crate::runtime::stats::RuntimeMetrics>,
) -> Result<()> {
    if let Some(underlying) = underlying {
        return session_ss_over_policy(reply_sink, endpoint, underlying, rx, idle_timeout).await;
    }
    let SsUdpServer {
        server,
        port: sport,
        method,
        password,
    } = endpoint;

    let destination = crate::runtime::outbound::resolve_addresses(server, sport, opts)
        .await?
        .into_iter()
        .next()
        .with_context(|| format!("no usable Shadowsocks UDP address for {server}:{sport}"))?;
    let socket = crate::runtime::outbound::bind_udp_socket(
        destination.is_ipv6(),
        opts.for_peer(destination.ip()),
    )?;
    socket
        .connect(destination)
        .await
        .with_context(|| format!("connect Shadowsocks UDP {destination}"))?;
    let sock = metrics.meter_udp_socket(&socket);
    let mut crypto = SsUdpCrypto::new(method, password)?;
    let mut buf = vec![0u8; 65535];
    let mut idle = IdleTimer::new(idle_timeout);
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break; };
                let packet = crypto.seal(&host, port, &payload)?;
                if let Err(e) = sock.send(&packet).await {
                    debug!(error = %e, "ss udp send");
                }
            }
            r = sock.recv(&mut buf) => {
                let n = r?;
                match crypto.open(&buf[..n]) {
                    Ok((h, p, data)) => {
                        reply_sink.send_owned(h, p, data).await?;
                    }
                    Err(e) => debug!(error = %e, "ss udp open"),
                }
            }
            _ = idle.restart() => {
                if rx.is_empty() { break; }
            }
        }
    }
    Ok(())
}

pub(super) async fn session_ss_over_policy(
    reply_sink: UdpReplySink,
    endpoint: SsUdpServer<'_>,
    mut underlying: PolicyDatagram,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let mut crypto = SsUdpCrypto::new(endpoint.method, endpoint.password)?;
    let mut idle = IdleTimer::new(idle_timeout);
    loop {
        tokio::select! {
            message = rx.recv() => {
                let Some((host, port, payload)) = message else { break; };
                let packet = crypto.seal(&host, port, &payload)?;
                underlying
                    .send(endpoint.server.to_string(), endpoint.port, packet)
                    .await?;
            }
            reply = underlying.recv() => {
                let (_host, _port, packet) = reply?;
                match crypto.open(&packet) {
                    Ok((host, port, data)) => {
                        reply_sink.send_owned(host, port, data).await?;
                    }
                    Err(error) => debug!(error = %error, "ss udp underlying open"),
                }
            }
            _ = idle.restart() => {
                if rx.is_empty() { break; }
            }
        }
    }
    Ok(())
}

/// The SOCKS5 server a UDP association is negotiated with.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Socks5UdpServer<'a> {
    pub server: &'a str,
    pub port: u16,
    pub user: Option<&'a str>,
    pub pass: Option<&'a str>,
    /// Wraps the control connection in TLS when set.
    pub tls: Option<crate::runtime::transport::tls::TlsSettings<'a>>,
    pub shadow_tls: Option<&'a ShadowTlsConfig>,
}

impl<'a> Socks5UdpServer<'a> {
    /// An unauthenticated, plain SOCKS5 server such as a local helper process.
    pub(crate) fn plain(server: &'a str, port: u16) -> Self {
        Self {
            server,
            port,
            ..Self::default()
        }
    }
}

/// Transports the policy engine already prepared for a SOCKS5 UDP session.
#[derive(Default)]
pub(crate) struct Socks5UdpTransport {
    /// The control connection; dialed directly when absent.
    pub control: Option<AnyStream>,
    /// Carries relay datagrams; a local UDP socket is bound when absent.
    pub datagram: Option<PolicyDatagram>,
    /// Resolves tailnet names before they are sent to the relay.
    pub tailscale_session: Option<Arc<crate::runtime::outbound::tailscale::TailscaleSession>>,
}

pub(crate) async fn session_socks5(
    reply_sink: UdpReplySink,
    endpoint: Socks5UdpServer<'_>,
    transport: Socks5UdpTransport,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
    metrics: Arc<crate::runtime::stats::RuntimeMetrics>,
) -> Result<()> {
    let Socks5UdpServer {
        server,
        port: sport,
        user,
        pass,
        tls,
        shadow_tls,
    } = endpoint;
    let Socks5UdpTransport {
        control,
        datagram,
        tailscale_session,
    } = transport;
    let mut control = match control {
        Some(control) => control,
        None => AnyStream::new(
            crate::runtime::outbound::tcp_connect(server, sport, opts)
                .await
                .context("socks5 UDP control connect")?,
        ),
    };
    if let Some(config) = shadow_tls {
        control = crate::runtime::outbound::shadow_tls::wrap(control, server, config, opts.timeout)
            .await
            .context("SOCKS5 UDP control over ShadowTLS")?;
    }
    if let Some(settings) = tls {
        control = crate::runtime::transport::tls::wrap_tls_stream_proxy_configured_with_identity(
            control, server, settings,
        )
        .await
        .context("socks5-tls")?;
    }

    // greeting + auth
    if user.is_some() {
        control.write_all(&[0x05, 0x01, 0x02]).await?;
    } else {
        control.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut resp = [0u8; 2];
    control.read_exact(&mut resp).await?;
    if resp[0] != 0x05 {
        bail!("socks5 bad ver");
    }
    if resp[1] == 0x02 {
        let u = user.unwrap_or("");
        let p = pass.unwrap_or("");
        let mut auth = vec![0x01, u.len() as u8];
        auth.extend_from_slice(u.as_bytes());
        auth.push(p.len() as u8);
        auth.extend_from_slice(p.as_bytes());
        control.write_all(&auth).await?;
        let mut ar = [0u8; 2];
        control.read_exact(&mut ar).await?;
        if ar[1] != 0x00 {
            bail!("socks5 auth failed");
        }
    } else if resp[1] != 0x00 {
        bail!("socks5 method rejected");
    }

    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut hdr = [0u8; 4];
    control.read_exact(&mut hdr[..2]).await?;
    if hdr[1] != 0x00 {
        return Err(
            anyhow::Error::new(crate::runtime::outbound::Socks5Rejected { code: hdr[1] })
                .context("socks5 udp associate failed"),
        );
    }
    control.read_exact(&mut hdr[2..]).await?;
    let (bnd_host, bnd_port) = read_socks_addr_stream(&mut control, hdr[3]).await?;
    let udp_host = if bnd_host == "0.0.0.0" || bnd_host.is_empty() {
        server.to_string()
    } else {
        bnd_host
    };
    if let Some(datagram) = datagram {
        return session_socks5_over_policy(
            reply_sink,
            control,
            udp_host,
            bnd_port,
            datagram,
            rx,
            idle_timeout,
        )
        .await;
    }

    let udp_dst = crate::runtime::outbound::resolve_addresses(&udp_host, bnd_port, opts)
        .await?
        .into_iter()
        .next()
        .with_context(|| format!("no usable SOCKS5 UDP relay address for {udp_host}:{bnd_port}"))?;
    let socket =
        crate::runtime::outbound::bind_udp_socket(udp_dst.is_ipv6(), opts.for_peer(udp_dst.ip()))?;
    let sock = metrics.meter_udp_socket(&socket);
    let mut buf = vec![0u8; 65535];
    let mut ctrl_buf = [0u8; 1];
    let mut idle = IdleTimer::new(idle_timeout);
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((mut host, port, payload)) = msg else { break; };
                if let Some(session) = tailscale_session.as_ref()
                    && let Some(address) = session.resolve_target(&host).await?.into_iter().next()
                {
                    host = address;
                }
                let packet = encode_socks5_udp(&host, port, &payload);
                if let Err(e) = sock.send_to(&packet, &udp_dst).await {
                    debug!(error = %e, "socks5 udp send");
                }
            }
            r = sock.recv_from(&mut buf) => {
                let (n, _) = r?;
                if let Ok((h, p, data)) = parse_socks5_udp(&buf[..n]) {
                    reply_sink.send(&h, p, data).await?;
                }
            }
            r = control.read(&mut ctrl_buf) => {
                if matches!(r, Ok(0) | Err(_)) {
                    break;
                }
            }
            _ = idle.restart() => {
                if rx.is_empty() { break; }
            }
        }
    }
    Ok(())
}

pub(super) async fn session_socks5_over_policy(
    reply_sink: UdpReplySink,
    mut control: AnyStream,
    udp_host: String,
    udp_port: u16,
    mut underlying: PolicyDatagram,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let mut control_buffer = [0u8; 1];
    let mut idle = IdleTimer::new(idle_timeout);
    loop {
        tokio::select! {
            message = rx.recv() => {
                let Some((host, port, payload)) = message else { break; };
                underlying
                    .send(
                        udp_host.clone(),
                        udp_port,
                        encode_socks5_udp(&host, port, &payload),
                    )
                    .await?;
            }
            reply = underlying.recv() => {
                let (_host, _port, packet) = reply?;
                match parse_socks5_udp(&packet) {
                    Ok((host, port, payload)) => {
                        reply_sink.send(&host, port, payload).await?;
                    }
                    Err(error) => debug!(error = %error, "socks5 UDP underlying decode"),
                }
            }
            result = control.read(&mut control_buffer) => {
                if matches!(result, Ok(0) | Err(_)) {
                    break;
                }
            }
            _ = idle.restart() => {
                if rx.is_empty() { break; }
            }
        }
    }
    Ok(())
}

/// Snell UDP-over-TCP session (v3+): one AEAD-framed TCP stream carries
/// `0x01 0x06 0x00` (UDP command) then a sequence of packet frames.
/// Request:  `0x01 forward | domain(len+host) | port | payload`
///           `0x01 forward | 0x00 0x04/0x06 | ip | port | payload`
/// Response: `0x04 | ipv4 | port | payload` | `0x06 | ipv6 | port | payload`
pub(super) async fn session_snell(
    reply_sink: UdpReplySink,
    endpoint: SnellUdpServer,
    path: SnellStreamPath,
    ech: Option<SnellUdpEch<'_>>,
    rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
    metrics: Arc<crate::runtime::stats::RuntimeMetrics>,
) -> Result<()> {
    if let Some(ech) = ech {
        let (server, port, opts) = (endpoint.server.as_str(), endpoint.port, path.opts);
        let options = crate::runtime::outbound::snell::ech::Options {
            scope: ech.reuse_scope,
            server,
            port,
            psk: &endpoint.psk,
            sni: ech.obfs_host.unwrap_or(server),
            config: ech.config,
            reuse: false,
            physical: opts.physical_identity(),
            timeout: opts.timeout,
        };
        let stream =
            crate::runtime::outbound::snell::ech::udp(options, || path.dial(server, port)).await?;
        return session_snell_udp_stream(reply_sink, stream, rx, idle_timeout, true).await;
    }
    if endpoint.version == 5 {
        let quic_transport = match path.transport.as_ref() {
            None => Some(SnellV5QuicTransport::Direct(metrics)),
            Some(transport) => match transport.datagram.as_ref() {
                Some(datagram) if datagram.udp_capable().await? => {
                    Some(SnellV5QuicTransport::Policy(Box::new(datagram.clone())))
                }
                Some(_) | None => None,
            },
        };
        return session_snell_v5_auto_quic_proxy(
            reply_sink,
            endpoint,
            path,
            quic_transport,
            rx,
            idle_timeout,
        )
        .await;
    }
    session_snell_udp_over_tcp(reply_sink, &endpoint, path, rx, idle_timeout).await
}

/// The Snell server a UDP session relays through.
#[derive(Clone)]
pub(super) struct SnellUdpServer {
    pub(super) server: String,
    pub(super) port: u16,
    pub(super) psk: String,
    pub(super) version: u8,
}

/// How a Snell UDP session reaches the server over a stream.
#[derive(Clone)]
pub(super) struct SnellStreamPath {
    pub(super) shadow_tls: Option<ShadowTlsConfig>,
    pub(super) transport: Option<StreamUnderlying>,
    pub(super) opts: DialOptions,
}

impl SnellStreamPath {
    pub(super) async fn dial(&self, server: &str, port: u16) -> Result<AnyStream> {
        dial_shadowable_stream(
            self.transport.as_ref(),
            server,
            port,
            self.shadow_tls.as_ref(),
            self.opts,
        )
        .await
    }
}

/// The ECH carrier of a Snell policy.
#[derive(Clone, Copy)]
pub(super) struct SnellUdpEch<'a> {
    pub(super) config: &'a crate::runtime::outbound::snell::ech::Config,
    pub(super) obfs_host: Option<&'a str>,
    pub(super) reuse_scope: &'a str,
}

/// One Snell v5 QUIC proxy flow: a destination and its datagram channels.
pub(super) struct SnellQuicFlow {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) rx: mpsc::Receiver<Vec<u8>>,
    pub(super) replies: mpsc::Sender<UdpSessionPacket>,
}

#[derive(Clone)]
pub(super) enum SnellV5DestinationMode {
    QuicProxy(mpsc::Sender<Vec<u8>>),
    UdpOverTcp,
}

#[derive(Clone)]
pub(super) enum SnellV5QuicTransport {
    Direct(Arc<crate::runtime::stats::RuntimeMetrics>),
    Policy(Box<DatagramUnderlying>),
}

/// Snell v5 chooses QUIC Proxy Mode when a destination's first datagram is a
/// QUIC Initial. One native UDP socket is required per destination because the
/// server keys its target mapping by the client's UDP source address. Other
/// traffic continues to share one lazily opened UDP-over-TCP tunnel.
pub(super) async fn session_snell_v5_auto_quic_proxy(
    reply_sink: UdpReplySink,
    endpoint: SnellUdpServer,
    path: SnellStreamPath,
    quic_transport: Option<SnellV5QuicTransport>,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let mut destinations = HashMap::<(String, u16), SnellV5DestinationMode>::new();
    let mut quic_proxy_flow_count = 0usize;
    let mut udp_over_tcp = None::<mpsc::Sender<UdpSessionPacket>>;
    let mut transports = JoinSet::<Result<()>>::new();
    let (transport_reply_tx, mut transport_reply_rx) = mpsc::channel(256);

    let mut idle = IdleTimer::new(idle_timeout);
    loop {
        tokio::select! {
            message = rx.recv() => {
                let Some((host, port, payload)) = message else { break; };
                let key = (host.clone(), port);
                match destinations.get(&key).cloned() {
                    Some(SnellV5DestinationMode::QuicProxy(sender)) => {
                        sender
                            .send(payload)
                            .await
                            .map_err(|_| anyhow::anyhow!("snell v5 QUIC proxy flow closed"))?;
                    }
                    Some(SnellV5DestinationMode::UdpOverTcp) => {
                        let sender = udp_over_tcp
                            .as_ref()
                            .context("snell v5 UDP-over-TCP transport is unavailable")?;
                        sender
                            .send((host, port, payload))
                            .await
                            .map_err(|_| anyhow::anyhow!("snell v5 UDP-over-TCP flow closed"))?;
                    }
                    None if quic_transport.is_some() && is_quic_initial(&payload) => {
                        if quic_proxy_flow_count >= MAX_SNELL_QPM_FLOWS_PER_SESSION {
                            bail!(
                                "Snell v5 QUIC proxy flow limit ({MAX_SNELL_QPM_FLOWS_PER_SESSION}) reached"
                            );
                        }
                        let (sender, flow_rx) = mpsc::channel(256);
                        let flow = SnellQuicFlow {
                            host: host.clone(),
                            port,
                            rx: flow_rx,
                            replies: transport_reply_tx.clone(),
                        };
                        crate::runtime::dns::spawn_connector_task_in(&mut transports, snell_v5_quic_proxy_flow(
                            endpoint.clone(),
                            flow,
                            payload,
                            quic_transport
                                .clone()
                                .context("Snell v5 QUIC transport disappeared")?,
                            path.opts,
                        ));
                        destinations.insert(key, SnellV5DestinationMode::QuicProxy(sender));
                        quic_proxy_flow_count += 1;
                    }
                    None => {
                        let sender = if let Some(sender) = udp_over_tcp.as_ref() {
                            sender.clone()
                        } else {
                            let (sender, transport_rx) = mpsc::channel(256);
                            let endpoint = endpoint.clone();
                            let path = path.clone();
                            let transport_replies = transport_reply_tx.clone();
                            crate::runtime::dns::spawn_connector_task_in(&mut transports, async move {
                                session_snell_udp_over_tcp(
                                    UdpReplySink::Channel(transport_replies),
                                    &endpoint,
                                    path,
                                    transport_rx,
                                    idle_timeout,
                                )
                                .await
                            });
                            udp_over_tcp = Some(sender.clone());
                            sender
                        };
                        destinations.insert(key, SnellV5DestinationMode::UdpOverTcp);
                        sender
                            .send((host, port, payload))
                            .await
                            .map_err(|_| anyhow::anyhow!("snell v5 UDP-over-TCP flow closed"))?;
                    }
                }
            }
            reply = transport_reply_rx.recv() => {
                let Some((host, port, payload)) = reply else {
                    bail!("snell v5 UDP transports stopped unexpectedly");
                };
                reply_sink.send_owned(host, port, payload).await?;
            }
            completed = transports.join_next(), if !transports.is_empty() => {
                match completed {
                    Some(Ok(Ok(()))) => bail!("snell v5 UDP transport stopped unexpectedly"),
                    Some(Ok(Err(error))) => return Err(error),
                    Some(Err(error)) => bail!("snell v5 UDP transport task failed: {error}"),
                    None => bail!("snell v5 UDP transports stopped unexpectedly"),
                }
            }
            _ = idle.restart() => {
                if rx.is_empty() { break; }
            }
        }
    }
    transports.abort_all();
    Ok(())
}

pub(super) async fn snell_v5_quic_proxy_flow(
    endpoint: SnellUdpServer,
    flow: SnellQuicFlow,
    first_payload: Vec<u8>,
    transport: SnellV5QuicTransport,
    opts: DialOptions,
) -> Result<()> {
    match transport {
        SnellV5QuicTransport::Direct(metrics) => {
            snell_v5_quic_proxy_flow_direct(&endpoint, flow, first_payload, opts, &metrics).await
        }
        SnellV5QuicTransport::Policy(underlying) => {
            let SnellUdpServer {
                server,
                port: sport,
                psk,
                ..
            } = endpoint;
            let SnellQuicFlow {
                host,
                port,
                mut rx,
                replies,
            } = flow;
            let mut datagram = underlying.dial().await?;
            let envelope = snell_v5_quic_proxy_wire(&psk, &host, port, &first_payload, false)?;
            datagram
                .send(server.clone(), sport, envelope)
                .await
                .context("send Snell QUIC proxy envelope through underlying-proxy")?;
            let mut established = false;
            loop {
                tokio::select! {
                    message = rx.recv() => {
                        let Some(payload) = message else { break; };
                        if !established {
                            datagram = underlying.dial().await?;
                        }
                        let payload = snell_v5_quic_proxy_wire(
                            &psk,
                            &host,
                            port,
                            &payload,
                            established,
                        )?;
                        datagram
                            .send(server.clone(), sport, payload)
                            .await
                            .context("send Snell QUIC proxy datagram through underlying-proxy")?;
                    }
                    received = datagram.recv() => {
                        let (_server, _server_port, payload) = received
                            .context("receive Snell QUIC proxy datagram through underlying-proxy")?;
                        established = true;
                        replies
                            .send((host.clone(), port, payload))
                            .await
                            .map_err(|_| anyhow::anyhow!("snell QUIC proxy reply channel closed"))?;
                    }
                }
            }
            Ok(())
        }
    }
}

pub(super) async fn snell_v5_quic_proxy_flow_direct(
    endpoint: &SnellUdpServer,
    flow: SnellQuicFlow,
    first_payload: Vec<u8>,
    opts: DialOptions,
    metrics: &crate::runtime::stats::RuntimeMetrics,
) -> Result<()> {
    let (server, sport, psk) = (
        endpoint.server.as_str(),
        endpoint.port,
        endpoint.psk.as_str(),
    );
    let SnellQuicFlow {
        host,
        port,
        mut rx,
        replies,
    } = flow;
    let host = host.as_str();
    let destination = crate::runtime::outbound::resolve_addresses(server, sport, opts)
        .await?
        .into_iter()
        .next()
        .with_context(|| format!("no usable Snell QUIC proxy address for {server}:{sport}"))?;
    let mut raw_socket = connect_snell_v5_quic_proxy_socket(destination, opts).await?;
    let mut socket = metrics.meter_udp_socket(&raw_socket);
    let envelope = snell_v5_quic_proxy_wire(psk, host, port, &first_payload, false)?;
    socket
        .send(&envelope)
        .await
        .context("send Snell QUIC proxy envelope")?;

    let mut buffer = vec![0u8; 65_535];
    let mut established = false;
    loop {
        tokio::select! {
            message = rx.recv() => {
                let Some(payload) = message else { break; };
                if !established {
                    raw_socket = connect_snell_v5_quic_proxy_socket(destination, opts).await?;
                    socket = metrics.meter_udp_socket(&raw_socket);
                }
                let payload = snell_v5_quic_proxy_wire(
                    psk,
                    host,
                    port,
                    &payload,
                    established,
                )?;
                socket
                    .send(&payload)
                    .await
                    .context("send Snell QUIC proxy datagram")?;
            }
            received = socket.recv(&mut buffer) => {
                let length = received.context("receive Snell QUIC proxy datagram")?;
                established = true;
                replies
                    .send((host.to_string(), port, buffer[..length].to_vec()))
                    .await
                    .map_err(|_| anyhow::anyhow!("snell QUIC proxy reply channel closed"))?;
            }
        }
    }
    Ok(())
}

pub(super) async fn connect_snell_v5_quic_proxy_socket(
    destination: SocketAddr,
    opts: DialOptions,
) -> Result<UdpSocket> {
    let socket = crate::runtime::outbound::bind_udp_socket(
        destination.is_ipv6(),
        opts.for_peer(destination.ip()),
    )
    .context("bind Snell QUIC proxy socket")?;
    socket
        .connect(destination)
        .await
        .with_context(|| format!("connect Snell QUIC proxy {destination}"))?;
    Ok(socket)
}

pub(super) fn snell_v5_quic_proxy_wire(
    psk: &str,
    host: &str,
    port: u16,
    payload: &[u8],
    established: bool,
) -> Result<Vec<u8>> {
    if established {
        return Ok(payload.to_vec());
    }
    crate::runtime::outbound::snell::encode_quic_proxy_envelope(psk.as_bytes(), host, port, payload)
}

pub(crate) fn is_quic_initial(packet: &[u8]) -> bool {
    if packet.len() < 5 || packet[0] & 0xc0 != 0xc0 {
        return false;
    }
    let version = u32::from_be_bytes(packet[1..5].try_into().unwrap());
    if version == 0 {
        return false;
    }
    let long_packet_type = (packet[0] >> 4) & 0x03;
    const QUIC_V2: u32 = 0x6b33_43cf;
    if version == QUIC_V2 {
        long_packet_type == 1
    } else {
        long_packet_type == 0
    }
}

pub(super) async fn session_snell_udp_over_tcp(
    reply_sink: UdpReplySink,
    endpoint: &SnellUdpServer,
    path: SnellStreamPath,
    rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    use crate::runtime::outbound::snell::{SnellConn, SnellLegacyConn};
    let (psk, version) = (endpoint.psk.as_str(), endpoint.version);
    let stream = path.dial(&endpoint.server, endpoint.port).await?;
    // The UDP command must be the first encrypted payload. Sending a CONNECT
    // first makes the reference server enter TCP tunnel mode permanently.
    let snell_stream: AnyStream = if version >= 4 {
        let mut conn = SnellConn::new_for_udp(stream, psk.as_bytes())?;
        conn.write_udp_header().await?;
        AnyStream::new(conn)
    } else {
        let mut conn = SnellLegacyConn::new_for_udp(stream, psk.as_bytes(), version)?;
        conn.write_udp_header().await?;
        AnyStream::new(conn)
    };

    session_snell_udp_stream(reply_sink, snell_stream, rx, idle_timeout, false).await
}

pub(super) async fn session_snell_udp_stream(
    reply_sink: UdpReplySink,
    stream: AnyStream,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
    limit_record: bool,
) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut buf = vec![0u8; 65535];

    let mut idle = IdleTimer::new(idle_timeout);
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break; };
                let packet = encode_snell_udp(&host, port, &payload);
                if limit_record && packet.len()>0x3fff {
                    debug!("Snell ECH UDP datagram exceeds the record limit");
                    continue;
                }
                wr.write_all(&packet)
                    .await
                    .context("write Snell UDP-over-TCP packet")?;
            }
            result = rd.read(&mut buf) => {
                match result {
                    Ok(0) if rx.is_closed() && rx.is_empty() => break,
                    Ok(0) => bail!("Snell UDP-over-TCP peer closed unexpectedly"),
                    Err(error) => return Err(error).context("read Snell UDP-over-TCP reply"),
                    Ok(n) => {
                        let (host, port, payload) = parse_snell_udp_reply(&buf[..n])
                            .context("decode Snell UDP-over-TCP reply")?;
                        reply_sink.send_owned(host, port, payload).await?;
                    }
                }
            }
            _ = idle.restart() => {
                if rx.is_empty() { break; }
            }
        }
    }
    Ok(())
}

pub(super) fn encode_snell_udp(host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + payload.len());
    out.push(0x01); // forward
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x00);
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x00);
        out.push(0x06);
        out.extend_from_slice(&ip.octets());
    } else {
        out.push(host.len() as u8);
        out.extend_from_slice(host.as_bytes());
    }
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Parse a Snell UDP response datagram (IPv4/IPv6 addresses only, as sent by
/// the server).
pub(super) fn parse_snell_udp_reply(packet: &[u8]) -> Result<(String, u16, Vec<u8>)> {
    match packet.first().context("missing Snell UDP address type")? {
        0x04 => {
            if packet.len() < 1 + 4 + 2 {
                bail!("truncated Snell UDP IPv4 reply");
            }
            let ip = std::net::Ipv4Addr::new(packet[1], packet[2], packet[3], packet[4]);
            let port = u16::from_be_bytes([packet[5], packet[6]]);
            Ok((ip.to_string(), port, packet[7..].to_vec()))
        }
        0x06 => {
            if packet.len() < 1 + 16 + 2 {
                bail!("truncated Snell UDP IPv6 reply");
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[1..17]);
            let ip = std::net::Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([packet[17], packet[18]]);
            Ok((ip.to_string(), port, packet[19..].to_vec()))
        }
        address_type => bail!("unsupported Snell UDP address type {address_type:#04x}"),
    }
}

pub(super) async fn session_trojan(
    reply_sink: UdpReplySink,
    endpoint: &crate::runtime::outbound::trojan::TrojanEndpoint<'_>,
    transport: Option<AnyStream>,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let stream = match transport {
        Some(transport) => {
            crate::runtime::outbound::trojan::open_udp_tunnel_over(transport, endpoint).await?
        }
        None => crate::runtime::outbound::trojan::open_udp_tunnel(endpoint, opts).await?,
    };
    let (mut rd, mut wr) = tokio::io::split(stream);

    let mut idle = IdleTimer::new(idle_timeout);
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break; };
                if let Err(e) = crate::runtime::outbound::trojan::write_udp_packet(
                    &mut wr, &host, port, &payload
                ).await {
                    debug!(error = %e, "trojan udp write");
                    break;
                }
            }
            r = crate::runtime::outbound::trojan::read_udp_packet(&mut rd) => {
                match r {
                    Ok((h, p, data)) => {
                        reply_sink.send_owned(h, p, data).await?;
                    }
                    Err(e) => {
                        debug!(error = %e, "trojan udp read");
                        break;
                    }
                }
            }
            _ = idle.restart() => {
                if rx.is_empty() { break; }
            }
        }
    }
    Ok(())
}

pub(super) async fn session_hy2(
    reply_sink: UdpReplySink,
    cfg: Hy2Config,
    underlying: Option<PolicyDatagram>,
    reuse_scope: String,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let mut conn = match underlying {
        Some(underlying) => {
            connect_hysteria2_udp_over_policy(&cfg, opts, &reuse_scope, underlying).await?
        }
        None => connect_hysteria2_udp(&cfg, opts, &reuse_scope).await?,
    };
    let mut idle = IdleTimer::new(idle_timeout);
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break; };
                if let Err(e) = conn.send(&host, port, &payload).await {
                    debug!(error = ?e, "hy2 udp send");
                    break;
                }
            }
            r = conn.recv() => {
                match r {
                    Ok((h, p, data)) => {
                        reply_sink.send_owned(h, p, data).await?;
                    }
                    Err(e) => {
                        debug!(error = ?e, "hy2 udp recv");
                        break;
                    }
                }
            }
            _ = idle.restart() => {
                if rx.is_empty() { break; }
            }
        }
    }
    conn.release();
    Ok(())
}

pub(super) async fn session_tuic(
    reply_sink: UdpReplySink,
    cfg: TuicConfig,
    underlying: Option<PolicyDatagram>,
    reuse_scope: String,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let mut conn = match underlying {
        Some(underlying) => {
            connect_tuic_udp_over_policy(&cfg, opts, &reuse_scope, underlying).await?
        }
        None => connect_tuic_udp(&cfg, opts, &reuse_scope).await?,
    };
    let mut idle = IdleTimer::new(idle_timeout);
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break; };
                if let Err(e) = conn.send(&host, port, &payload).await {
                    debug!(error = %e, "tuic udp send");
                }
            }
            r = conn.recv() => {
                match r {
                    Ok((h, p, data)) => {
                        reply_sink.send_owned(h, p, data).await?;
                    }
                    Err(e) => {
                        debug!(error = %e, "tuic udp recv");
                        break;
                    }
                }
            }
            _ = idle.restart() => {
                if rx.is_empty() { break; }
            }
        }
    }
    conn.release();
    Ok(())
}

pub(super) async fn session_snell_v6(
    reply_sink: UdpReplySink,
    client: crate::runtime::outbound::snell::v6::client::SnellV6Client,
    stream: AnyStream,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let conn = client.dial_udp(stream).await?;
    let mut idle = IdleTimer::new(idle_timeout);
    // The receive future outlives loop iterations: it may be partway through
    // the tunnel reply or a record when a datagram is sent.
    let mut recv = std::pin::pin!(conn.recv_packet());
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break; };
                if let Err(e) = conn.send_packet(&host, port, &payload).await {
                    debug!(error = %e, "snell v6 udp send");
                }
            }
            r = &mut recv => {
                recv.set(conn.recv_packet());
                match r {
                    Ok((h, p, data)) => {
                        reply_sink.send_owned(h, p, data).await?;
                    }
                    Err(e) => {
                        debug!(error = %e, "snell v6 udp recv");
                        break;
                    }
                }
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

#[cfg(test)]
mod snell_v5_quic_proxy_tests {
    use super::{
        UDP_INITIAL_RECEIVE_BUFFER_SIZE, UDP_MAX_DATAGRAM_SIZE, grow_udp_receive_buffer,
        parse_snell_udp_reply, snell_v5_quic_proxy_wire,
    };

    #[test]
    fn udp_receive_buffer_grows_to_the_protocol_limit() {
        let mut buffer = vec![0; UDP_INITIAL_RECEIVE_BUFFER_SIZE];
        let mut sizes = Vec::new();
        while grow_udp_receive_buffer(&mut buffer) {
            sizes.push(buffer.len());
        }

        assert_eq!(sizes, [4096, 8192, 16384, 32768, 65535]);
        assert_eq!(buffer.len(), UDP_MAX_DATAGRAM_SIZE);
    }

    #[test]
    fn udp_over_tcp_rejects_malformed_replies() {
        assert!(parse_snell_udp_reply(&[]).is_err());
        assert!(parse_snell_udp_reply(&[0x04, 127, 0, 0]).is_err());
        assert!(parse_snell_udp_reply(&[0x06; 18]).is_err());
        assert!(parse_snell_udp_reply(&[0xff]).is_err());
    }

    #[test]
    fn unconfirmed_retries_remain_enveloped() {
        let payload = b"mock-quic-initial";
        let initial =
            snell_v5_quic_proxy_wire("mock-secret", "origin.example.test", 443, payload, false)
                .unwrap();
        let retry =
            snell_v5_quic_proxy_wire("mock-secret", "origin.example.test", 443, payload, false)
                .unwrap();
        let established =
            snell_v5_quic_proxy_wire("mock-secret", "origin.example.test", 443, payload, true)
                .unwrap();

        assert_ne!(initial, payload);
        assert_ne!(retry, payload);
        assert_eq!(established, payload);
    }
}
