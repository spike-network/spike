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

fn is_transient_udp_recv_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset
    )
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
                let n = match r {
                    Ok(n) => n,
                    Err(e) if is_transient_udp_recv_error(&e) => {
                        debug!(error = %e, "ignoring transient ss udp recv error");
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };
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
        let Some(u) = user else {
            bail!("socks5 server requested unoffered auth method");
        };
        let p = pass.unwrap_or("");
        if u.is_empty() || p.is_empty() {
            bail!("socks5 username and password must be non-empty");
        }
        let u_len = u8::try_from(u.len())
            .map_err(|_| anyhow::anyhow!("socks5 username exceeds 255 bytes"))?;
        let p_len = u8::try_from(p.len())
            .map_err(|_| anyhow::anyhow!("socks5 password exceeds 255 bytes"))?;
        let mut auth = Vec::with_capacity(3 + u.len() + p.len());
        auth.push(0x01);
        auth.push(u_len);
        auth.extend_from_slice(u.as_bytes());
        auth.push(p_len);
        auth.extend_from_slice(p.as_bytes());
        control.write_all(&auth).await?;
        let mut ar = [0u8; 2];
        control.read_exact(&mut ar).await?;
        if ar[0] != 0x01 {
            bail!("socks5 bad auth ver");
        }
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
    if hdr[0] != 0x05 {
        bail!("socks5 bad udp associate ver");
    }
    if hdr[1] != 0x00 {
        return Err(
            anyhow::Error::new(crate::runtime::outbound::Socks5Rejected { code: hdr[1] })
                .context("socks5 udp associate failed"),
        );
    }
    control.read_exact(&mut hdr[2..]).await?;
    let (bnd_host, bnd_port) = read_socks_addr_stream(&mut control, hdr[3]).await?;
    let udp_host = if bnd_host.is_empty()
        || bnd_host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_unspecified())
    {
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
                let packet = match encode_socks5_udp(&host, port, &payload) {
                    Ok(packet) => packet,
                    Err(error) => {
                        debug!(%host, port, %error, "dropping SOCKS5 UDP datagram with invalid target");
                        continue;
                    }
                };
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
                let packet = match encode_socks5_udp(&host, port, &payload) {
                    Ok(packet) => packet,
                    Err(error) => {
                        debug!(%host, port, %error, "dropping SOCKS5 UDP datagram with invalid target");
                        continue;
                    }
                };
                underlying
                    .send(udp_host.clone(), udp_port, packet)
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
pub(in crate::runtime::udp_relay) struct SnellUdpServer {
    pub(super) server: String,
    pub(super) port: u16,
    pub(super) psk: String,
    pub(super) version: u8,
}

#[cfg(test)]
impl SnellUdpServer {
    pub(in crate::runtime::udp_relay) fn for_test(
        server: String,
        port: u16,
        psk: String,
        version: u8,
    ) -> Self {
        Self {
            server,
            port,
            psk,
            version,
        }
    }
}

/// How a Snell UDP session reaches the server over a stream.
#[derive(Clone)]
pub(in crate::runtime::udp_relay) struct SnellStreamPath {
    pub(super) shadow_tls: Option<ShadowTlsConfig>,
    pub(super) transport: Option<StreamUnderlying>,
    pub(super) opts: DialOptions,
}

#[cfg(test)]
impl SnellStreamPath {
    pub(in crate::runtime::udp_relay) fn direct_for_test(opts: DialOptions) -> Self {
        Self {
            shadow_tls: None,
            transport: None,
            opts,
        }
    }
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
enum SnellV5DestinationMode {
    QuicProxy {
        id: u64,
        sender: mpsc::Sender<Vec<u8>>,
    },
    UdpOverTcp,
}

struct SnellV5DestinationEntry {
    mode: SnellV5DestinationMode,
    last_used: tokio::time::Instant,
}

pub(in crate::runtime::udp_relay) struct SnellV5DestinationTable {
    entries: HashMap<(String, u16), SnellV5DestinationEntry>,
    quic_proxy_flow_count: usize,
    max_destinations: usize,
    max_quic_flows: usize,
}

impl SnellV5DestinationTable {
    pub(in crate::runtime::udp_relay) fn new(
        max_destinations: usize,
        max_quic_flows: usize,
    ) -> Self {
        Self {
            entries: HashMap::new(),
            quic_proxy_flow_count: 0,
            max_destinations,
            max_quic_flows,
        }
    }

    #[cfg(test)]
    pub(in crate::runtime::udp_relay) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(in crate::runtime::udp_relay) fn contains(&self, key: &(String, u16)) -> bool {
        self.entries.contains_key(key)
    }

    #[cfg(test)]
    pub(in crate::runtime::udp_relay) fn quic_proxy_flow_count(&self) -> usize {
        self.quic_proxy_flow_count
    }

    fn lookup(
        &mut self,
        key: &(String, u16),
        now: tokio::time::Instant,
    ) -> Option<SnellV5DestinationMode> {
        let is_closed = matches!(
            self.entries.get(key),
            Some(SnellV5DestinationEntry {
                mode: SnellV5DestinationMode::QuicProxy { sender, .. },
                ..
            }) if sender.is_closed()
        );
        if is_closed {
            self.entries.remove(key);
            self.quic_proxy_flow_count = self.quic_proxy_flow_count.saturating_sub(1);
            return None;
        }
        let entry = self.entries.get_mut(key)?;
        entry.last_used = now;
        Some(entry.mode.clone())
    }

    fn touch(&mut self, key: &(String, u16), now: tokio::time::Instant) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.last_used = now;
        }
    }

    fn prune_stale(&mut self, now: tokio::time::Instant, idle_timeout: Duration) {
        let mut removed_quic_flows = 0usize;
        self.entries.retain(|_, entry| match &entry.mode {
            SnellV5DestinationMode::QuicProxy { sender, .. } => {
                if sender.is_closed() {
                    removed_quic_flows += 1;
                    false
                } else {
                    true
                }
            }
            SnellV5DestinationMode::UdpOverTcp => {
                now.saturating_duration_since(entry.last_used) < idle_timeout
            }
        });
        self.quic_proxy_flow_count = self
            .quic_proxy_flow_count
            .saturating_sub(removed_quic_flows);
    }

    fn evict_for_capacity(&mut self, now: tokio::time::Instant, idle_timeout: Duration) {
        self.prune_stale(now, idle_timeout);
        while self.entries.len() >= self.max_destinations {
            let oldest_udp_over_tcp = self
                .entries
                .iter()
                .filter(|(_, entry)| matches!(entry.mode, SnellV5DestinationMode::UdpOverTcp))
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| key.clone());
            if let Some(key) = oldest_udp_over_tcp {
                self.entries.remove(&key);
                continue;
            }
            let oldest_any = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| key.clone());
            let Some(key) = oldest_any else {
                break;
            };
            if let Some(removed) = self.entries.remove(&key)
                && matches!(removed.mode, SnellV5DestinationMode::QuicProxy { .. })
            {
                self.quic_proxy_flow_count = self.quic_proxy_flow_count.saturating_sub(1);
            }
        }
    }

    fn has_quic_proxy_capacity(
        &mut self,
        now: tokio::time::Instant,
        idle_timeout: Duration,
    ) -> bool {
        self.prune_stale(now, idle_timeout);
        self.quic_proxy_flow_count < self.max_quic_flows
    }

    fn insert_quic_proxy(
        &mut self,
        key: (String, u16),
        id: u64,
        sender: mpsc::Sender<Vec<u8>>,
        now: tokio::time::Instant,
        idle_timeout: Duration,
    ) {
        if !self.entries.contains_key(&key) {
            self.evict_for_capacity(now, idle_timeout);
        }
        if let Some(previous) = self.entries.insert(
            key,
            SnellV5DestinationEntry {
                mode: SnellV5DestinationMode::QuicProxy { id, sender },
                last_used: now,
            },
        ) && matches!(previous.mode, SnellV5DestinationMode::QuicProxy { .. })
        {
            self.quic_proxy_flow_count = self.quic_proxy_flow_count.saturating_sub(1);
        }
        self.quic_proxy_flow_count += 1;
    }

    pub(in crate::runtime::udp_relay) fn insert_udp_over_tcp(
        &mut self,
        key: (String, u16),
        now: tokio::time::Instant,
        idle_timeout: Duration,
    ) {
        if !self.entries.contains_key(&key) {
            self.evict_for_capacity(now, idle_timeout);
        }
        if let Some(previous) = self.entries.insert(
            key,
            SnellV5DestinationEntry {
                mode: SnellV5DestinationMode::UdpOverTcp,
                last_used: now,
            },
        ) && matches!(previous.mode, SnellV5DestinationMode::QuicProxy { .. })
        {
            self.quic_proxy_flow_count = self.quic_proxy_flow_count.saturating_sub(1);
        }
    }

    fn remove_quic_proxy(&mut self, key: &(String, u16), flow_id: u64) -> bool {
        if matches!(
            self.entries.get(key),
            Some(SnellV5DestinationEntry {
                mode: SnellV5DestinationMode::QuicProxy { id, .. },
                ..
            }) if *id == flow_id
        ) {
            self.entries.remove(key);
            self.quic_proxy_flow_count = self.quic_proxy_flow_count.saturating_sub(1);
            true
        } else {
            false
        }
    }

    fn remove_udp_over_tcp(&mut self) {
        self.entries
            .retain(|_, entry| !matches!(entry.mode, SnellV5DestinationMode::UdpOverTcp));
    }
}

enum SnellV5TransportExit {
    QuicProxy {
        key: (String, u16),
        flow_id: u64,
        result: Result<()>,
    },
    UdpOverTcp {
        transport_id: u64,
        result: Result<()>,
    },
}

#[derive(Clone)]
pub(in crate::runtime::udp_relay) enum SnellV5QuicTransport {
    Direct(Arc<crate::runtime::stats::RuntimeMetrics>),
    Policy(Box<DatagramUnderlying>),
}

#[cfg(not(test))]
const SNELL_QPM_INITIAL_REBIND_DELAY: Duration = Duration::from_secs(1);
#[cfg(not(test))]
const SNELL_QPM_MAX_REBIND_DELAY: Duration = Duration::from_secs(4);
#[cfg(test)]
const SNELL_QPM_INITIAL_REBIND_DELAY: Duration = Duration::from_millis(80);
#[cfg(test)]
const SNELL_QPM_MAX_REBIND_DELAY: Duration = Duration::from_millis(320);

const SNELL_QPM_MAX_CACHED_INITIALS: usize = 8;
const SNELL_QPM_MAX_CACHED_INITIAL_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy)]
pub(in crate::runtime::udp_relay) struct SnellV5SessionLimits {
    max_destinations: usize,
    max_quic_flows: usize,
    quic_rebind_initial_delay: Duration,
    quic_rebind_max_delay: Duration,
}

impl SnellV5SessionLimits {
    pub(in crate::runtime::udp_relay) const fn new(
        max_destinations: usize,
        max_quic_flows: usize,
    ) -> Self {
        Self {
            max_destinations,
            max_quic_flows,
            quic_rebind_initial_delay: SNELL_QPM_INITIAL_REBIND_DELAY,
            quic_rebind_max_delay: SNELL_QPM_MAX_REBIND_DELAY,
        }
    }

    #[cfg(test)]
    pub(in crate::runtime::udp_relay) const fn with_quic_rebind_delay(
        mut self,
        initial_delay: Duration,
        max_delay: Duration,
    ) -> Self {
        self.quic_rebind_initial_delay = initial_delay;
        self.quic_rebind_max_delay = max_delay;
        self
    }

    fn quic_handshake_state(self) -> SnellQpmHandshakeState {
        SnellQpmHandshakeState::with_rebind_delays(
            self.quic_rebind_initial_delay,
            self.quic_rebind_max_delay,
        )
    }
}

/// Pre-establishment handshake tracker for Snell v5 QUIC Proxy Mode.
///
/// Modern QUIC clients (e.g. post-quantum `X25519MLKEM768`) split ClientHello
/// across multiple back-to-back QUIC Initial datagrams. Rebinding immediately on
/// the second Initial would split the ClientHello across two server sessions.
/// Instead, we keep all datagrams on the active socket during the rebind
/// cooldown, retain a bounded cache of unique pre-establishment Initials, and
/// only rebind and replay (datagram #1 enveloped, rest raw) once the cooldown
/// elapses without a server reply.
struct SnellQpmHandshakeState {
    envelope_sent: bool,
    established: bool,
    last_envelope_at: Option<tokio::time::Instant>,
    rebind_delay: Duration,
    max_rebind_delay: Duration,
    cached_initials: Vec<Vec<u8>>,
    cached_initial_bytes: usize,
}

impl SnellQpmHandshakeState {
    fn with_rebind_delays(initial_delay: Duration, max_delay: Duration) -> Self {
        Self {
            envelope_sent: false,
            established: false,
            last_envelope_at: None,
            rebind_delay: initial_delay,
            max_rebind_delay: max_delay.max(initial_delay),
            cached_initials: Vec::new(),
            cached_initial_bytes: 0,
        }
    }

    fn should_rebind(&self, payload: &[u8], now: tokio::time::Instant) -> bool {
        if self.established || !self.envelope_sent || !is_quic_initial(payload) {
            return false;
        }
        self.last_envelope_at
            .is_some_and(|sent_at| now.saturating_duration_since(sent_at) >= self.rebind_delay)
    }

    fn prepare_current_datagram(
        &mut self,
        psk: &str,
        host: &str,
        port: u16,
        payload: Vec<u8>,
        now: tokio::time::Instant,
    ) -> Result<Vec<u8>> {
        if !self.envelope_sent {
            let wire = snell_v5_quic_proxy_wire(psk, host, port, &payload, false)?;
            self.envelope_sent = true;
            self.last_envelope_at = Some(now);
            if !self.established && is_quic_initial(&payload) {
                self.cache_initial(&payload);
            }
            return Ok(wire);
        }
        if !self.established && is_quic_initial(&payload) {
            self.cache_initial(&payload);
        }
        Ok(payload)
    }

    fn prepare_rebind_datagrams(
        &mut self,
        psk: &str,
        host: &str,
        port: u16,
        payload: Vec<u8>,
        now: tokio::time::Instant,
    ) -> Result<Vec<Vec<u8>>> {
        let payload_in_cache = if is_quic_initial(&payload) {
            self.cache_initial(&payload)
        } else {
            false
        };
        let extra_payload = (!payload_in_cache).then_some(payload);
        let total = self.cached_initials.len() + usize::from(extra_payload.is_some());
        let mut datagrams = Vec::with_capacity(total);
        for (index, cached) in self.cached_initials.iter().enumerate() {
            datagrams.push(snell_v5_quic_proxy_wire(
                psk,
                host,
                port,
                cached,
                index > 0,
            )?);
        }
        if let Some(extra) = extra_payload {
            if datagrams.is_empty() {
                datagrams.push(snell_v5_quic_proxy_wire(psk, host, port, &extra, false)?);
            } else {
                datagrams.push(extra);
            }
        }
        self.envelope_sent = true;
        self.last_envelope_at = Some(now);
        self.rebind_delay = self
            .rebind_delay
            .saturating_mul(2)
            .min(self.max_rebind_delay);
        Ok(datagrams)
    }

    fn mark_established(&mut self) {
        if !self.established {
            self.established = true;
            self.cached_initials.clear();
            self.cached_initials.shrink_to_fit();
            self.cached_initial_bytes = 0;
        }
    }

    fn cache_initial(&mut self, payload: &[u8]) -> bool {
        if self.established {
            return false;
        }
        if self
            .cached_initials
            .iter()
            .any(|cached| cached.as_slice() == payload)
        {
            return true;
        }
        if self.cached_initials.len() >= SNELL_QPM_MAX_CACHED_INITIALS {
            return false;
        }
        let Some(next_bytes) = self.cached_initial_bytes.checked_add(payload.len()) else {
            return false;
        };
        if next_bytes > SNELL_QPM_MAX_CACHED_INITIAL_BYTES {
            return false;
        }
        self.cached_initial_bytes = next_bytes;
        self.cached_initials.push(payload.to_vec());
        true
    }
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
    rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    session_snell_v5_auto_quic_proxy_with_limits(
        reply_sink,
        endpoint,
        path,
        quic_transport,
        rx,
        idle_timeout,
        SnellV5SessionLimits::new(
            MAX_SNELL_V5_DESTINATIONS_PER_SESSION,
            MAX_SNELL_QPM_FLOWS_PER_SESSION,
        ),
    )
    .await
}

pub(in crate::runtime::udp_relay) async fn session_snell_v5_auto_quic_proxy_with_limits(
    reply_sink: UdpReplySink,
    endpoint: SnellUdpServer,
    path: SnellStreamPath,
    quic_transport: Option<SnellV5QuicTransport>,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
    limits: SnellV5SessionLimits,
) -> Result<()> {
    let mut destinations =
        SnellV5DestinationTable::new(limits.max_destinations, limits.max_quic_flows);
    let mut next_transport_id = 0u64;
    let mut udp_over_tcp = None::<(u64, mpsc::Sender<UdpSessionPacket>)>;
    let mut transports = JoinSet::<SnellV5TransportExit>::new();
    let (transport_reply_tx, mut transport_reply_rx) = mpsc::channel(256);

    let mut idle = IdleTimer::new(idle_timeout);
    let result = loop {
        tokio::select! {
            message = rx.recv() => {
                let Some((host, port, payload)) = message else { break Ok(()); };
                let now = tokio::time::Instant::now();
                let key = (host.clone(), port);
                match destinations.lookup(&key, now) {
                    Some(SnellV5DestinationMode::QuicProxy { id, sender }) => {
                        match sender.try_send(payload) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                debug!(
                                    host = %key.0,
                                    port = key.1,
                                    "dropping Snell v5 QUIC proxy datagram because the flow queue is full"
                                );
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                destinations.remove_quic_proxy(&key, id);
                            }
                        }
                    }
                    Some(SnellV5DestinationMode::UdpOverTcp) => {
                        let (transport_id, sender) = ensure_snell_v5_udp_over_tcp(
                            &mut udp_over_tcp,
                            &mut next_transport_id,
                            &mut transports,
                            &endpoint,
                            &path,
                            &transport_reply_tx,
                            idle_timeout,
                        );
                        match sender.try_send((host, port, payload)) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full((host, port, _))) => {
                                debug!(
                                    %host,
                                    port,
                                    "dropping Snell v5 UDP-over-TCP datagram because the transport queue is full"
                                );
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                if udp_over_tcp.as_ref().is_some_and(|(id, _)| *id == transport_id) {
                                    udp_over_tcp = None;
                                    destinations.remove_udp_over_tcp();
                                }
                            }
                        }
                    }
                    None if quic_transport.is_some() && is_quic_initial(&payload) => {
                        if !destinations.has_quic_proxy_capacity(now, idle_timeout) {
                            break Err(anyhow::anyhow!(
                                "Snell v5 QUIC proxy flow limit ({}) reached",
                                limits.max_quic_flows
                            ));
                        }
                        next_transport_id += 1;
                        let flow_id = next_transport_id;
                        let (sender, flow_rx) = mpsc::channel(256);
                        let flow = SnellQuicFlow {
                            host: host.clone(),
                            port,
                            rx: flow_rx,
                            replies: transport_reply_tx.clone(),
                        };
                        let flow_key = key.clone();
                        let flow_endpoint = endpoint.clone();
                        let flow_transport = match quic_transport.clone() {
                            Some(transport) => transport,
                            None => break Err(anyhow::anyhow!("Snell v5 QUIC transport disappeared")),
                        };
                        let opts = path.opts;
                        let handshake = limits.quic_handshake_state();
                        crate::runtime::dns::spawn_connector_task_in(&mut transports, async move {
                            let result = snell_v5_quic_proxy_flow(
                                flow_endpoint,
                                flow,
                                payload,
                                flow_transport,
                                opts,
                                idle_timeout,
                                handshake,
                            )
                            .await;
                            SnellV5TransportExit::QuicProxy {
                                key: flow_key,
                                flow_id,
                                result,
                            }
                        });
                        destinations.insert_quic_proxy(key, flow_id, sender, now, idle_timeout);
                    }
                    None => {
                        let (transport_id, sender) = ensure_snell_v5_udp_over_tcp(
                            &mut udp_over_tcp,
                            &mut next_transport_id,
                            &mut transports,
                            &endpoint,
                            &path,
                            &transport_reply_tx,
                            idle_timeout,
                        );
                        destinations.insert_udp_over_tcp(key, now, idle_timeout);
                        match sender.try_send((host, port, payload)) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full((host, port, _))) => {
                                debug!(
                                    %host,
                                    port,
                                    "dropping Snell v5 UDP-over-TCP datagram because the transport queue is full"
                                );
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                if udp_over_tcp.as_ref().is_some_and(|(id, _)| *id == transport_id) {
                                    udp_over_tcp = None;
                                    destinations.remove_udp_over_tcp();
                                }
                            }
                        }
                    }
                }
            }
            reply = transport_reply_rx.recv() => {
                let Some((host, port, payload)) = reply else {
                    break Err(anyhow::anyhow!("snell v5 UDP transports stopped unexpectedly"));
                };
                destinations.touch(&(host.clone(), port), tokio::time::Instant::now());
                if let Err(error) = reply_sink.send_owned(host, port, payload).await {
                    break Err(error);
                }
            }
            completed = transports.join_next(), if !transports.is_empty() => {
                match completed {
                    Some(Ok(SnellV5TransportExit::QuicProxy { key, flow_id, result })) => {
                        destinations.remove_quic_proxy(&key, flow_id);
                        if let Err(error) = result {
                            break Err(error);
                        }
                    }
                    Some(Ok(SnellV5TransportExit::UdpOverTcp { transport_id, result })) => {
                        if udp_over_tcp.as_ref().is_some_and(|(id, _)| *id == transport_id) {
                            udp_over_tcp = None;
                            destinations.remove_udp_over_tcp();
                        }
                        if let Err(error) = result {
                            break Err(error);
                        }
                    }
                    Some(Err(error)) => {
                        break Err(anyhow::anyhow!("snell v5 UDP transport task failed: {error}"));
                    }
                    None => break Err(anyhow::anyhow!("snell v5 UDP transports stopped unexpectedly")),
                }
            }
            _ = idle.restart() => {
                if rx.is_empty() { break Ok(()); }
            }
        }
    };
    transports.abort_all();
    while transports.join_next().await.is_some() {}
    result
}

fn ensure_snell_v5_udp_over_tcp(
    udp_over_tcp: &mut Option<(u64, mpsc::Sender<UdpSessionPacket>)>,
    next_transport_id: &mut u64,
    transports: &mut JoinSet<SnellV5TransportExit>,
    endpoint: &SnellUdpServer,
    path: &SnellStreamPath,
    transport_reply_tx: &mpsc::Sender<UdpSessionPacket>,
    idle_timeout: Duration,
) -> (u64, mpsc::Sender<UdpSessionPacket>) {
    if let Some((transport_id, sender)) = udp_over_tcp.as_ref()
        && !sender.is_closed()
    {
        return (*transport_id, sender.clone());
    }
    *next_transport_id += 1;
    let transport_id = *next_transport_id;
    let (sender, transport_rx) = mpsc::channel(256);
    let endpoint = endpoint.clone();
    let path = path.clone();
    let transport_replies = transport_reply_tx.clone();
    crate::runtime::dns::spawn_connector_task_in(transports, async move {
        let result = session_snell_udp_over_tcp(
            UdpReplySink::Channel(transport_replies),
            &endpoint,
            path,
            transport_rx,
            idle_timeout,
        )
        .await;
        SnellV5TransportExit::UdpOverTcp {
            transport_id,
            result,
        }
    });
    *udp_over_tcp = Some((transport_id, sender.clone()));
    (transport_id, sender)
}

async fn snell_v5_quic_proxy_flow(
    endpoint: SnellUdpServer,
    flow: SnellQuicFlow,
    first_payload: Vec<u8>,
    transport: SnellV5QuicTransport,
    opts: DialOptions,
    idle_timeout: Duration,
    mut handshake: SnellQpmHandshakeState,
) -> Result<()> {
    match transport {
        SnellV5QuicTransport::Direct(metrics) => {
            snell_v5_quic_proxy_flow_direct(
                &endpoint,
                flow,
                first_payload,
                opts,
                &metrics,
                idle_timeout,
                handshake,
            )
            .await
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
            let envelope = handshake.prepare_current_datagram(
                &psk,
                &host,
                port,
                first_payload,
                tokio::time::Instant::now(),
            )?;
            datagram
                .send(server.clone(), sport, envelope)
                .await
                .context("send Snell QUIC proxy envelope through underlying-proxy")?;
            let mut idle = IdleTimer::new(idle_timeout);
            loop {
                tokio::select! {
                    message = rx.recv() => {
                        let Some(payload) = message else { break; };
                        if handshake.should_rebind(&payload, tokio::time::Instant::now()) {
                            let fresh_datagram = underlying.dial().await?;
                            datagram = fresh_datagram;
                            let replay = handshake.prepare_rebind_datagrams(
                                &psk,
                                &host,
                                port,
                                payload,
                                tokio::time::Instant::now(),
                            )?;
                            for (index, wire) in replay.into_iter().enumerate() {
                                let context = if index == 0 {
                                    "send Snell QUIC proxy envelope through underlying-proxy"
                                } else {
                                    "send Snell QUIC proxy datagram through underlying-proxy"
                                };
                                datagram
                                    .send(server.clone(), sport, wire)
                                    .await
                                    .context(context)?;
                            }
                            continue;
                        }
                        let wire = handshake.prepare_current_datagram(
                            &psk,
                            &host,
                            port,
                            payload,
                            tokio::time::Instant::now(),
                        )?;
                        datagram
                            .send(server.clone(), sport, wire)
                            .await
                            .context("send Snell QUIC proxy datagram through underlying-proxy")?;
                    }
                    received = datagram.recv() => {
                        let (_server, _server_port, payload) = received
                            .context("receive Snell QUIC proxy datagram through underlying-proxy")?;
                        handshake.mark_established();
                        try_send_flow_reply(
                            &replies,
                            (host.clone(), port, payload),
                            "Snell QUIC proxy",
                        )?;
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
    }
}

async fn snell_v5_quic_proxy_flow_direct(
    endpoint: &SnellUdpServer,
    flow: SnellQuicFlow,
    first_payload: Vec<u8>,
    opts: DialOptions,
    metrics: &crate::runtime::stats::RuntimeMetrics,
    idle_timeout: Duration,
    mut handshake: SnellQpmHandshakeState,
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
    let envelope = handshake.prepare_current_datagram(
        psk,
        host,
        port,
        first_payload,
        tokio::time::Instant::now(),
    )?;
    metrics
        .meter_udp_socket(&raw_socket)
        .send(&envelope)
        .await
        .context("send Snell QUIC proxy envelope")?;

    let mut buffer = vec![0u8; 65_535];
    let mut idle = IdleTimer::new(idle_timeout);
    'socket: loop {
        let socket = metrics.meter_udp_socket(&raw_socket);
        loop {
            tokio::select! {
                message = rx.recv() => {
                    let Some(payload) = message else { break 'socket; };
                    if handshake.should_rebind(&payload, tokio::time::Instant::now()) {
                        drop(socket);
                        // Bind the replacement socket before dropping the old one so
                        // the kernel assigns a distinct source port for the fresh
                        // Snell v5 QUIC proxy envelope.
                        let fresh_socket =
                            connect_snell_v5_quic_proxy_socket(destination, opts).await?;
                        raw_socket = fresh_socket;
                        let replay = handshake.prepare_rebind_datagrams(
                            psk,
                            host,
                            port,
                            payload,
                            tokio::time::Instant::now(),
                        )?;
                        let fresh_metered = metrics.meter_udp_socket(&raw_socket);
                        for (index, wire) in replay.into_iter().enumerate() {
                            let context = if index == 0 {
                                "send Snell QUIC proxy envelope"
                            } else {
                                "send Snell QUIC proxy datagram"
                            };
                            fresh_metered.send(&wire).await.context(context)?;
                        }
                        continue 'socket;
                    }
                    let wire = handshake.prepare_current_datagram(
                        psk,
                        host,
                        port,
                        payload,
                        tokio::time::Instant::now(),
                    )?;
                    socket
                        .send(&wire)
                        .await
                        .context("send Snell QUIC proxy datagram")?;
                }
                received = socket.recv(&mut buffer) => {
                    let length = received.context("receive Snell QUIC proxy datagram")?;
                    handshake.mark_established();
                    try_send_flow_reply(
                        &replies,
                        (host.to_string(), port, buffer[..length].to_vec()),
                        "Snell QUIC proxy",
                    )?;
                }
                _ = idle.restart() => {
                    if rx.is_empty() {
                        break 'socket;
                    }
                }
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
    envelope_sent: bool,
) -> Result<Vec<u8>> {
    if envelope_sent {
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
                let packet = match encode_snell_udp(&host, port, &payload) {
                    Ok(packet) => packet,
                    Err(error) => {
                        debug!(%host, port, %error, "dropping Snell UDP datagram with invalid target");
                        continue;
                    }
                };
                if limit_record && packet.len() > 0x3fff {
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

pub(in crate::runtime::udp_relay) fn encode_snell_udp(
    host: &str,
    port: u16,
    payload: &[u8],
) -> Result<Vec<u8>> {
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
        let host_bytes = host.as_bytes();
        if host_bytes.is_empty() {
            bail!("Snell UDP target host must not be empty");
        }
        let len = u8::try_from(host_bytes.len())
            .map_err(|_| anyhow::anyhow!("Snell UDP target host exceeds 255 bytes"))?;
        out.push(len);
        out.extend_from_slice(host_bytes);
    }
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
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

const UDP_WRITE_SCRATCH_INIT: usize = 2048;
const UDP_WRITE_SCRATCH_MAX_RETAIN: usize = 4096;

fn shrink_udp_write_scratch(write_buf: &mut Vec<u8>) {
    if write_buf.capacity() > UDP_WRITE_SCRATCH_MAX_RETAIN {
        *write_buf = Vec::with_capacity(UDP_WRITE_SCRATCH_INIT);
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
    let (rd, mut wr) = tokio::io::split(stream);
    let mut reader = crate::runtime::outbound::trojan::TrojanUdpReader::new(rd);
    let mut write_buf = Vec::with_capacity(UDP_WRITE_SCRATCH_INIT);

    let mut idle = IdleTimer::new(idle_timeout);
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break; };
                spike_trojan::write_udp_packet_into(
                    &mut wr,
                    &mut write_buf,
                    &host,
                    port,
                    &payload,
                )
                .await
                .context("trojan udp write")?;
                shrink_udp_write_scratch(&mut write_buf);
            }
            r = reader.read_packet() => {
                match r.context("trojan udp read")? {
                    Some((h, p, data)) => {
                        reply_sink.send_owned(h, p, data).await?;
                    }
                    None => break,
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
        Duration, SNELL_QPM_MAX_CACHED_INITIAL_BYTES, SNELL_QPM_MAX_CACHED_INITIALS,
        SnellQpmHandshakeState, UDP_INITIAL_RECEIVE_BUFFER_SIZE, UDP_MAX_DATAGRAM_SIZE,
        grow_udp_receive_buffer, parse_snell_udp_reply, snell_v5_quic_proxy_wire,
    };

    fn mock_quic_initial(fill: u8, len: usize) -> Vec<u8> {
        let mut packet = vec![0xc0, 0, 0, 0, 1];
        packet.resize(len, fill);
        packet
    }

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
    fn only_first_datagram_on_socket_is_enveloped() {
        let payload = b"mock-quic-initial";
        let first =
            snell_v5_quic_proxy_wire("mock-secret", "origin.example.test", 443, payload, false)
                .unwrap();
        let subsequent =
            snell_v5_quic_proxy_wire("mock-secret", "origin.example.test", 443, payload, true)
                .unwrap();

        assert_ne!(first, payload);
        assert_eq!(subsequent, payload);
    }

    #[test]
    fn handshake_state_enforces_exponential_backoff_and_replays_cached_initials() {
        let (psk, host) = ("mock-secret", "backoff.example.test");
        let overhead = 61 + host.len();
        let t0 = tokio::time::Instant::now();
        let mut s = SnellQpmHandshakeState::with_rebind_delays(
            Duration::from_secs(1),
            Duration::from_secs(4),
        );
        let (i1, i2) = (mock_quic_initial(0x11, 1200), mock_quic_initial(0x22, 1240));

        assert_eq!(
            s.prepare_current_datagram(psk, host, 443, i1.clone(), t0)
                .unwrap()
                .len(),
            i1.len() + overhead
        );
        // Split Initial #2 within the 1s cooldown stays raw on the current socket.
        let t_split = t0 + Duration::from_millis(5);
        assert!(!s.should_rebind(&i2, t_split));
        assert_eq!(
            s.prepare_current_datagram(psk, host, 443, i2.clone(), t_split)
                .unwrap(),
            i2
        );
        assert_eq!(s.cached_initials.len(), 2);

        // Backoff progression: 1s -> 2s -> 4s -> 4s (capped).
        assert!(!s.should_rebind(&i1, t0 + Duration::from_millis(999)));
        let t1 = t0 + Duration::from_secs(1);
        assert!(s.should_rebind(&i1, t1));
        let replay = s
            .prepare_rebind_datagrams(psk, host, 443, i1.clone(), t1)
            .unwrap();
        assert_eq!((replay.len(), replay[0].len()), (2, i1.len() + overhead));
        assert_eq!(replay[1], i2);
        assert_eq!(s.rebind_delay, Duration::from_secs(2));

        assert!(!s.should_rebind(&i1, t1 + Duration::from_millis(1999)));
        let t2 = t1 + Duration::from_secs(2);
        assert!(s.should_rebind(&i1, t2));
        s.prepare_rebind_datagrams(psk, host, 443, i1.clone(), t2)
            .unwrap();
        assert_eq!(s.rebind_delay, Duration::from_secs(4));

        assert!(!s.should_rebind(&i1, t2 + Duration::from_millis(3999)));
        let t3 = t2 + Duration::from_secs(4);
        assert!(s.should_rebind(&i1, t3));
        s.prepare_rebind_datagrams(psk, host, 443, i1.clone(), t3)
            .unwrap();
        assert_eq!(s.rebind_delay, Duration::from_secs(4));

        s.mark_established();
        assert!(s.cached_initials.is_empty());
        assert_eq!(
            (s.cached_initials.capacity(), s.cached_initial_bytes),
            (0, 0)
        );
        assert!(!s.should_rebind(&i1, t3 + Duration::from_secs(60)));
    }

    #[test]
    fn handshake_state_bounds_cache_and_deduplicates_retransmits() {
        let (psk, host) = ("mock-secret", "cache.example.test");
        let overhead = 61 + host.len();
        let t0 = tokio::time::Instant::now();
        let mut s = SnellQpmHandshakeState::with_rebind_delays(
            Duration::from_secs(1),
            Duration::from_secs(4),
        );

        let i0 = mock_quic_initial(0x01, 1200);
        for _ in 0..5 {
            s.prepare_current_datagram(psk, host, 443, i0.clone(), t0)
                .unwrap();
        }
        assert_eq!((s.cached_initials.len(), s.cached_initial_bytes), (1, 1200));

        for idx in 1..=(SNELL_QPM_MAX_CACHED_INITIALS + 2) {
            let pkt = mock_quic_initial(idx as u8 + 1, 1200);
            s.prepare_current_datagram(psk, host, 443, pkt, t0).unwrap();
        }
        assert_eq!(s.cached_initials.len(), SNELL_QPM_MAX_CACHED_INITIALS);
        assert!(s.cached_initial_bytes <= SNELL_QPM_MAX_CACHED_INITIAL_BYTES);

        let extra = mock_quic_initial(0xee, 1200);
        let replay = s
            .prepare_rebind_datagrams(psk, host, 443, extra.clone(), t0 + Duration::from_secs(1))
            .unwrap();
        assert_eq!(replay.len(), SNELL_QPM_MAX_CACHED_INITIALS + 1);
        assert_eq!(
            (replay[0].len(), replay.last().unwrap()),
            (1200 + overhead, &extra)
        );
        assert_eq!(s.cached_initials.len(), SNELL_QPM_MAX_CACHED_INITIALS);

        // Byte budget (16 KiB) caps cached bytes while still delivering extra Initials on rebind.
        let mut capped = SnellQpmHandshakeState::with_rebind_delays(
            Duration::from_secs(1),
            Duration::from_secs(4),
        );
        let (large_a, large_b) = (mock_quic_initial(0xa1, 9000), mock_quic_initial(0xb2, 9000));
        capped
            .prepare_current_datagram(psk, host, 443, large_a, t0)
            .unwrap();
        capped
            .prepare_current_datagram(psk, host, 443, large_b.clone(), t0)
            .unwrap();
        assert_eq!(
            (capped.cached_initials.len(), capped.cached_initial_bytes),
            (1, 9000)
        );
        let replay_large = capped
            .prepare_rebind_datagrams(psk, host, 443, large_b.clone(), t0 + Duration::from_secs(1))
            .unwrap();
        assert_eq!(
            (replay_large.len(), replay_large[0].len()),
            (2, 9000 + overhead)
        );
        assert_eq!(replay_large[1], large_b);
    }

    #[test]
    fn transient_udp_recv_error_matches_icmp_unreachable_and_reset() {
        assert!(super::is_transient_udp_recv_error(&std::io::Error::from(
            std::io::ErrorKind::ConnectionRefused
        )));
        assert!(super::is_transient_udp_recv_error(&std::io::Error::from(
            std::io::ErrorKind::ConnectionReset
        )));
        assert!(!super::is_transient_udp_recv_error(&std::io::Error::from(
            std::io::ErrorKind::BrokenPipe
        )));
    }

    #[test]
    fn udp_write_scratch_shrinks_only_above_retain_cap() {
        let mut buf = Vec::with_capacity(super::UDP_WRITE_SCRATCH_MAX_RETAIN);
        super::shrink_udp_write_scratch(&mut buf);
        assert_eq!(buf.capacity(), super::UDP_WRITE_SCRATCH_MAX_RETAIN);
        buf.resize(65_535, 0);
        super::shrink_udp_write_scratch(&mut buf);
        assert!(buf.is_empty() && buf.capacity() == super::UDP_WRITE_SCRATCH_INIT);
    }
}
