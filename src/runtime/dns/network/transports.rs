impl Drop for RefreshCleanup {
    fn drop(&mut self) {
        self.refreshing
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.host);
    }
}

impl Drop for InflightCleanup {
    fn drop(&mut self) {
        let inflight = Arc::clone(&self.inflight);
        let host = std::mem::take(&mut self.host);
        let id = self.id;
        // Skip silently outside a runtime: nothing can drive the resolver
        // there anyway, and spawning would panic.
        let Ok(_handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        drop(spawn_connector_task(async move {
            let mut map = inflight.lock().await;
            if map.get(&host).is_some_and(|entry| entry.id == id) {
                map.remove(&host);
            }
        }));
    }
}

/// Final destination encoded in a proxy protocol when
/// `use-local-host-item-for-proxy` matches a `[Host]` item. The original
/// hostname stays in use for rules, group selection, and connection records.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LocalProxyTarget {
    Address(IpAddr),
    /// An alias target, sent as-is without another `[Host]` lookup.
    Hostname(Arc<str>),
}

impl std::fmt::Display for LocalProxyTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Address(address) => address.fmt(f),
            Self::Hostname(host) => f.write_str(host),
        }
    }
}

/// An alias target spelled as an IP literal is carried as an address so the
/// proxy protocol encodes the matching address type.
pub(crate) fn local_proxy_alias_target(target: &str) -> Option<LocalProxyTarget> {
    let target = target.trim().trim_end_matches('.');
    if target.is_empty() {
        return None;
    }
    let unbracketed = target
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(target);
    Some(match unbracketed.parse::<IpAddr>() {
        Ok(address) => LocalProxyTarget::Address(address),
        Err(_) => LocalProxyTarget::Hostname(Arc::from(target.to_ascii_lowercase())),
    })
}

/// Shared DNS resolver.
pub(crate) fn choose_local_proxy_address(
    addresses: &[IpAddr],
    mut sample_index: impl FnMut(usize) -> usize,
) -> Option<IpAddr> {
    if addresses.is_empty() {
        return None;
    }
    let index = sample_index(addresses.len());
    debug_assert!(index < addresses.len(), "random index must be in bounds");
    addresses.get(index).copied()
}

pub(crate) fn usable_endpoint_addresses(
    addresses: impl IntoIterator<Item = IpAddr>,
    ipv6_enabled: bool,
) -> Option<ResolvedAddresses> {
    let addresses = ResolvedAddresses::resolved(
        addresses
            .into_iter()
            .filter(|address| ipv6_enabled || address.is_ipv4()),
    );
    addresses
        .addresses()
        .is_some_and(|addresses| !addresses.is_empty())
        .then_some(addresses)
}

pub(crate) async fn query_endpoint_addresses(
    server: SocketAddr,
    host: &str,
    ipv6_enabled: bool,
    tfo_override: Option<bool>,
) -> Option<ResolvedAddresses> {
    query_udp(server, host, ipv6_enabled, tfo_override)
        .await
        .ok()
        .and_then(|answer| usable_endpoint_addresses(answer.ips, ipv6_enabled))
}

pub(crate) async fn query_endpoint_address_tier(
    servers: impl IntoIterator<Item = SocketAddr>,
    host: &str,
    ipv6_enabled: bool,
    tfo_override: Option<bool>,
) -> Option<ResolvedAddresses> {
    use futures_util::{StreamExt, stream::FuturesUnordered};

    let mut attempts = servers
        .into_iter()
        .map(|server| query_endpoint_addresses(server, host, ipv6_enabled, tfo_override))
        .collect::<FuturesUnordered<_>>();
    while let Some(addresses) = attempts.next().await {
        if addresses.is_some() {
            return addresses;
        }
    }
    None
}

#[cfg(test)]
mod endpoint_bootstrap_race_tests {
    use super::query_endpoint_address_tier;
    use std::{net::IpAddr, time::Duration};
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn same_tier_returns_fast_server_without_waiting_for_silent_peer() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let working = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let working_address = working.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut query = [0_u8; 512];
            let (length, peer) = working.recv_from(&mut query).await.unwrap();
            let end = super::parse_dns_question(&query[..length]).unwrap().end;
            let mut response = query[..end].to_vec();
            response[2] = 0x81;
            response[3] = 0x80;
            response[6] = 0;
            response[7] = 1;
            response[8..12].fill(0);
            response
                .extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 9]);
            working.send_to(&response, peer).await.unwrap();
        });

        let resolved = tokio::time::timeout(
            Duration::from_secs(1),
            query_endpoint_address_tier(
                [silent.local_addr().unwrap(), working_address],
                "race.example",
                false,
                None,
            ),
        )
        .await
        .expect("fast same-tier server must win")
        .expect("working server returns an address");
        assert_eq!(
            resolved.addresses().unwrap(),
            &["203.0.113.9".parse::<IpAddr>().unwrap()]
        );

        server.await.unwrap();
        drop(silent);
    }
}

/// Handshakes a DoH connection and returns the reusable request sender.
pub(crate) async fn doh_handshake_over_stream(
    stream: AnyStream,
    url: &reqwest::Url,
    skip_cert_verify: bool,
) -> Result<(DohSender, DohHttpProtocol)> {
    let host = url.host_str().context("DoH URL has no host")?;
    let (stream, protocol) = if url.scheme() == "https" {
        wrap_doh_tls(stream, host, skip_cert_verify).await?
    } else {
        (stream, DohHttpProtocol::Http1)
    };
    let sender = match protocol {
        DohHttpProtocol::Http1 => {
            let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .context("start DoH HTTP/1.1 connection")?;
            spawn_connector_task(async move {
                if let Err(error) = connection.await {
                    debug!(%error, "DoH HTTP/1.1 connection ended with an error");
                }
            });
            DohSender::Http1(sender)
        }
        DohHttpProtocol::Http2 => {
            let (sender, connection) = hyper::client::conn::http2::handshake(
                ConnectorExecutor::new(),
                TokioIo::new(stream),
            )
            .await
            .context("start DoH HTTP/2 connection")?;
            spawn_connector_task(async move {
                if let Err(error) = connection.await {
                    debug!(%error, "DoH HTTP/2 connection ended with an error");
                }
            });
            DohSender::Http2(sender)
        }
    };
    Ok((sender, protocol))
}

pub(crate) fn build_doh_request(
    url: &reqwest::Url,
    protocol: DohHttpProtocol,
    query: &[u8],
) -> Result<Request<Full<Bytes>>> {
    let host = url.host_str().context("DoH URL has no host")?;
    let port = url.port_or_known_default().context("DoH URL has no port")?;
    let path = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };
    let host_header = format_http_host(host, port, url.scheme());
    let uri = match protocol {
        DohHttpProtocol::Http1 => path,
        DohHttpProtocol::Http2 => url.as_str().to_string(),
    };
    Request::post(uri)
        .header(hyper::header::HOST, host_header)
        .header(hyper::header::CONTENT_TYPE, "application/dns-message")
        .header(hyper::header::ACCEPT, "application/dns-message")
        .body(Full::new(Bytes::copy_from_slice(query)))
        .context("build DoH request")
}

/// Sends one request and hands the (still usable) sender back to the caller
/// so pooled connections can be returned after a successful round trip.
pub(crate) async fn send_doh_request(
    sender: DohSender,
    request: Request<Full<Bytes>>,
) -> Result<(DohSender, hyper::Response<hyper::body::Incoming>)> {
    match sender {
        DohSender::Http1(mut sender) => {
            sender
                .ready()
                .await
                .context("wait for DoH HTTP/1.1 connection readiness")?;
            let response = sender
                .send_request(request)
                .await
                .context("send DoH HTTP/1.1 request")?;
            Ok((DohSender::Http1(sender), response))
        }
        DohSender::Http2(mut sender) => {
            sender
                .ready()
                .await
                .context("wait for DoH HTTP/2 connection readiness")?;
            let response = sender
                .send_request(request)
                .await
                .context("send DoH HTTP/2 request")?;
            Ok((DohSender::Http2(sender), response))
        }
    }
}

pub(crate) async fn parse_doh_body<B>(response: hyper::Response<B>) -> Result<Vec<u8>>
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if !response.status().is_success() {
        bail!("DoH status {}", response.status());
    }
    if response
        .headers()
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .is_some_and(|length| length > MAX_DNS_MESSAGE_SIZE as u64)
    {
        bail!("dns-over-https response exceeds wire message limit");
    }
    let mut body = Box::pin(response.into_body());
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame
            .map_err(|error| anyhow::Error::from_boxed(error.into()))
            .context("read DoH response body")?;
        if let Some(data) = frame.data_ref() {
            append_dns_response_chunk(&mut bytes, data)?;
        }
    }
    Ok(bytes)
}

pub(crate) fn dns_http_client(skip_cert_verify: bool) -> reqwest::Client {
    // Proxy variables inherited from a shell must not reroute DNS.
    let builder = reqwest::Client::builder()
        .timeout(QUERY_TIMEOUT)
        .pool_max_idle_per_host(4)
        .no_proxy();
    // Preconfigure rustls with bundled webpki roots: reqwest's default
    // rustls path loads the system CA store and fails where it does not
    // exist (slim container images).
    let builder = match cached_tls_config(skip_cert_verify, true) {
        Ok(tls) => builder.use_preconfigured_tls((*tls).clone()),
        Err(_) => builder.use_rustls_tls(),
    };
    builder.build().expect("DoH HTTP client must build")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DohHttpProtocol {
    Http1,
    Http2,
}

/// Reusable DoH request sender for one pooled connection.
pub(crate) enum DohSender {
    Http1(hyper::client::conn::http1::SendRequest<Full<Bytes>>),
    Http2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
}

impl DohSender {
    pub(in crate::runtime::dns) fn is_closed(&self) -> bool {
        match self {
            Self::Http1(sender) => sender.is_closed(),
            Self::Http2(sender) => sender.is_closed(),
        }
    }

    /// h2 senders multiplex, so one pooled entry serves concurrent queries.
    pub(in crate::runtime::dns) fn protocol(&self) -> DohHttpProtocol {
        match self {
            Self::Http1(_) => DohHttpProtocol::Http1,
            Self::Http2(_) => DohHttpProtocol::Http2,
        }
    }

    pub(in crate::runtime::dns) fn shared_clone(&self) -> Option<Self> {
        match self {
            Self::Http1(_) => None,
            Self::Http2(sender) => Some(Self::Http2(sender.clone())),
        }
    }
}

pub(crate) async fn wrap_doh_tls(
    stream: AnyStream,
    host: &str,
    skip_cert_verify: bool,
) -> Result<(AnyStream, DohHttpProtocol)> {
    use rustls_pki_types::ServerName;
    use tokio_rustls::TlsConnector;

    let connector = TlsConnector::from(build_doh_tls_client(skip_cert_verify)?);
    let server_name =
        ServerName::try_from(host.to_string()).map_err(|error| anyhow::anyhow!(error))?;
    let tls = connector
        .connect(server_name, stream)
        .await
        .with_context(|| format!("DoH TLS handshake to {host} over outbound policy"))?;
    let protocol = match tls.get_ref().1.alpn_protocol() {
        Some(b"h2") => DohHttpProtocol::Http2,
        Some(b"http/1.1") | None => DohHttpProtocol::Http1,
        Some(protocol) => bail!(
            "DoH server negotiated unsupported ALPN `{}`",
            String::from_utf8_lossy(protocol)
        ),
    };
    Ok((AnyStream::new(tls), protocol))
}

pub(crate) fn format_http_host(host: &str, port: u16, scheme: &str) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if matches!((scheme, port), ("http", 80) | ("https", 443)) {
        host
    } else {
        format!("{host}:{port}")
    }
}

pub(crate) type DotStream = tokio_rustls::client::TlsStream<super::PhysicalTcpStream>;
pub(crate) type DotKey = (SocketAddr, String, bool);
pub(crate) type Doh3Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

pub(super) const DOQ_POOL_CAPACITY: usize = 128;
pub(super) const DOH3_POOL_CAPACITY: usize = 128;
pub(in crate::runtime::dns) const DNS_QUIC_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
pub(in crate::runtime::dns) const DNS_QUIC_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);
pub(in crate::runtime::dns) const POOLED_QUIC_DNS_REUSE_TIMEOUT: Duration =
    Duration::from_millis(1500);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct DoqSessionKey {
    pub(in crate::runtime::dns) host: String,
    pub(in crate::runtime::dns) port: u16,
    pub(in crate::runtime::dns) skip_cert_verify: bool,
    pub(in crate::runtime::dns) route: EncryptedQuicRouteKey,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Doh3SessionKey {
    pub(in crate::runtime::dns) host: String,
    pub(in crate::runtime::dns) port: u16,
    pub(in crate::runtime::dns) skip_cert_verify: bool,
    pub(in crate::runtime::dns) route: EncryptedQuicRouteKey,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum EncryptedQuicRouteKey {
    Direct,
    Policy { name: String, generation: u64 },
}

pub(crate) struct DoqSession {
    pub(in crate::runtime::dns) connection: quinn::Connection,
    _endpoint: quinn::Endpoint,
}

pub(crate) struct Doh3Session {
    pub(in crate::runtime::dns) connection: quinn::Connection,
    pub(in crate::runtime::dns) sender: Doh3Sender,
    _endpoint: quinn::Endpoint,
    driver: tokio::task::JoinHandle<()>,
}

impl Drop for Doh3Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

pub(crate) struct QuicClientSession {
    pub(in crate::runtime::dns) connection: quinn::Connection,
    endpoint: quinn::Endpoint,
}

pub(crate) struct PlainTcpConn {
    stream: super::PhysicalTcpStream,
    last_used: Instant,
}

const DNS_STREAM_POOL_MAX_PER_KEY: usize = 4;
const DNS_STREAM_IDLE_MAX: Duration = Duration::from_secs(20);
pub(super) const DNS_STREAM_REUSE_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Default)]
pub(crate) struct PlainTcpPool {
    connections: std::sync::Mutex<HashMap<(String, u16), Vec<PlainTcpConn>>>,
}

impl PlainTcpPool {
    #[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
    pub(in crate::runtime::dns) fn clear(&self) {
        self.connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    pub(in crate::runtime::dns) fn take(
        &self,
        key: &(String, u16),
    ) -> Option<super::PhysicalTcpStream> {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let list = pool.get_mut(key)?;
        while let Some(connection) = list.pop() {
            if connection.last_used.elapsed() < DNS_STREAM_IDLE_MAX {
                return Some(connection.stream);
            }
        }
        pool.remove(key);
        None
    }

    pub(in crate::runtime::dns) fn put(
        &self,
        key: (String, u16),
        stream: super::PhysicalTcpStream,
    ) {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pool.retain(|_, list| {
            list.retain(|connection| connection.last_used.elapsed() < DNS_STREAM_IDLE_MAX);
            !list.is_empty()
        });
        let list = pool.entry(key).or_default();
        if list.len() < DNS_STREAM_POOL_MAX_PER_KEY {
            list.push(PlainTcpConn {
                stream,
                last_used: Instant::now(),
            });
        }
    }
}

pub(crate) async fn query_udp_with_pool(
    server: SocketAddr,
    name: &str,
    want_v6: bool,
    tfo_override: Option<bool>,
    tcp_pool: Option<&PlainTcpPool>,
) -> Result<AddressAnswer> {
    let q = build_query(name, 1)?;
    if !want_v6 {
        return udp_exchange_with_pool(server, &q, 1, tfo_override, tcp_pool).await;
    }
    let q6 = build_query(name, 28)?;
    // Two serial RTTs per lookup add up; query both families concurrently.
    query_address_families(
        udp_exchange_with_pool(server, &q, 1, tfo_override, tcp_pool),
        udp_exchange_with_pool(server, &q6, 28, tfo_override, tcp_pool),
    )
    .await
}

async fn udp_exchange_with_pool(
    server: SocketAddr,
    query: &[u8],
    qtype: u16,
    tfo_override: Option<bool>,
    tcp_pool: Option<&PlainTcpPool>,
) -> Result<AddressAnswer> {
    tokio::time::timeout(QUERY_TIMEOUT, async {
        let edns_query = append_edns0_opt(query);
        let outcome = {
            let sock = UdpSocket::bind(udp_bind_address(server)).await?;
            sock.connect(server).await?;
            let traffic = spike_transport::UdpTrafficContext::capture();
            let sock = traffic.meter(&sock);
            udp_address_exchange_on_socket(&sock, server, query, edns_query.as_deref(), qtype)
                .await?
        };
        match outcome {
            UdpAddressOutcome::Answered(answer) => Ok(answer),
            UdpAddressOutcome::Truncated { use_edns0 } => {
                let tcp_query = if use_edns0 {
                    edns_query.as_deref().unwrap_or(query)
                } else {
                    query
                };
                tcp_exchange_with_pool(server, tcp_query, qtype, tfo_override, tcp_pool).await
            }
        }
    })
    .await
    .context("dns query timeout")?
}

async fn tcp_exchange_with_pool(
    server: SocketAddr,
    query: &[u8],
    qtype: u16,
    tfo_override: Option<bool>,
    tcp_pool: Option<&PlainTcpPool>,
) -> Result<AddressAnswer> {
    if query.len() > MAX_DNS_MESSAGE_SIZE {
        bail!("DNS query exceeds the TCP framing limit");
    }
    if let Some(pool) = tcp_pool {
        let key = (server.ip().to_string(), server.port());
        if let Some(mut stream) = pool.take(&key) {
            match tokio::time::timeout(
                DNS_STREAM_REUSE_ATTEMPT_TIMEOUT,
                dns_tcp_exchange(&mut stream, query),
            )
            .await
            {
                Ok(Ok(response)) => match validate_dns_tcp_response_envelope(query, &response) {
                    Ok(()) => {
                        validate_dns_response(query, &response)?;
                        pool.put(key, stream);
                        return parse_answers(&response, qtype);
                    }
                    Err(error) => {
                        debug!(
                            %error,
                            "pooled DNS TCP fallback response failed envelope check; reconnecting"
                        );
                    }
                },
                Ok(Err(error)) => {
                    debug!(%error, "pooled DNS TCP fallback connection failed; reconnecting");
                }
                Err(_) => debug!("pooled DNS TCP fallback connection stalled; reconnecting"),
            }
        }
    }
    let socket = spike_transport::connect_candidates(
        &server.ip().to_string(),
        server.port(),
        vec![server],
        DialOptions::default().with_tfo_override(tfo_override),
    )
    .await
    .with_context(|| format!("connect DNS TCP upstream {server}"))?;
    let mut stream = spike_transport::TcpTrafficContext::capture().meter_connection(socket);
    let response = dns_tcp_exchange(&mut stream, query).await?;
    validate_dns_response(query, &response)?;
    if let Some(pool) = tcp_pool {
        pool.put((server.ip().to_string(), server.port()), stream);
    }
    parse_answers(&response, qtype)
}

pub(crate) fn parse_doh3_url(raw_url: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw_url).context("parse DoH3 URL")?;
    if url.scheme() != "h3" {
        bail!("unsupported DoH3 URL scheme `{}`", url.scheme());
    }
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        bail!("invalid DoH3 endpoint URL");
    }
    Ok(url)
}

pub(crate) fn doh3_https_uri(url: &reqwest::Url) -> Result<String> {
    let host = normalize_name(url.host_str().context("DoH3 URL has no host")?);
    let port = url.port().unwrap_or(443);
    let authority = format_http_host(&host, port, "https");
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    Ok(match url.query() {
        Some(query) => format!("https://{authority}{path}?{query}"),
        None => format!("https://{authority}{path}"),
    })
}

pub(in crate::runtime::dns) const QUIC_CANDIDATE_STAGGER_DELAY: Duration =
    Duration::from_millis(250);
pub(in crate::runtime::dns) const QUIC_MULTI_CANDIDATE_TIMEOUT: Duration = Duration::from_secs(2);

/// Races QUIC endpoint candidates with Happy Eyeballs-style staggering and a
/// per-candidate timeout so an unreachable candidate (such as a blackholed IPv6
/// address) cannot starve later candidates or consume the full query timeout.
pub(in crate::runtime::dns) async fn race_quic_candidates<T, Connect, Fut>(
    addresses: &[IpAddr],
    stagger_delay: Duration,
    candidate_timeout: Duration,
    connect: Connect,
) -> Result<T>
where
    Connect: Fn(IpAddr) -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    use futures_util::{StreamExt, stream::FuturesUnordered};

    let mut pending = addresses.iter().copied();
    let first = pending
        .next()
        .context("no QUIC endpoint candidate was tried")?;
    let single_candidate = pending.len() == 0;
    let attempt_timeout = if single_candidate {
        QUERY_TIMEOUT
    } else {
        candidate_timeout
    };
    let start_attempt = |address: IpAddr| {
        let future = connect(address);
        async move {
            match tokio::time::timeout(attempt_timeout, future).await {
                Ok(result) => result,
                Err(_) => bail!("QUIC connect to {address} timed out"),
            }
        }
    };

    let mut attempts = FuturesUnordered::new();
    attempts.push(start_attempt(first));
    let stagger = tokio::time::sleep(stagger_delay);
    tokio::pin!(stagger);

    loop {
        tokio::select! {
            result = attempts.next(), if !attempts.is_empty() => {
                let Some(result) = result else {
                    continue;
                };
                match result {
                    Ok(session) => return Ok(session),
                    Err(error) => {
                        if attempts.is_empty() {
                            if let Some(next) = pending.next() {
                                attempts.push(start_attempt(next));
                                stagger
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + stagger_delay);
                            } else {
                                return Err(error);
                            }
                        }
                    }
                }
            }
            _ = &mut stagger, if pending.len() > 0 => {
                if let Some(next) = pending.next() {
                    attempts.push(start_attempt(next));
                    stagger
                        .as_mut()
                        .reset(tokio::time::Instant::now() + stagger_delay);
                }
            }
        }
    }
}

pub(crate) async fn connect_doh3_direct(
    host: &str,
    port: u16,
    skip_cert_verify: bool,
    resolved_addresses: ResolvedAddresses,
    interface: Option<spike_transport::InterfaceBinding>,
) -> Result<Arc<Doh3Session>> {
    let addresses = resolved_addresses
        .addresses()
        .context("DoH3 endpoint has no resolved addresses")?;
    if addresses.is_empty() {
        bail!("DoH3 endpoint {host}:{port} resolved to no usable addresses");
    }

    race_quic_candidates(
        addresses,
        QUIC_CANDIDATE_STAGGER_DELAY,
        QUIC_MULTI_CANDIDATE_TIMEOUT,
        |address| async move {
            let peer = SocketAddr::new(address, port);
            let socket = direct_quic_socket(peer, interface)?;
            connect_doh3_session(host, peer, skip_cert_verify, socket)
                .await
                .map(Arc::new)
        },
    )
    .await
    .with_context(|| format!("connect DoH3 endpoint {host}:{port}"))
}

pub(crate) async fn connect_doh3_session(
    server_name: &str,
    peer: SocketAddr,
    skip_cert_verify: bool,
    socket: Option<Arc<dyn quinn::AsyncUdpSocket>>,
) -> Result<Doh3Session> {
    let session =
        connect_quic_client(server_name, peer, skip_cert_verify, socket, b"h3", "DoH3").await?;
    let (mut driver, sender) =
        h3::client::new(h3_quinn::Connection::new(session.connection.clone()))
            .await
            .context("initialize HTTP/3 client")?;
    let driver_task = spawn_connector_task(async move {
        let error = std::future::poll_fn(|context| driver.poll_close(context)).await;
        debug!(%error, "DoH3 connection driver stopped");
    });
    Ok(Doh3Session {
        connection: session.connection,
        sender,
        _endpoint: session.endpoint,
        driver: driver_task,
    })
}

pub(in crate::runtime::dns) enum Doh3ExchangeError {
    /// Request or HTTP status/body error on a healthy HTTP/3 session; callers
    /// must not evict the pooled QUIC session.
    Application(anyhow::Error),
    /// QUIC/HTTP/3 transport failure; callers should invalidate the session.
    Transport(anyhow::Error),
}

pub(in crate::runtime::dns) async fn doh3_exchange(
    sender: &Doh3Sender,
    url: &reqwest::Url,
    query: &[u8],
) -> std::result::Result<Vec<u8>, Doh3ExchangeError> {
    if query.len() > MAX_DNS_MESSAGE_SIZE {
        return Err(Doh3ExchangeError::Application(anyhow::anyhow!(
            "DoH3 query exceeds {MAX_DNS_MESSAGE_SIZE} bytes"
        )));
    }
    let uri = doh3_https_uri(url).map_err(Doh3ExchangeError::Application)?;
    let request = Request::post(uri)
        .header(hyper::header::CONTENT_TYPE, "application/dns-message")
        .header(hyper::header::ACCEPT, "application/dns-message")
        .body(())
        .context("build DoH3 request")
        .map_err(Doh3ExchangeError::Application)?;
    let mut sender = sender.clone();
    let mut stream = sender
        .send_request(request)
        .await
        .context("send DoH3 request headers")
        .map_err(Doh3ExchangeError::Transport)?;
    stream
        .send_data(Bytes::copy_from_slice(query))
        .await
        .context("send DoH3 request body")
        .map_err(Doh3ExchangeError::Transport)?;
    stream
        .finish()
        .await
        .context("finish DoH3 request")
        .map_err(Doh3ExchangeError::Transport)?;

    let response = stream
        .recv_response()
        .await
        .context("receive DoH3 response headers")
        .map_err(Doh3ExchangeError::Transport)?;
    if !response.status().is_success() {
        return Err(Doh3ExchangeError::Application(anyhow::anyhow!(
            "DoH3 status {}",
            response.status()
        )));
    }
    let mut body = Vec::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .context("receive DoH3 response body")
        .map_err(Doh3ExchangeError::Transport)?
    {
        if body.len().saturating_add(chunk.remaining()) > MAX_DNS_MESSAGE_SIZE {
            return Err(Doh3ExchangeError::Application(anyhow::anyhow!(
                "DoH3 response exceeds {MAX_DNS_MESSAGE_SIZE} bytes"
            )));
        }
        while chunk.has_remaining() {
            let bytes = chunk.chunk();
            body.extend_from_slice(bytes);
            let length = bytes.len();
            chunk.advance(length);
        }
    }
    Ok(body)
}

pub(crate) async fn connect_doq_direct(
    host: &str,
    port: u16,
    skip_cert_verify: bool,
    resolved_addresses: ResolvedAddresses,
    interface: Option<spike_transport::InterfaceBinding>,
) -> Result<Arc<DoqSession>> {
    let addresses = resolved_addresses
        .addresses()
        .context("DoQ endpoint has no resolved addresses")?;
    if addresses.is_empty() {
        bail!("DoQ endpoint {host}:{port} resolved to no usable addresses");
    }

    race_quic_candidates(
        addresses,
        QUIC_CANDIDATE_STAGGER_DELAY,
        QUIC_MULTI_CANDIDATE_TIMEOUT,
        |address| async move {
            let peer = SocketAddr::new(address, port);
            let socket = direct_quic_socket(peer, interface)?;
            connect_doq_session(host, peer, skip_cert_verify, socket)
                .await
                .map(Arc::new)
        },
    )
    .await
    .with_context(|| format!("connect DoQ endpoint {host}:{port}"))
}

fn direct_quic_socket(
    peer: SocketAddr,
    interface: Option<spike_transport::InterfaceBinding>,
) -> Result<Option<Arc<dyn quinn::AsyncUdpSocket>>> {
    let Some(interface) = interface else {
        return Ok(None);
    };
    let socket = spike_transport::bind_udp_socket_std(
        peer.is_ipv6(),
        DialOptions::default()
            .with_interface(Some(interface))
            .for_peer(peer.ip()),
    )?;
    let runtime =
        spike_quic::runtime::default_runtime().context("no async runtime for bound DNS QUIC")?;
    Ok(Some(runtime.wrap_udp_socket(socket)?))
}

pub(crate) async fn connect_doq_session(
    server_name: &str,
    peer: SocketAddr,
    skip_cert_verify: bool,
    socket: Option<Arc<dyn quinn::AsyncUdpSocket>>,
) -> Result<DoqSession> {
    let session =
        connect_quic_client(server_name, peer, skip_cert_verify, socket, b"doq", "DoQ").await?;
    Ok(DoqSession {
        connection: session.connection,
        _endpoint: session.endpoint,
    })
}

pub(in crate::runtime::dns) fn dns_quic_transport_config() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(DNS_QUIC_KEEP_ALIVE_INTERVAL));
    transport.max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(
        DNS_QUIC_MAX_IDLE_TIMEOUT.as_millis() as u32,
    ))));
    transport
}

pub(crate) async fn connect_quic_client(
    server_name: &str,
    peer: SocketAddr,
    skip_cert_verify: bool,
    socket: Option<Arc<dyn quinn::AsyncUdpSocket>>,
    alpn: &[u8],
    label: &str,
) -> Result<QuicClientSession> {
    use quinn::crypto::rustls::QuicClientConfig;

    let runtime = spike_quic::runtime::default_runtime()
        .with_context(|| format!("no async runtime for {label}"))?;
    let socket = match socket {
        Some(socket) => socket,
        None => {
            let bind = if peer.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = std::net::UdpSocket::bind(bind)
                .with_context(|| format!("bind UDP socket for {label}"))?;
            socket.set_nonblocking(true)?;
            runtime
                .wrap_udp_socket(socket)
                .with_context(|| format!("wrap UDP socket for {label}"))?
        }
    };
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        runtime,
    )
    .with_context(|| format!("create {label} endpoint"))?;
    let tls = crate::runtime::transport::tls::cached_tls_config_alpn(
        skip_cert_verify,
        None,
        &[alpn.to_vec()],
        None,
        false,
    )?;
    let quic_tls = QuicClientConfig::try_from((*tls).clone())
        .map_err(|error| anyhow::anyhow!("{label} TLS config: {error}"))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_tls));
    client_config.transport_config(Arc::new(dns_quic_transport_config()));
    endpoint.set_default_client_config(client_config);
    let connection = endpoint
        .connect(peer, server_name)
        .with_context(|| format!("set up {label} connection to {peer}"))?
        .await
        .with_context(|| format!("{label} QUIC handshake with {server_name} at {peer}"))?;
    Ok(QuicClientSession {
        connection,
        endpoint,
    })
}

pub(in crate::runtime::dns) fn validate_doq_query_length(query: &[u8]) -> Result<u16> {
    if query.len() < 12 {
        bail!("DoQ query is too short");
    }
    u16::try_from(query.len()).context("DoQ query exceeds 65535 bytes")
}

pub(in crate::runtime::dns) async fn write_doq_query_frame<W>(
    writer: &mut W,
    query: &[u8],
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    validate_doq_query_length(query)?;
    let frame = DnsFramedQuery::new(query, true)?;
    writer
        .write_all(frame.as_bytes())
        .await
        .context("write DoQ query")
}

pub(crate) async fn doq_exchange(connection: &quinn::Connection, query: &[u8]) -> Result<Vec<u8>> {
    validate_doq_query_length(query)?;

    let (mut send, mut receive) = connection
        .open_bi()
        .await
        .context("open DoQ query stream")?;
    write_doq_query_frame(&mut send, query).await?;
    send.finish().context("finish DoQ query stream")?;

    let response_length = receive
        .read_u16()
        .await
        .context("read DoQ response length")? as usize;
    if response_length < 12 {
        bail!("DoQ response is too short");
    }
    let mut response = vec![0; response_length];
    receive
        .read_exact(&mut response)
        .await
        .context("read DoQ response")?;
    let trailing = receive
        .read_to_end(1)
        .await
        .context("read DoQ response stream finish")?;
    if !trailing.is_empty() {
        bail!("DoQ response stream contains trailing bytes");
    }
    if response[0..2] != [0, 0] {
        bail!("DoQ response transaction ID must be zero");
    }
    // The common DNS validator compares transaction IDs. DoQ owns the zero
    // ID only on its wire, so restore the caller's ID after enforcing RFC 9250.
    response[0..2].copy_from_slice(&query[0..2]);
    Ok(response)
}

pub(crate) struct DotConn {
    tls: DotStream,
    last_used: Instant,
}

#[derive(Default)]
pub(crate) struct DotPool {
    connections: std::sync::Mutex<HashMap<DotKey, Vec<DotConn>>>,
}

impl DotPool {
    #[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
    pub(in crate::runtime::dns) fn clear(&self) {
        self.connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    pub(in crate::runtime::dns) fn take(&self, key: &DotKey) -> Option<DotStream> {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let list = pool.get_mut(key)?;
        while let Some(conn) = list.pop() {
            if conn.last_used.elapsed() < DNS_STREAM_IDLE_MAX {
                return Some(conn.tls);
            }
        }
        pool.remove(key);
        None
    }

    pub(in crate::runtime::dns) fn put(&self, key: DotKey, tls: DotStream) {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pool.retain(|_, list| {
            list.retain(|conn| conn.last_used.elapsed() < DNS_STREAM_IDLE_MAX);
            !list.is_empty()
        });
        let list = pool.entry(key).or_default();
        if list.len() < DNS_STREAM_POOL_MAX_PER_KEY {
            list.push(DotConn {
                tls,
                last_used: Instant::now(),
            });
        }
    }
}

/// Pooled encrypted-DNS connections dialed through the outbound policy.
/// Without this every cache miss would pay proxy dial + TLS + HTTP
/// handshake costs again.
pub(crate) enum OutboundDnsConn {
    Tcp(AnyStream),
    Dot(AnyStream),
    Doh(DohSender),
}

pub(crate) struct PooledOutboundDnsConn {
    conn: OutboundDnsConn,
    last_used: Instant,
    /// Outbound policy the connection was dialed through, plus that
    /// policy's generation at dial time. Entries whose policy or group
    /// state has since changed are discarded on take.
    policy: String,
    generation: u64,
}

pub(in crate::runtime::dns) enum BorrowedDohSender {
    Shared(DohSender),
    Exclusive(DohSender),
}

pub(in crate::runtime::dns) async fn exchange_borrowed_doh(
    pool: &OutboundDnsConnPool,
    borrowed: BorrowedDohSender,
    url: &reqwest::Url,
    query: &[u8],
    key: &str,
    policy: &str,
    generation: u64,
) -> Option<Result<Vec<u8>>> {
    match borrowed {
        BorrowedDohSender::Shared(sender) => {
            let attempt = async {
                let request = build_doh_request(url, DohHttpProtocol::Http2, query)?;
                send_doh_request(sender, request).await
            };
            match tokio::time::timeout(DNS_STREAM_REUSE_ATTEMPT_TIMEOUT, attempt).await {
                Ok(Ok((_sender, response))) => Some(parse_doh_body(response).await),
                Ok(Err(error)) => {
                    pool.discard_doh(key, policy, generation);
                    debug!(%error, "shared DoH HTTP/2 request failed; redialing");
                    None
                }
                Err(_) => {
                    pool.discard_doh(key, policy, generation);
                    debug!("shared DoH HTTP/2 request stalled; redialing");
                    None
                }
            }
        }
        BorrowedDohSender::Exclusive(sender) => {
            let attempt = async {
                let request = build_doh_request(url, sender.protocol(), query)?;
                send_doh_request(sender, request).await
            };
            match tokio::time::timeout(DNS_STREAM_REUSE_ATTEMPT_TIMEOUT, attempt).await {
                Ok(Ok((sender, response))) => {
                    let parsed = parse_doh_body(response).await;
                    if parsed.is_ok() && !sender.is_closed() {
                        pool.put(
                            key.to_string(),
                            OutboundDnsConn::Doh(sender),
                            policy.to_string(),
                            generation,
                        );
                    }
                    Some(parsed)
                }
                Ok(Err(error)) => {
                    debug!(%error, "pooled DoH outbound request failed; redialing");
                    None
                }
                Err(_) => {
                    debug!("pooled DoH outbound request stalled; redialing");
                    None
                }
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct OutboundDnsConnPool {
    connections: std::sync::Mutex<HashMap<String, Vec<PooledOutboundDnsConn>>>,
    doh_dial_locks: std::sync::Mutex<HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>>,
}

impl OutboundDnsConnPool {
    pub(in crate::runtime::dns) fn doh_dial_lock(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .doh_dial_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(key).and_then(std::sync::Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(key.to_string(), Arc::downgrade(&lock));
        lock
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
    pub(in crate::runtime::dns) fn clear(&self) {
        self.connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    pub(in crate::runtime::dns) fn take(
        &self,
        key: &str,
        policy: &str,
        generation: u64,
    ) -> Option<OutboundDnsConn> {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let list = pool.get_mut(key)?;
        while let Some(entry) = list.pop() {
            let current = entry.policy == policy && entry.generation == generation;
            if entry.last_used.elapsed() < DNS_STREAM_IDLE_MAX && current {
                return Some(entry.conn);
            }
            // Idle-expired, or dialed before a routing/group change.
        }
        pool.remove(key);
        None
    }

    pub(in crate::runtime::dns) fn share_doh(
        &self,
        key: &str,
        policy: &str,
        generation: u64,
    ) -> Option<DohSender> {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (shared, empty) = {
            let list = pool.get_mut(key)?;
            list.retain(|entry| {
                entry.last_used.elapsed() < DNS_STREAM_IDLE_MAX
                    && entry.policy == policy
                    && entry.generation == generation
                    && !matches!(&entry.conn, OutboundDnsConn::Doh(sender) if sender.is_closed())
            });
            let shared = list.iter_mut().rev().find_map(|entry| match &entry.conn {
                OutboundDnsConn::Doh(sender) if !sender.is_closed() => {
                    let shared = sender.shared_clone()?;
                    entry.last_used = Instant::now();
                    Some(shared)
                }
                _ => None,
            });
            (shared, list.is_empty())
        };
        if empty {
            pool.remove(key);
        }
        shared
    }

    pub(in crate::runtime::dns) fn borrow_doh(
        &self,
        key: &str,
        policy: &str,
        generation: u64,
    ) -> Option<BorrowedDohSender> {
        if let Some(sender) = self.share_doh(key, policy, generation) {
            return Some(BorrowedDohSender::Shared(sender));
        }
        while let Some(conn) = self.take(key, policy, generation) {
            if let OutboundDnsConn::Doh(sender) = conn
                && !sender.is_closed()
            {
                return Some(BorrowedDohSender::Exclusive(sender));
            }
        }
        None
    }

    pub(in crate::runtime::dns) fn discard_doh(&self, key: &str, policy: &str, generation: u64) {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let empty = if let Some(list) = pool.get_mut(key) {
            list.retain(|entry| {
                !matches!(entry.conn, OutboundDnsConn::Doh(_))
                    || entry.policy != policy
                    || entry.generation != generation
            });
            list.is_empty()
        } else {
            false
        };
        if empty {
            pool.remove(key);
        }
    }

    pub(in crate::runtime::dns) fn put(
        &self,
        key: String,
        conn: OutboundDnsConn,
        policy: String,
        generation: u64,
    ) {
        let mut pool = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pool.retain(|_, list| {
            list.retain(|entry| entry.last_used.elapsed() < DNS_STREAM_IDLE_MAX);
            !list.is_empty()
        });
        let list = pool.entry(key).or_default();
        if list.len() < DNS_STREAM_POOL_MAX_PER_KEY {
            list.push(PooledOutboundDnsConn {
                conn,
                last_used: Instant::now(),
                policy,
                generation,
            });
        }
    }
}

#[cfg(test)]
mod outbound_doh_pool_tests {
    use super::{DohSender, OutboundDnsConn, OutboundDnsConnPool};
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::{Response, service::service_fn};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use std::convert::Infallible;

    #[tokio::test]
    async fn h2_sender_stays_in_pool_while_queries_share_clones() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let service = service_fn(|_| async {
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_io), service)
                .await;
        });
        let (sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io))
                .await
                .expect("HTTP/2 handshake succeeds");
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let pool = OutboundDnsConnPool::default();
        pool.put(
            "doh:test".to_string(),
            OutboundDnsConn::Doh(DohSender::Http2(sender)),
            "Proxy".to_string(),
            7,
        );

        assert!(pool.share_doh("doh:test", "Proxy", 7).is_some());
        assert!(pool.share_doh("doh:test", "Proxy", 7).is_some());
        assert_eq!(
            pool.connections
                .lock()
                .expect("pool lock")
                .get("doh:test")
                .map(Vec::len),
            Some(1)
        );

        drop(pool);
        driver.abort();
        server.abort();
    }

    #[tokio::test]
    async fn same_endpoint_connection_setup_is_single_flight() {
        let pool = OutboundDnsConnPool::default();
        let first = pool.doh_dial_lock("doh:test");
        let second = pool.doh_dial_lock("doh:test");
        assert!(std::sync::Arc::ptr_eq(&first, &second));
        let guard = first.lock().await;
        let waiter = tokio::spawn(second.lock_owned());

        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        drop(guard);
        tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
            .await
            .expect("setup waiter must be released")
            .expect("setup waiter task succeeds");
    }
}

#[cfg(test)]
mod doh_http_client_tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn doh_client_ignores_proxy_variables() {
        // Nothing listens here, so a request routed through it fails.
        let proxy = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .map(|address| format!("http://{address}"))
            .unwrap();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command.args([
            "--exact",
            "runtime::dns::transports::doh_http_client_tests::direct_request_fixture",
            "--ignored",
        ]);
        for variable in ["NO_PROXY", "no_proxy"] {
            command.env_remove(variable);
        }
        for variable in [
            "ALL_PROXY",
            "all_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
        ] {
            command.env(variable, &proxy);
        }
        let output = command.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[tokio::test]
    #[ignore = "subprocess fixture invoked with proxy variables set"]
    async fn direct_request_fixture() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/dns-query", server.local_addr().unwrap());
        let reply = tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let response = super::dns_http_client(false)
            .post(url)
            .body(vec![0u8; 12])
            .send()
            .await
            .unwrap();
        assert!(response.status().is_success());
        reply.await.unwrap();
    }
}

pub(crate) async fn dot_connect(
    host: &str,
    port: u16,
    sni: &str,
    skip_cert: bool,
    options: DialOptions,
    resolved_addresses: ResolvedAddresses,
) -> Result<(SocketAddr, DotStream)> {
    use rustls_pki_types::ServerName;
    use tokio_rustls::TlsConnector;

    let tcp = tcp_connect_with_addresses(host, port, options, resolved_addresses)
        .await
        .with_context(|| format!("DoT connect {host}:{port}"))?;
    let config = build_tls_client(skip_cert)?;
    let connector = TlsConnector::from(config);
    let name =
        ServerName::try_from(sni.to_string()).map_err(|e| anyhow::anyhow!("DoT SNI: {e}"))?;
    let tls = connector
        .connect(name, tcp)
        .await
        .context("DoT handshake")?;
    let peer = tls
        .get_ref()
        .0
        .get_ref()
        .peer_addr()
        .context("read DoT peer address")?;
    Ok((peer, tls))
}

#[cfg(test)]
pub(crate) async fn query_dot(
    pool: &DotPool,
    addr: SocketAddr,
    sni: &str,
    query: &[u8],
    skip_cert: bool,
) -> Result<Vec<u8>> {
    query_dot_endpoint(
        pool,
        DotEndpoint {
            host: &addr.ip().to_string(),
            port: addr.port(),
            sni,
            skip_cert,
        },
        query,
        DialOptions {
            ipv6: addr.is_ipv6(),
            timeout: QUERY_TIMEOUT,
            ..DialOptions::default()
        },
        ResolvedAddresses::resolved([addr.ip()]),
    )
    .await
}

/// Identity of one DNS-over-TLS server: where to dial and how to verify it.
#[derive(Clone, Copy)]
pub(crate) struct DotEndpoint<'a> {
    pub(crate) host: &'a str,
    pub(crate) port: u16,
    pub(crate) sni: &'a str,
    pub(crate) skip_cert: bool,
}

pub(crate) async fn query_dot_endpoint(
    pool: &DotPool,
    endpoint: DotEndpoint<'_>,
    query: &[u8],
    options: DialOptions,
    resolved_addresses: ResolvedAddresses,
) -> Result<Vec<u8>> {
    let DotEndpoint {
        host,
        port,
        sni,
        skip_cert,
    } = endpoint;
    let result = tokio::time::timeout(QUERY_TIMEOUT, async {
        if let Some(addresses) = resolved_addresses.addresses() {
            for address in addresses {
                let key = (SocketAddr::new(*address, port), sni.to_string(), skip_cert);
                if let Some(mut tls) = pool.take(&key) {
                    match tokio::time::timeout(
                        DNS_STREAM_REUSE_ATTEMPT_TIMEOUT,
                        dns_tcp_exchange(&mut tls, query),
                    )
                    .await
                    {
                        Ok(Ok(resp)) => match validate_dns_tcp_response_envelope(query, &resp) {
                            Ok(()) => {
                                pool.put(key, tls);
                                return Ok(resp);
                            }
                            Err(error) => tracing::debug!(
                                address = %key.0,
                                %error,
                                "pooled DoT response failed envelope check; reconnecting"
                            ),
                        },
                        Ok(Err(error)) => {
                            tracing::debug!(address = %key.0, %error, "pooled DoT connection failed; reconnecting")
                        }
                        Err(_) => tracing::debug!(address = %key.0, "pooled DoT connection stalled; reconnecting"),
                    }
                }
            }
        }
        let (peer, mut tls) =
            dot_connect(host, port, sni, skip_cert, options, resolved_addresses).await?;
        let resp = dns_tcp_exchange(&mut tls, query).await?;
        validate_dns_tcp_response_envelope(query, &resp)?;
        let key = (peer, sni.to_string(), skip_cert);
        pool.put(key, tls);
        Ok(resp)
    })
    .await;
    match result {
        Ok(inner) => inner,
        Err(_) => bail!("DoT query to {host}:{port} timed out"),
    }
}

pub(crate) fn build_tls_client(skip_cert: bool) -> Result<Arc<rustls::ClientConfig>> {
    cached_tls_config(skip_cert, false)
}

/// DoH variant advertising h2/http1.1 over ALPN.
pub(crate) fn build_doh_tls_client(skip_cert: bool) -> Result<Arc<rustls::ClientConfig>> {
    cached_tls_config(skip_cert, true)
}

/// TLS client configs are expensive to build (root-store copy + provider
/// setup) and their inputs never change at runtime, so cache every variant.
pub(crate) fn cached_tls_config(skip_cert: bool, alpn: bool) -> Result<Arc<rustls::ClientConfig>> {
    static PLAIN_VERIFY: std::sync::OnceLock<Arc<rustls::ClientConfig>> =
        std::sync::OnceLock::new();
    static PLAIN_SKIP: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    static ALPN_VERIFY: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    static ALPN_SKIP: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    let slot = match (skip_cert, alpn) {
        (false, false) => &PLAIN_VERIFY,
        (true, false) => &PLAIN_SKIP,
        (false, true) => &ALPN_VERIFY,
        (true, true) => &ALPN_SKIP,
    };
    if let Some(config) = slot.get() {
        return Ok(Arc::clone(config));
    }
    let config = build_tls_config(skip_cert, alpn)?;
    Ok(Arc::clone(slot.get_or_init(|| config)))
}

pub(crate) fn build_tls_config(skip_cert: bool, alpn: bool) -> Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = if skip_cert {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerify))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    if alpn {
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
pub(crate) struct SkipVerify;

impl rustls::client::danger::ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _e: &rustls_pki_types::CertificateDer<'_>,
        _i: &[rustls_pki_types::CertificateDer<'_>],
        _s: &rustls_pki_types::ServerName<'_>,
        _o: &[u8],
        _n: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls_pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            c,
            d,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls_pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            c,
            d,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

use super::*;
