impl HijackServers {
    pub(crate) fn empty() -> Self {
        Self { aborts: Vec::new() }
    }

    /// Abort all hijack listeners (safe under Arc — uses AbortHandle).
    pub fn abort(&self) {
        for a in &self.aborts {
            a.abort();
        }
    }
}

impl Drop for HijackServers {
    fn drop(&mut self) {
        self.abort();
    }
}

/// Spawn paired UDP/TCP DNS listeners for `hijack-dns`.
pub fn spawn_hijack_servers(
    resolver: Arc<DnsResolver>,
    transparent_port: Option<u16>,
) -> HijackServers {
    let mut aborts = Vec::new();
    for bind in &resolver.cfg.hijack_binds {
        let bind = *bind;
        let transparent = transparent_port == Some(bind.port());
        let (udp, tcp, local) = match bind_hijack_pair(bind, transparent) {
            Ok(sockets) => sockets,
            Err(error) => {
                warn!(%bind, %error, "dns hijack listener exited");
                continue;
            }
        };
        info!(configured = %bind, %local, transparent, "dns hijack listening (UDP/TCP)");
        let resolver = Arc::clone(&resolver);
        let handle = tokio::spawn(async move {
            if let Err(error) = run_hijack_pair(udp, tcp, resolver, transparent).await {
                warn!(%bind, %error, "dns hijack listener exited");
            }
        });
        aborts.push(handle.abort_handle());
        // Detach join handle: lifetime owned by AbortHandle + runtime
        drop(handle);
    }
    HijackServers { aborts }
}

/// Exact host, then parent suffixes (`a.b.corp` → `b.corp` → `corp`).
pub(crate) fn domain_servers_for<'a>(
    map: &'a HashMap<String, Vec<SocketAddr>>,
    host: &str,
) -> Option<&'a Vec<SocketAddr>> {
    if let Some(s) = map.get(host) {
        return Some(s);
    }
    let mut rest = host;
    while let Some((_, suffix)) = rest.split_once('.') {
        if let Some(s) = map.get(suffix) {
            return Some(s);
        }
        rest = suffix;
    }
    None
}

pub(crate) fn bind_hijack_pair(
    bind: SocketAddr,
    transparent: bool,
) -> Result<(UdpSocket, TcpListener, SocketAddr)> {
    let udp = bind_hijack_udp(bind, transparent)?;
    let local = udp.local_addr()?;
    let tcp = bind_hijack_tcp(local, transparent)?;
    Ok((udp, tcp, local))
}

pub(crate) fn configure_hijack_transparency(
    socket: &Socket,
    bind: SocketAddr,
    transparent: bool,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    if transparent {
        if bind.is_ipv4() {
            socket.set_ip_transparent_v4(true).with_context(|| {
                format!("set IP_TRANSPARENT on UDP/TCP hijack-dns listener {bind}")
            })?;
        } else {
            socket.set_ip_transparent_v6(true).with_context(|| {
                format!("set IPV6_TRANSPARENT on UDP/TCP hijack-dns listener {bind}")
            })?;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (socket, bind, transparent);
    Ok(())
}

pub(crate) async fn run_hijack_pair(
    udp: UdpSocket,
    tcp: TcpListener,
    resolver: Arc<DnsResolver>,
    transparent: bool,
) -> Result<()> {
    let permits = Arc::new(Semaphore::new(MAX_HIJACK_INFLIGHT));
    tokio::try_join!(
        run_hijack_udp(
            udp,
            Arc::clone(&resolver),
            Arc::clone(&permits),
            transparent,
        ),
        run_hijack_tcp(tcp, resolver, permits),
    )?;
    Ok(())
}

pub(crate) fn bind_hijack_udp(bind: SocketAddr, transparent: bool) -> Result<UdpSocket> {
    let domain = if bind.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .with_context(|| format!("create reusable UDP hijack-dns socket for {bind}"))?;
    socket
        .set_reuse_address(true)
        .context("set SO_REUSEADDR on UDP hijack-dns socket")?;
    #[cfg(unix)]
    socket
        .set_reuse_port(true)
        .context("set SO_REUSEPORT on UDP hijack-dns socket")?;
    if bind.is_ipv6() {
        socket
            .set_only_v6(true)
            .context("set IPV6_V6ONLY on UDP hijack-dns socket")?;
    }
    configure_hijack_transparency(&socket, bind, transparent)?;
    #[cfg(target_os = "linux")]
    {
        let (level, original_destination, packet_info, family) = if bind.is_ipv4() {
            (
                libc::IPPROTO_IP,
                libc::IP_RECVORIGDSTADDR,
                libc::IP_PKTINFO,
                "IPv4",
            )
        } else {
            (
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVORIGDSTADDR,
                libc::IPV6_RECVPKTINFO,
                "IPv6",
            )
        };
        set_bool_socket_option(socket.as_raw_fd(), level, original_destination, true)
            .with_context(|| format!("enable original destination on {family} hijack-dns"))?;
        set_bool_socket_option(socket.as_raw_fd(), level, packet_info, true)
            .with_context(|| format!("enable packet info on {family} hijack-dns"))?;
    }
    socket
        .set_nonblocking(true)
        .context("set hijack-dns UDP socket nonblocking")?;
    socket
        .bind(&bind.into())
        .with_context(|| format!("bind reusable UDP hijack-dns {bind}"))?;
    let socket: std::net::UdpSocket = socket.into();
    let socket = UdpSocket::from_std(socket)
        .context("register reusable hijack-dns UDP socket with Tokio")?;
    #[cfg(target_os = "macos")]
    if let Err(error) = spike_transport::UdpInterfaceReceiver::new(&socket) {
        debug!(%error, "DNS listener ingress interface metadata unavailable");
    }
    Ok(socket)
}

pub(crate) fn bind_hijack_tcp(bind: SocketAddr, transparent: bool) -> Result<TcpListener> {
    let domain = if bind.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .with_context(|| format!("create reusable TCP hijack-dns socket for {bind}"))?;
    socket
        .set_reuse_address(true)
        .context("set SO_REUSEADDR on TCP hijack-dns socket")?;
    #[cfg(unix)]
    socket
        .set_reuse_port(true)
        .context("set SO_REUSEPORT on TCP hijack-dns socket")?;
    if bind.is_ipv6() {
        socket
            .set_only_v6(true)
            .context("set IPV6_V6ONLY on TCP hijack-dns socket")?;
    }
    configure_hijack_transparency(&socket, bind, transparent)?;
    socket
        .set_nonblocking(true)
        .context("set hijack-dns TCP socket nonblocking")?;
    socket
        .bind(&bind.into())
        .with_context(|| format!("bind reusable TCP hijack-dns {bind}"))?;
    socket
        .listen(1024)
        .context("listen on reusable TCP hijack-dns socket")?;
    let listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(listener).context("register reusable hijack-dns TCP socket with Tokio")
}

pub(crate) async fn run_hijack_udp(
    sock: UdpSocket,
    resolver: Arc<DnsResolver>,
    permits: Arc<Semaphore>,
    transparent: bool,
) -> Result<()> {
    #[cfg(target_os = "macos")]
    let _ = transparent;
    #[cfg(not(target_os = "macos"))]
    let listener_port = sock
        .local_addr()
        .context("read hijack-dns UDP listener address")?
        .port();
    #[cfg(not(target_os = "macos"))]
    let transparent_reply_pool = Arc::new(TproxyUdpReplyPool::default());
    let sock = Arc::new(sock);
    let traffic = resolver.udp_traffic_context();
    #[cfg(target_os = "macos")]
    let receiver = traffic.meter(&sock);
    #[cfg(target_os = "macos")]
    let send_lock = Arc::new(tokio::sync::Mutex::new(()));
    let mut buf = vec![0u8; MAX_DNS_MESSAGE_SIZE];
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        #[cfg(target_os = "macos")]
        let receive = recv_hijack_udp_metered(&receiver, &mut buf);
        #[cfg(not(target_os = "macos"))]
        let receive = recv_hijack_udp(&sock, &mut buf, listener_port, &traffic);
        tokio::select! {
            received = receive => {
                let (req, peer, _local_destination) = received?;
                let span = tracing::error_span!(
                    "data_plane",
                    connection = 0_u64,
                    host = "",
                    chain = "DNS",
                    rule = "DNS",
                    %peer
                );
                let Some(permit) = try_hijack_permit(&permits) else {
                    span.in_scope(|| debug!("drop hijack DNS query at concurrency limit"));
                    continue;
                };
                let resolver = Arc::clone(&resolver);
                let sock = Arc::clone(&sock);
                #[cfg(not(target_os = "macos"))]
                let transparent_reply_pool = Arc::clone(&transparent_reply_pool);
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                let traffic = traffic.clone();
                #[cfg(target_os = "macos")]
                let send_lock = Arc::clone(&send_lock);
                tasks.spawn(
                    async move {
                        let _permit = permit;
                        match answer_udp_query_for_client(
                            &resolver,
                            &req,
                            MAX_UDP_DNS_PAYLOAD,
                            peer,
                        )
                            .await
                        {
                            Ok(Some(resp)) => {
                                #[cfg(target_os = "macos")]
                                let sent = async {
                                    // Serialize the syscall and its route observation;
                                    // this listener replies to peers on different interfaces.
                                    let _send = send_lock.lock().await;
                                    let bytes = sock.send_to(&resp, peer).await?;
                                    traffic.sent(&sock, Some(peer), bytes);
                                    Ok::<(), std::io::Error>(())
                                }.await;
                                #[cfg(not(target_os = "macos"))]
                                let sent = send_hijack_udp_response(
                                    &sock,
                                    listener_port,
                                    &transparent_reply_pool,
                                    _local_destination,
                                    peer,
                                    &resp,
                                    transparent,
                                )
                                .await;
                                // A transparent reply source is not local, so the kernel
                                // cannot route the sending socket's keys. Each reply is
                                // counted on the interface its query arrived on, which
                                // holds unless routing is asymmetric.
                                #[cfg(target_os = "linux")]
                                if sent.is_ok()
                                    && let Some(destination) = _local_destination
                                {
                                    traffic.sent_on_index(destination.interface, resp.len());
                                }
                                if let Err(error) = sent {
                                    debug!(%error, "send hijack DNS UDP response failed");
                                }
                            }
                            Ok(None) => {}
                            Err(e) => debug!(error = %e, "hijack dns answer failed"),
                        }
                    }
                    .instrument(span),
                );
            }
            completed = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = completed {
                    debug!(%error, "hijack DNS UDP task failed");
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct HijackUdpDestination {
    original: SocketAddr,
    local: SocketAddr,
    /// Arrival interface index; the reply is counted on it as well.
    interface: u32,
}

#[cfg(not(target_os = "linux"))]
pub(crate) type HijackUdpDestination = ();

#[cfg(target_os = "macos")]
async fn recv_hijack_udp_metered(
    socket: &spike_transport::MeteredUdpSocket<'_>,
    scratch: &mut [u8],
) -> Result<(Vec<u8>, SocketAddr, Option<HijackUdpDestination>)> {
    let (length, peer) = socket.recv_from(scratch).await?;
    Ok((scratch[..length].to_vec(), peer, None))
}

#[cfg(not(target_os = "macos"))]
pub(crate) async fn recv_hijack_udp(
    socket: &UdpSocket,
    scratch: &mut [u8],
    listener_port: u16,
    traffic: &spike_transport::UdpTrafficContext,
) -> Result<(Vec<u8>, SocketAddr, Option<HijackUdpDestination>)> {
    #[cfg(target_os = "linux")]
    {
        let datagram = recv_tproxy_udp(socket, scratch, listener_port).await?;
        traffic.received_on_index(datagram.ingress_interface, datagram.payload.len());
        Ok((
            datagram.payload,
            datagram.source,
            Some(HijackUdpDestination {
                original: datagram.destination,
                local: datagram
                    .local_destination
                    .context("hijack DNS UDP datagram omitted local-destination metadata")?,
                interface: datagram.ingress_interface,
            }),
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (listener_port, traffic);
        let (length, peer) = socket.recv_from(scratch).await?;
        Ok((scratch[..length].to_vec(), peer, None))
    }
}

#[cfg(not(target_os = "macos"))]
pub(crate) async fn send_hijack_udp_response(
    socket: &UdpSocket,
    listener_port: u16,
    transparent_reply_pool: &TproxyUdpReplyPool,
    destination: Option<HijackUdpDestination>,
    peer: SocketAddr,
    response: &[u8],
    transparent: bool,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let destination = destination.context("hijack DNS UDP response omitted its destination")?;
        if transparent {
            if destination.original.port() == listener_port {
                return send_udp_reply_from(
                    socket,
                    listener_port,
                    destination.original,
                    peer,
                    response,
                )
                .await;
            }
            return transparent_reply_pool
                .send(destination.original, peer, response)
                .await;
        }
        return send_udp_reply_from(socket, listener_port, destination.local, peer, response).await;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            listener_port,
            transparent_reply_pool,
            destination,
            transparent,
        );
        socket.send_to(response, peer).await?;
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod hijack_udp_reply_tests {
    use super::*;

    #[tokio::test]
    async fn transparent_redirect_reply_reuses_listener_socket() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listener_port = socket.local_addr().unwrap().port();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let destination = HijackUdpDestination {
            original: SocketAddr::from(([127, 0, 0, 1], listener_port)),
            local: SocketAddr::from(([127, 0, 0, 1], listener_port)),
            interface: 0,
        };

        send_hijack_udp_response(
            &socket,
            listener_port,
            &TproxyUdpReplyPool::default(),
            Some(destination),
            peer_addr,
            b"reply",
            true,
        )
        .await
        .unwrap();

        let mut response = [0u8; 16];
        let (length, source) = peer.recv_from(&mut response).await.unwrap();
        assert_eq!(&response[..length], b"reply");
        assert_eq!(source.port(), listener_port);
    }
}

pub(crate) async fn run_hijack_tcp(
    listener: TcpListener,
    resolver: Arc<DnsResolver>,
    permits: Arc<Semaphore>,
) -> Result<()> {
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = accepted?;
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                let stream = resolver.meter_accepted_tcp(stream);
                let span = tracing::error_span!(
                    "data_plane",
                    connection = 0_u64,
                    host = "",
                    chain = "DNS",
                    rule = "DNS",
                    %peer
                );
                let Some(permit) = try_hijack_permit(&permits) else {
                    span.in_scope(|| debug!("drop hijack DNS TCP connection at concurrency limit"));
                    drop(stream);
                    continue;
                };
                let resolver = Arc::clone(&resolver);
                tasks.spawn(
                    async move {
                        let _permit = permit;
                        if let Err(error) =
                            serve_hijack_tcp_stream_for_client(stream, &resolver, peer).await
                        {
                            debug!(%error, "hijack DNS TCP connection failed");
                        }
                    }
                    .instrument(span),
                );
            }
            completed = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = completed {
                    debug!(%error, "hijack DNS TCP task failed");
                }
            }
        }
    }
}

pub(crate) fn try_hijack_permit(permits: &Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
    Arc::clone(permits).try_acquire_owned().ok()
}

#[cfg(test)]
pub(crate) async fn serve_hijack_tcp_stream<S>(mut stream: S, resolver: &DnsResolver) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    serve_hijack_tcp_stream_inner(&mut stream, resolver, None).await
}

pub(crate) async fn serve_hijack_tcp_stream_for_client<S>(
    mut stream: S,
    resolver: &DnsResolver,
    client: SocketAddr,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let family = match client.ip() {
        IpAddr::V4(_) => FakeIpFamily::Ipv4,
        IpAddr::V6(_) => FakeIpFamily::Ipv6,
    };
    serve_hijack_tcp_stream_inner(&mut stream, resolver, Some((family, client))).await
}

pub(crate) async fn serve_hijack_tcp_stream_inner<S>(
    stream: &mut S,
    resolver: &DnsResolver,
    client: Option<(FakeIpFamily, SocketAddr)>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let Some(request) = read_dns_tcp_frame(stream).await? else {
            stream.shutdown().await?;
            return Ok(());
        };
        let Some(response) = answer_query_for_client(
            resolver,
            &request,
            client.map(|(family, _)| family),
            client.map(|(_, address)| address),
        )
        .await?
        else {
            continue;
        };
        let length =
            u16::try_from(response.len()).context("DNS TCP response exceeds 65535 bytes")?;
        tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, async {
            stream.write_all(&length.to_be_bytes()).await?;
            stream.write_all(&response).await?;
            stream.flush().await
        })
        .await
        .context("DNS TCP response write timed out")??;
    }
}

pub(crate) async fn read_dns_tcp_frame<S>(stream: &mut S) -> Result<Option<Vec<u8>>>
where
    S: AsyncRead + Unpin,
{
    let mut length = [0u8; 2];
    let first = tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, stream.read(&mut length[..1]))
        .await
        .context("DNS TCP connection idle timeout")??;
    if first == 0 {
        return Ok(None);
    }
    tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, stream.read_exact(&mut length[1..]))
        .await
        .context("DNS TCP length prefix timed out")??;
    let length = usize::from(u16::from_be_bytes(length));
    if length == 0 {
        bail!("DNS TCP query has an empty frame");
    }
    let mut request = vec![0u8; length];
    tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, stream.read_exact(&mut request))
        .await
        .context("DNS TCP query body timed out")??;
    Ok(Some(request))
}

#[cfg(test)]
pub(crate) async fn answer_udp_query(
    resolver: &DnsResolver,
    request: &[u8],
    transport_limit: usize,
) -> Result<Option<Vec<u8>>> {
    answer_udp_query_inner(resolver, request, transport_limit, None).await
}

pub(crate) async fn answer_udp_query_for_client(
    resolver: &DnsResolver,
    request: &[u8],
    transport_limit: usize,
    client: SocketAddr,
) -> Result<Option<Vec<u8>>> {
    let family = match client.ip() {
        IpAddr::V4(_) => FakeIpFamily::Ipv4,
        IpAddr::V6(_) => FakeIpFamily::Ipv6,
    };
    answer_udp_query_inner(resolver, request, transport_limit, Some((family, client))).await
}

pub(crate) async fn answer_udp_query_inner(
    resolver: &DnsResolver,
    request: &[u8],
    transport_limit: usize,
    client: Option<(FakeIpFamily, SocketAddr)>,
) -> Result<Option<Vec<u8>>> {
    let Some(response) = answer_query_for_client(
        resolver,
        request,
        client.map(|(family, _)| family),
        client.map(|(_, address)| address),
    )
    .await?
    else {
        return Ok(None);
    };
    let limit = dns_udp_payload_limit(request)?.min(transport_limit);
    if response.len() <= limit {
        return Ok(Some(response));
    }
    truncate_dns_response(&response).map(Some)
}

#[cfg(test)]
pub(crate) async fn answer_query(resolver: &DnsResolver, req: &[u8]) -> Result<Option<Vec<u8>>> {
    answer_query_for_family(resolver, req, None).await
}

#[cfg(test)]
pub(crate) async fn answer_query_for_family(
    resolver: &DnsResolver,
    req: &[u8],
    client_family: Option<FakeIpFamily>,
) -> Result<Option<Vec<u8>>> {
    answer_query_for_client(resolver, req, client_family, None).await
}

pub(crate) async fn answer_query_for_client(
    resolver: &DnsResolver,
    req: &[u8],
    client_family: Option<FakeIpFamily>,
    client: Option<SocketAddr>,
) -> Result<Option<Vec<u8>>> {
    if req.len() < 12 {
        bail!("short query");
    }
    let flags = u16::from_be_bytes([req[2], req[3]]);
    if flags & 0x8000 != 0 || flags & 0x7800 != 0 {
        bail!("unsupported DNS query flags");
    }
    if u16::from_be_bytes([req[4], req[5]]) != 1 {
        bail!("DNS query must contain exactly one question");
    }
    let id = &req[0..2];
    // parse qname + qtype from question
    let question = parse_dns_question(req)?;
    if question.qclass != 1 {
        bail!("unsupported DNS question class {}", question.qclass);
    }
    if let Some(policy_name) = resolver.pre_matching_policy(&question.name, client) {
        let policy = crate::runtime::reject::RejectPolicy::from_name(&policy_name)
            .expect("validated pre-matching policy must belong to the REJECT family");
        match resolver.cfg.reject_tracker.decide(policy, &question.name) {
            crate::runtime::reject::RejectDecision::Drop => return Ok(None),
            crate::runtime::reject::RejectDecision::Respond(
                crate::runtime::reject::RejectPolicy::NoDrop,
            ) if question.qtype == 1 => {
                return Ok(Some(address_response(req, &question, [198, 18, 0, 244])?));
            }
            crate::runtime::reject::RejectDecision::Respond(_) => {
                return Ok(Some(negative_response(
                    req,
                    &question,
                    0,
                    SYNTHETIC_NEGATIVE_TTL,
                )?));
            }
        }
    }
    if normalize_name(&question.name) == "use-application-dns.net" {
        return Ok(Some(negative_response(
            req,
            &question,
            3,
            SYNTHETIC_NEGATIVE_TTL,
        )?));
    }
    if question.qtype == 65 && !resolver.cfg.allow_svcb {
        return Ok(Some(dns_error_response(req, &question, 4)?));
    }
    if !matches!(question.qtype, 1 | 28) {
        return match resolver.relay_message(req, &question.name).await {
            Ok(response) => Ok(Some(response)),
            Err(error) => {
                debug!(
                    host = %question.name,
                    qtype = question.qtype,
                    %error,
                    "non-address DNS relay failed; returning SERVFAIL"
                );
                Ok(Some(dns_error_response(req, &question, 2)?))
            }
        };
    }
    let resolution = resolver
        .resolve_for_client_family(&question.name, question.qtype, client_family)
        .await;
    if resolution.upstream_failed && resolution.ips.is_empty() {
        return Ok(Some(dns_error_response(req, &question, 2)?));
    }
    if !resolution.fake
        && let Some(client) = client
    {
        resolver
            .remember_real_answers(client.ip(), &question.name, &resolution.ips)
            .await;
    }

    // Build response: copy question, add answers
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(id);
    // flags: response, recursion available
    let response_flags = 0x8000u16 | (flags & 0x0110) | 0x0080; // QR + client RD/CD + RA
    out.extend_from_slice(&response_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    let answer_count = u16::try_from(resolution.ips.len()).context("too many DNS answers")?;
    out.extend_from_slice(&answer_count.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    // question
    out.extend_from_slice(&req[12..question.end]);
    // answers
    let answer_ttl = if resolution.fake {
        30_u32
    } else {
        resolution
            .expires_at
            .map(|expires| expires.saturating_duration_since(Instant::now()))
            .unwrap_or(DEFAULT_CLIENT_TTL)
            .as_secs()
            .min(u64::from(u32::MAX)) as u32
    };
    if resolution.ips.is_empty() {
        append_negative_soa(&mut out, answer_ttl.min(MAX_NEGATIVE_TTL));
    }
    for ip in resolution.ips {
        // name pointer to offset 12
        out.extend_from_slice(&[0xc0, 0x0c]);
        match ip {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&1u16.to_be_bytes()); // A
                out.extend_from_slice(&1u16.to_be_bytes()); // IN
                out.extend_from_slice(&answer_ttl.to_be_bytes());
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&28u16.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&answer_ttl.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    if out.len() > MAX_DNS_MESSAGE_SIZE {
        bail!("DNS response exceeds 65535 bytes");
    }
    Ok(Some(out))
}

pub(crate) fn address_response(
    request: &[u8],
    question: &DnsQuestion,
    address: [u8; 4],
) -> Result<Vec<u8>> {
    let mut response = dns_error_response(request, question, 0)?;
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[
        0xc0, 0x0c, // question-name pointer
        0x00, 0x01, // A
        0x00, 0x01, // IN
        0x00, 0x00, 0x00, 0x3c, // 60s TTL
        0x00, 0x04,
    ]);
    response.extend_from_slice(&address);
    Ok(response)
}

/// Negative-cache lifetime for answers synthesized without an upstream.
const SYNTHETIC_NEGATIVE_TTL: u32 = 60;
/// Upper bound for the negative-cache lifetime of an empty upstream answer.
const MAX_NEGATIVE_TTL: u32 = 300;

/// NODATA or NXDOMAIN with a synthetic SOA in the authority section, so
/// stub resolvers can negative-cache it (RFC 2308).
fn negative_response(req: &[u8], question: &DnsQuestion, rcode: u16, ttl: u32) -> Result<Vec<u8>> {
    let mut response = dns_error_response(req, question, rcode)?;
    append_negative_soa(&mut response, ttl);
    Ok(response)
}

/// Append one SOA record owned by the question name and bump NSCOUNT. The
/// caller must not have written authority or additional records yet.
fn append_negative_soa(response: &mut Vec<u8>, ttl: u32) {
    let authority = u16::from_be_bytes([response[8], response[9]]).saturating_add(1);
    response[8..10].copy_from_slice(&authority.to_be_bytes());
    response.extend_from_slice(&[0xc0, 0x0c]); // owner: question name
    response.extend_from_slice(&6u16.to_be_bytes()); // SOA
    response.extend_from_slice(&1u16.to_be_bytes()); // IN
    response.extend_from_slice(&ttl.to_be_bytes());
    response.extend_from_slice(&24u16.to_be_bytes()); // RDLENGTH: two pointers + five u32
    response.extend_from_slice(&[0xc0, 0x0c]); // MNAME
    response.extend_from_slice(&[0xc0, 0x0c]); // RNAME
    for value in [1u32, 3600, 600, 86_400, ttl] {
        // serial, refresh, retry, expire, minimum
        response.extend_from_slice(&value.to_be_bytes());
    }
}

pub(crate) fn dns_error_response(
    req: &[u8],
    question: &DnsQuestion,
    rcode: u16,
) -> Result<Vec<u8>> {
    if rcode > 0x0f {
        bail!("DNS response rcode is out of range");
    }
    let query_flags = u16::from_be_bytes([req[2], req[3]]);
    let response_flags = 0x8000u16 | (query_flags & 0x7910) | 0x0080 | rcode;
    let mut response = Vec::with_capacity(question.end);
    response.extend_from_slice(&req[0..2]);
    response.extend_from_slice(&response_flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[0; 6]);
    response.extend_from_slice(&req[12..question.end]);
    Ok(response)
}

pub(crate) fn dns_udp_payload_limit(message: &[u8]) -> Result<usize> {
    if message.len() < 12 {
        bail!("short query");
    }
    let question_count = usize::from(u16::from_be_bytes([message[4], message[5]]));
    let answer_count = usize::from(u16::from_be_bytes([message[6], message[7]]));
    let authority_count = usize::from(u16::from_be_bytes([message[8], message[9]]));
    let additional_count = usize::from(u16::from_be_bytes([message[10], message[11]]));
    let mut offset = 12;
    for _ in 0..question_count {
        offset = skip_name(message, offset)?;
        if offset + 4 > message.len() {
            bail!("truncated DNS question");
        }
        offset += 4;
    }
    for _ in 0..answer_count.saturating_add(authority_count) {
        offset = skip_dns_record(message, offset)?.0;
    }

    let mut limit = 512usize;
    for _ in 0..additional_count {
        let (next, record_type, class) = skip_dns_record(message, offset)?;
        if record_type == 41 {
            limit = usize::from(class).clamp(512, MAX_UDP_DNS_PAYLOAD);
        }
        offset = next;
    }
    Ok(limit)
}

pub(crate) fn skip_dns_record(message: &[u8], offset: usize) -> Result<(usize, u16, u16)> {
    let header = skip_name(message, offset)?;
    if header + 10 > message.len() {
        bail!("truncated DNS resource record");
    }
    let record_type = u16::from_be_bytes([message[header], message[header + 1]]);
    let class = u16::from_be_bytes([message[header + 2], message[header + 3]]);
    let data_length = usize::from(u16::from_be_bytes([
        message[header + 8],
        message[header + 9],
    ]));
    let next = header
        .checked_add(10)
        .and_then(|offset| offset.checked_add(data_length))
        .context("DNS resource record length overflow")?;
    if next > message.len() {
        bail!("truncated DNS resource record data");
    }
    Ok((next, record_type, class))
}

pub(crate) fn truncate_dns_response(response: &[u8]) -> Result<Vec<u8>> {
    let question = parse_dns_question(response)?;
    let mut truncated = response[..question.end].to_vec();
    let flags = u16::from_be_bytes([truncated[2], truncated[3]]) | 0x0200;
    truncated[2..4].copy_from_slice(&flags.to_be_bytes());
    truncated[6..12].fill(0);
    Ok(truncated)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DnsQuestion {
    pub(crate) name: String,
    pub(crate) qtype: u16,
    pub(crate) qclass: u16,
    pub(crate) end: usize,
}

pub(crate) fn parse_dns_question(msg: &[u8]) -> Result<DnsQuestion> {
    if msg.len() < 12 {
        bail!("DNS message is too short");
    }
    let (name, end_of_name) = parse_dns_name(msg, 12)?;
    if end_of_name + 4 > msg.len() {
        bail!("DNS question is truncated");
    }
    Ok(DnsQuestion {
        name,
        qtype: u16::from_be_bytes([msg[end_of_name], msg[end_of_name + 1]]),
        qclass: u16::from_be_bytes([msg[end_of_name + 2], msg[end_of_name + 3]]),
        end: end_of_name + 4,
    })
}

pub(crate) fn parse_dns_name(msg: &[u8], start: usize) -> Result<(String, usize)> {
    let (labels, end) = parse_dns_labels(msg, start)?;
    Ok((labels.join("."), end))
}

pub(crate) fn parse_dns_labels(msg: &[u8], start: usize) -> Result<(Vec<String>, usize)> {
    let mut offset = start;
    let mut next = None;
    let mut labels = Vec::new();
    let mut jumps = 0usize;
    let mut expanded_len = 0usize;
    let mut visited = std::collections::HashSet::new();

    loop {
        if offset >= msg.len() {
            bail!("DNS name exceeds message");
        }
        let length = msg[offset];
        if length == 0 {
            let end = next.unwrap_or(offset + 1);
            return Ok((labels, end));
        }
        if length & 0xc0 == 0xc0 {
            if offset + 1 >= msg.len() {
                bail!("truncated DNS name pointer");
            }
            let pointer = (((length & 0x3f) as usize) << 8) | msg[offset + 1] as usize;
            if !visited.insert(pointer) {
                bail!("cyclic DNS name pointer");
            }
            next.get_or_insert(offset + 2);
            offset = pointer;
            jumps += 1;
            if jumps > 64 {
                bail!("too many DNS name pointers");
            }
            continue;
        }
        if length & 0xc0 != 0 {
            bail!("reserved DNS label encoding");
        }
        let length = length as usize;
        offset += 1;
        if offset + length > msg.len() {
            bail!("DNS label exceeds message");
        }
        expanded_len = expanded_len.saturating_add(length + 1);
        if expanded_len > 255 {
            bail!("DNS name is too long");
        }
        let label =
            std::str::from_utf8(&msg[offset..offset + length]).context("DNS label is not UTF-8")?;
        labels.push(label.to_ascii_lowercase());
        offset += length;
    }
}

// --- shared wire helpers ---

pub(crate) fn normalize_name(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub(crate) fn is_absolute_simple_name(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    let normalized = normalize_name(trimmed);
    trimmed.ends_with('.')
        && !normalized.is_empty()
        && !normalized.contains('.')
        && normalized.parse::<IpAddr>().is_err()
}

pub(crate) fn uses_system_hostname_resolver(host: &str) -> bool {
    let normalized = normalize_name(host);
    if normalized.is_empty() || normalized.parse::<IpAddr>().is_ok() {
        return false;
    }
    normalized.ends_with(".local") || (!normalized.contains('.') && !is_absolute_simple_name(host))
}

pub(crate) fn unix_time_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

pub(crate) fn validate_query_name(name: &str) -> Result<String> {
    let name = normalize_name(name);
    if name.is_empty() {
        bail!("DNS query name must not be empty");
    }
    if name.parse::<IpAddr>().is_ok() {
        return Ok(name);
    }
    if name.len() > 253 {
        bail!("DNS query name is too long");
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("DNS query name contains an invalid label length");
        }
        if label.starts_with('-') || label.ends_with('-') {
            bail!("DNS query name contains an invalid label");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            bail!("DNS query name contains unsupported characters");
        }
    }
    Ok(name)
}

pub(crate) fn record_dns_step(
    steps: &mut Vec<ControlDnsStep>,
    enabled: bool,
    stage: &str,
    status: &str,
    started: Instant,
) {
    if !enabled {
        return;
    }
    steps.push(ControlDnsStep {
        stage: stage.into(),
        status: status.into(),
        latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    });
}

pub(crate) async fn lookup_etc_hosts(host: &str) -> Vec<IpAddr> {
    crate::runtime::etc_hosts::lookup(host).await
}

pub(crate) async fn query_udp(
    server: SocketAddr,
    name: &str,
    want_v6: bool,
    tfo_override: Option<bool>,
) -> Result<AddressAnswer> {
    let q = build_query(name, 1)?;
    if !want_v6 {
        return udp_exchange(server, &q, 1, tfo_override).await;
    }
    let q6 = build_query(name, 28)?;
    // Two serial RTTs per lookup add up; query both families concurrently.
    query_address_families(
        udp_exchange(server, &q, 1, tfo_override),
        udp_exchange(server, &q6, 28, tfo_override),
    )
    .await
}

/// Resolve one policy endpoint using the configured system DNS servers while
/// binding every query socket to the policy's selected interface.
///
/// This intentionally bypasses the shared resolver cache: answers obtained on
/// one interface must not be reused by a policy bound to another interface.
pub(crate) async fn resolve_system_on_interface(
    name: &str,
    want_v6: bool,
    binding: crate::runtime::outbound::InterfaceBinding,
    tfo_override: Option<bool>,
) -> Result<Vec<IpAddr>> {
    if let Some(context) = active_capture_dns() {
        return context
            .with_tfo_override(tfo_override)
            .system_addresses_on_interface(name, want_v6, binding)
            .await;
    }
    query_system_servers_on_interface(name, want_v6, binding, tfo_override)
        .await
        .map(|answer| answer.ips)
}

/// Interface-bound proxy endpoint answers, keyed by the interface.
#[cfg(not(test))]
static INTERFACE_ENDPOINTS: LazyLock<EndpointCache> = LazyLock::new(EndpointCache::default);

#[cfg(not(test))]
fn interface_endpoints() -> &'static EndpointCache {
    &INTERFACE_ENDPOINTS
}

// Unit tests run on separate threads and several of them flush resolvers,
// which clears this cache; a per-thread instance keeps tests from clearing
// or observing each other's answers.
#[cfg(test)]
fn interface_endpoints() -> &'static EndpointCache {
    thread_local! {
        static CACHE: &'static EndpointCache = Box::leak(Box::default());
    }
    CACHE.with(|cache| *cache)
}

/// Like [`resolve_system_on_interface`] for a connector dial: an answer is
/// reused by later dials on the same interface until its TTL expires.
pub(crate) async fn endpoint_addresses_on_interface(
    name: &str,
    want_v6: bool,
    binding: crate::runtime::outbound::InterfaceBinding,
    tfo_override: Option<bool>,
) -> Result<Vec<IpAddr>> {
    if let Some(context) = active_capture_dns() {
        return context
            .with_tfo_override(tfo_override)
            .endpoint_addresses(name, want_v6, Some(binding))
            .await;
    }
    let query = query_system_servers_on_interface(name, want_v6, binding, tfo_override);
    if let Some(context) = ConnectorDnsContext::current() {
        return context
            .interfaces
            .resolve(Some(binding), name, want_v6, query)
            .await;
    }
    interface_endpoints()
        .resolve(Some(binding), name, want_v6, query)
        .await
}

pub(super) fn clear_interface_endpoints() {
    interface_endpoints().clear();
}

async fn query_system_servers_on_interface(
    name: &str,
    want_v6: bool,
    binding: crate::runtime::outbound::InterfaceBinding,
    tfo_override: Option<bool>,
) -> Result<AddressAnswer> {
    let servers = system_dns_servers()?;
    let (answer, _) = race_first_nonempty(
        servers
            .into_iter()
            .map(|server| query_udp_on_interface(server, name, want_v6, binding, tfo_override)),
    )
    .await;
    answer.with_context(|| {
        format!(
            "DNS lookup for {name} on interface `{}` failed",
            binding.name()
        )
    })
}

pub(crate) async fn query_udp_on_interface(
    server: SocketAddr,
    name: &str,
    want_v6: bool,
    binding: crate::runtime::outbound::InterfaceBinding,
    tfo_override: Option<bool>,
) -> Result<AddressAnswer> {
    let query_v4 = build_query(name, 1)?;
    if !want_v6 {
        return udp_exchange_on_interface(server, &query_v4, 1, binding, tfo_override).await;
    }
    let query_v6 = build_query(name, 28)?;
    query_address_families(
        udp_exchange_on_interface(server, &query_v4, 1, binding, tfo_override),
        udp_exchange_on_interface(server, &query_v6, 28, binding, tfo_override),
    )
    .await
}

pub(crate) async fn udp_exchange_on_interface(
    server: SocketAddr,
    query: &[u8],
    qtype: u16,
    binding: crate::runtime::outbound::InterfaceBinding,
    tfo_override: Option<bool>,
) -> Result<AddressAnswer> {
    tokio::time::timeout(QUERY_TIMEOUT, async {
        let options = DialOptions::default()
            .with_interface(Some(binding))
            .with_tfo_override(tfo_override);
        let socket = crate::runtime::outbound::bind_udp_socket(
            server.is_ipv6(),
            options.for_peer(server.ip()),
        )?;
        socket.connect(server).await?;
        let traffic = spike_transport::UdpTrafficContext::capture();
        let socket = traffic.meter(&socket);
        let mut response = vec![0_u8; MAX_DNS_MESSAGE_SIZE];
        let length = udp_send_awaiting_reply(&socket, query, &mut response).await?;
        response.truncate(length);
        if validate_dns_response_message(query, &response, true)? {
            let stream = spike_transport::connect_candidates(
                &server.ip().to_string(),
                server.port(),
                vec![server],
                options,
            )
            .await?;
            let mut stream = spike_transport::TcpTrafficContext::capture().meter_connection(stream);
            stream.write_u16(query.len() as u16).await?;
            stream.write_all(query).await?;
            stream.flush().await?;
            let length = stream.read_u16().await? as usize;
            let mut response = vec![0_u8; length];
            stream.read_exact(&mut response).await?;
            validate_dns_response(query, &response)?;
            return parse_answers(&response, qtype);
        }
        parse_answers(&response, qtype)
    })
    .await
    .with_context(|| {
        format!(
            "DNS query to {server} on interface `{}` timed out",
            binding.name()
        )
    })?
}

pub(crate) async fn query_system_addresses(name: &str, want_v6: bool) -> Result<AddressAnswer> {
    let addresses = tokio::time::timeout(QUERY_TIMEOUT, tokio::net::lookup_host((name, 0)))
        .await
        .with_context(|| format!("system DNS lookup for {name} timed out"))?
        .with_context(|| format!("system DNS lookup for {name}"))?;
    let mut ips = Vec::new();
    for address in addresses {
        let ip = address.ip();
        if (want_v6 || ip.is_ipv4()) && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    Ok(AddressAnswer {
        ips,
        ttl: None,
        server: None,
    })
}

pub(crate) async fn system_resolver_message(query: &[u8]) -> Result<Vec<u8>> {
    let query = query.to_vec();
    tokio::time::timeout(
        QUERY_TIMEOUT,
        tokio::task::spawn_blocking(move || system_resolver_message_blocking(&query)),
    )
    .await
    .context("system resolver query timed out")?
    .context("system resolver task failed")?
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn system_resolver_message_blocking(query: &[u8]) -> Result<Vec<u8>> {
    use std::ffi::{CString, c_int};

    let question = parse_dns_question(query)?;
    let name = CString::new(question.name).context("DNS name contains a NUL byte")?;
    let mut response = vec![0_u8; MAX_DNS_MESSAGE_SIZE];
    // SAFETY: pointers remain valid for the duration of the synchronous call,
    // and the output buffer length is passed exactly as allocated.
    let length = unsafe {
        platform_res_query(
            name.as_ptr(),
            i32::from(question.qclass),
            i32::from(question.qtype),
            response.as_mut_ptr(),
            c_int::try_from(response.len()).expect("DNS message limit fits c_int"),
        )
    };
    if length < 0 {
        bail!("system resolver query failed");
    }
    response.truncate(usize::try_from(length).context("invalid system DNS response length")?);
    if response.len() < 2 {
        bail!("system DNS response is too short");
    }
    response[0..2].copy_from_slice(&query[0..2]);
    validate_dns_response_for_relay(query, &response, false)?;
    Ok(response)
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[link(name = "resolv")]
unsafe extern "C" {
    #[link_name = "res_query"]
    fn platform_res_query(
        name: *const std::ffi::c_char,
        class: std::ffi::c_int,
        record_type: std::ffi::c_int,
        answer: *mut std::ffi::c_uchar,
        answer_length: std::ffi::c_int,
    ) -> std::ffi::c_int;
}

#[cfg(all(target_os = "linux", target_env = "musl"))]
#[link(name = "resolv")]
unsafe extern "C" {
    #[link_name = "res_query"]
    fn platform_res_query(
        name: *const std::ffi::c_char,
        class: std::ffi::c_int,
        record_type: std::ffi::c_int,
        answer: *mut std::ffi::c_uchar,
        answer_length: std::ffi::c_int,
    ) -> std::ffi::c_int;
}

#[cfg(target_os = "macos")]
#[link(name = "resolv")]
unsafe extern "C" {
    #[link_name = "res_9_query"]
    fn platform_res_query(
        name: *const std::ffi::c_char,
        class: std::ffi::c_int,
        record_type: std::ffi::c_int,
        answer: *mut std::ffi::c_uchar,
        answer_length: std::ffi::c_int,
    ) -> std::ffi::c_int;
}

#[cfg(windows)]
pub(crate) fn system_resolver_message_blocking(query: &[u8]) -> Result<Vec<u8>> {
    let response = super::system_wire::query(query)?;
    validate_dns_response_for_relay(query, &response, false)?;
    Ok(response)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) fn system_resolver_message_blocking(_query: &[u8]) -> Result<Vec<u8>> {
    bail!("system resolver wire queries are unsupported on this platform")
}

pub(crate) fn udp_bind_address(server: SocketAddr) -> SocketAddr {
    if server.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    }
}

#[cfg(test)]
mod udp_bind_address_tests {
    use super::udp_bind_address;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn selects_unspecified_address_for_server_family() {
        assert_eq!(
            udp_bind_address(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        );
        assert_eq!(
            udp_bind_address(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53)),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        );
    }
}

/// Offsets from the first send at which an unanswered UDP query goes out
/// again. The caller's `QUERY_TIMEOUT` ends the exchange one second after the
/// last resend.
const UDP_RESEND_AT: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

/// Send `query` and wait for one datagram, repeating the send on the
/// [`UDP_RESEND_AT`] schedule while nothing has arrived. Every copy carries
/// the same ID, so whichever answer comes first is accepted.
pub(crate) async fn udp_send_awaiting_reply(
    socket: &spike_transport::MeteredUdpSocket<'_>,
    query: &[u8],
    response: &mut [u8],
) -> std::io::Result<usize> {
    socket.send(query).await?;
    let started = tokio::time::Instant::now();
    for offset in UDP_RESEND_AT {
        match tokio::time::timeout_at(started + offset, socket.recv(response)).await {
            Ok(received) => return received,
            Err(_) => {
                socket.send(query).await?;
            }
        }
    }
    socket.recv(response).await
}

pub(crate) async fn udp_exchange(
    server: SocketAddr,
    query: &[u8],
    qtype: u16,
    tfo_override: Option<bool>,
) -> Result<AddressAnswer> {
    tokio::time::timeout(QUERY_TIMEOUT, async {
        let sock = UdpSocket::bind(udp_bind_address(server)).await?;
        sock.connect(server).await?;
        let traffic = spike_transport::UdpTrafficContext::capture();
        let sock = traffic.meter(&sock);
        let mut buf = [0_u8; 1500];
        let length = udp_send_awaiting_reply(&sock, query, &mut buf).await?;
        let response = &buf[..length];
        if validate_dns_response_message(query, response, true)? {
            return tcp_exchange(server, query, qtype, tfo_override).await;
        }
        parse_answers(response, qtype)
    })
    .await
    .context("dns query timeout")?
}

pub(crate) async fn udp_exchange_message(
    server: SocketAddr,
    query: &[u8],
    tfo_override: Option<bool>,
) -> Result<Vec<u8>> {
    tokio::time::timeout(QUERY_TIMEOUT, async {
        let socket = UdpSocket::bind(udp_bind_address(server)).await?;
        socket.connect(server).await?;
        let traffic = spike_transport::UdpTrafficContext::capture();
        let socket = traffic.meter(&socket);
        let mut response = vec![0_u8; MAX_DNS_MESSAGE_SIZE];
        let length = udp_send_awaiting_reply(&socket, query, &mut response).await?;
        response.truncate(length);
        if validate_dns_response_for_relay(query, &response, true)? {
            return tcp_exchange_message(server, query, tfo_override).await;
        }
        Ok(response)
    })
    .await
    .with_context(|| format!("DNS query to {server} timed out"))?
}

pub(crate) fn append_dns_response_chunk(body: &mut Vec<u8>, chunk: &[u8]) -> Result<()> {
    let next_len = body
        .len()
        .checked_add(chunk.len())
        .context("dns-over-https response length overflow")?;
    if next_len > MAX_DNS_MESSAGE_SIZE {
        bail!("dns-over-https response exceeds wire message limit");
    }
    body.extend_from_slice(chunk);
    Ok(())
}

#[cfg(test)]
mod doh_body_limit_tests {
    use super::{MAX_DNS_MESSAGE_SIZE, append_dns_response_chunk};

    #[test]
    fn accepts_wire_limit_and_rejects_oversized_chunked_body() {
        let mut body = vec![0_u8; MAX_DNS_MESSAGE_SIZE - 1];
        append_dns_response_chunk(&mut body, &[1]).expect("wire-size response must be accepted");
        assert_eq!(body.len(), MAX_DNS_MESSAGE_SIZE);

        let error = append_dns_response_chunk(&mut body, &[2])
            .expect_err("oversized response must be rejected");
        assert!(error.to_string().contains("exceeds wire message limit"));
        assert_eq!(body.len(), MAX_DNS_MESSAGE_SIZE);
    }
}

pub(crate) async fn tcp_exchange(
    server: SocketAddr,
    query: &[u8],
    qtype: u16,
    tfo_override: Option<bool>,
) -> Result<AddressAnswer> {
    if query.len() > MAX_DNS_MESSAGE_SIZE {
        bail!("DNS query exceeds the TCP framing limit");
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
    stream.write_u16(query.len() as u16).await?;
    stream.write_all(query).await?;
    stream.flush().await?;

    let length = stream.read_u16().await? as usize;
    if length < 12 {
        bail!("DNS TCP response is too short");
    }
    let mut response = vec![0_u8; length];
    stream.read_exact(&mut response).await?;
    validate_dns_response(query, &response)?;
    parse_answers(&response, qtype)
}

pub(crate) async fn tcp_exchange_message(
    server: SocketAddr,
    query: &[u8],
    tfo_override: Option<bool>,
) -> Result<Vec<u8>> {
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
    validate_dns_response_for_relay(query, &response, false)?;
    Ok(response)
}

/// Races futures and returns the first non-empty success, dropping the rest.
/// The second value reports whether every candidate failed.
pub(crate) async fn race_first_nonempty<F>(
    futures: impl IntoIterator<Item = F>,
) -> (Option<AddressAnswer>, bool)
where
    F: std::future::Future<Output = Result<AddressAnswer>>,
{
    use futures_util::StreamExt;
    let mut running: futures_util::stream::FuturesUnordered<F> = futures.into_iter().collect();
    let mut failed = false;
    let mut responded = false;
    while let Some(result) = running.next().await {
        match result {
            Ok(found) if !found.ips.is_empty() => return (Some(found), failed),
            Ok(_) => responded = true,
            Err(_) => failed = true,
        }
    }
    (None, failed && !responded)
}

/// Returns the first structurally valid wire response. An upstream rcode is a
/// result, not a transport failure, so NXDOMAIN/SERVFAIL stop the race just as
/// NOERROR does.
pub(crate) async fn race_first_response<F>(futures: impl IntoIterator<Item = F>) -> Result<Vec<u8>>
where
    F: std::future::Future<Output = Result<Vec<u8>>>,
{
    use futures_util::StreamExt;
    let mut running: futures_util::stream::FuturesUnordered<F> = futures.into_iter().collect();
    let mut last_error = None;
    while let Some(result) = running.next().await {
        match result {
            Ok(response) => return Ok(response),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("DNS upstream list is empty")))
}

pub(crate) fn system_dns_servers() -> Result<Vec<SocketAddr>> {
    let contents = std::fs::read_to_string("/etc/resolv.conf")
        .context("read /etc/resolv.conf for raw DNS relay")?;
    let mut servers = Vec::new();
    for line in contents.lines() {
        let line = line.split(['#', ';']).next().unwrap_or_default().trim();
        let mut fields = line.split_whitespace();
        if !fields
            .next()
            .is_some_and(|field| field.eq_ignore_ascii_case("nameserver"))
        {
            continue;
        }
        let Some(raw_address) = fields.next() else {
            continue;
        };
        let address = raw_address
            .trim_start_matches('[')
            .trim_end_matches(']')
            .split('%')
            .next()
            .unwrap_or(raw_address);
        let Ok(address) = address.parse::<IpAddr>() else {
            continue;
        };
        let server = SocketAddr::new(address, 53);
        if !servers.contains(&server) {
            servers.push(server);
        }
    }
    if servers.is_empty() {
        bail!("/etc/resolv.conf contains no usable nameserver");
    }
    Ok(servers)
}

pub(crate) fn build_probe_query(name: &str) -> Result<Vec<u8>> {
    build_query(name, 1)
}

pub(crate) fn validate_probe_response(query: &[u8], response: &[u8]) -> Result<()> {
    validate_dns_response(query, response)
}

pub(crate) fn build_query(name: &str, qtype: u16) -> Result<Vec<u8>> {
    let id = rand::random::<u16>();
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        if label.len() > 63 {
            bail!("dns label too long");
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    Ok(out)
}

pub(crate) fn validate_dns_response(query: &[u8], response: &[u8]) -> Result<()> {
    validate_dns_response_message(query, response, false).map(|_| ())
}

pub(crate) fn validate_dns_response_for_relay(
    query: &[u8],
    response: &[u8],
    allow_truncated: bool,
) -> Result<bool> {
    let truncated = validate_dns_response_envelope(query, response, allow_truncated)?;
    if !truncated {
        validate_dns_message_structure(response)?;
    }
    Ok(truncated)
}

/// Validates the response identity and returns whether the TC bit is set.
/// Callers may allow TC only when they immediately retry the same query over
/// a reliable transport.
pub(crate) fn validate_dns_response_message(
    query: &[u8],
    response: &[u8],
    allow_truncated: bool,
) -> Result<bool> {
    let truncated = validate_dns_response_envelope(query, response, allow_truncated)?;
    let response_flags = u16::from_be_bytes([response[2], response[3]]);
    let rcode = response_flags & 0x000f;
    if rcode != 0 {
        bail!("DNS response error code {rcode}");
    }
    if !truncated {
        validate_dns_message_structure(response)?;
    }
    Ok(truncated)
}

pub(crate) fn validate_dns_response_envelope(
    query: &[u8],
    response: &[u8],
    allow_truncated: bool,
) -> Result<bool> {
    if query.len() < 12 || response.len() < 12 {
        bail!("DNS query or response is too short");
    }
    if query[0..2] != response[0..2] {
        bail!("DNS response transaction ID mismatch");
    }

    let query_flags = u16::from_be_bytes([query[2], query[3]]);
    let response_flags = u16::from_be_bytes([response[2], response[3]]);
    if query_flags & 0x8000 != 0 {
        bail!("DNS query has the response bit set");
    }
    if response_flags & 0x8000 == 0 {
        bail!("DNS response is missing the response bit");
    }
    if query_flags & 0x7800 != response_flags & 0x7800 {
        bail!("DNS response opcode mismatch");
    }
    let truncated = response_flags & 0x0200 != 0;
    if truncated && !allow_truncated {
        bail!("truncated DNS response is not supported");
    }

    let query_questions = u16::from_be_bytes([query[4], query[5]]);
    let response_questions = u16::from_be_bytes([response[4], response[5]]);
    if query_questions != 1 || response_questions != 1 {
        bail!("DNS message must contain exactly one question");
    }
    let query_question = parse_dns_question(query)?;
    let response_question = parse_dns_question(response)?;
    if parse_dns_labels(query, 12)?.0 != parse_dns_labels(response, 12)?.0
        || query_question.qtype != response_question.qtype
        || query_question.qclass != response_question.qclass
    {
        bail!("DNS response question mismatch");
    }
    Ok(truncated)
}

pub(crate) fn validate_dns_message_structure(message: &[u8]) -> Result<()> {
    if message.len() < 12 {
        bail!("DNS message is too short");
    }
    let question_count = usize::from(u16::from_be_bytes([message[4], message[5]]));
    let answer_count = usize::from(u16::from_be_bytes([message[6], message[7]]));
    let authority_count = usize::from(u16::from_be_bytes([message[8], message[9]]));
    let additional_count = usize::from(u16::from_be_bytes([message[10], message[11]]));
    let mut offset = 12;
    for _ in 0..question_count {
        offset = skip_name(message, offset)?;
        if offset + 4 > message.len() {
            bail!("truncated DNS question");
        }
        offset += 4;
    }
    let record_count = answer_count
        .checked_add(authority_count)
        .and_then(|count| count.checked_add(additional_count))
        .context("DNS resource record count overflow")?;
    for _ in 0..record_count {
        offset = skip_dns_record(message, offset)?.0;
    }
    if offset != message.len() {
        bail!("DNS message contains trailing bytes");
    }
    Ok(())
}

pub(crate) fn parse_answers(msg: &[u8], want_type: u16) -> Result<AddressAnswer> {
    answer::parse_addresses(msg, want_type)
}

pub(crate) async fn query_address_families<V4, V6>(v4: V4, v6: V6) -> Result<AddressAnswer>
where
    V4: std::future::Future<Output = Result<AddressAnswer>>,
    V6: std::future::Future<Output = Result<AddressAnswer>>,
{
    tokio::pin!(v4);
    tokio::pin!(v6);
    tokio::select! {
        v4_result = &mut v4 => {
            if v4_result.as_ref().is_ok_and(|answer| !answer.ips.is_empty()) {
                return match tokio::time::timeout(DNS_FAMILY_RESPONSE_GRACE, &mut v6).await {
                    Ok(v6_result) => merge_address_results(v4_result, v6_result),
                    Err(_) => {
                        debug!(family = "AAAA", "DNS family response grace elapsed; returning partial answer");
                        v4_result
                    }
                };
            }
            merge_address_results(v4_result, v6.await)
        }
        v6_result = &mut v6 => {
            if v6_result.as_ref().is_ok_and(|answer| !answer.ips.is_empty()) {
                return match tokio::time::timeout(DNS_FAMILY_RESPONSE_GRACE, &mut v4).await {
                    Ok(v4_result) => merge_address_results(v4_result, v6_result),
                    Err(_) => {
                        debug!(family = "A", "DNS family response grace elapsed; returning partial answer");
                        v6_result
                    }
                };
            }
            merge_address_results(v4.await, v6_result)
        }
    }
}

pub(crate) fn merge_address_results(
    v4: Result<AddressAnswer>,
    v6: Result<AddressAnswer>,
) -> Result<AddressAnswer> {
    match (v4, v6) {
        (Ok(v4), Ok(v6)) => Ok(merge_address_answers(v4, v6)),
        (Ok(v4), Err(_)) if !v4.ips.is_empty() => Ok(v4),
        (Err(_), Ok(v6)) if !v6.ips.is_empty() => Ok(v6),
        (Ok(_), Err(error)) | (Err(error), Ok(_)) => Err(error),
        (Err(v4_error), Err(v6_error)) => {
            Err(v6_error.context(format!("A query also failed: {v4_error:#}")))
        }
    }
}

pub(crate) fn merge_address_answers(
    mut first: AddressAnswer,
    second: AddressAnswer,
) -> AddressAnswer {
    first.ips.extend(second.ips);
    first.ttl = match (first.ttl, second.ttl) {
        (Some(first), Some(second)) => Some(first.min(second)),
        (Some(ttl), None) | (None, Some(ttl)) => Some(ttl),
        (None, None) => None,
    };
    first
}

pub(crate) fn skip_name(msg: &[u8], mut off: usize) -> Result<usize> {
    loop {
        if off >= msg.len() {
            bail!("dns name overflow");
        }
        let len = msg[off];
        if len == 0 {
            return Ok(off + 1);
        }
        if len & 0xc0 == 0xc0 {
            if off + 1 >= msg.len() {
                bail!("truncated DNS name pointer");
            }
            let pointer = (((len & 0x3f) as usize) << 8) | usize::from(msg[off + 1]);
            if pointer >= msg.len() {
                bail!("DNS name pointer exceeds message");
            }
            return Ok(off + 2);
        }
        if len & 0xc0 != 0 {
            bail!("reserved DNS label encoding");
        }
        let next = off + 1 + len as usize;
        if next > msg.len() {
            bail!("DNS name exceeds message");
        }
        off = next;
    }
}
use super::endpoint_cache::EndpointCache;
use super::*;
#[cfg(not(test))]
use std::sync::LazyLock;

#[cfg(test)]
mod editor_endpoint_tests {
    use super::*;

    #[tokio::test]
    async fn editor_flush_drops_private_interface_answers_without_clearing_live_cache() {
        let answer = || async {
            Ok(AddressAnswer {
                ips: vec![IpAddr::from([192, 0, 2, 10])],
                ttl: Some(Duration::from_secs(300)),
                server: None,
            })
        };
        let name = "editor-cache.example.test";
        interface_endpoints()
            .resolve(None, name, false, answer())
            .await
            .unwrap();
        let context = ConnectorDnsContext::new(None);
        context
            .interfaces
            .resolve(None, name, false, answer())
            .await
            .unwrap();
        let resolver = DnsResolver::new(DnsConfig::default());
        assert!(
            resolver
                .retire_proxy_editor_tasks(Duration::from_secs(1))
                .await
                .is_err()
        );
        assert!(
            resolver
                .retire_proxy_editor_children(Duration::from_secs(1))
                .await
                .is_err()
        );
        assert!(
            resolver
                .scope_proxy_editor_connectors(async {})
                .await
                .is_err()
        );
        assert!(
            resolver
                .editor_connector_dns
                .set(Arc::clone(&context))
                .is_ok()
        );
        resolver.clear_endpoint_answers();
        let missing = || async { Err(anyhow::anyhow!("mock cache miss")) };
        assert!(
            context
                .interfaces
                .resolve(None, name, false, missing())
                .await
                .is_err()
        );
        assert!(
            interface_endpoints()
                .resolve(None, name, false, missing())
                .await
                .is_ok()
        );
        resolver
            .retire_proxy_editor_tasks(Duration::from_secs(1))
            .await
            .unwrap();
        resolver
            .retire_proxy_editor_children(Duration::from_secs(1))
            .await
            .unwrap();
        interface_endpoints().clear();
    }
}

#[cfg(test)]
mod udp_resend_tests {
    use super::*;

    #[tokio::test]
    async fn unanswered_udp_queries_are_resent_until_one_is_answered() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = upstream.local_addr().unwrap();
        let query = build_query("resend.example.test", 1).unwrap();
        let expected = query.clone();
        let peer = tokio::spawn(async move {
            let mut buffer = [0_u8; 512];
            let mut arrivals = Vec::new();
            // Drop the first two copies and answer the resend at two seconds.
            for _ in 0..3 {
                let (length, source) = upstream.recv_from(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..length], expected.as_slice());
                arrivals.push((tokio::time::Instant::now(), source));
            }
            let question = parse_dns_question(&expected).unwrap();
            let response = address_response(&expected, &question, [192, 0, 2, 20]).unwrap();
            upstream.send_to(&response, arrivals[2].1).await.unwrap();
            arrivals
        });
        let response = udp_exchange_message(server, &query, None).await.unwrap();
        let arrivals = peer.await.unwrap();
        assert_eq!(
            parse_answers(&response, 1).unwrap().ips,
            vec!["192.0.2.20".parse::<IpAddr>().unwrap()]
        );
        let first = arrivals[0].0;
        let offsets: Vec<_> = arrivals
            .iter()
            .map(|(at, _)| at.duration_since(first))
            .collect();
        assert!(offsets[1] >= Duration::from_millis(900), "{offsets:?}");
        assert!(offsets[2] >= Duration::from_millis(1900), "{offsets:?}");
        assert!(offsets[2] < Duration::from_millis(3500), "{offsets:?}");
    }
}
