use super::*;

/// Owns the hijack UDP/TCP listener tasks of one snapshot.
pub struct HijackServers {
    tasks: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl HijackServers {
    pub(crate) fn empty() -> Self {
        Self {
            tasks: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn tasks(&self) -> std::sync::MutexGuard<'_, Vec<tokio::task::JoinHandle<()>>> {
        self.tasks.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Abort all hijack listeners without waiting for them to stop.
    pub fn abort(&self) {
        for task in self.tasks().iter() {
            task.abort();
        }
    }

    /// Abort all hijack listeners and wait until each listener task has
    /// dropped its sockets. Replacement listeners share the binds through
    /// reusable sockets, so afterwards they receive every new query; a
    /// replaced query still in flight keeps its socket until it is cancelled.
    pub async fn close(&self) {
        let tasks = std::mem::take(&mut *self.tasks());
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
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
    let mut tasks = Vec::new();
    resolver.for_each_hijack_bind(|bind| {
        let transparent = transparent_port == Some(bind.port());
        let (udp, tcp, local) = match bind_hijack_pair(bind, transparent) {
            Ok(sockets) => sockets,
            Err(error) => {
                warn!(%bind, %error, "dns hijack listener exited");
                return;
            }
        };
        info!(configured = %bind, %local, transparent, "dns hijack listening (UDP/TCP)");
        let resolver = Arc::clone(&resolver);
        tasks.push(tokio::spawn(async move {
            if let Err(error) = run_hijack_pair(udp, tcp, resolver, transparent).await {
                warn!(%bind, %error, "dns hijack listener exited");
            }
        }));
    });
    HijackServers {
        tasks: std::sync::Mutex::new(tasks),
    }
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
        match resolver.decide_pre_matching_reject(policy, &question.name) {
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
    if question.qtype == 65 && resolver.rejects_svcb() {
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
    if resolution.nxdomain && resolution.ips.is_empty() {
        let answer_ttl = resolution
            .expires_at
            .map(|expires| expires.saturating_duration_since(Instant::now()))
            .unwrap_or(DEFAULT_CLIENT_TTL)
            .as_secs()
            .min(u64::from(MAX_NEGATIVE_TTL)) as u32;
        return Ok(Some(negative_response(req, &question, 3, answer_ttl)?));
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

pub(crate) fn truncate_dns_response(response: &[u8]) -> Result<Vec<u8>> {
    let question = parse_dns_question(response)?;
    let mut truncated = response[..question.end].to_vec();
    let flags = u16::from_be_bytes([truncated[2], truncated[3]]) | 0x0200;
    truncated[2..4].copy_from_slice(&flags.to_be_bytes());
    truncated[6..12].fill(0);
    Ok(truncated)
}

#[cfg(test)]
mod udp_resend_tests {
    use super::*;

    // The held clock fires the resend timers only when the test moves it.
    #[tokio::test(start_paused = true)]
    async fn unanswered_udp_queries_are_resent_until_one_is_answered() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = upstream.local_addr().unwrap();
        let query = build_query("resend.example.test", 1).unwrap();
        let _clock = spike_transport::test_clock::hold_paused_clock();
        let exchange = tokio::spawn({
            let query = query.clone();
            async move { udp_exchange_message(server, &query, None).await }
        });
        let mut buffer = [0_u8; 512];
        let (length, source) = upstream.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..length], query.as_slice());
        // Drop the first two copies; each resend leaves one second after the
        // previous copy, and not before.
        for _ in 0..2 {
            tokio::time::advance(Duration::from_millis(999)).await;
            assert!(upstream.try_recv_from(&mut buffer).is_err(), "resent early");
            tokio::time::advance(Duration::from_millis(1)).await;
            let (length, resent_from) = upstream.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..length], query.as_slice());
            assert_eq!(resent_from, source);
        }
        let question = parse_dns_question(&query).unwrap();
        let response = address_response(&query, &question, [192, 0, 2, 20]).unwrap();
        upstream.send_to(&response, source).await.unwrap();
        let response = exchange.await.unwrap().unwrap();
        assert_eq!(
            parse_answers(&response, 1).unwrap().ips,
            vec!["192.0.2.20".parse::<IpAddr>().unwrap()]
        );
    }
}
