use super::*;

pub(super) async fn receive_explicit_connection(
    accepted: &mut tokio::sync::mpsc::UnboundedReceiver<AcceptedConnection>,
    enabled: bool,
) -> Option<AcceptedConnection> {
    if enabled {
        accepted.recv().await
    } else {
        std::future::pending().await
    }
}

pub(super) fn tun_stopped_error(cause: Option<anyhow::Error>) -> anyhow::Error {
    let message = "virtual network interface stopped accepting packets; restart Spike to recover";
    match cause {
        Some(cause) => cause.context(message),
        None => anyhow::anyhow!(message),
    }
}

pub(super) async fn receive_tun_connection(
    runtime: &mut Option<TunTcpRuntime>,
) -> Option<TunAcceptedConnection> {
    match runtime {
        Some(runtime) => runtime.recv().await,
        None => std::future::pending().await,
    }
}

pub(super) async fn receive_tproxy_connection(
    accepted: &mut tokio::sync::mpsc::UnboundedReceiver<TproxyAcceptedConnection>,
    enabled: bool,
) -> Option<TproxyAcceptedConnection> {
    if enabled {
        accepted.recv().await
    } else {
        std::future::pending().await
    }
}

pub(super) async fn receive_port_forward_connection(
    accepted: &mut tokio::sync::mpsc::UnboundedReceiver<PortForwardAcceptedConnection>,
    enabled: bool,
) -> Option<PortForwardAcceptedConnection> {
    if enabled {
        accepted.recv().await
    } else {
        std::future::pending().await
    }
}

pub(super) fn local_process_for_error_log(
    process: &crate::runtime::process::ProcessMetadata,
) -> Option<(u32, String)> {
    const MAX_LOGGED_CHARACTERS: usize = 256;

    let pid = process.pid?;
    let command = process.path.as_deref().or(process.name.as_deref())?;
    let mut escaped = String::new();
    for (index, character) in command.chars().enumerate() {
        if index == MAX_LOGGED_CHARACTERS {
            escaped.push_str("...");
            break;
        }
        escaped.extend(character.escape_default());
    }
    Some((pid, escaped))
}

#[cfg(test)]
#[test]
fn local_process_error_log_uses_an_escaped_executable_path() {
    let process = crate::runtime::process::ProcessMetadata {
        pid: Some(42),
        name: Some("fallback-name".into()),
        path: Some("/tmp/mock\ncommand".into()),
        lookup: "matched".into(),
        ..Default::default()
    };

    assert_eq!(
        local_process_for_error_log(&process),
        Some((42, "/tmp/mock\\ncommand".into()))
    );
    assert_eq!(
        local_process_for_error_log(&crate::runtime::process::ProcessMetadata {
            name: Some("remote-client".into()),
            lookup: "forwarded".into(),
            ..Default::default()
        }),
        None
    );
}

pub(super) fn track_connection(
    tasks: &mut JoinSet<()>,
    accepted: AcceptedConnection,
    state: &Arc<ArcSwap<RuntimeSnapshot>>,
    conn_log: &Arc<ConnectionLog>,
    proxy_auth: &Option<ProxyAuth>,
    tcp_idle_timeout: Duration,
    udp_session_idle_timeout: Duration,
) {
    let state = Arc::clone(state);
    let conn_log = Arc::clone(conn_log);
    let proxy_auth = proxy_auth.clone();
    // Use an ERROR-level span so warning/error-only filters retain the span.
    // Route fields start empty and are recorded once after matching; seeding
    // placeholder values would make the text formatter append duplicate keys.
    let span = tracing::error_span!(
        "data_plane",
        connection = tracing::field::Empty,
        host = tracing::field::Empty,
        chain = tracing::field::Empty,
        rule = tracing::field::Empty
    );
    tasks.spawn(
        async move {
            let AcceptedConnection {
                socket,
                peer,
                kind,
                http_auth,
                permit,
            } = accepted;
            let proxy_auth = proxy_auth.or(http_auth);
            let _permit = permit;
            let snap = state.load_full();
            let allowed = if kind.starts_with("wifi-") {
                snap.general.allow_wifi_client(peer)
            } else {
                snap.general.allow_client(peer)
            };
            if !allowed {
                tracing::warn!(%peer, listener = %kind, "reject non-LAN client");
                return;
            }
            if kind == "mtproto" {
                let Some(mtproto) = snap.mtproto.clone() else {
                    tracing::warn!(%peer, "MTProto connection but no [MTProto] config in snapshot");
                    return;
                };
                let local = socket.local_addr().unwrap_or(peer);
                let process = snap
                    .process_metadata
                    .resolve_peer_for_routing(
                        snap.router.observes_process(),
                        crate::runtime::process::TransportProtocol::Tcp,
                        peer,
                        local,
                    )
                    .await;
                // Boxed so that other listeners' tasks do not reserve room for it.
                if let Err(e) = Box::pin(crate::runtime::inbound::mtproto::handle_connection(
                    socket,
                    peer,
                    mtproto,
                    &snap,
                    conn_log,
                    tcp_idle_timeout,
                    process,
                ))
                .await
                {
                    error!(%peer, error = %format_args!("{e:#}"), "MTProto connection error");
                }
                return;
            }
            let local = socket.local_addr().unwrap_or(peer);
            let process = snap
                .process_metadata
                .resolve_peer_for_routing(
                    snap.router.observes_process(),
                    crate::runtime::process::TransportProtocol::Tcp,
                    peer,
                    local,
                )
                .await;
            let error_process = process.clone();
            let listener = inbound::ListenerSettings {
                kind: &kind,
                proxy_auth,
                tcp_idle_timeout,
                udp_session_idle_timeout,
            };
            if let Err(e) =
                inbound::handle_connection(socket, peer, &snap, conn_log, listener, process).await
            {
                if let Some((process_pid, process_cmd)) =
                    local_process_for_error_log(error_process.current())
                {
                    error!(
                        %peer,
                        %local,
                        listener = %kind,
                        process_pid,
                        %process_cmd,
                        error = %format_args!("{e:#}"),
                        "connection error"
                    );
                } else {
                    error!(
                        %peer,
                        %local,
                        listener = %kind,
                        error = %format_args!("{e:#}"),
                        "connection error"
                    );
                }
            }
        }
        .instrument(span),
    );
}

pub(super) fn track_port_forward_connection(
    tasks: &mut JoinSet<()>,
    accepted: PortForwardAcceptedConnection,
    state: &Arc<ArcSwap<RuntimeSnapshot>>,
    conn_log: &Arc<ConnectionLog>,
    tcp_idle_timeout: Duration,
) {
    let state = Arc::clone(state);
    let conn_log = Arc::clone(conn_log);
    let span = tracing::error_span!(
        "data_plane",
        connection = tracing::field::Empty,
        host = tracing::field::Empty,
        chain = tracing::field::Empty,
        rule = tracing::field::Empty
    );
    tasks.spawn(
        async move {
            let PortForwardAcceptedConnection {
                socket,
                peer,
                config,
                permit,
            } = accepted;
            let _permit = permit;
            let snap = state.load_full();
            let local = socket.local_addr().unwrap_or(peer);
            let process = snap
                .process_metadata
                .resolve_peer_for_routing(
                    snap.router.observes_process(),
                    crate::runtime::process::TransportProtocol::Tcp,
                    peer,
                    local,
                )
                .await;
            if let Err(error) = inbound::port_forwarding::handle_connection(
                socket,
                peer,
                config,
                &snap,
                conn_log,
                tcp_idle_timeout,
                process,
            )
            .await
            {
                error!(%peer, error = %format_args!("{error:#}"), "TCP port forward error");
            }
        }
        .instrument(span),
    );
}

pub(super) fn track_tun_connection(
    tasks: &mut JoinSet<()>,
    accepted: TunAcceptedConnection,
    state: &Arc<ArcSwap<RuntimeSnapshot>>,
    conn_log: &Arc<ConnectionLog>,
    tcp_idle_timeout: Duration,
) {
    let state = Arc::clone(state);
    let conn_log = Arc::clone(conn_log);
    let span = tracing::error_span!(
        "data_plane",
        connection = tracing::field::Empty,
        host = tracing::field::Empty,
        chain = tracing::field::Empty,
        rule = tracing::field::Empty
    );
    tasks.spawn(
        async move {
            let TunAcceptedConnection {
                stream,
                source,
                destination,
                permit,
            } = accepted;
            let _permit = permit;
            let snap = state.load_full();
            let Some(gateway) = snap.gateway.clone() else {
                error!(%source, %destination, "TUN flow has no gateway policy");
                return;
            };
            if is_tun_loopback_test_target(destination) {
                let result = match gateway.authorize(source, destination, "TUN") {
                    Ok(scope) => {
                        relay_tun_loopback_test(stream, source, destination, scope, tcp_idle_timeout)
                            .await
                    }
                    Err(error) => Err(error),
                };
                if let Err(error) = result {
                    warn!(peer = %source, target = %destination, error = %format_args!("{error:#}"), "TUN loopback test connection error");
                }
                return;
            }
            let path = TransparentPath {
                kind: "tun-tcp",
                dns_kind: "tun-dns-tcp",
                capture: "TUN",
                tcp_idle_timeout,
            };
            if let Err(error) =
                handle_transparent_tcp(stream, source, destination, &snap, conn_log, gateway, path)
                    .await
            {
                error!(peer = %source, target = %destination, error = %format_args!("{error:#}"), "TUN TCP connection error");
            }
        }
        .instrument(span),
    );
}

/// TUN destination reserved for loopback throughput tests, such as an iPerf
/// client on this device measuring the TUN path against a server on
/// `127.0.0.1`. TCP flows to it from this device go DIRECT to `127.0.0.1` on
/// the same port, without rule matching, connection records or traffic
/// statistics. Forwarded clients are refused so other devices cannot reach
/// this host's loopback services.
const TUN_LOOPBACK_TEST_ADDRESS: std::net::Ipv4Addr = std::net::Ipv4Addr::new(198, 18, 0, 201);
const TUN_LOOPBACK_TEST_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) fn is_tun_loopback_test_target(destination: SocketAddr) -> bool {
    match destination.ip() {
        std::net::IpAddr::V4(address) => address == TUN_LOOPBACK_TEST_ADDRESS,
        std::net::IpAddr::V6(address) => {
            address.to_ipv4_mapped() == Some(TUN_LOOPBACK_TEST_ADDRESS)
        }
    }
}

pub(super) async fn relay_tun_loopback_test<S>(
    client: S,
    source: SocketAddr,
    destination: SocketAddr,
    scope: crate::runtime::capture::gateway::GatewayClientScope,
    tcp_idle_timeout: Duration,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    ensure!(
        scope == crate::runtime::capture::gateway::GatewayClientScope::Local,
        "TUN loopback test address {destination} only accepts connections from this device, not {source}"
    );
    let target = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, destination.port()));
    let remote = tokio::time::timeout(
        TUN_LOOPBACK_TEST_CONNECT_TIMEOUT,
        TcpStream::connect(target),
    )
    .await
    .with_context(|| format!("connect to loopback test target {target} timed out"))?
    .with_context(|| format!("connect to loopback test target {target}"))?;
    debug!(%source, %destination, %target, "TUN loopback test flow");
    let (activity, idle) = inbound::ConnectionActivity::channel();
    let client = inbound::ActivityStream::new(client, activity.clone());
    let remote = inbound::ActivityStream::remote(remote, activity);
    inbound::enforce_idle_timeout(
        crate::runtime::relay::relay(client, remote),
        idle,
        tcp_idle_timeout,
    )
    .await
}

pub(super) fn track_tproxy_connection(
    tasks: &mut JoinSet<()>,
    accepted: TproxyAcceptedConnection,
    state: &Arc<ArcSwap<RuntimeSnapshot>>,
    conn_log: &Arc<ConnectionLog>,
    tcp_idle_timeout: Duration,
) {
    let state = Arc::clone(state);
    let conn_log = Arc::clone(conn_log);
    let span = tracing::error_span!(
        "data_plane",
        connection = tracing::field::Empty,
        host = tracing::field::Empty,
        chain = tracing::field::Empty,
        rule = tracing::field::Empty
    );
    tasks.spawn(
        async move {
            let TproxyAcceptedConnection {
                socket,
                peer,
                destination,
                permit,
            } = accepted;
            let _permit = permit;
            let snap = state.load_full();
            let Some(gateway) = snap.gateway.clone() else {
                error!(%peer, target = %destination, "TPROXY flow has no gateway policy");
                return;
            };
            let socket = conn_log
                .runtime_metrics()
                .tcp_traffic_context()
                .meter(socket);
            let path = TransparentPath {
                kind: "tproxy-tcp",
                dns_kind: "tproxy-dns-tcp",
                capture: "TPROXY",
                tcp_idle_timeout,
            };
            if let Err(error) =
                handle_transparent_tcp(socket, peer, destination, &snap, conn_log, gateway, path)
                    .await
            {
                error!(%peer, target = %destination, error = %format_args!("{error:#}"), "TPROXY TCP connection error");
            }
        }
        .instrument(span),
    );
}

/// Fills routing metadata from a transparent TCP sniff (`PROTOCOL`, TLS SNI,
/// HTTP Host and URL) and returns the first HTTP request's method and URL.
pub(super) fn apply_sniffed_request(
    meta: &mut crate::runtime::router::RequestMeta,
    sniffed: Option<&crate::runtime::http_inspect::InspectHint>,
) -> Option<(String, String)> {
    use crate::runtime::http_inspect::InspectHint;
    meta.protocol = Some(sniffed.map_or("TCP", InspectHint::protocol).into());
    match sniffed? {
        InspectHint::Tls { sni, .. } => {
            meta.tls_sni = sni.clone();
            None
        }
        InspectHint::Http { host, prefix } => {
            meta.http_host = host.clone();
            let request = crate::runtime::http_inspect::http_request_url(
                prefix,
                host.as_deref().unwrap_or(&meta.host),
                meta.port,
            );
            meta.url = request.as_ref().map(|(_, url)| url.clone());
            request
        }
        InspectHint::Unknown { .. } => None,
    }
}

/// Names a transparent capture path in logs and connection records, with
/// its idle timeout.
#[derive(Clone, Copy)]
pub(super) struct TransparentPath {
    pub(super) kind: &'static str,
    pub(super) dns_kind: &'static str,
    pub(super) capture: &'static str,
    pub(super) tcp_idle_timeout: Duration,
}

/// The gateway scope an authorized transparent client was admitted under.
pub(super) struct TransparentClient {
    pub(super) scope: crate::runtime::capture::gateway::GatewayClientScope,
    /// Interfaces whose neighbours supply client metadata.
    pub(super) interfaces: Vec<String>,
}

async fn handle_transparent_tcp<S>(
    client: S,
    source: SocketAddr,
    destination: SocketAddr,
    snap: &RuntimeSnapshot,
    conn_log: Arc<ConnectionLog>,
    gateway: Arc<crate::runtime::capture::gateway::GatewayRuntimePolicy>,
    path: TransparentPath,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let capture = path.capture;
    let client_scope = gateway.authorize(source, destination, capture)?;
    tracing::debug!(
        %source,
        %destination,
        capture,
        client_scope = client_scope.as_str(),
        "transparent client accepted"
    );
    let admitted = TransparentClient {
        scope: client_scope,
        interfaces: gateway.interfaces().to_vec(),
    };
    handle_scoped_transparent_tcp(client, source, destination, snap, conn_log, admitted, path).await
}

/// Route one authorized transparent TCP flow: DNS hijack, sniffing, rule
/// matching, MITM, and the relay to the selected policy.
pub(super) async fn handle_scoped_transparent_tcp<S>(
    client: S,
    source: SocketAddr,
    destination: SocketAddr,
    snap: &RuntimeSnapshot,
    conn_log: Arc<ConnectionLog>,
    admitted: TransparentClient,
    path: TransparentPath,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if snap.dns.should_hijack(destination) || snap.engine.is_tunnel_self_dns(destination) {
        return handle_transparent_dns_tcp(
            client,
            source,
            destination,
            snap,
            conn_log,
            admitted,
            path,
        )
        .await;
    }
    let TransparentPath {
        kind,
        capture,
        tcp_idle_timeout,
        ..
    } = path;
    let TransparentClient {
        scope: client_scope,
        interfaces,
    } = admitted;
    let router = Arc::clone(&snap.router);
    let engine = Arc::clone(&snap.engine);
    let general = Arc::clone(&snap.general);
    let dns = Arc::clone(&snap.dns);
    let geoip = Arc::clone(&snap.geoip);
    let process_resolver = Arc::clone(&snap.process_metadata);
    let client_resolver = Arc::clone(&snap.client_metadata);
    let devices = Arc::clone(&snap.devices);
    let http_inspect = Arc::clone(&snap.http_inspect);
    let dns_target = dns.transparent_target(source.ip(), destination.ip()).await;
    let host = dns_target.host.clone();
    // Web ports wait for the client's first bytes so rules can see the
    // request protocol, TLS SNI, and HTTP Host; other ports stay raw TCP.
    let sniff = matches!(destination.port(), 80 | 443)
        && !general.is_always_raw_tcp(&host, destination.port());
    let mut client = client;
    let (process, mut client_metadata, sniffed) = tokio::join!(
        process_resolver.resolve_for_routing(
            router.observes_process(),
            crate::runtime::process::TransportProtocol::Tcp,
            source,
            destination,
            client_scope,
        ),
        client_resolver.resolve(source.ip(), client_scope, &interfaces),
        async {
            if sniff {
                Some(crate::runtime::http_inspect::peek_inspect_hint(&mut client).await)
            } else {
                None
            }
        },
    );
    devices.enrich(&mut client_metadata);
    let protocol = sniffed
        .as_ref()
        .map_or("TCP", crate::runtime::http_inspect::InspectHint::protocol);
    let mut meta = crate::runtime::router::RequestMeta {
        host: host.clone(),
        port: destination.port(),
        ip: dns_target.ip,
        src_ip: Some(source.ip()),
        src_port: Some(source.port()),
        network_ssid: router.network_ssid(),
        ..Default::default()
    };
    let http_request = apply_sniffed_request(&mut meta, sniffed.as_ref());
    process.apply_to_request(&mut meta);
    client_metadata.apply_to_request(&mut meta);
    let route = inbound::resolve_policy_meta_with_metadata(
        &general,
        &router,
        &dns,
        &geoip,
        meta,
        process.recorded(),
        Some(client_metadata.control()),
    )
    .await;
    let policy_name = route.policy.clone();
    let (activity, activity_receiver) = inbound::ConnectionActivity::channel();
    let mut connection = conn_log
        .start(
            source.to_string(),
            host.clone(),
            destination.port(),
            policy_name.clone(),
            kind,
        )
        .await;
    let connection_id = connection.id();
    conn_log
        .set_process_metadata(connection_id, route.process.clone())
        .await;
    process.backfill(&conn_log, connection_id, &route.process);
    conn_log
        .set_client_metadata(connection_id, route.client.clone())
        .await;
    conn_log.set_protocol(connection_id, protocol).await;
    if let Some((method, url)) = http_request {
        conn_log
            .record_http_request(connection_id, method, url)
            .await;
    }
    activity.bind(connection_id, connection.activity_marker());
    inbound::record_data_plane_request(&engine, &conn_log, connection_id, &route, &host).await;
    if let Some(policy) = crate::runtime::reject::RejectPolicy::from_name(&policy_name) {
        inbound::record_data_plane_fallback_chain(&policy_name);
        let decision = general.reject_tracker.decide_tcp(policy, &host);
        let rejection = match decision {
            crate::runtime::reject::RejectDecision::Drop => "drop",
            crate::runtime::reject::RejectDecision::Respond(_) => "close",
        };
        info!(
            peer = %source,
            %host,
            port = destination.port(),
            id = connection_id,
            %capture,
            pre_matching = route.pre_matching_reject,
            rejection,
            "transparent TCP flow"
        );
        conn_log
            .finish(
                connection_id,
                false,
                Some(format!("rejected by {policy} ({rejection})")),
            )
            .await;
        if decision == crate::runtime::reject::RejectDecision::Drop {
            crate::runtime::reject::hold_drop().await;
        }
        return Ok(());
    }

    let ctx = inbound::InboundCtx {
        router: Arc::clone(&router),
        general: Arc::clone(&general),
        dns: Arc::clone(&dns),
        geoip: Arc::clone(&geoip),
        proxy_auth: None,
        in_port: 0,
        activity: activity.clone(),
        udp_session_idle_timeout: Duration::ZERO,
        http_inspect,
        http_capture: conn_log.http_capture(),
        process,
    };
    let result = connection
        .run(async {
            let capture_auto_mitm = ctx.http_capture.auto_mitm_enabled_for(&host).await;
            let mut named =
                ctx.http_inspect
                    .named_action(&ctx.general, source.ip(), &host, destination.port());
            if capture_auto_mitm
                && matches!(named, crate::runtime::http_inspect::InspectAction::None)
            {
                named = ctx
                    .http_inspect
                    .automatic_capture_action(&host, destination.port(), None);
            }
            if !matches!(named, crate::runtime::http_inspect::InspectAction::None) {
                info!(
                    peer = %source,
                    %host,
                    port = destination.port(),
                    id = connection_id,
                    %capture,
                    "transparent TCP MITM"
                );
                return inbound::enforce_idle_timeout(
                    Box::pin(inbound::run_inspect_session(
                        &ctx,
                        &engine,
                        inbound::ActivityStream::new(client, activity.clone()),
                        sniffed
                            .as_ref()
                            .map_or(&[][..], crate::runtime::http_inspect::InspectHint::prefix),
                        source,
                        named,
                        destination.port(),
                    )),
                    activity_receiver,
                    tcp_idle_timeout,
                )
                .await;
            }

            let mut client = client;
            let hint = match sniffed {
                Some(hint) => Some(hint),
                None if ctx
                    .http_inspect
                    .may_need_peek(&ctx.general, &host, destination.port())
                    || (capture_auto_mitm && host.parse::<std::net::IpAddr>().is_ok()) =>
                {
                    Some(crate::runtime::http_inspect::peek_inspect_hint(&mut client).await)
                }
                None => None,
            };
            let prefix = if let Some(hint) = hint {
                let mut action = ctx.http_inspect.peeked_action(
                    &ctx.general,
                    source.ip(),
                    &host,
                    destination.port(),
                    &hint,
                );
                if capture_auto_mitm
                    && matches!(action, crate::runtime::http_inspect::InspectAction::None)
                {
                    action = ctx.http_inspect.automatic_capture_action(
                        &host,
                        destination.port(),
                        Some(&hint),
                    );
                }
                // Sniffed web-port HTTP goes through the HTTP engine; anything
                // it would reject, such as custom protocols on port 80, keeps
                // the raw relay.
                if sniff
                    && matches!(action, crate::runtime::http_inspect::InspectAction::None)
                    && let crate::runtime::http_inspect::InspectHint::Http {
                        host: http_host, ..
                    } = &hint
                    && inbound::accepts_request_head(hint.prefix())
                {
                    action = crate::runtime::http_inspect::InspectAction::InspectHttp {
                        host: http_host.clone().unwrap_or_else(|| host.clone()),
                    };
                }
                if !matches!(action, crate::runtime::http_inspect::InspectAction::None) {
                    info!(
                        peer = %source,
                        %host,
                        port = destination.port(),
                        id = connection_id,
                        %capture,
                        "transparent TCP MITM"
                    );
                    return inbound::enforce_idle_timeout(
                        Box::pin(inbound::run_inspect_session(
                            &ctx,
                            &engine,
                            inbound::ActivityStream::new(client, activity.clone()),
                            hint.prefix(),
                            source,
                            action,
                            destination.port(),
                        )),
                        activity_receiver,
                        tcp_idle_timeout,
                    )
                    .await;
                }
                hint.into_prefix()
            } else {
                Vec::new()
            };

            let remote = match engine
                .dial_with_resolution(
                    &policy_name,
                    &host,
                    destination.port(),
                    route.resolved_addresses,
                    Some(Arc::clone(&dns)),
                    route.proxy_target,
                )
                .await
            {
                Ok(remote) => remote,
                Err(error) => {
                    inbound::record_data_plane_fallback_chain(&policy_name);
                    if let Some(policy) = crate::runtime::reject::policy_from_error(&error) {
                        let decision = general.reject_tracker.decide_tcp(policy, &host);
                        if decision == crate::runtime::reject::RejectDecision::Drop {
                            crate::runtime::reject::hold_drop().await;
                        }
                    }
                    return Err(error);
                }
            };
            let resolved = inbound::outbound_route_snapshot(&remote);
            inbound::log_outbound_connected(&engine, &conn_log, connection_id, resolved).await;
            info!(
                peer = %source,
                %host,
                port = destination.port(),
                id = connection_id,
                %capture,
                "transparent TCP flow"
            );
            let client = inbound::ActivityStream::new(
                crate::runtime::http_inspect::PrefixedStream::new(client, prefix),
                activity.clone(),
            );
            let remote = inbound::ActivityStream::remote(remote, activity);
            let observers =
                crate::runtime::relay::RelayObservers::record(&conn_log, connection_id, false);
            inbound::enforce_idle_timeout(
                crate::runtime::relay::relay_observing(client, remote, observers),
                activity_receiver,
                tcp_idle_timeout,
            )
            .await
        })
        .await;
    let killed = connection.kill_requested();
    if let Err(error) = &result
        && let Some(timeout) = inbound::idle_timeout_duration(error)
    {
        conn_log.finish_idle_timeout(connection_id).await;
        tracing::debug!(
            peer = %source,
            target = %destination,
            timeout_ms = timeout.as_millis(),
            "transparent TCP flow closed after idle timeout"
        );
        return Ok(());
    }
    let rejected = result
        .as_ref()
        .err()
        .and_then(crate::runtime::reject::policy_from_error)
        .is_some();
    conn_log
        .finish(
            connection_id,
            result.is_ok(),
            result.as_ref().err().map(format_error_chain),
        )
        .await;
    if rejected {
        return Ok(());
    }
    if !killed {
        result?;
    }
    Ok(())
}

pub(super) async fn handle_transparent_dns_tcp<S>(
    client: S,
    source: SocketAddr,
    destination: SocketAddr,
    snap: &RuntimeSnapshot,
    conn_log: Arc<ConnectionLog>,
    admitted: TransparentClient,
    path: TransparentPath,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (kind, capture) = (path.dns_kind, path.capture);
    let TransparentClient {
        scope: client_scope,
        interfaces: gateway_interfaces,
    } = admitted;
    let dns = &snap.dns;
    let process_resolver = &snap.process_metadata;
    let client_resolver = &snap.client_metadata;
    let devices = &snap.devices;
    let mut connection = conn_log
        .start(
            source.to_string(),
            destination.ip().to_string(),
            destination.port(),
            "DNS".into(),
            kind,
        )
        .await;
    let connection_id = connection.id();
    let (process, mut client_metadata) = tokio::join!(
        process_resolver.resolve(
            crate::runtime::process::TransportProtocol::Tcp,
            source,
            destination,
            client_scope,
        ),
        client_resolver.resolve(source.ip(), client_scope, &gateway_interfaces),
    );
    devices.enrich(&mut client_metadata);
    conn_log
        .set_process_metadata(connection_id, Some(process.control()))
        .await;
    conn_log
        .set_client_metadata(connection_id, Some(client_metadata.control()))
        .await;
    let span = tracing::Span::current();
    span.record("connection", connection_id);
    span.record("policy", "DNS");
    span.record("rule", "DNS");
    info!(
        peer = %source,
        target = %destination,
        id = connection_id,
        %capture,
        "transparent DNS TCP flow"
    );
    let result = connection
        .run(crate::runtime::dns::serve_hijack_tcp_stream_for_client(
            client, dns, source,
        ))
        .await;
    let killed = connection.kill_requested();
    conn_log
        .finish(
            connection_id,
            result.is_ok(),
            result.as_ref().err().map(format_error_chain),
        )
        .await;
    if !killed {
        result?;
    }
    Ok(())
}

pub(super) fn log_connection_result(result: std::result::Result<(), tokio::task::JoinError>) {
    if let Err(error) = result {
        error!(error = %error, "connection task exited unexpectedly");
    }
}

pub(super) async fn drain_connection_tasks<F>(
    tasks: &mut JoinSet<()>,
    deadline: Duration,
    force_shutdown: F,
) -> Result<DrainStats>
where
    F: Future<Output = Result<ShutdownSignal>>,
{
    let tracked = tasks.len();
    let deadline = tokio::time::Instant::now() + deadline;
    let deadline_sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(deadline_sleep);
    tokio::pin!(force_shutdown);
    let mut forced_by = None;
    while !tasks.is_empty() {
        tokio::select! {
            biased;
            signal = &mut force_shutdown => {
                forced_by = Some(signal?);
                break;
            }
            result = tasks.join_next() => {
                match result {
                    Some(result) => log_connection_result(result),
                    None => break,
                }
            }
            _ = &mut deadline_sleep => break,
        }
    }

    let aborted = tasks.len();
    let drained = tracked - aborted;
    if aborted > 0 {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    Ok(DrainStats {
        drained,
        aborted,
        forced_by,
    })
}

#[cfg(unix)]
pub(super) struct ShutdownSignals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl ShutdownSignals {
    pub(super) fn new() -> Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};

        Ok(Self {
            interrupt: signal(SignalKind::interrupt()).context("register SIGINT handler")?,
            terminate: signal(SignalKind::terminate()).context("register SIGTERM handler")?,
        })
    }

    pub(super) async fn recv(&mut self) -> Result<ShutdownSignal> {
        tokio::select! {
            received = self.interrupt.recv() => {
                received.context("SIGINT signal stream closed")?;
                Ok(ShutdownSignal::Sigint)
            }
            received = self.terminate.recv() => {
                received.context("SIGTERM signal stream closed")?;
                Ok(ShutdownSignal::Sigterm)
            }
        }
    }
}

#[cfg(not(unix))]
pub(super) struct ShutdownSignals;

#[cfg(not(unix))]
impl ShutdownSignals {
    pub(super) fn new() -> Result<Self> {
        Ok(Self)
    }

    pub(super) async fn recv(&mut self) -> Result<ShutdownSignal> {
        tokio::signal::ctrl_c()
            .await
            .context("listen for shutdown signal")?;
        Ok(ShutdownSignal::Sigint)
    }
}

pub(super) fn warn_signal(e: std::io::Error) {
    tracing::debug!(error = %e, "SIGHUP not available");
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ProfileWatchPaths {
    pub(super) entry: PathBuf,
    pub(super) target: PathBuf,
    pub(super) directories: BTreeSet<PathBuf>,
}

impl ProfileWatchPaths {
    pub(super) fn resolve(path: &Path) -> Result<Self> {
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .context("read current directory for profile watcher")?
                .join(path)
        };
        let file_name = absolute
            .file_name()
            .context("profile watcher path has no file name")?;
        let entry_parent = absolute
            .parent()
            .context("profile watcher path has no parent")?
            .canonicalize()
            .with_context(|| format!("resolve profile directory for {}", absolute.display()))?;
        let entry = entry_parent.join(file_name);
        let target = entry
            .canonicalize()
            .with_context(|| format!("resolve profile watch target for {}", entry.display()))?;
        let target_parent = target
            .parent()
            .context("profile watch target has no parent")?
            .to_path_buf();
        let directories = [entry_parent, target_parent].into_iter().collect();
        Ok(Self {
            entry,
            target,
            directories,
        })
    }

    pub(super) fn is_relevant_path(&self, path: &Path) -> bool {
        path == self.entry
            || path == self.target
            || (path.parent() == self.entry.parent()
                && path.extension().is_some_and(|extension| {
                    matches!(extension.to_str(), Some("conf" | "list" | "txt"))
                }))
    }
}

pub(super) fn update_profile_watch_paths(
    watcher: &mut notify::RecommendedWatcher,
    current: &mut ProfileWatchPaths,
) -> Result<bool> {
    use notify::{RecursiveMode, Watcher};

    let next = ProfileWatchPaths::resolve(&current.entry)?;
    if *current == next {
        return Ok(false);
    }
    for directory in next.directories.difference(&current.directories) {
        watcher
            .watch(directory, RecursiveMode::NonRecursive)
            .with_context(|| format!("watch profile target directory {}", directory.display()))?;
    }
    for directory in current.directories.difference(&next.directories) {
        if let Err(error) = watcher.unwatch(directory) {
            tracing::debug!(
                path = %directory.display(),
                %error,
                "could not remove stale profile target watch"
            );
        }
    }
    *current = next;
    Ok(true)
}

/// A profile watch registered with the file system, which
/// [`watch_profile`] follows.
pub(super) struct ProfileWatch {
    watcher: notify::RecommendedWatcher,
    events: tokio::sync::mpsc::UnboundedReceiver<notify::Event>,
    paths: ProfileWatchPaths,
    contents: WatchedContents,
}

/// Registers the directories of the profile at `path`, so a change made
/// from here on reaches [`watch_profile`].
pub(super) fn register_profile_watch(path: &Path) -> Result<ProfileWatch> {
    use notify::{RecommendedWatcher, RecursiveMode, Watcher};
    let (tx, events) = tokio::sync::mpsc::unbounded_channel();
    let mut watcher = RecommendedWatcher::new(
        move |res: notify::Result<notify::Event>| {
            if let Ok(ev) = res {
                let _ = tx.send(ev);
            }
        },
        notify::Config::default(),
    )?;
    let paths = ProfileWatchPaths::resolve(path)?;
    for directory in &paths.directories {
        watcher
            .watch(directory, RecursiveMode::NonRecursive)
            .with_context(|| format!("watch profile directory {}", directory.display()))?;
    }
    info!(
        path = %paths.entry.display(),
        target = %paths.target.display(),
        "watching profile for changes"
    );
    let mut contents = WatchedContents::default();
    contents.observe([paths.target.as_path()]);
    Ok(ProfileWatch {
        watcher,
        events,
        paths,
        contents,
    })
}

/// Reloads the runtime when the watched profile's files change.
pub(super) async fn watch_profile(watch: ProfileWatch, plane: Arc<ControlPlane>) -> Result<()> {
    use notify::EventKind;
    let ProfileWatch {
        mut watcher,
        events: mut rx,
        paths: mut watch_paths,
        mut contents,
    } = watch;
    let mut last = std::time::Instant::now() - Duration::from_secs(10);
    while let Some(ev) = rx.recv().await {
        // Attribute-only changes (touch, chmod, extended attributes) leave
        // the configuration as it was.
        if !matches!(
            ev.kind,
            EventKind::Modify(_) | EventKind::Create(_) | EventKind::Remove(_)
        ) || matches!(
            ev.kind,
            EventKind::Modify(notify::event::ModifyKind::Metadata(_))
        ) {
            continue;
        }
        let paths: Vec<&Path> = ev
            .paths
            .iter()
            .map(PathBuf::as_path)
            .filter(|path| watch_paths.is_relevant_path(path))
            .collect();
        if paths.is_empty() {
            continue;
        }
        // debounce
        if last.elapsed() < Duration::from_millis(500) {
            continue;
        }
        last = std::time::Instant::now();
        // small delay so write finishes
        tokio::time::sleep(Duration::from_millis(200)).await;
        match update_profile_watch_paths(&mut watcher, &mut watch_paths) {
            Ok(true) => info!(
                path = %watch_paths.entry.display(),
                target = %watch_paths.target.display(),
                "profile symlink target changed"
            ),
            Ok(false) => {}
            Err(error) => {
                // Atomic link replacement can briefly leave the entry absent.
                // Let the following create/rename event bypass the debounce so
                // the new target gets registered instead of retaining a stale
                // watch indefinitely.
                last = std::time::Instant::now() - Duration::from_secs(10);
                tracing::warn!(%error, "could not refresh profile symlink target watch");
            }
        }
        if !contents.observe(paths.iter().copied().chain([watch_paths.target.as_path()])) {
            debug!("profile files rewritten without content changes");
            continue;
        }
        match plane.reload().await {
            Ok(reload)
                if reload.classification
                    == crate::runtime::ControlReloadClassification::NoChange =>
            {
                debug!("profile files changed without configuration changes");
            }
            Ok(reload) => info!(
                classification = ?reload.classification,
                "profile change detected — reloaded"
            ),
            Err(e) => error!(error = %e, "auto-reload failed"),
        }
    }
    Ok(())
}

/// Content hashes of the files the profile watcher has seen, so a write that
/// leaves a file byte-for-byte unchanged does not trigger a reload.
#[derive(Default)]
pub(super) struct WatchedContents(HashMap<PathBuf, Option<blake3::Hash>>);

impl WatchedContents {
    /// Record the current content of `paths`. Returns whether any of them
    /// differs from what was recorded before; a path seen for the first time
    /// counts as changed.
    pub(super) fn observe<'a>(&mut self, paths: impl IntoIterator<Item = &'a Path>) -> bool {
        let mut changed = false;
        for path in paths {
            let current = std::fs::read(path).ok().map(|bytes| blake3::hash(&bytes));
            match self.0.insert(path.to_path_buf(), current) {
                Some(previous) if previous == current => {}
                _ => changed = true,
            }
        }
        changed
    }
}
