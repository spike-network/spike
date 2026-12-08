use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

mod proxy_sessions;
mod stream_sessions;

pub(crate) use proxy_sessions::is_quic_initial;
use proxy_sessions::*;
#[cfg(test)]
pub(super) use proxy_sessions::{
    SnellStreamPath, SnellUdpServer, SnellV5DestinationTable, SnellV5QuicTransport,
    SnellV5SessionLimits, SsUdpCrypto, encode_snell_udp,
    session_snell_v5_auto_quic_proxy_with_limits,
};
#[cfg(test)]
pub(crate) use proxy_sessions::{Socks5UdpServer, Socks5UdpTransport, session_socks5};
#[cfg(any(test, feature = "bench-internals"))]
pub(super) use stream_sessions::session_direct;
use stream_sessions::*;
#[cfg(test)]
pub(super) use stream_sessions::{
    VmessUdpFailureStage, degrade_unavailable_ipv6_bind, drive_vmess_udp_tunnel,
    session_masque_connect_udp, session_vless, vmess_udp_failure_drops_tunnel,
};

pub(super) struct PreparedOutboundSession {
    pub(super) preferred_source_port: Option<u16>,
    pub(super) metrics: Arc<crate::runtime::stats::RuntimeMetrics>,
    pub(super) outbound: Outbound,
    pub(super) shadow_tls: Option<ShadowTlsConfig>,
    pub(super) underlying: PreparedUnderlying,
    pub(super) reuse_scope: String,
    pub(super) idle_timeout: Duration,
    pub(super) opts: DialOptions,
    pub(super) resolver: Option<Arc<DnsResolver>>,
    pub(super) wireguard_session:
        Option<Arc<crate::runtime::outbound::wireguard::WireGuardSession>>,
    pub(super) tailscale_session:
        Option<Arc<crate::runtime::outbound::tailscale::TailscaleSession>>,
    pub(super) external_process: Option<Arc<crate::runtime::outbound::external::ExternalProcess>>,
}

pub(super) async fn run_outbound_session(
    session: PreparedOutboundSession,
    reply_sink: UdpReplySink,
    rx: mpsc::Receiver<UdpSessionPacket>,
) -> Result<()> {
    session
        .metrics
        .outbound_traffic_context()
        .scope(run_outbound_session_transport(session, reply_sink, rx))
        .await
}

async fn run_outbound_session_transport(
    session: PreparedOutboundSession,
    reply_sink: UdpReplySink,
    rx: mpsc::Receiver<UdpSessionPacket>,
) -> Result<()> {
    let PreparedOutboundSession {
        preferred_source_port,
        metrics,
        outbound,
        shadow_tls,
        underlying,
        reuse_scope,
        idle_timeout,
        opts,
        resolver,
        wireguard_session,
        tailscale_session,
        external_process,
    } = session;
    match outbound {
        Outbound::Direct => match underlying {
            PreparedUnderlying::None => {
                session_direct(
                    reply_sink,
                    rx,
                    idle_timeout,
                    opts,
                    resolver,
                    metrics,
                    preferred_source_port,
                )
                .await
            }
            PreparedUnderlying::Datagram(_)
            | PreparedUnderlying::DatagramDial(_)
            | PreparedUnderlying::Stream(_)
            | PreparedUnderlying::Socks5 { .. } => {
                bail!("DIRECT cannot have an underlying datagram transport")
            }
        },
        Outbound::Reject(policy) => Err(crate::runtime::reject::RejectError::new(policy).into()),
        Outbound::Shadowsocks {
            server,
            port: sport,
            udp_port,
            method,
            password,
            plugin,
            ..
        } => {
            if plugin.is_some() {
                bail!("classic SIP003 plugins do not carry Shadowsocks UDP");
            }
            let underlying = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Datagram(datagram) => Some(datagram),
                PreparedUnderlying::DatagramDial(_) => {
                    bail!("invalid reusable datagram transport prepared for Shadowsocks")
                }
                PreparedUnderlying::Stream(_) => {
                    bail!("invalid stream transport prepared for Shadowsocks")
                }
                PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid SOCKS5 transport prepared for Shadowsocks")
                }
            };
            let endpoint = SsUdpServer {
                server: &server,
                port: udp_port.unwrap_or(sport),
                method,
                password: &password,
            };
            session_ss(
                reply_sink,
                endpoint,
                underlying,
                opts,
                rx,
                idle_timeout,
                metrics,
            )
            .await
        }
        Outbound::Socks5 {
            server,
            port: sport,
            username,
            password,
            tls,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            client_fingerprint,
            udp_relay: _,
        } => {
            let (control, datagram) = match underlying {
                PreparedUnderlying::None => (None, None),
                PreparedUnderlying::Socks5 { control, datagram } => (Some(control), Some(datagram)),
                PreparedUnderlying::Datagram(_) => {
                    bail!("SOCKS5 requires both stream and datagram underlying transports")
                }
                PreparedUnderlying::DatagramDial(_) => {
                    bail!("SOCKS5 requires both stream and datagram underlying transports")
                }
                PreparedUnderlying::Stream(_) => {
                    bail!("SOCKS5 requires both stream and datagram underlying transports")
                }
            };
            let endpoint = Socks5UdpServer {
                server: &server,
                port: sport,
                user: username.as_deref(),
                pass: password.as_deref(),
                tls: tls.then(|| crate::runtime::transport::tls::TlsSettings {
                    sni: sni.as_deref(),
                    skip_cert_verify,
                    fingerprint: server_cert_fingerprint_sha256,
                    alpn: &alpn,
                    verify_name: server_cert_verify_name.as_deref(),
                    client_identity: client_identity.as_deref(),
                    client_fingerprint,
                    client_random: None,
                }),
                shadow_tls: shadow_tls.as_ref(),
            };
            let transport = Socks5UdpTransport {
                control,
                datagram,
                tailscale_session: None,
            };
            session_socks5(
                reply_sink,
                endpoint,
                transport,
                opts,
                rx,
                idle_timeout,
                metrics,
            )
            .await
        }
        Outbound::Trojan {
            server,
            port: sport,
            password,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            client_fingerprint,
            ws,
            ws_path,
            ws_headers,
            ws_http_upgrade,
        } => {
            let transport = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Stream(underlying) => Some(underlying),
                PreparedUnderlying::Datagram(_)
                | PreparedUnderlying::DatagramDial(_)
                | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid datagram transport prepared for Trojan")
                }
            };
            let transport = Some(
                dial_shadowable_stream(
                    transport.as_ref(),
                    &server,
                    sport,
                    shadow_tls.as_ref(),
                    opts,
                )
                .await?,
            );
            let endpoint = crate::runtime::outbound::trojan::TrojanEndpoint {
                server: &server,
                port: sport,
                password: &password,
                tls: crate::runtime::transport::tls::TlsSettings {
                    sni: sni.as_deref(),
                    skip_cert_verify,
                    fingerprint: server_cert_fingerprint_sha256,
                    alpn: &alpn,
                    verify_name: server_cert_verify_name.as_deref(),
                    client_identity: client_identity.as_deref(),
                    client_fingerprint,
                    client_random: None,
                },
                ws: crate::runtime::outbound::ws::WsSettings::when(
                    ws,
                    ws_path.as_deref(),
                    ws_headers.as_deref(),
                    ws_http_upgrade,
                ),
            };
            session_trojan(reply_sink, &endpoint, transport, opts, rx, idle_timeout).await
        }
        Outbound::H2Connect {
            server,
            port: sport,
            username,
            password,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            client_fingerprint,
            headers,
            max_streams,
            udp_relay,
            trust_tunnel,
            client_random: _,
            h3: _,
        } => {
            if !udp_relay || trust_tunnel {
                bail!("h2-connect requires udp-relay=true for CONNECT-UDP");
            }
            if shadow_tls.is_some() {
                bail!("h2-connect CONNECT-UDP does not support ShadowTLS");
            }
            let transport = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Stream(underlying) => Some(underlying),
                PreparedUnderlying::Datagram(_)
                | PreparedUnderlying::DatagramDial(_)
                | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid datagram transport prepared for h2-connect")
                }
            };
            let cfg = crate::runtime::outbound::h2_connect::H2ConnectConfig {
                server,
                port: sport,
                username,
                password,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                client_identity,
                server_cert_verify_name,
                client_fingerprint,
                headers,
                max_streams,
                trust_tunnel,
                client_random: None,
            };
            session_h2_connect_udp(
                reply_sink,
                cfg,
                transport,
                reuse_scope,
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        Outbound::Masque {
            server,
            port: sport,
            username,
            password,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            port_hopping,
        } => {
            if shadow_tls.is_some() {
                bail!("MASQUE CONNECT-UDP does not support ShadowTLS");
            }
            let underlying = match underlying {
                PreparedUnderlying::DatagramDial(dial) => Some(dial),
                PreparedUnderlying::None => None,
                PreparedUnderlying::Datagram(_) => {
                    bail!("invalid one-shot datagram transport prepared for MASQUE")
                }
                PreparedUnderlying::Stream(_) | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid stream transport prepared for MASQUE")
                }
            };
            let config = crate::runtime::outbound::h3_connect::H3ConnectConfig {
                server,
                port: sport,
                username,
                password,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                client_identity,
                server_cert_verify_name,
                headers: None,
                max_streams: 0,
                alpn,
                port_hopping,
                client_random: None,
            };
            session_masque_connect_udp(
                reply_sink,
                config,
                reuse_scope,
                underlying,
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        Outbound::Hysteria2 {
            server,
            port: sport,
            password,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            port_hopping,
            salamander,
            gecko,
            download_bandwidth,
            upload_bandwidth,
        } => {
            let underlying = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Datagram(datagram) => Some(datagram),
                PreparedUnderlying::DatagramDial(_) => {
                    bail!("invalid reusable datagram transport prepared for Hysteria2")
                }
                PreparedUnderlying::Stream(_) | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid stream transport prepared for Hysteria2")
                }
            };
            let down = download_bandwidth
                .as_deref()
                .and_then(crate::runtime::outbound::brutal::parse_bandwidth_bps);
            let up = upload_bandwidth
                .as_deref()
                .and_then(crate::runtime::outbound::brutal::parse_bandwidth_bps)
                .or(down);
            let cfg = Hy2Config {
                server,
                port: sport,
                password,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                client_identity,
                server_cert_verify_name,
                port_hopping,
                salamander,
                gecko,
                download_bandwidth_bps: down,
                upload_bandwidth_bps: up,
            };
            session_hy2(
                reply_sink,
                cfg,
                underlying,
                reuse_scope,
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        Outbound::Tuic {
            server,
            port: sport,
            token,
            uuid,
            password,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            port_hopping,
        } => {
            let underlying = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Datagram(datagram) => Some(datagram),
                PreparedUnderlying::DatagramDial(_) => {
                    bail!("invalid reusable datagram transport prepared for TUIC")
                }
                PreparedUnderlying::Stream(_) | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid stream transport prepared for TUIC")
                }
            };
            let cfg = TuicConfig {
                server,
                port: sport,
                token,
                uuid,
                password,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                client_identity,
                server_cert_verify_name,
                port_hopping,
            };
            session_tuic(
                reply_sink,
                cfg,
                underlying,
                reuse_scope,
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        Outbound::Snell {
            server,
            port: sport,
            udp_port,
            psk,
            version,
            ech_config,
            obfs_host,
            ..
        } => {
            if version < 3 {
                bail!("Snell v{version} does not support UDP relay (v3+)");
            }
            let transport = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Stream(stream) => Some(stream),
                PreparedUnderlying::Datagram(_)
                | PreparedUnderlying::DatagramDial(_)
                | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid datagram transport prepared for Snell")
                }
            };
            let ech = ech_config.as_ref().map(|config| SnellUdpEch {
                config,
                obfs_host: obfs_host.as_deref(),
                reuse_scope: &reuse_scope,
            });
            let endpoint = SnellUdpServer {
                server,
                port: udp_port.unwrap_or(sport),
                psk,
                version,
            };
            let path = SnellStreamPath {
                shadow_tls,
                transport,
                opts,
            };
            session_snell(reply_sink, endpoint, path, ech, rx, idle_timeout, metrics).await
        }
        Outbound::SnellV6 {
            server,
            port: sport,
            udp_port,
            psk,
            user_key,
            mode,
            ..
        } => {
            let transport = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Stream(stream) => Some(stream),
                PreparedUnderlying::Datagram(_)
                | PreparedUnderlying::DatagramDial(_)
                | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid datagram transport prepared for Snell v6")
                }
            };
            let stream = dial_shadowable_stream(
                transport.as_ref(),
                &server,
                udp_port.unwrap_or(sport),
                shadow_tls.as_ref(),
                opts,
            )
            .await?;
            let client = crate::runtime::outbound::snell::v6::client::SnellV6Client::new(
                psk.as_bytes().to_vec(),
                user_key.as_bytes().to_vec(),
                mode,
            );
            session_snell_v6(reply_sink, client, stream, rx, idle_timeout).await
        }
        Outbound::AnyTls {
            server,
            port: sport,
            password,
            cdn,
            udp_relay,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            client_fingerprint,
            reuse,
        } => {
            if !udp_relay {
                bail!("AnyTLS UDP relay is disabled");
            }
            let transport = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Stream(underlying) => Some(underlying),
                PreparedUnderlying::Datagram(_)
                | PreparedUnderlying::DatagramDial(_)
                | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid datagram transport prepared for AnyTLS")
                }
            };
            let dial = AnyTlsUdpDial {
                endpoint: crate::runtime::outbound::anytls::AnyTlsEndpoint {
                    server: &server,
                    port: sport,
                    password: &password,
                    cdn: cdn.as_ref(),
                    tls: crate::runtime::transport::tls::TlsSettings {
                        sni: sni.as_deref(),
                        skip_cert_verify,
                        fingerprint: server_cert_fingerprint_sha256,
                        alpn: &alpn,
                        verify_name: server_cert_verify_name.as_deref(),
                        client_identity: client_identity.as_deref(),
                        client_fingerprint,
                        client_random: None,
                    },
                },
                reuse,
                reuse_scope,
                shadow_tls,
                transport,
                opts,
            };
            session_anytls(reply_sink, dial, rx, idle_timeout).await
        }
        Outbound::Vmess {
            server,
            port: sport,
            uuid,
            security,
            tls,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            client_fingerprint,
            aead,
            ws,
            ws_path,
            ws_headers,
            ws_http_upgrade,
        } => {
            let transport = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Stream(underlying) => Some(underlying),
                PreparedUnderlying::Datagram(_)
                | PreparedUnderlying::DatagramDial(_)
                | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid datagram transport prepared for VMess")
                }
            };
            let dial = VmessUdpDial {
                server,
                sport,
                uuid,
                security,
                use_tls: tls,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                verify_name: server_cert_verify_name,
                client_identity: client_identity.as_deref().cloned(),
                client_fingerprint,
                legacy: !aead,
                ws,
                ws_path,
                ws_headers,
                ws_http_upgrade,
                shadow_tls,
                transport,
                opts,
            };
            session_vmess(reply_sink, dial, rx, idle_timeout).await
        }
        Outbound::Vless(config) => {
            let transport = match underlying {
                PreparedUnderlying::None => None,
                PreparedUnderlying::Stream(underlying) => Some(underlying),
                PreparedUnderlying::Datagram(_)
                | PreparedUnderlying::DatagramDial(_)
                | PreparedUnderlying::Socks5 { .. } => {
                    bail!("invalid datagram transport prepared for VLESS")
                }
            };
            session_vless(
                reply_sink,
                Arc::from(config),
                shadow_tls,
                transport,
                opts,
                rx,
                idle_timeout,
            )
            .await
        }
        Outbound::WireGuard(_) => {
            let session = wireguard_session
                .context("WireGuard UDP session was not prepared by the policy engine")?;
            let mut datagram = session.open_udp().await?;
            let mut rx = rx;
            let mut idle = IdleTimer::new(idle_timeout);
            loop {
                tokio::select! {
                    packet = rx.recv() => {
                        let Some((host, port, payload)) = packet else {
                            return Ok(());
                        };
                        datagram.send(&host, port, &payload).await?;
                    }
                    reply = datagram.recv() => {
                        let (host, port, payload) = reply?;
                        reply_sink.send_owned(host, port, payload).await?;
                    }
                    _ = idle.restart() => {
                        if rx.is_empty() {
                            return Ok(());
                        }
                    }
                }
            }
        }
        Outbound::Tailscale(_) => {
            let session = tailscale_session
                .context("Tailscale UDP session was not prepared by the policy engine")?;
            let _lease = session.lease();
            match underlying {
                PreparedUnderlying::None => {}
                PreparedUnderlying::Datagram(_)
                | PreparedUnderlying::DatagramDial(_)
                | PreparedUnderlying::Stream(_)
                | PreparedUnderlying::Socks5 { .. } => {
                    bail!("Tailscale received an unexpected prepared underlying transport")
                }
            }
            let address = session.socks_address();
            let server = address.ip().to_string();
            session_socks5(
                reply_sink,
                Socks5UdpServer::plain(&server, address.port()),
                Socks5UdpTransport {
                    tailscale_session: Some(Arc::clone(&session)),
                    ..Socks5UdpTransport::default()
                },
                opts,
                rx,
                idle_timeout,
                metrics,
            )
            .await
        }
        Outbound::External(_) => {
            let process = external_process
                .context("external UDP process was not prepared by the policy engine")?;
            match underlying {
                PreparedUnderlying::None => {}
                PreparedUnderlying::Datagram(_)
                | PreparedUnderlying::DatagramDial(_)
                | PreparedUnderlying::Stream(_)
                | PreparedUnderlying::Socks5 { .. } => {
                    bail!("external received an unexpected prepared underlying transport")
                }
            }
            let control = process.connect_local(opts.timeout).await?;
            let server = std::net::Ipv4Addr::LOCALHOST.to_string();
            session_socks5(
                reply_sink,
                Socks5UdpServer::plain(&server, 0),
                Socks5UdpTransport {
                    control: Some(control),
                    ..Socks5UdpTransport::default()
                },
                opts,
                rx,
                idle_timeout,
                metrics,
            )
            .await
        }
        other => bail!(
            "udp relay not implemented for {:?}",
            std::mem::discriminant(&other)
        ),
    }
}

/// Multiplexes one policy session over a tunnel per destination, which
/// protocols without in-band addressing (VMess, VLESS) need for UDP.
/// Marks a per-destination flow that failed while opening its carrier
/// (dial, TLS, WebSocket/HTTPUpgrade or protocol handshake), as opposed to
/// closing after it was established.
#[derive(Debug)]
struct UdpFlowOpenFailed;

impl std::fmt::Display for UdpFlowOpenFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("could not open the UDP tunnel")
    }
}

/// Tag an error from a flow's open phase so the session can surface it.
fn flow_open_failed(error: anyhow::Error) -> anyhow::Error {
    error.context(UdpFlowOpenFailed)
}

fn try_send_flow_reply(
    replies: &mpsc::Sender<UdpSessionPacket>,
    packet: UdpSessionPacket,
    label: &str,
) -> Result<()> {
    match replies.try_send(packet) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Full((host, port, _))) => {
            debug!(
                %host,
                port,
                flow = label,
                "dropping UDP reply because the reply channel is full"
            );
            Ok(())
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            bail!("{label} reply receiver closed")
        }
    }
}

#[derive(Clone)]
struct DestinationFlow {
    id: u64,
    tx: mpsc::Sender<Vec<u8>>,
}

fn remove_destination_flow(
    destinations: &mut HashMap<(String, u16), DestinationFlow>,
    key: &(String, u16),
    flow_id: u64,
) {
    if destinations.get(key).is_some_and(|flow| flow.id == flow_id) {
        destinations.remove(key);
    }
}

pub(super) async fn run_destination_flows<F, Fut>(
    label: &'static str,
    limit: usize,
    flow_queue_capacity: usize,
    reply_sink: UdpReplySink,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
    open_flow: F,
) -> Result<()>
where
    F: Fn((String, u16), mpsc::Receiver<Vec<u8>>, mpsc::Sender<UdpSessionPacket>) -> Fut,
    Fut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let mut destinations: HashMap<(String, u16), DestinationFlow> = HashMap::new();
    let mut next_flow_id = 0u64;
    let mut flows = tokio::task::JoinSet::new();
    let (flow_reply_tx, mut flow_reply_rx) = mpsc::channel::<UdpSessionPacket>(256);

    let mut idle = IdleTimer::new(idle_timeout);
    // Until a reply proves the carrier works, an open failure means the
    // server (or its transport) rejected the session; ending the session
    // reports that error to the consumer instead of a silent receive timeout.
    let mut delivered_reply = false;
    let result = loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break Ok(()); };
                let key = (host, port);
                let flow = match destinations.get(&key).cloned() {
                    Some(flow) if !flow.tx.is_closed() => flow,
                    _ => {
                        destinations.remove(&key);
                        if destinations.len() >= limit {
                            destinations.retain(|_, flow| !flow.tx.is_closed());
                        }
                        if destinations.len() >= limit {
                            break Err(anyhow::anyhow!(
                                "{label} destination limit ({limit}) reached"
                            ));
                        }
                        next_flow_id += 1;
                        let flow_id = next_flow_id;
                        let (flow_tx, flow_rx) = mpsc::channel(flow_queue_capacity);
                        let flow_key = key.clone();
                        let future = open_flow(key.clone(), flow_rx, flow_reply_tx.clone());
                        crate::runtime::dns::spawn_connector_task_in(&mut flows, async move {
                            (flow_key, flow_id, future.await)
                        });
                        let flow = DestinationFlow {
                            id: flow_id,
                            tx: flow_tx,
                        };
                        destinations.insert(key.clone(), flow.clone());
                        flow
                    }
                };
                match flow.tx.try_send(payload) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        debug!(
                            host = %key.0,
                            port = key.1,
                            flow = label,
                            "dropping UDP datagram because the destination flow queue is full"
                        );
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        remove_destination_flow(&mut destinations, &key, flow.id);
                    }
                }
            }
            reply = flow_reply_rx.recv() => {
                let Some((host, port, payload)) = reply else {
                    break Err(anyhow::anyhow!("{label} reply channel closed"));
                };
                delivered_reply = true;
                if let Err(error) = reply_sink.send_owned(host, port, payload).await {
                    break Err(error);
                }
            }
            completed = flows.join_next(), if !flows.is_empty() => {
                match completed {
                    Some(Ok((key, flow_id, Ok(())))) => {
                        remove_destination_flow(&mut destinations, &key, flow_id);
                    }
                    Some(Ok((key, flow_id, Err(error))))
                        if !delivered_reply
                            && error.downcast_ref::<UdpFlowOpenFailed>().is_some() =>
                    {
                        remove_destination_flow(&mut destinations, &key, flow_id);
                        break Err(error.context(format!(
                            "{label} flow to {}:{}",
                            key.0, key.1
                        )));
                    }
                    Some(Ok((key, flow_id, Err(error)))) => {
                        remove_destination_flow(&mut destinations, &key, flow_id);
                        debug!(host = %key.0, port = key.1, %error, "{label} flow closed");
                    }
                    Some(Err(error)) => break Err(anyhow::anyhow!(
                        "{label} flow task failed: {error}"
                    )),
                    None => break Err(anyhow::anyhow!("{label} flow set stopped")),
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

const UDP_INITIAL_RECEIVE_BUFFER_SIZE: usize = 2 * 1024;
const UDP_MAX_DATAGRAM_SIZE: usize = u16::MAX as usize;

fn grow_udp_receive_buffer(buffer: &mut Vec<u8>) -> bool {
    if buffer.len() >= UDP_MAX_DATAGRAM_SIZE {
        return false;
    }
    let next = buffer
        .len()
        .saturating_mul(2)
        .clamp(UDP_INITIAL_RECEIVE_BUFFER_SIZE, UDP_MAX_DATAGRAM_SIZE);
    buffer.resize(next, 0);
    true
}
