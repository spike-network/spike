use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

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
            session_ss(
                reply_sink,
                &server,
                udp_port.unwrap_or(sport),
                method,
                &password,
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
            session_socks5(
                reply_sink,
                &server,
                sport,
                username.as_deref(),
                password.as_deref(),
                tls,
                sni.as_deref(),
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                &alpn,
                server_cert_verify_name.as_deref(),
                client_identity.as_deref(),
                shadow_tls.as_ref(),
                control,
                datagram,
                None,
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
            session_trojan(
                reply_sink,
                &server,
                sport,
                &password,
                sni.as_deref(),
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                &alpn,
                server_cert_verify_name.as_deref(),
                client_identity.as_deref(),
                ws,
                ws_path.as_deref(),
                ws_headers.as_deref(),
                ws_http_upgrade,
                transport,
                opts,
                rx,
                idle_timeout,
            )
            .await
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
            headers,
            max_streams,
            udp_relay,
            trust_tunnel,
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
                headers,
                max_streams,
                trust_tunnel,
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
            session_snell(
                reply_sink,
                &server,
                udp_port.unwrap_or(sport),
                &psk,
                version,
                shadow_tls,
                transport,
                opts,
                rx,
                idle_timeout,
                metrics,
                ech_config.as_ref(),
                obfs_host.as_deref(),
                &reuse_scope,
            )
            .await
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
            let transport = Some(
                dial_shadowable_stream(
                    transport.as_ref(),
                    &server,
                    udp_port.unwrap_or(sport),
                    shadow_tls.as_ref(),
                    opts,
                )
                .await?,
            );
            let client = crate::runtime::outbound::snell::v6::client::SnellV6Client::new(
                psk.as_bytes().to_vec(),
                user_key.as_bytes().to_vec(),
                mode,
            );
            session_snell_v6(
                reply_sink,
                client,
                server.as_str(),
                udp_port.unwrap_or(sport),
                transport,
                opts,
                rx,
                idle_timeout,
            )
            .await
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
            session_anytls(
                reply_sink,
                &server,
                sport,
                &password,
                cdn.as_ref(),
                sni.as_deref(),
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                &alpn,
                server_cert_verify_name.as_deref(),
                client_identity.as_deref(),
                reuse,
                shadow_tls,
                reuse_scope,
                transport,
                opts,
                rx,
                idle_timeout,
            )
            .await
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
            session_vmess(
                reply_sink,
                &server,
                sport,
                &uuid,
                security,
                tls,
                sni.as_deref(),
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                &alpn,
                server_cert_verify_name.as_deref(),
                client_identity.as_deref(),
                !aead,
                ws,
                ws_path.as_deref(),
                ws_headers.as_deref(),
                ws_http_upgrade,
                shadow_tls,
                transport,
                opts,
                rx,
                idle_timeout,
            )
            .await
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
            session_socks5(
                reply_sink,
                &address.ip().to_string(),
                address.port(),
                None,
                None,
                false,
                None,
                false,
                None,
                &[],
                None,
                None,
                None,
                None,
                None,
                Some(Arc::clone(&session)),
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
            session_socks5(
                reply_sink,
                &std::net::Ipv4Addr::LOCALHOST.to_string(),
                0,
                None,
                None,
                false,
                None,
                false,
                None,
                &[],
                None,
                None,
                None,
                Some(control),
                None,
                None,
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

#[allow(clippy::too_many_arguments)] // mirrors the AnyTLS policy parameters
async fn session_anytls(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    password: &str,
    cdn: Option<&crate::profile::AnyTlsCdn>,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::transport::tls::TlsClientIdentity>,
    reuse: bool,
    shadow_tls: Option<ShadowTlsConfig>,
    reuse_scope: String,
    transport: Option<StreamUnderlying>,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let custom_transport = transport.is_some() || shadow_tls.is_some();
    let stream = if custom_transport && reuse {
        let reuse_scope = transport
            .as_ref()
            .map(|transport| transport.reuse_scope.clone())
            .unwrap_or(reuse_scope);
        crate::runtime::outbound::anytls::dial_anytls_udp_over_reused(
            reuse_scope,
            server,
            sport,
            password,
            cdn,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            verify_name,
            client_identity,
            opts.timeout,
            || async move {
                let stream = dial_shadowable_stream(
                    transport.as_ref(),
                    server,
                    sport,
                    shadow_tls.as_ref(),
                    opts,
                )
                .await?;
                crate::runtime::outbound::anytls::wrap_carrier(
                    stream,
                    server,
                    sport,
                    cdn,
                    sni,
                    skip_cert_verify,
                    server_cert_fingerprint_sha256,
                    alpn,
                    verify_name,
                    client_identity,
                    opts.timeout,
                )
                .await
                .context("AnyTLS UDP TLS over underlying-proxy")
            },
        )
        .await?
    } else if custom_transport {
        let stream =
            dial_shadowable_stream(transport.as_ref(), server, sport, shadow_tls.as_ref(), opts)
                .await?;
        let stream = crate::runtime::outbound::anytls::wrap_carrier(
            stream,
            server,
            sport,
            cdn,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            verify_name,
            client_identity,
            opts.timeout,
        )
        .await
        .context("AnyTLS UDP TLS over underlying-proxy")?;
        crate::runtime::outbound::anytls::dial_anytls_udp_over(stream, password, opts.timeout)
            .await?
    } else {
        crate::runtime::outbound::anytls::dial_anytls_udp(
            server,
            sport,
            password,
            cdn,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            verify_name,
            client_identity,
            &reuse_scope,
            reuse,
            opts,
        )
        .await?
    };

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
pub(super) enum VmessUdpFailureStage {
    WriteDatagram,
    Flush,
}

pub(super) fn vmess_udp_failure_drops_tunnel(
    stage: VmessUdpFailureStage,
    error: &std::io::Error,
) -> bool {
    stage == VmessUdpFailureStage::Flush || error.kind() != std::io::ErrorKind::InvalidInput
}

#[derive(Clone)]
struct VmessUdpDial {
    server: String,
    sport: u16,
    uuid: String,
    security: crate::runtime::outbound::vmess::VmessSecurity,
    use_tls: bool,
    sni: Option<String>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: Vec<String>,
    verify_name: Option<String>,
    client_identity: Option<crate::runtime::transport::tls::TlsClientIdentity>,
    legacy: bool,
    ws: bool,
    ws_path: Option<String>,
    ws_headers: Option<String>,
    ws_http_upgrade: bool,
    shadow_tls: Option<ShadowTlsConfig>,
    transport: Option<StreamUnderlying>,
    opts: DialOptions,
}

/// Per-destination VMess UDP (CMD=0x02) tunnels multiplexed on one policy session.
#[allow(clippy::too_many_arguments)] // per-destination session params
async fn session_vmess(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    uuid: &str,
    security: crate::runtime::outbound::vmess::VmessSecurity,
    use_tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::transport::tls::TlsClientIdentity>,
    legacy: bool,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    ws_http_upgrade: bool,
    shadow_tls: Option<ShadowTlsConfig>,
    transport: Option<StreamUnderlying>,
    opts: DialOptions,
    rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let dial = VmessUdpDial {
        server: server.to_string(),
        sport,
        uuid: uuid.to_string(),
        security,
        use_tls,
        sni: sni.map(str::to_string),
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn: alpn.to_vec(),
        verify_name: verify_name.map(str::to_string),
        client_identity: client_identity.cloned(),
        legacy,
        ws,
        ws_path: ws_path.map(str::to_string),
        ws_headers: ws_headers.map(str::to_string),
        ws_http_upgrade,
        shadow_tls,
        transport,
        opts,
    };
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

async fn run_destination_flows<F, Fut>(
    label: &'static str,
    limit: usize,
    reply_sink: UdpReplySink,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
    open_flow: F,
) -> Result<()>
where
    F: Fn((String, u16), mpsc::Receiver<Vec<u8>>, mpsc::Sender<UdpSessionPacket>) -> Fut,
    Fut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let mut destinations: HashMap<(String, u16), mpsc::Sender<Vec<u8>>> = HashMap::new();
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
                let key = (host.clone(), port);
                let sender = match destinations.get(&key) {
                    Some(sender) => sender.clone(),
                    None => {
                        if destinations.len() >= limit {
                            break Err(anyhow::anyhow!(
                                "{label} UDP destination limit ({limit}) reached"
                            ));
                        }
                        let (flow_tx, flow_rx) = mpsc::channel(8);
                        let flow_key = key.clone();
                        let flow = open_flow(key.clone(), flow_rx, flow_reply_tx.clone());
                        crate::runtime::dns::spawn_connector_task_in(&mut flows, async move {
                            (flow_key, flow.await)
                        });
                        destinations.insert(key.clone(), flow_tx.clone());
                        flow_tx
                    }
                };
                if sender.send(payload).await.is_err() {
                    destinations.remove(&key);
                }
            }
            reply = flow_reply_rx.recv() => {
                let Some((host, port, payload)) = reply else {
                    break Err(anyhow::anyhow!("{label} UDP reply channel closed"));
                };
                delivered_reply = true;
                if let Err(error) = reply_sink.send_owned(host, port, payload).await {
                    break Err(error);
                }
            }
            completed = flows.join_next(), if !flows.is_empty() => {
                match completed {
                    Some(Ok((key, Ok(())))) => {
                        destinations.remove(&key);
                    }
                    Some(Ok((key, Err(error))))
                        if !delivered_reply
                            && error.downcast_ref::<UdpFlowOpenFailed>().is_some() =>
                    {
                        break Err(error.context(format!(
                            "{label} UDP flow to {}:{}",
                            key.0, key.1
                        )));
                    }
                    Some(Ok((key, Err(error)))) => {
                        destinations.remove(&key);
                        debug!(host = %key.0, port = key.1, %error, "{label} UDP flow closed");
                    }
                    Some(Err(error)) => break Err(anyhow::anyhow!(
                        "{label} UDP flow task failed: {error}"
                    )),
                    None => break Err(anyhow::anyhow!("{label} UDP flow set stopped")),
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

/// Per-destination VLESS UDP (CMD=0x02) tunnels multiplexed on one policy session.
pub(super) async fn session_vless(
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

async fn vless_udp_flow(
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

async fn vmess_udp_flow(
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
                &dial.server,
                dial.sport,
                &dial.uuid,
                dial.security,
                dial.use_tls,
                dial.sni.as_deref(),
                dial.skip_cert_verify,
                dial.server_cert_fingerprint_sha256,
                &dial.alpn,
                dial.verify_name.as_deref(),
                dial.client_identity.as_ref(),
                dial.legacy,
                dial.ws,
                dial.ws_path.as_deref(),
                dial.ws_headers.as_deref(),
                dial.ws_http_upgrade,
                &destination.0,
                destination.1,
            )
            .await?
        } else {
            crate::runtime::outbound::vmess::dial_vmess_udp(
                &dial.server,
                dial.sport,
                &dial.uuid,
                dial.security,
                dial.use_tls,
                dial.sni.as_deref(),
                dial.skip_cert_verify,
                dial.server_cert_fingerprint_sha256,
                &dial.alpn,
                dial.verify_name.as_deref(),
                dial.client_identity.as_ref(),
                dial.legacy,
                dial.ws,
                dial.ws_path.as_deref(),
                dial.ws_headers.as_deref(),
                dial.ws_http_upgrade,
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

pub(super) async fn drive_vmess_udp_tunnel(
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

async fn session_h2_connect_udp(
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

struct H2ConnectUdpFlowDial {
    transport: Option<StreamUnderlying>,
    reuse_scope: String,
    opts: DialOptions,
}

async fn h2_connect_udp_flow(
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

async fn session_masque_connect_udp(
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

async fn masque_connect_udp_flow(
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

pub(super) async fn session_direct(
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

async fn recv_direct_udp(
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

/// Per-destination Shadowsocks UDP crypto, keyed once per session.
pub(super) enum SsUdpCrypto {
    Ss2022(Box<Ss2022UdpSession>),
    Aead2017(SsAead2017Udp),
    Stream(SsStreamUdp),
    /// `none` method: plaintext `addr || payload` datagrams.
    Plaintext,
}

impl SsUdpCrypto {
    pub(super) fn new(method: SsMethod, password: &str) -> Result<Self> {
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

    pub(super) fn seal(&mut self, host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>> {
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

    pub(super) fn open(&mut self, packet: &[u8]) -> Result<(String, u16, Vec<u8>)> {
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

#[allow(clippy::too_many_arguments)] // per-destination session params
async fn session_ss(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    method: SsMethod,
    password: &str,
    underlying: Option<PolicyDatagram>,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
    metrics: Arc<crate::runtime::stats::RuntimeMetrics>,
) -> Result<()> {
    if let Some(underlying) = underlying {
        return session_ss_over_policy(
            reply_sink,
            server,
            sport,
            method,
            password,
            underlying,
            rx,
            idle_timeout,
        )
        .await;
    }

    let destination = crate::runtime::outbound::resolve_addresses(server, sport, opts)
        .await?
        .into_iter()
        .next()
        .with_context(|| format!("no usable Shadowsocks UDP address for {server}:{sport}"))?;
    let socket = crate::runtime::outbound::bind_udp_socket(
        destination.is_ipv6(),
        opts.for_peer(destination.ip()),
    )?;
    let sock = metrics.meter_udp_socket(&socket);
    let mut crypto = SsUdpCrypto::new(method, password)?;
    let mut buf = vec![0u8; 65535];
    let mut idle = IdleTimer::new(idle_timeout);
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some((host, port, payload)) = msg else { break; };
                let packet = crypto.seal(&host, port, &payload)?;
                if let Err(e) = sock.send_to(&packet, &destination).await {
                    debug!(error = %e, "ss udp send");
                }
            }
            r = sock.recv_from(&mut buf) => {
                let (n, _) = r?;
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

#[allow(clippy::too_many_arguments)] // mirrors session_ss with its prepared transport
async fn session_ss_over_policy(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    method: SsMethod,
    password: &str,
    mut underlying: PolicyDatagram,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let mut crypto = SsUdpCrypto::new(method, password)?;
    let mut idle = IdleTimer::new(idle_timeout);
    loop {
        tokio::select! {
            message = rx.recv() => {
                let Some((host, port, payload)) = message else { break; };
                let packet = crypto.seal(&host, port, &payload)?;
                underlying
                    .send(server.to_string(), sport, packet)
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

#[allow(clippy::too_many_arguments)] // per-destination session params
pub(crate) async fn session_socks5(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    user: Option<&str>,
    pass: Option<&str>,
    tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::transport::tls::TlsClientIdentity>,
    shadow_tls: Option<&ShadowTlsConfig>,
    control: Option<AnyStream>,
    datagram: Option<PolicyDatagram>,
    tailscale_session: Option<Arc<crate::runtime::outbound::tailscale::TailscaleSession>>,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
    metrics: Arc<crate::runtime::stats::RuntimeMetrics>,
) -> Result<()> {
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
    if tls {
        control = crate::runtime::transport::tls::wrap_tls_stream_proxy_configured_with_identity(
            control,
            server,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            verify_name,
            client_identity,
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

async fn session_socks5_over_policy(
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
#[allow(clippy::too_many_arguments)] // per-destination session params
async fn session_snell(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    psk: &str,
    version: u8,
    shadow_tls: Option<ShadowTlsConfig>,
    transport: Option<StreamUnderlying>,
    opts: DialOptions,
    rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
    metrics: Arc<crate::runtime::stats::RuntimeMetrics>,
    ech_config: Option<&crate::runtime::outbound::snell::ech::Config>,
    obfs_host: Option<&str>,
    reuse_scope: &str,
) -> Result<()> {
    if let Some(config) = ech_config {
        let options = crate::runtime::outbound::snell::ech::Options {
            scope: reuse_scope,
            server,
            port: sport,
            psk,
            sni: obfs_host.unwrap_or(server),
            config,
            reuse: false,
            physical: opts.physical_identity(),
            timeout: opts.timeout,
        };
        let stream = crate::runtime::outbound::snell::ech::udp(options, || {
            dial_shadowable_stream(transport.as_ref(), server, sport, shadow_tls.as_ref(), opts)
        })
        .await?;
        return session_snell_udp_stream(reply_sink, stream, rx, idle_timeout, true).await;
    }
    if version == 5 {
        let quic_transport = match transport.as_ref() {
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
            server,
            sport,
            psk,
            shadow_tls,
            transport,
            quic_transport,
            opts,
            rx,
            idle_timeout,
        )
        .await;
    }
    session_snell_udp_over_tcp(
        reply_sink,
        server,
        sport,
        psk,
        version,
        shadow_tls.as_ref(),
        transport,
        opts,
        rx,
        idle_timeout,
    )
    .await
}

#[derive(Clone)]
enum SnellV5DestinationMode {
    QuicProxy(mpsc::Sender<Vec<u8>>),
    UdpOverTcp,
}

#[derive(Clone)]
enum SnellV5QuicTransport {
    Direct(Arc<crate::runtime::stats::RuntimeMetrics>),
    Policy(Box<DatagramUnderlying>),
}

/// Snell v5 chooses QUIC Proxy Mode when a destination's first datagram is a
/// QUIC Initial. One native UDP socket is required per destination because the
/// server keys its target mapping by the client's UDP source address. Other
/// traffic continues to share one lazily opened UDP-over-TCP tunnel.
#[allow(clippy::too_many_arguments)]
async fn session_snell_v5_auto_quic_proxy(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    psk: &str,
    shadow_tls: Option<ShadowTlsConfig>,
    stream_underlying: Option<StreamUnderlying>,
    quic_transport: Option<SnellV5QuicTransport>,
    opts: DialOptions,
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
                        crate::runtime::dns::spawn_connector_task_in(&mut transports, snell_v5_quic_proxy_flow(
                            server.to_string(),
                            sport,
                            psk.to_string(),
                            host.clone(),
                            port,
                            payload,
                            flow_rx,
                            transport_reply_tx.clone(),
                            quic_transport
                                .clone()
                                .context("Snell v5 QUIC transport disappeared")?,
                            opts,
                        ));
                        destinations.insert(key, SnellV5DestinationMode::QuicProxy(sender));
                        quic_proxy_flow_count += 1;
                    }
                    None => {
                        let sender = if let Some(sender) = udp_over_tcp.as_ref() {
                            sender.clone()
                        } else {
                            let (sender, transport_rx) = mpsc::channel(256);
                            let server = server.to_string();
                            let psk = psk.to_string();
                            let shadow_tls = shadow_tls.clone();
                            let transport_replies = transport_reply_tx.clone();
                            let stream_underlying = stream_underlying.clone();
                            crate::runtime::dns::spawn_connector_task_in(&mut transports, async move {
                                session_snell_udp_over_tcp(
                                    UdpReplySink::Channel(transport_replies),
                                    &server,
                                    sport,
                                    &psk,
                                    5,
                                    shadow_tls.as_ref(),
                                    stream_underlying,
                                    opts,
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

#[allow(clippy::too_many_arguments)]
async fn snell_v5_quic_proxy_flow(
    server: String,
    sport: u16,
    psk: String,
    host: String,
    port: u16,
    first_payload: Vec<u8>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<UdpSessionPacket>,
    transport: SnellV5QuicTransport,
    opts: DialOptions,
) -> Result<()> {
    match transport {
        SnellV5QuicTransport::Direct(metrics) => {
            snell_v5_quic_proxy_flow_direct(
                &server,
                sport,
                &psk,
                &host,
                port,
                first_payload,
                rx,
                replies,
                opts,
                &metrics,
            )
            .await
        }
        SnellV5QuicTransport::Policy(underlying) => {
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

#[allow(clippy::too_many_arguments)]
async fn snell_v5_quic_proxy_flow_direct(
    server: &str,
    sport: u16,
    psk: &str,
    host: &str,
    port: u16,
    first_payload: Vec<u8>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<UdpSessionPacket>,
    opts: DialOptions,
    metrics: &crate::runtime::stats::RuntimeMetrics,
) -> Result<()> {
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

async fn connect_snell_v5_quic_proxy_socket(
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

fn snell_v5_quic_proxy_wire(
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

#[allow(clippy::too_many_arguments)]
async fn session_snell_udp_over_tcp(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    psk: &str,
    version: u8,
    shadow_tls: Option<&ShadowTlsConfig>,
    transport: Option<StreamUnderlying>,
    opts: DialOptions,
    rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    use crate::runtime::outbound::snell::{SnellConn, SnellLegacyConn};
    let stream =
        dial_shadowable_stream(transport.as_ref(), server, sport, shadow_tls, opts).await?;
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

async fn session_snell_udp_stream(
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

fn encode_snell_udp(host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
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
fn parse_snell_udp_reply(packet: &[u8]) -> Result<(String, u16, Vec<u8>)> {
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

#[allow(clippy::too_many_arguments)] // per-destination session params
async fn session_trojan(
    reply_sink: UdpReplySink,
    server: &str,
    sport: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&crate::runtime::transport::tls::TlsClientIdentity>,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    ws_http_upgrade: bool,
    transport: Option<AnyStream>,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let stream = match transport {
        Some(transport) => {
            crate::runtime::outbound::trojan::open_udp_tunnel_over(
                transport,
                server,
                sport,
                password,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                verify_name,
                client_identity,
                ws,
                ws_path,
                ws_headers,
                ws_http_upgrade,
            )
            .await?
        }
        None => {
            crate::runtime::outbound::trojan::open_udp_tunnel(
                server,
                sport,
                password,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                verify_name,
                client_identity,
                ws,
                ws_path,
                ws_headers,
                ws_http_upgrade,
                opts,
            )
            .await?
        }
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

async fn session_hy2(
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

async fn session_tuic(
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

#[allow(clippy::too_many_arguments)] // session parameters include optional chained transport
async fn session_snell_v6(
    reply_sink: UdpReplySink,
    client: crate::runtime::outbound::snell::v6::client::SnellV6Client,
    server: &str,
    port: u16,
    transport: Option<AnyStream>,
    opts: DialOptions,
    mut rx: mpsc::Receiver<UdpSessionPacket>,
    idle_timeout: Duration,
) -> Result<()> {
    let stream = match transport {
        Some(stream) => stream,
        None => {
            let tcp = crate::runtime::outbound::tcp_connect(server, port, opts)
                .await
                .with_context(|| format!("snell v6 udp connect {server}:{port}"))?;
            AnyStream::new(tcp)
        }
    };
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
