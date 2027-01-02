//! SOCKS5 inbound (no-auth CONNECT).

use crate::runtime::group::PolicyEngine;
use crate::runtime::http_inspect::{InspectAction, PrefixedStream, peek_inspect_hint};
use crate::runtime::inbound::http::run_inspect_session;
use crate::runtime::inbound::{
    ActivityStream, InboundCtx, base_meta, log_outbound_connected, outbound_route_snapshot,
    record_data_plane_fallback_chain, record_data_plane_request,
};
use crate::runtime::reject::{RejectDecision, RejectPolicy};
use crate::runtime::relay::{RelayObservers, relay_observing};
use crate::runtime::stats::{ConnectionLog, format_error_chain};
use anyhow::{Result, bail};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{info, warn};

struct HandshakeBuf {
    buf: [u8; 512],
    pos: usize,
    len: usize,
}

impl HandshakeBuf {
    fn from_prefix(prefix: &[u8]) -> Self {
        let mut buf = [0u8; 512];
        let len = prefix.len().min(buf.len());
        buf[..len].copy_from_slice(&prefix[..len]);
        Self { buf, pos: 0, len }
    }

    async fn read_exact<S: AsyncRead + Unpin>(
        &mut self,
        client: &mut S,
        mut dst: &mut [u8],
    ) -> std::io::Result<()> {
        while !dst.is_empty() {
            if self.pos < self.len {
                let take = dst.len().min(self.len - self.pos);
                dst[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
                self.pos += take;
                dst = &mut dst[take..];
                continue;
            }
            let n = client.read(&mut self.buf).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "early eof during SOCKS5 handshake",
                ));
            }
            self.pos = 0;
            self.len = n;
        }
        Ok(())
    }

    fn take_remaining(&mut self) -> Vec<u8> {
        if self.pos >= self.len {
            return Vec::new();
        }
        let leftover = self.buf[self.pos..self.len].to_vec();
        self.pos = self.len;
        leftover
    }
}

pub async fn handle_socks5<S>(
    mut client: S,
    peer: SocketAddr,
    local_ip: IpAddr,
    initial: &[u8],
    ctx: InboundCtx,
    engine: Arc<PolicyEngine>,
    conn_log: Arc<ConnectionLog>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(&first) = initial.first() else {
        bail!("empty SOCKS5 greeting");
    };
    if first != 0x05 {
        bail!("not SOCKS5");
    }
    let mut handshake = HandshakeBuf::from_prefix(&initial[1..]);
    let mut count = [0u8; 1];
    handshake.read_exact(&mut client, &mut count).await?;
    let mut methods_buf = [0u8; 255];
    let methods = &mut methods_buf[..count[0] as usize];
    if !methods.is_empty() {
        handshake.read_exact(&mut client, methods).await?;
    }
    let selected = select_auth_method(methods, ctx.proxy_auth.is_some());
    client.write_all(&[0x05, selected]).await?;
    if selected == 0xff {
        bail!("SOCKS5 client did not offer an acceptable authentication method");
    }
    if selected == 0x02 {
        let auth = ctx
            .proxy_auth
            .as_ref()
            .expect("selected auth requires config");
        if !authenticate_username_password(&mut client, &mut handshake, auth).await? {
            return Ok(());
        }
    }

    let mut req = [0u8; 4];
    handshake.read_exact(&mut client, &mut req).await?;
    if req[0] != 0x05 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        bail!("SOCKS5 bad version");
    }
    match req[1] {
        0x01 => {
            // CONNECT
            let (host, port) = read_socks_addr(&mut client, &mut handshake, req[3]).await?;
            let leftover = handshake.take_remaining();
            let route = ctx
                .resolve_policy(base_meta(peer, ctx.in_port, &host, port, "TCP"))
                .await;
            let policy_name = route.policy.clone();
            let mut connection = ctx
                .start_connection(
                    &conn_log,
                    peer.to_string(),
                    host.clone(),
                    port,
                    policy_name.clone(),
                    "socks5",
                )
                .await;
            let cid = connection.id();
            ctx.activity.bind(cid, connection.activity_marker());
            record_data_plane_request(&engine, &conn_log, cid, &route, &host).await;

            if let Some(policy) = RejectPolicy::from_name(&policy_name) {
                record_data_plane_fallback_chain(&policy_name);
                finish_socks_reject(&mut client, &ctx, &host, policy).await?;
                conn_log
                    .finish(cid, false, Some(format!("rejected by {policy}")))
                    .await;
                return Ok(());
            }

            let capture_auto_mitm = ctx.http_capture.auto_mitm_enabled_for(&host).await;
            let mut named = ctx
                .http_inspect
                .named_action(&ctx.general, peer.ip(), &host, port);
            if capture_auto_mitm && matches!(named, InspectAction::None) {
                named = ctx.http_inspect.automatic_capture_action(&host, port, None);
            }
            if !matches!(named, InspectAction::None) {
                info!(%peer, %host, port, id = cid, "SOCKS5 CONNECT MITM");
                let result = connection
                    .run(async {
                        socks_reply(&mut client, 0x00).await?;
                        Box::pin(run_inspect_session(
                            &ctx, &engine, client, &leftover, peer, named, port,
                        ))
                        .await
                    })
                    .await;
                let killed = connection.kill_requested();
                conn_log
                    .finish(
                        cid,
                        result.is_ok(),
                        result.as_ref().err().map(format_error_chain),
                    )
                    .await;
                if !killed {
                    result?;
                }
                return Ok(());
            }

            if ctx.http_inspect.may_need_peek(&ctx.general, &host, port)
                || (capture_auto_mitm && host.parse::<std::net::IpAddr>().is_ok())
            {
                let result = connection
                    .run(async {
                        socks_reply(&mut client, 0x00).await?;
                        let mut client = PrefixedStream::new(client, leftover);
                        let hint = peek_inspect_hint(&mut client).await;
                        // A peek that timed out before any byte leaves it to the relay.
                        let sniffed = !hint.prefix().is_empty();
                        if sniffed {
                            conn_log.set_protocol(cid, hint.protocol()).await;
                        }
                        let observers = RelayObservers::record(&conn_log, cid, !sniffed);
                        let mut action = ctx.http_inspect.peeked_action(
                            &ctx.general,
                            peer.ip(),
                            &host,
                            port,
                            &hint,
                        );
                        if capture_auto_mitm && matches!(action, InspectAction::None) {
                            action =
                                ctx.http_inspect
                                    .automatic_capture_action(&host, port, Some(&hint));
                        }
                        if !matches!(action, InspectAction::None) {
                            info!(%peer, %host, port, id = cid, "SOCKS5 CONNECT MITM");
                            return Box::pin(run_inspect_session(
                                &ctx,
                                &engine,
                                client,
                                hint.prefix(),
                                peer,
                                action,
                                port,
                            ))
                            .await;
                        }
                        let remote = engine
                            .dial_with_resolution(
                                &policy_name,
                                &host,
                                port,
                                route.resolved_addresses,
                                Some(Arc::clone(&ctx.dns)),
                                route.proxy_target,
                            )
                            .await?;
                        let resolved = outbound_route_snapshot(&remote);
                        log_outbound_connected(&engine, &conn_log, cid, resolved).await;
                        info!(%peer, %host, port, id = cid, "SOCKS5 CONNECT");
                        let remote = ActivityStream::remote(remote, ctx.activity.clone());
                        let client = PrefixedStream::new(client, hint.into_prefix());
                        relay_observing(client, remote, observers).await
                    })
                    .await;
                let killed = connection.kill_requested();
                if result.is_err() && !killed {
                    record_data_plane_fallback_chain(&policy_name);
                }
                conn_log
                    .finish(
                        cid,
                        result.is_ok(),
                        result.as_ref().err().map(format_error_chain),
                    )
                    .await;
                if !killed {
                    result?;
                }
                return Ok(());
            }

            match connection
                .run(engine.dial_with_resolution(
                    &policy_name,
                    &host,
                    port,
                    route.resolved_addresses,
                    Some(Arc::clone(&ctx.dns)),
                    route.proxy_target,
                ))
                .await
            {
                Ok(remote) => {
                    let resolved = outbound_route_snapshot(&remote);
                    log_outbound_connected(&engine, &conn_log, cid, resolved).await;
                    info!(%peer, %host, port, id = cid, "SOCKS5 CONNECT");
                    let remote = ActivityStream::remote(remote, ctx.activity.clone());
                    let result = connection
                        .run(async {
                            socks_reply(&mut client, 0x00).await?;
                            let observers = RelayObservers::record(&conn_log, cid, true);
                            if leftover.is_empty() {
                                relay_observing(client, remote, observers).await
                            } else {
                                relay_observing(
                                    PrefixedStream::new(client, leftover),
                                    remote,
                                    observers,
                                )
                                .await
                            }
                        })
                        .await;
                    let killed = connection.kill_requested();
                    conn_log
                        .finish(
                            cid,
                            result.is_ok(),
                            result.as_ref().err().map(format_error_chain),
                        )
                        .await;
                    if !killed {
                        result?;
                    }
                }
                Err(error) if connection.kill_requested() => {
                    record_data_plane_fallback_chain(&policy_name);
                    conn_log
                        .finish(cid, false, Some(format_error_chain(&error)))
                        .await;
                }
                Err(error) => {
                    record_data_plane_fallback_chain(&policy_name);
                    if let Some(policy) = crate::runtime::reject::policy_from_error(&error) {
                        finish_socks_reject(&mut client, &ctx, &host, policy).await?;
                        conn_log
                            .finish(cid, false, Some(format_error_chain(&error)))
                            .await;
                        return Ok(());
                    }
                    let detail = format_error_chain(&error);
                    warn!(error = %detail, %policy_name, id = cid, "SOCKS5 dial failed");
                    socks_reply(&mut client, 0x05).await?;
                    conn_log.finish(cid, false, Some(detail)).await;
                }
            }
        }
        0x03 => {
            // UDP ASSOCIATE — consume address (usually 0.0.0.0:0)
            let (_host, requested_udp_port) =
                read_socks_addr(&mut client, &mut handshake, req[3]).await?;
            let reply_ip = socks5_udp_reply_ip(local_ip, peer);
            let bind_ip = match reply_ip {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            let udp = tokio::net::UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
            let sock_ref = socket2::SockRef::from(&udp);
            for bytes in [4 * 1024 * 1024, 2 * 1024 * 1024] {
                if sock_ref.set_recv_buffer_size(bytes).is_ok() {
                    break;
                }
            }
            for bytes in [4 * 1024 * 1024, 2 * 1024 * 1024] {
                if sock_ref.set_send_buffer_size(bytes).is_ok() {
                    break;
                }
            }
            // Metadata must be enabled before a client can queue its first packet.
            // Dropping this borrowed receiver leaves the socket options enabled.
            let _ = engine.runtime_metrics().meter_udp_socket(&udp);
            let local = SocketAddr::new(reply_ip, udp.local_addr()?.port());
            socks_reply_addr(&mut client, 0x00, local).await?;
            info!(%peer, %local, "SOCKS5 UDP ASSOCIATE");
            super::socks5_udp::run_socks5_udp_associate(
                client,
                peer,
                requested_udp_port,
                udp,
                ctx,
                engine,
                conn_log,
            )
            .await?;
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            bail!("SOCKS5 command not supported");
        }
    }
    Ok(())
}

async fn finish_socks_reject<S>(
    client: &mut S,
    ctx: &InboundCtx,
    host: &str,
    policy: RejectPolicy,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    match ctx.general.reject_tracker.decide(policy, host) {
        RejectDecision::Drop => crate::runtime::reject::hold_drop().await,
        RejectDecision::Respond(RejectPolicy::Reject | RejectPolicy::NoDrop) => {
            socks_reply(client, 0x02).await?;
        }
        // Content-returning variants apply only to HTTP. Surge closes other
        // protocol connections without manufacturing a SOCKS error response.
        RejectDecision::Respond(_) => {}
    }
    Ok(())
}

fn select_auth_method(methods: &[u8], auth_required: bool) -> u8 {
    let wanted = if auth_required { 0x02 } else { 0x00 };
    if methods.contains(&wanted) {
        wanted
    } else {
        0xff
    }
}

async fn authenticate_username_password<S>(
    client: &mut S,
    handshake: &mut HandshakeBuf,
    auth: &crate::runtime::ProxyAuth,
) -> Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut header = [0u8; 2];
    handshake.read_exact(client, &mut header).await?;
    if header[0] != 0x01 || header[1] == 0 {
        client.write_all(&[0x01, 0x01]).await?;
        return Ok(false);
    }
    let mut username = [0u8; 255];
    let username = &mut username[..header[1] as usize];
    handshake.read_exact(client, username).await?;
    let mut password_length = [0u8; 1];
    handshake.read_exact(client, &mut password_length).await?;
    if password_length[0] == 0 {
        client.write_all(&[0x01, 0x01]).await?;
        return Ok(false);
    }
    let mut password = [0u8; 255];
    let password = &mut password[..password_length[0] as usize];
    handshake.read_exact(client, password).await?;
    let accepted = auth.verify_bytes(username, password);
    client
        .write_all(&[0x01, if accepted { 0x00 } else { 0x01 }])
        .await?;
    Ok(accepted)
}

async fn read_socks_addr<S>(
    client: &mut S,
    handshake: &mut HandshakeBuf,
    atyp: u8,
) -> Result<(String, u16)>
where
    S: AsyncRead + Unpin,
{
    match atyp {
        0x01 => {
            let mut b = [0u8; 6];
            handshake.read_exact(client, &mut b).await?;
            let host = std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string();
            Ok((host, u16::from_be_bytes([b[4], b[5]])))
        }
        0x03 => {
            let mut len = [0u8; 1];
            handshake.read_exact(client, &mut len).await?;
            let name_len = len[0] as usize;
            let mut buf = [0u8; 257];
            handshake
                .read_exact(client, &mut buf[..name_len + 2])
                .await?;
            Ok((
                String::from_utf8_lossy(&buf[..name_len]).into_owned(),
                u16::from_be_bytes([buf[name_len], buf[name_len + 1]]),
            ))
        }
        0x04 => {
            let mut b = [0u8; 18];
            handshake.read_exact(client, &mut b).await?;
            let ip: [u8; 16] = b[..16].try_into().expect("16-byte IPv6 address");
            Ok((
                std::net::Ipv6Addr::from(ip).to_string(),
                u16::from_be_bytes([b[16], b[17]]),
            ))
        }
        _ => bail!("unsupported SOCKS atyp {atyp}"),
    }
}

fn socks5_udp_reply_ip(local_ip: IpAddr, peer: SocketAddr) -> IpAddr {
    let canonical = local_ip.to_canonical();
    if !canonical.is_unspecified() {
        return canonical;
    }
    if peer.ip().to_canonical().is_ipv4() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    }
}

async fn socks_reply<S>(client: &mut S, rep: u8) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    client
        .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    client.flush().await?;
    Ok(())
}

async fn socks_reply_addr<S>(client: &mut S, rep: u8, addr: SocketAddr) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut out = vec![0x05, rep, 0x00];
    match addr {
        SocketAddr::V4(a) => {
            out.push(0x01);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
        SocketAddr::V6(a) => {
            out.push(0x04);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
    }
    client.write_all(&out).await?;
    client.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_selects_an_offered_auth_method() {
        assert_eq!(select_auth_method(&[0x00], false), 0x00);
        assert_eq!(select_auth_method(&[0x02, 0x00], false), 0x00);
        assert_eq!(select_auth_method(&[0x02], false), 0xff);
        assert_eq!(select_auth_method(&[0x02, 0x00], true), 0x02);
        assert_eq!(select_auth_method(&[0x00], true), 0xff);
        assert_eq!(select_auth_method(&[], true), 0xff);
    }

    #[test]
    fn udp_associate_reply_ip_unmaps_ipv4_mapped_v6_and_avoids_unspecified() {
        let v4_peer: SocketAddr = "192.0.2.20:50000".parse().unwrap();
        let v6_peer: SocketAddr = "[2001:db8::20]:50000".parse().unwrap();
        let mapped_peer: SocketAddr = "[::ffff:192.0.2.20]:50000".parse().unwrap();

        assert_eq!(
            socks5_udp_reply_ip("192.0.2.10".parse().unwrap(), v4_peer),
            "192.0.2.10".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            socks5_udp_reply_ip("::ffff:192.0.2.10".parse().unwrap(), mapped_peer),
            "192.0.2.10".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            socks5_udp_reply_ip("2001:db8::10".parse().unwrap(), v6_peer),
            "2001:db8::10".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            socks5_udp_reply_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED), v4_peer),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            socks5_udp_reply_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED), mapped_peer),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            socks5_udp_reply_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED), v6_peer),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn udp_associate_replies_with_canonical_local_addr_and_keeps_receive_only_alive() {
        use crate::profile::{ParseOptions, parse_str};
        use crate::runtime::dns::{DnsConfig, DnsResolver};
        use crate::runtime::general::GeneralSettings;
        use crate::runtime::geoip::GeoDb;
        use crate::runtime::http_capture::HttpCaptureStore;
        use crate::runtime::http_inspect::HttpInspectConfig;
        use crate::runtime::inbound::{ConnectionActivity, enforce_idle_timeout};
        use crate::runtime::policy::PolicyTable;
        use crate::runtime::process::ProcessMetadata;
        use crate::runtime::router::Router;
        use crate::runtime::udp_relay::{encode_socks5_udp, parse_socks5_udp};
        use std::path::PathBuf;
        use std::time::Duration;

        // Real loopback sockets carry the datagrams, so only `advance` may
        // move the paused clock.
        let _clock = spike_transport::test_clock::hold_paused_clock();

        let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
        let general = Arc::new(GeneralSettings::from_profile(&profile));
        let dns = DnsResolver::new(DnsConfig::from_general(&profile, &general));
        let router = Arc::new(Router::from_profile(&profile, PathBuf::from(".")));
        let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
        let conn_log = ConnectionLog::new(16);
        let http_capture = Arc::new(HttpCaptureStore::new(std::env::temp_dir().join(format!(
            "spike-socks5-udp-test-{:032x}",
            rand::random::<u128>()
        ))));

        // Part 1: IPv4-mapped IPv6 local_ip is unmapped to IPv4 in BND.ADDR.
        let (mut client, server) = tokio::io::duplex(1024);
        let ctx = InboundCtx {
            router: Arc::clone(&router),
            general: Arc::clone(&general),
            dns: Arc::clone(&dns),
            geoip: GeoDb::empty(),
            proxy_auth: None,
            in_port: 1080,
            activity: ConnectionActivity::channel().0,
            udp_session_idle_timeout: Duration::from_secs(10),
            http_inspect: Arc::new(HttpInspectConfig::default()),
            http_capture: Arc::clone(&http_capture),
            process: ProcessMetadata::default(),
        };
        let handler = tokio::spawn(handle_socks5(
            server,
            "[::ffff:192.0.2.20]:50000".parse().unwrap(),
            "::ffff:192.0.2.10".parse().unwrap(),
            &[0x05],
            ctx,
            Arc::clone(&engine),
            Arc::clone(&conn_log),
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            client.write_all(&[0x01, 0x00]).await.unwrap();
            let mut auth = [0u8; 2];
            client.read_exact(&mut auth).await.unwrap();
            assert_eq!(auth, [0x05, 0x00]);

            client
                .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut reply = [0u8; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply[..4], &[0x05, 0x00, 0x00, 0x01]);
            assert_eq!(&reply[4..8], &[192, 0, 2, 10]);
            assert_ne!(u16::from_be_bytes([reply[8], reply[9]]), 0);
        })
        .await
        .expect("SOCKS5 UDP ASSOCIATE handshake timed out");
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), handler)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        // Part 2: Receive-only UDP replies keep enforce_idle_timeout alive and BND.ADDR is loopback.
        let origin = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let (next_push, mut push_requested) = tokio::sync::mpsc::unbounded_channel::<()>();
        let origin_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let (_, from) = origin.recv_from(&mut buf).await.unwrap();
            for index in 0u8..8 {
                if index > 0 && push_requested.recv().await.is_none() {
                    return;
                }
                origin
                    .send_to(format!("mock-push-{index}").as_bytes(), from)
                    .await
                    .unwrap();
            }
        });

        let (mut control_client, control_server) = tokio::io::duplex(1024);
        let (activity, activity_rx) = ConnectionActivity::channel();
        let ctx = InboundCtx {
            router,
            general,
            dns,
            geoip: GeoDb::empty(),
            proxy_auth: None,
            in_port: 1080,
            activity,
            udp_session_idle_timeout: Duration::from_secs(10),
            http_inspect: Arc::new(HttpInspectConfig::default()),
            http_capture,
            process: ProcessMetadata::default(),
        };
        let assoc_task = tokio::spawn(enforce_idle_timeout(
            handle_socks5(
                control_server,
                "127.0.0.1:50001".parse().unwrap(),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                &[0x05],
                ctx,
                engine,
                conn_log,
            ),
            activity_rx,
            Duration::from_millis(140),
        ));

        tokio::time::timeout(Duration::from_secs(3), async {
            control_client.write_all(&[0x01, 0x00]).await.unwrap();
            let mut auth = [0u8; 2];
            control_client.read_exact(&mut auth).await.unwrap();
            assert_eq!(auth, [0x05, 0x00]);

            control_client
                .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut reply = [0u8; 10];
            control_client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply[..4], &[0x05, 0x00, 0x00, 0x01]);
            let bnd_ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
            let bnd_port = u16::from_be_bytes([reply[8], reply[9]]);
            assert_eq!(bnd_ip, Ipv4Addr::LOCALHOST);
            assert_ne!(bnd_port, 0);

            let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            client_udp
                .send_to(
                    &encode_socks5_udp("127.0.0.1", origin_addr.port(), b"mock-sub").unwrap(),
                    SocketAddr::new(IpAddr::V4(bnd_ip), bnd_port),
                )
                .await
                .unwrap();

            // Receive 8 pushed replies 35 ms apart, spanning 245 ms (> 140 ms
            // idle timeout), without sending more client-to-remote packets.
            let mut buf = [0u8; 512];
            for index in 0u8..8 {
                if index > 0 {
                    tokio::time::advance(Duration::from_millis(35)).await;
                    next_push.send(()).unwrap();
                }
                let n = client_udp.recv(&mut buf).await.unwrap();
                let (_host, port, payload) = parse_socks5_udp(&buf[..n]).unwrap();
                assert_eq!(port, origin_addr.port());
                assert_eq!(payload, format!("mock-push-{index}").as_bytes());
            }
        })
        .await
        .expect("receive-only SOCKS5 UDP association timed out early");

        drop(control_client);
        tokio::time::timeout(Duration::from_secs(2), assoc_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), origin_task).await;
    }
}
