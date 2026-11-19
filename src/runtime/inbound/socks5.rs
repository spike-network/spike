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
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{info, warn};

pub async fn handle_socks5<S>(
    mut client: S,
    peer: SocketAddr,
    first: u8,
    ctx: InboundCtx,
    engine: Arc<PolicyEngine>,
    conn_log: Arc<ConnectionLog>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if first != 0x05 {
        bail!("not SOCKS5");
    }
    let mut count = [0u8; 1];
    client.read_exact(&mut count).await?;
    let mut methods = vec![0u8; count[0] as usize];
    if !methods.is_empty() {
        client.read_exact(&mut methods).await?;
    }
    let selected = select_auth_method(&methods, ctx.proxy_auth.is_some());
    client.write_all(&[0x05, selected]).await?;
    if selected == 0xff {
        bail!("SOCKS5 client did not offer an acceptable authentication method");
    }
    if selected == 0x02 {
        let auth = ctx
            .proxy_auth
            .as_ref()
            .expect("selected auth requires config");
        if !authenticate_username_password(&mut client, auth).await? {
            return Ok(());
        }
    }

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        bail!("SOCKS5 bad version");
    }
    match req[1] {
        0x01 => {
            // CONNECT
            let (host, port) = read_socks_addr(&mut client, req[3]).await?;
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
                            &ctx,
                            &engine,
                            client,
                            &[],
                            peer,
                            named,
                            port,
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
                            relay_observing(client, remote, observers).await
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
            let (_host, requested_udp_port) = read_socks_addr(&mut client, req[3]).await?;
            let bind_ip = if peer.is_ipv4() {
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
            } else {
                std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
            };
            let udp = tokio::net::UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
            // Metadata must be enabled before a client can queue its first packet.
            // Dropping this borrowed receiver leaves the socket options enabled.
            let _ = engine.runtime_metrics().meter_udp_socket(&udp);
            let local = udp.local_addr()?;
            socks_reply_addr(&mut client, 0x00, local).await?;
            info!(%peer, %local, "SOCKS5 UDP ASSOCIATE");
            crate::runtime::udp_relay::run_socks5_udp_associate(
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
    auth: &crate::runtime::ProxyAuth,
) -> Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut header = [0u8; 2];
    client.read_exact(&mut header).await?;
    if header[0] != 0x01 || header[1] == 0 {
        client.write_all(&[0x01, 0x01]).await?;
        return Ok(false);
    }
    let mut username = vec![0u8; header[1] as usize];
    client.read_exact(&mut username).await?;
    let mut password_length = [0u8; 1];
    client.read_exact(&mut password_length).await?;
    if password_length[0] == 0 {
        client.write_all(&[0x01, 0x01]).await?;
        return Ok(false);
    }
    let mut password = vec![0u8; password_length[0] as usize];
    client.read_exact(&mut password).await?;
    let accepted = auth.verify_bytes(&username, &password);
    client
        .write_all(&[0x01, if accepted { 0x00 } else { 0x01 }])
        .await?;
    Ok(accepted)
}

async fn read_socks_addr<S>(client: &mut S, atyp: u8) -> Result<(String, u16)>
where
    S: AsyncRead + Unpin,
{
    match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            client.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            client.read_exact(&mut p).await?;
            let host = format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
            Ok((host, u16::from_be_bytes(p)))
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            client.read_exact(&mut name).await?;
            let mut p = [0u8; 2];
            client.read_exact(&mut p).await?;
            Ok((
                String::from_utf8_lossy(&name).into_owned(),
                u16::from_be_bytes(p),
            ))
        }
        0x04 => {
            let mut b = [0u8; 16];
            client.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            client.read_exact(&mut p).await?;
            Ok((
                std::net::Ipv6Addr::from(b).to_string(),
                u16::from_be_bytes(p),
            ))
        }
        _ => bail!("unsupported SOCKS atyp {atyp}"),
    }
}

async fn socks_reply<S>(client: &mut S, rep: u8) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    client
        .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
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
}
