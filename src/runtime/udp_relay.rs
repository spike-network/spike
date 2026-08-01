//! SOCKS5 UDP ASSOCIATE inbound + UDP outbound relay.
//!
//! Supported outbounds (one-shot request/response MVP):
//! DIRECT, Shadowsocks AEAD-2017, SOCKS5, Trojan, Hysteria2, TUIC.
//!
//! Client → SOCKS5 UDP header → policy match → outbound UDP → reply path.

use crate::runtime::group::PolicyEngine;
use crate::runtime::hysteria2::Hy2Config;
use crate::runtime::inbound::{resolve_policy, InboundCtx};
use crate::runtime::outbound::{DialOptions, Outbound};
use crate::runtime::ss::SsMethod;
use crate::runtime::stats::ConnectionLog;
use crate::runtime::tuic::TuicConfig;
use anyhow::{bail, Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tracing::{debug, info, warn};

/// Handle SOCKS5 UDP ASSOCIATE after the TCP control channel is established.
///
/// `sock` is the already-bound UDP socket whose address was advertised to the client.
pub async fn run_socks5_udp_associate(
    control_tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    sock: UdpSocket,
    ctx: InboundCtx,
    engine: Arc<PolicyEngine>,
    conn_log: Arc<ConnectionLog>,
) -> Result<()> {
    let local = sock.local_addr()?;
    info!(%peer, %local, "SOCKS5 UDP ASSOCIATE ready");

    let mut control = control_tcp;
    let mut ctrl_buf = [0u8; 1];
    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            r = tokio::io::AsyncReadExt::read(&mut control, &mut ctrl_buf) => {
                if matches!(r, Ok(0) | Err(_)) {
                    debug!(%peer, "socks5 udp control closed");
                    break;
                }
            }
            r = sock.recv_from(&mut buf) => {
                let (n, from) = match r {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(error = %e, "socks5 udp recv");
                        continue;
                    }
                };
                if let Err(e) = handle_client_udp(
                    &sock,
                    &buf[..n],
                    from,
                    &ctx,
                    &engine,
                    &conn_log,
                ).await {
                    debug!(error = %e, "socks5 udp packet drop");
                }
            }
        }
    }
    Ok(())
}

async fn handle_client_udp(
    sock: &UdpSocket,
    packet: &[u8],
    from: SocketAddr,
    ctx: &InboundCtx,
    engine: &Arc<PolicyEngine>,
    conn_log: &Arc<ConnectionLog>,
) -> Result<()> {
    let (host, port, payload) = parse_socks5_udp(packet)?;
    let policy = resolve_policy(&ctx.general, &ctx.router, &host, port);
    let cid = conn_log
        .start(
            from.to_string(),
            host.clone(),
            port,
            policy.clone(),
            "socks5-udp",
        )
        .await;

    let result = udp_exchange(engine, &policy, &host, port, payload).await;
    match result {
        Ok(reply_payload) => {
            let mut out = encode_socks5_udp(&host, port, &reply_payload);
            // Prefer IP in header if host is IP
            if host.parse::<std::net::IpAddr>().is_ok() {
                out = encode_socks5_udp(&host, port, &reply_payload);
            }
            sock.send_to(&out, from).await?;
            conn_log.finish(cid, true, None).await;
            Ok(())
        }
        Err(e) => {
            conn_log.finish(cid, false, Some(e.to_string())).await;
            Err(e)
        }
    }
}

/// One-shot UDP request/response via policy (for simple DNS-like exchanges).
/// Full session multiplexing is a future enhancement.
async fn udp_exchange(
    engine: &Arc<PolicyEngine>,
    policy: &str,
    host: &str,
    port: u16,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let leaf = engine
        .table()
        .find_leaf(policy)
        .cloned()
        .or_else(|| {
            // resolve group to first leaf
            engine
                .table()
                .find_group(policy)
                .and_then(|g| g.members.first())
                .and_then(|m| engine.table().find_leaf(m))
                .cloned()
        });

    let Some(leaf) = leaf else {
        // Try DIRECT fallback by name
        if policy.eq_ignore_ascii_case("DIRECT") {
            return direct_udp(host, port, payload).await;
        }
        bail!("udp: unknown policy `{policy}`");
    };

    let opts = DialOptions::default();
    match &leaf.outbound {
        Outbound::Direct => direct_udp(host, port, payload).await,
        Outbound::Reject => bail!("udp rejected"),
        Outbound::Shadowsocks {
            server,
            port: sport,
            method,
            password,
            ..
        } => ss_udp_exchange(server, *sport, *method, password, host, port, payload).await,
        Outbound::Socks5 {
            server,
            port: sport,
            username,
            password,
            tls,
            ..
        } => {
            if *tls {
                bail!("socks5-tls udp not implemented");
            }
            socks5_udp_exchange(
                server,
                *sport,
                username.as_deref(),
                password.as_deref(),
                host,
                port,
                payload,
            )
            .await
        }
        Outbound::Trojan {
            server,
            port: sport,
            password,
            sni,
            skip_cert_verify,
            ws,
            ..
        } => {
            if *ws {
                bail!("trojan+ws udp not implemented");
            }
            crate::runtime::trojan::udp_exchange(
                server,
                *sport,
                password,
                sni.as_deref(),
                *skip_cert_verify,
                host,
                port,
                payload,
                opts,
            )
            .await
        }
        Outbound::Hysteria2 {
            server,
            port: sport,
            password,
            sni,
            skip_cert_verify,
            port_hopping,
            salamander,
        } => {
            let cfg = Hy2Config {
                server: server.clone(),
                port: *sport,
                password: password.clone(),
                sni: sni.clone(),
                skip_cert_verify: *skip_cert_verify,
                port_hopping: *port_hopping,
                salamander: salamander.clone(),
            };
            crate::runtime::hysteria2::udp_exchange(&cfg, host, port, payload, opts).await
        }
        Outbound::Tuic {
            server,
            port: sport,
            token,
            uuid,
            password,
            sni,
            skip_cert_verify,
            alpn,
            port_hopping,
        } => {
            let cfg = TuicConfig {
                server: server.clone(),
                port: *sport,
                token: token.clone(),
                uuid: uuid.clone(),
                password: password.clone(),
                sni: sni.clone(),
                skip_cert_verify: *skip_cert_verify,
                alpn: alpn.clone(),
                port_hopping: *port_hopping,
            };
            crate::runtime::tuic::udp_exchange(&cfg, host, port, payload, opts).await
        }
        other => bail!(
            "udp relay not implemented for {:?}",
            std::mem::discriminant(other)
        ),
    }
}

async fn direct_udp(host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let dest = format!("{host}:{port}");
    sock.send_to(payload, &dest)
        .await
        .with_context(|| format!("direct udp send {dest}"))?;
    let mut buf = vec![0u8; 65535];
    let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(5), sock.recv_from(&mut buf))
        .await
        .context("direct udp recv timeout")??;
    buf.truncate(n);
    Ok(buf)
}

/// Shadowsocks AEAD 2017 UDP: salt || AEAD(addr||payload) with nonce = salt-derived counter 0.
async fn ss_udp_exchange(
    server: &str,
    sport: u16,
    method: SsMethod,
    password: &str,
    host: &str,
    port: u16,
    payload: &[u8],
) -> Result<Vec<u8>> {
    if method.is_2022() {
        bail!("ss2022 udp not yet implemented");
    }
    use aes_gcm::aead::{Aead, KeyInit};
    use md5::{Digest, Md5};

    let key_len = method.key_len();
    let salt_len = method.salt_len();
    let master = {
        let mut key = Vec::with_capacity(key_len);
        let mut last = Vec::new();
        while key.len() < key_len {
            let mut h = Md5::new();
            h.update(&last);
            h.update(password.as_bytes());
            last = h.finalize().to_vec();
            key.extend_from_slice(&last);
        }
        key.truncate(key_len);
        key
    };

    let mut salt = vec![0u8; salt_len];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut salt);
    let subkey = {
        use hkdf::Hkdf;
        use sha1::Sha1;
        let hk = Hkdf::<Sha1>::new(Some(&salt), &master);
        let mut okm = vec![0u8; key_len];
        hk.expand(b"ss-subkey", &mut okm)
            .map_err(|_| anyhow::anyhow!("hkdf"))?;
        okm
    };

    let mut plain = encode_socks_addr(host, port)?;
    plain.extend_from_slice(payload);
    let nonce = [0u8; 12];
    let ct = match method {
        SsMethod::Aes128Gcm => {
            let c = aes_gcm::Aes128Gcm::new_from_slice(&subkey).map_err(|e| anyhow::anyhow!("{e}"))?;
            c.encrypt(aes_gcm::Nonce::from_slice(&nonce), plain.as_slice())
                .map_err(|_| anyhow::anyhow!("ss udp seal"))?
        }
        SsMethod::Aes256Gcm => {
            let c = aes_gcm::Aes256Gcm::new_from_slice(&subkey).map_err(|e| anyhow::anyhow!("{e}"))?;
            c.encrypt(aes_gcm::Nonce::from_slice(&nonce), plain.as_slice())
                .map_err(|_| anyhow::anyhow!("ss udp seal"))?
        }
        SsMethod::Chacha20IetfPoly1305 => {
            let c = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&subkey)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            c.encrypt(chacha20poly1305::Nonce::from_slice(&nonce), plain.as_slice())
                .map_err(|_| anyhow::anyhow!("ss udp seal"))?
        }
        _ => bail!("ss udp method"),
    };
    let mut packet = salt;
    packet.extend_from_slice(&ct);

    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let dest = format!("{server}:{sport}");
    sock.send_to(&packet, &dest).await?;
    let mut buf = vec![0u8; 65535];
    let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(5), sock.recv_from(&mut buf))
        .await
        .context("ss udp recv timeout")??;
    if n < salt_len + 16 {
        bail!("ss udp reply too short");
    }
    let r_salt = &buf[..salt_len];
    let r_ct = &buf[salt_len..n];
    let r_subkey = {
        use hkdf::Hkdf;
        use sha1::Sha1;
        let hk = Hkdf::<Sha1>::new(Some(r_salt), &master);
        let mut okm = vec![0u8; key_len];
        hk.expand(b"ss-subkey", &mut okm)
            .map_err(|_| anyhow::anyhow!("hkdf"))?;
        okm
    };
    let r_plain = match method {
        SsMethod::Aes128Gcm => {
            let c = aes_gcm::Aes128Gcm::new_from_slice(&r_subkey).map_err(|e| anyhow::anyhow!("{e}"))?;
            c.decrypt(aes_gcm::Nonce::from_slice(&nonce), r_ct)
                .map_err(|_| anyhow::anyhow!("ss udp open"))?
        }
        SsMethod::Aes256Gcm => {
            let c = aes_gcm::Aes256Gcm::new_from_slice(&r_subkey).map_err(|e| anyhow::anyhow!("{e}"))?;
            c.decrypt(aes_gcm::Nonce::from_slice(&nonce), r_ct)
                .map_err(|_| anyhow::anyhow!("ss udp open"))?
        }
        SsMethod::Chacha20IetfPoly1305 => {
            let c = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&r_subkey)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            c.decrypt(chacha20poly1305::Nonce::from_slice(&nonce), r_ct)
                .map_err(|_| anyhow::anyhow!("ss udp open"))?
        }
        _ => bail!("ss udp method"),
    };
    let (_h, _p, data) = parse_socks_addr_payload(&r_plain)?;
    Ok(data)
}

async fn socks5_udp_exchange(
    server: &str,
    sport: u16,
    user: Option<&str>,
    pass: Option<&str>,
    host: &str,
    port: u16,
    payload: &[u8],
) -> Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let mut tcp = TcpStream::connect((server, sport)).await?;
    // greeting
    if user.is_some() {
        tcp.write_all(&[0x05, 0x01, 0x02]).await?;
    } else {
        tcp.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut resp = [0u8; 2];
    tcp.read_exact(&mut resp).await?;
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
        tcp.write_all(&auth).await?;
        let mut ar = [0u8; 2];
        tcp.read_exact(&mut ar).await?;
        if ar[1] != 0x00 {
            bail!("socks5 auth failed");
        }
    } else if resp[1] != 0x00 {
        bail!("socks5 method rejected");
    }

    // UDP ASSOCIATE
    let mut req = vec![0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    tcp.write_all(&req).await?;
    let mut hdr = [0u8; 4];
    tcp.read_exact(&mut hdr).await?;
    if hdr[1] != 0x00 {
        bail!("socks5 udp associate failed");
    }
    let (bnd_host, bnd_port) = read_socks_addr_tcp(&mut tcp, hdr[3]).await?;
    let udp_dst = if bnd_host == "0.0.0.0" || bnd_host.is_empty() {
        format!("{server}:{bnd_port}")
    } else {
        format!("{bnd_host}:{bnd_port}")
    };

    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let packet = encode_socks5_udp(host, port, payload);
    sock.send_to(&packet, &udp_dst).await?;
    let mut buf = vec![0u8; 65535];
    let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(5), sock.recv_from(&mut buf))
        .await
        .context("socks5 udp recv timeout")??;
    let (_h, _p, data) = parse_socks5_udp(&buf[..n])?;
    // keep tcp alive until end
    drop(tcp);
    Ok(data.to_vec())
}

fn parse_socks5_udp(packet: &[u8]) -> Result<(String, u16, &[u8])> {
    if packet.len() < 4 {
        bail!("socks5 udp short");
    }
    // RSV RSV FRAG
    if packet[2] != 0 {
        bail!("socks5 udp frag not supported");
    }
    let atyp = packet[3];
    let (host, port, rest) = parse_socks_addr_at(&packet[4..], atyp)?;
    Ok((host, port, rest))
}

fn encode_socks5_udp(host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 0, 0]; // RSV RSV FRAG
    out.extend_from_slice(&encode_socks_addr(host, port).unwrap_or_else(|_| {
        let mut v = vec![0x03, host.len() as u8];
        v.extend_from_slice(host.as_bytes());
        v.extend_from_slice(&port.to_be_bytes());
        v
    }));
    out.extend_from_slice(payload);
    out
}

fn encode_socks_addr(host: &str, port: u16) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let b = host.as_bytes();
        out.push(0x03);
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

fn parse_socks_addr_payload(buf: &[u8]) -> Result<(String, u16, Vec<u8>)> {
    if buf.is_empty() {
        bail!("empty socks addr");
    }
    let (host, port, rest) = parse_socks_addr_at(&buf[1..], buf[0])?;
    Ok((host, port, rest.to_vec()))
}

fn parse_socks_addr_at(buf: &[u8], atyp: u8) -> Result<(String, u16, &[u8])> {
    match atyp {
        0x01 => {
            if buf.len() < 6 {
                bail!("ipv4 short");
            }
            let host = format!("{}.{}.{}.{}", buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok((host, port, &buf[6..]))
        }
        0x03 => {
            if buf.is_empty() {
                bail!("domain short");
            }
            let len = buf[0] as usize;
            if buf.len() < 1 + len + 2 {
                bail!("domain short");
            }
            let host = String::from_utf8_lossy(&buf[1..1 + len]).into_owned();
            let port = u16::from_be_bytes([buf[1 + len], buf[2 + len]]);
            Ok((host, port, &buf[3 + len..]))
        }
        0x04 => {
            if buf.len() < 18 {
                bail!("ipv6 short");
            }
            let mut a = [0u8; 16];
            a.copy_from_slice(&buf[..16]);
            let host = std::net::Ipv6Addr::from(a).to_string();
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok((host, port, &buf[18..]))
        }
        _ => bail!("bad atyp {atyp}"),
    }
}

async fn read_socks_addr_tcp(
    tcp: &mut tokio::net::TcpStream,
    atyp: u8,
) -> Result<(String, u16)> {
    use tokio::io::AsyncReadExt;
    match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            tcp.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            tcp.read_exact(&mut p).await?;
            Ok((
                format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]),
                u16::from_be_bytes(p),
            ))
        }
        0x03 => {
            let mut len = [0u8; 1];
            tcp.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            tcp.read_exact(&mut name).await?;
            let mut p = [0u8; 2];
            tcp.read_exact(&mut p).await?;
            Ok((
                String::from_utf8_lossy(&name).into_owned(),
                u16::from_be_bytes(p),
            ))
        }
        0x04 => {
            let mut b = [0u8; 16];
            tcp.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            tcp.read_exact(&mut p).await?;
            Ok((
                std::net::Ipv6Addr::from(b).to_string(),
                u16::from_be_bytes(p),
            ))
        }
        _ => bail!("bad atyp"),
    }
}

