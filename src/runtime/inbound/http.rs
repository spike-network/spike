//! HTTP proxy (CONNECT + absolute-form requests).

use crate::runtime::group::PolicyEngine;
use crate::runtime::router::{RequestMeta, Router};
use crate::runtime::stats::ConnectionLog;
use anyhow::{bail, Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

pub async fn handle_http(
    mut client: TcpStream,
    peer: SocketAddr,
    first: &[u8],
    router: Arc<Router>,
    engine: Arc<PolicyEngine>,
    conn_log: Arc<ConnectionLog>,
) -> Result<()> {
    let mut buf = first.to_vec();
    while find_header_end(&buf).is_none() {
        let mut tmp = [0u8; 4096];
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            bail!("client closed before HTTP headers complete");
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 64 * 1024 {
            bail!("HTTP headers too large");
        }
    }
    let header_end = find_header_end(&buf).unwrap();
    let header_bytes = &buf[..header_end];
    let rest = buf[header_end..].to_vec();

    let header_text = std::str::from_utf8(header_bytes).context("HTTP headers not utf-8")?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("").to_string();
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method == "CONNECT" {
        let (host, port) = split_host_port(&target, 443)?;
        let policy_name = router.match_policy(&RequestMeta {
            host: host.clone(),
            port,
            ip: host.parse().ok(),
        });
        let cid = conn_log
            .start(
                peer.to_string(),
                host.clone(),
                port,
                policy_name.clone(),
                "connect",
            )
            .await;
        info!(%peer, %host, port, %policy_name, id = cid, "HTTP CONNECT");
        match engine.dial(&policy_name, &host, port).await {
            Ok(remote) => {
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                let _ = rest;
                let r = relay(client, remote).await;
                conn_log
                    .finish(
                        cid,
                        r.is_ok(),
                        r.as_ref().err().map(|e| e.to_string()),
                    )
                    .await;
                r?;
            }
            Err(e) => {
                warn!(error = %e, %policy_name, id = cid, "CONNECT dial failed");
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                conn_log.finish(cid, false, Some(e.to_string())).await;
            }
        }
        return Ok(());
    }

    let (host, port, path) = parse_absolute_url(&target)?;
    let policy_name = router.match_policy(&RequestMeta {
        host: host.clone(),
        port,
        ip: host.parse().ok(),
    });
    let cid = conn_log
        .start(
            peer.to_string(),
            host.clone(),
            port,
            policy_name.clone(),
            "http",
        )
        .await;
    info!(%peer, %method, %host, port, %policy_name, id = cid, "HTTP request");
    match engine.dial(&policy_name, &host, port).await {
        Ok(mut remote) => {
            let mut out = format!("{method} {path} {version}\r\n");
            let mut has_host = false;
            for line in lines {
                if line.is_empty() {
                    continue;
                }
                let lower = line.to_ascii_lowercase();
                if lower.starts_with("proxy-connection:") {
                    continue;
                }
                if lower.starts_with("host:") {
                    has_host = true;
                }
                out.push_str(line);
                out.push_str("\r\n");
            }
            if !has_host {
                if port == 80 {
                    out.push_str(&format!("Host: {host}\r\n"));
                } else {
                    out.push_str(&format!("Host: {host}:{port}\r\n"));
                }
            }
            out.push_str("\r\n");
            if let Err(e) = remote.write_all(out.as_bytes()).await {
                conn_log.finish(cid, false, Some(e.to_string())).await;
                return Err(e.into());
            }
            if !rest.is_empty() {
                let _ = remote.write_all(&rest).await;
            }
            let r = relay(client, remote).await;
            conn_log
                .finish(
                    cid,
                    r.is_ok(),
                    r.as_ref().err().map(|e| e.to_string()),
                )
                .await;
            r?;
        }
        Err(e) => {
            warn!(error = %e, %policy_name, id = cid, "HTTP dial failed");
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
            conn_log.finish(cid, false, Some(e.to_string())).await;
        }
    }
    Ok(())
}

pub async fn relay<A, B>(mut a: A, mut b: B) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let result = tokio::io::copy_bidirectional(&mut a, &mut b).await;
    if let Err(e) = result {
        debug!(error = %e, "relay closed");
    }
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn split_host_port(target: &str, default_port: u16) -> Result<(String, u16)> {
    if let Some(rest) = target.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = rest[..end].to_string();
            let port = if rest[end + 1..].starts_with(':') {
                rest[end + 2..].parse().unwrap_or(default_port)
            } else {
                default_port
            };
            return Ok((host, port));
        }
    }
    if let Some((h, p)) = target.rsplit_once(':') {
        if !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
            return Ok((h.to_string(), p.parse().unwrap_or(default_port)));
        }
    }
    Ok((target.to_string(), default_port))
}

fn parse_absolute_url(url: &str) -> Result<(String, u16, String)> {
    let url = url.trim();
    let (scheme, rest) = if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else {
        bail!("non-absolute HTTP URL not supported without Host parsing: {url}");
    };
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = split_host_port(hostport, default_port)?;
    Ok((host, port, path.to_string()))
}
