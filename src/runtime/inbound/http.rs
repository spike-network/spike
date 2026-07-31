//! HTTP proxy (CONNECT + absolute-form requests).

use crate::runtime::outbound::{self, Outbound};
use crate::runtime::router::{RequestMeta, Router};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, warn};

pub async fn handle_http(
    mut client: TcpStream,
    first: &[u8],
    router: Arc<Router>,
    policies: Arc<HashMap<String, Outbound>>,
) -> Result<()> {
    let mut buf = first.to_vec();
    // Read until headers end if needed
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
        // CONNECT host:port
        let (host, port) = split_host_port(&target, 443)?;
        let policy_name = router.match_policy(&RequestMeta {
            host: host.clone(),
            port,
            ip: host.parse().ok(),
        });
        debug!(%host, port, %policy_name, "HTTP CONNECT");
        let outbound = resolve_policy(&policies, &policy_name)?;
        match outbound::dial(&outbound, &host, port).await {
            Ok(remote) => {
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                if !rest.is_empty() {
                    // unusual for CONNECT
                }
                relay(client, remote).await?;
            }
            Err(e) => {
                warn!(error = %e, "CONNECT dial failed");
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        }
        return Ok(());
    }

    // absolute-form: GET http://host/path HTTP/1.1
    let (host, port, path) = parse_absolute_url(&target)?;
    let policy_name = router.match_policy(&RequestMeta {
        host: host.clone(),
        port,
        ip: host.parse().ok(),
    });
    debug!(%method, %host, port, %policy_name, "HTTP request");
    let outbound = resolve_policy(&policies, &policy_name)?;
    let mut remote = outbound::dial(&outbound, &host, port).await?;

    // Rebuild request as origin-form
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
    remote.write_all(out.as_bytes()).await?;
    if !rest.is_empty() {
        remote.write_all(&rest).await?;
    }
    relay(client, remote).await?;
    Ok(())
}

fn resolve_policy<'a>(
    policies: &'a HashMap<String, Outbound>,
    name: &str,
) -> Result<Outbound> {
    if let Some(p) = policies.get(name) {
        return Ok(p.clone());
    }
    // case-insensitive
    if let Some((_, p)) = policies.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
        return Ok(p.clone());
    }
    if name.eq_ignore_ascii_case("DIRECT") {
        return Ok(Outbound::Direct);
    }
    if name.to_ascii_uppercase().starts_with("REJECT") {
        return Ok(Outbound::Reject);
    }
    bail!("unknown policy `{name}`");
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
        // [ipv6]:port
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
        // already origin-form path — cannot route without Host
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
